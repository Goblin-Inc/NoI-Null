// Command cli is the v0.1 Alpha terminal client for NoI::Null.
// Connects to a blind relay, manages E2EE rooms, root capability invites, and live X-Ray inspection.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
	"github.com/Goblin-Inc/NoI-Null/internal/identity"
	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/Goblin-Inc/NoI-Null/internal/relay"
	"github.com/Goblin-Inc/NoI-Null/internal/transport"
	"golang.org/x/term"
)

type roomSession struct {
	roomSecret []byte
	roomID     string
	msgKey     []byte
	rootPub    ed25519.PublicKey
	cap        *protocol.CapabilityToken
	lastSeq    uint64
	guard      *protocol.ReplayGuard
}

// nextSeq generates a strictly monotonic microsecond sequence number so reconnecting
// clients never collide with peers' ReplayGuard while exact replays remain blocked.
func (r *roomSession) nextSeq() uint64 {
	now := uint64(time.Now().UnixMicro())
	if now <= r.lastSeq {
		r.lastSeq++
	} else {
		r.lastSeq = now
	}
	return r.lastSeq
}

func (r *roomSession) wipe() {
	if r == nil {
		return
	}
	ncrypto.ZeroBytes(r.roomSecret)
	ncrypto.ZeroBytes(r.msgKey)
}

func readPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	sc := bufio.NewScanner(os.Stdin)
	if sc.Scan() {
		return sc.Text(), nil
	}
	return "", sc.Err()
}

func defaultVaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "identity.vault"
	}
	return filepath.Join(home, ".noi-null", "identity.vault")
}

func permLabel(p protocol.Permission) string {
	var parts []string
	if p&protocol.PermRoot != 0 {
		parts = append(parts, "ROOT")
	}
	if p&protocol.PermRead != 0 {
		parts = append(parts, "READ")
	}
	if p&protocol.PermWrite != 0 {
		parts = append(parts, "WRITE")
	}
	if p&protocol.PermInvite != 0 {
		parts = append(parts, "INVITE")
	}
	return strings.Join(parts, "+")
}

func main() {
	relayURL := flag.String("relay", "ws://127.0.0.1:8787/ws", "blind relay WebSocket URL")
	vaultPath := flag.String("vault", defaultVaultPath(), "path to encrypted identity.vault")
	flag.Parse()

	fmt.Println("╔══════════════════════════════════════════════╗")
	fmt.Println("║  ◈  NoI::Null  v0.1-alpha  (No I. Null.)     ║")
	fmt.Println("╚══════════════════════════════════════════════╝")

	var id *identity.Identity
	var err error

	if _, statErr := os.Stat(*vaultPath); os.IsNotExist(statErr) {
		fmt.Printf("Creating new isolated vault at %s\n", *vaultPath)
		reader := bufio.NewReader(os.Stdin)
		fmt.Print("Display name: ")
		name, _ := reader.ReadString('\n')
		name = protocol.SanitizeText(name, protocol.MaxNameRunes)

		pass, err := readPassword("Local vault password (min 6 chars): ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		id, err = identity.Create(*vaultPath, name, pass)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vault create failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✓ Identity vault created (Argon2id + XChaCha20-Poly1305, 0600).")
	} else {
		pass, err := readPassword("Unlock vault password: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		id, err = identity.Unlock(*vaultPath, pass)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unlock failed: %v\n", err)
			os.Exit(1)
		}
	}
	defer id.Wipe()

	fmt.Printf("◈ Unlocked as %s  |  Fingerprint: %s\n", id.Name, id.Fingerprint())

	// Zero-setup: auto-start embedded RAM-only relay if pointing to localhost and port is free.
	if u, parseErr := url.Parse(*relayURL); parseErr == nil {
		h := u.Hostname()
		p := u.Port()
		if p == "" {
			p = "8787"
		}
		if (h == "127.0.0.1" || h == "localhost") && !relay.IsPortReachable("127.0.0.1:"+p) {
			emb := relay.New()
			if startErr := emb.Start("127.0.0.1:" + p); startErr == nil {
				defer emb.Stop()
				fmt.Printf("◈ Auto-started embedded RAM-only relay on ws://127.0.0.1:%s/ws\n", p)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	client, err := transport.Dial(ctx, *relayURL)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot connect to relay %s: %v\n", *relayURL, err)
		fmt.Fprintln(os.Stderr, "Tip: start the relay first with: ./bin/noi-null-relay")
		os.Exit(1)
	}
	defer client.Close()
	fmt.Printf("◈ Connected to blind relay: %s\n", *relayURL)
	fmt.Println("Commands: /new | /join <NOI1-...> | /invite [read|chat|admin] [min] | /xray | /whoami | /help | /quit")

	isTTY := term.IsTerminal(int(os.Stdin.Fd()))

	var mu sync.Mutex
	var room *roomSession
	xray := false

	defer func() {
		mu.Lock()
		if room != nil {
			room.wipe()
		}
		mu.Unlock()
	}()

	// Incoming encrypted message loop
	go func() {
		err := client.ReadLoop(func(env *protocol.Envelope, rawLen int) {
			mu.Lock()
			r := room
			showXray := xray
			mu.Unlock()

			if r == nil || env.Type != "msg" {
				return
			}
			if showXray {
				ctPreview := env.Ciphertext
				if len(ctPreview) > 36 {
					ctPreview = ctPreview[:36] + "..."
				}
				fmt.Printf("\r\033[2m[X-RAY IN] %dB seq=%d ct=%s\033[0m\n", rawLen, env.Seq, ctPreview)
			}

			pm, senderPub, err := protocol.OpenMessage(env, r.roomID, r.msgKey, r.rootPub, r.guard)
			if err != nil {
				fmt.Printf("\r\033[31m[SECURITY DROP] %v\033[0m\n> ", err)
				return
			}
			fp := ncrypto.SafetyFingerprint(senderPub)[:9]
			badge := ""
			if pm.Cap != nil && pm.Cap.Perms&protocol.PermRoot != 0 {
				badge = " [ROOT]"
			}
			fmt.Printf("\r\033[36m[%s%s · %s]\033[0m %s\n> ", pm.SenderName, badge, fp, pm.Body)
		})
		if err != nil {
			fmt.Printf("\r\033[31m[DISCONNECTED] Relay connection lost: %v\033[0m\n> ", err)
		}
	}()

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "/") {
			parts := strings.Fields(line)
			switch parts[0] {
			case "/quit", "/exit":
				fmt.Println("◈ Wiping keys from RAM. Goodbye.")
				return

			case "/xray":
				mu.Lock()
				xray = !xray
				state := xray
				mu.Unlock()
				fmt.Printf("◈ X-Ray Crypto Inspector: %v\n", state)

			case "/whoami":
				mu.Lock()
				r := room
				mu.Unlock()
				fmt.Printf("◈ User: %s | Fingerprint: %s\n", id.Name, id.Fingerprint())
				if r != nil {
					fmt.Printf("◈ Room: %s... | Perms: %s\n", r.roomID[:12], permLabel(r.cap.Perms))
				} else {
					fmt.Println("◈ Room: (none — use /new or /join)")
				}

			case "/help":
				fmt.Println("Commands:")
				fmt.Println("  /new                        Create an E2EE room & auto-connect as ROOT")
				fmt.Println("  /invite [read|chat|admin] [min]  Mint a root-signed invite code (default: chat 60m)")
				fmt.Println("  /join <NOI1-...>            Join a friend's room using an invite code")
				fmt.Println("  /xray                       Toggle live Crypto Inspector (raw ciphertext)")
				fmt.Println("  /whoami                     Show your identity fingerprint & room permissions")
				fmt.Println("  /quit                       Wipe keys from RAM and exit")

			case "/new":
				secret, err := ncrypto.GenerateRoomSecret()
				if err != nil {
					fmt.Printf("error: %v\n", err)
					continue
				}
				roomID, msgKey, err := ncrypto.DeriveRoomKeys(secret)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					continue
				}
				rootPerms := protocol.PermRoot | protocol.PermRead | protocol.PermWrite | protocol.PermFiles | protocol.PermInvite
				capTok, err := protocol.MintCapability(roomID, id.PrivateKey, id.PublicKey, rootPerms, 0)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					continue
				}
				if err := client.JoinRoom(roomID); err != nil {
					fmt.Printf("join failed: %v\n", err)
					continue
				}
				mu.Lock()
				if room != nil {
					room.wipe()
				}
				room = &roomSession{
					roomSecret: secret,
					roomID:     roomID,
					msgKey:     msgKey,
					rootPub:    id.PublicKey,
					cap:        capTok,
					guard:      protocol.NewReplayGuard(),
				}
				mu.Unlock()
				fmt.Printf("✓ Created & auto-connected to E2EE room %s... as ROOT.\n", roomID[:12])
				fmt.Println("  You are already inside the room — just type to chat!")
				// Auto-mint a default 60m friend invite so host can share immediately
				friendTok, err := protocol.MintCapability(roomID, id.PrivateKey, nil, protocol.PermRead|protocol.PermWrite|protocol.PermFiles, 60*time.Minute)
				if err == nil {
					if code, err := protocol.EncodeInvite(secret, friendTok); err == nil {
						fmt.Printf("✓ Ready friend invite [READ+WRITE, TTL=60m]:\n%s\n", code)
					}
				}

			case "/invite":
				mu.Lock()
				r := room
				mu.Unlock()
				if r == nil {
					fmt.Println("Join or create a room first.")
					continue
				}
				if r.cap.Perms&protocol.PermRoot == 0 {
					fmt.Println("Only room ROOT can mint new capability invites in v0.1.")
					continue
				}
				mode := "chat"
				if len(parts) >= 2 {
					mode = strings.ToLower(parts[1])
				}
				ttlMin := 60
				if len(parts) >= 3 {
					if v, err := strconv.Atoi(parts[2]); err == nil && v >= 0 {
						ttlMin = v
					}
				}
				var perms protocol.Permission
				switch mode {
				case "read":
					perms = protocol.PermRead
				case "admin":
					perms = protocol.PermRead | protocol.PermWrite | protocol.PermFiles | protocol.PermInvite
				default:
					perms = protocol.PermRead | protocol.PermWrite | protocol.PermFiles
				}
				tok, err := protocol.MintCapability(r.roomID, id.PrivateKey, nil, perms, time.Duration(ttlMin)*time.Minute)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					continue
				}
				code, err := protocol.EncodeInvite(r.roomSecret, tok)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					continue
				}
				fmt.Printf("✓ Signed Invite [%s, TTL=%dm]:\n%s\n", permLabel(perms), ttlMin, code)

			case "/join":
				if len(parts) < 2 {
					fmt.Println("Usage: /join <NOI1-...>")
					continue
				}
				secret, roomID, msgKey, rootPub, capTok, err := protocol.DecodeInvite(parts[1])
				if err != nil {
					fmt.Printf("✗ Invalid or tampered invite: %v\n", err)
					continue
				}
				mu.Lock()
				alreadyRoot := room != nil && room.roomID == roomID && (room.cap.Perms&protocol.PermRoot != 0)
				mu.Unlock()
				if alreadyRoot {
					ncrypto.ZeroBytes(secret)
					ncrypto.ZeroBytes(msgKey)
					fmt.Println("◈ You are already connected to this room as ROOT.")
					continue
				}
				if err := client.JoinRoom(roomID); err != nil {
					fmt.Printf("relay join failed: %v\n", err)
					continue
				}
				mu.Lock()
				if room != nil {
					room.wipe()
				}
				room = &roomSession{
					roomSecret: secret,
					roomID:     roomID,
					msgKey:     msgKey,
					rootPub:    rootPub,
					cap:        capTok,
					guard:      protocol.NewReplayGuard(),
				}
				mu.Unlock()
				fmt.Printf("✓ Joined E2EE room %s... | Root FP: %s | Perms: %s\n",
					roomID[:12], ncrypto.SafetyFingerprint(rootPub), permLabel(capTok.Perms))

			default:
				fmt.Println("Unknown command. Type /help for commands.")
			}
			continue
		}

		// Send encrypted message
		mu.Lock()
		r := room
		showXray := xray
		if r == nil {
			mu.Unlock()
			fmt.Println("Not in a room yet. Use /new or /join <NOI1-...>")
			continue
		}
		if r.cap.Perms&protocol.PermWrite == 0 {
			mu.Unlock()
			fmt.Println("✗ Your capability token is READ-ONLY.")
			continue
		}
		isRoot := r.cap.Perms&protocol.PermRoot != 0
		seq := r.nextSeq()
		env, err := protocol.SealMessage(r.roomID, r.msgKey, id.PrivateKey, id.Name, line, r.cap, seq)
		mu.Unlock()

		if err != nil {
			fmt.Printf("encrypt failed: %v\n", err)
			continue
		}
		if err := client.Send(env); err != nil {
			fmt.Printf("send failed: %v\n", err)
			continue
		}
		badge := ""
		if isRoot {
			badge = " [ROOT]"
		}
		if isTTY {
			// Replace the raw "> message" line cleanly with styled "[You] message"
			fmt.Printf("\033[1A\033[2K")
		}
		fmt.Printf("\033[32m[You%s · %s]\033[0m %s\n", badge, id.Fingerprint()[:9], line)
		if showXray {
			ctPreview := env.Ciphertext
			if len(ctPreview) > 36 {
				ctPreview = ctPreview[:36] + "..."
			}
			fmt.Printf("\033[2m[X-RAY OUT] seq=%d ct=%s\033[0m\n", env.Seq, ctPreview)
		}
	}
}
