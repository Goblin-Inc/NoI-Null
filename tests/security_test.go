package tests

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Goblin-Inc/NoI-Null/internal/app"
	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
	"github.com/Goblin-Inc/NoI-Null/internal/identity"
	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/Goblin-Inc/NoI-Null/internal/relay"
	"github.com/Goblin-Inc/NoI-Null/internal/transport"
)

func TestVaultWrongPasswordAndTamper(t *testing.T) {
	dir := t.TempDir()
	vp := filepath.Join(dir, "identity.vault")

	id, err := identity.Create(vp, "Ghost", "super-secret-pass")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer id.Wipe()

	info, err := os.Stat(vp)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	// Valid unlock
	unlocked, err := identity.Unlock(vp, "super-secret-pass")
	if err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	defer unlocked.Wipe()
	if unlocked.Name != "Ghost" || !bytes.Equal(unlocked.PublicKey, id.PublicKey) {
		t.Fatalf("unlocked identity mismatch")
	}

	// Wrong password MUST fail
	if _, err := identity.Unlock(vp, "wrong-password"); err != identity.ErrWrongPassword {
		t.Fatalf("expected ErrWrongPassword, got %v", err)
	}

	// Tampered vault MUST fail
	raw, _ := os.ReadFile(vp)
	raw[len(raw)-10] ^= 0x01
	_ = os.WriteFile(vp, raw, 0o600)
	if _, err := identity.Unlock(vp, "super-secret-pass"); err == nil {
		t.Fatalf("expected error on tampered vault, got nil")
	}
}

func TestE2EEMessageRoundTripAndRelayTamper(t *testing.T) {
	rootPub, rootPriv, _ := ncrypto.GenerateIdentityKey()
	_, friendPriv, _ := ncrypto.GenerateIdentityKey()

	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, msgKey, _ := ncrypto.DeriveRoomKeys(secret)

	capTok, err := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead|protocol.PermWrite, time.Hour)
	if err != nil {
		t.Fatalf("MintCapability failed: %v", err)
	}

	env, err := protocol.SealMessage(roomID, msgKey, friendPriv, "Friend", "hello zero-knowledge", capTok, 1)
	if err != nil {
		t.Fatalf("SealMessage failed: %v", err)
	}

	guard := protocol.NewReplayGuard()
	pm, _, err := protocol.OpenMessage(env, roomID, msgKey, rootPub, guard)
	if err != nil {
		t.Fatalf("OpenMessage valid failed: %v", err)
	}
	if pm.Body != "hello zero-knowledge" || pm.SenderName != "Friend" {
		t.Fatalf("unexpected decrypted message: %+v", pm)
	}

	// Attack 1: Replay exact same envelope -> MUST be blocked
	if _, _, err := protocol.OpenMessage(env, roomID, msgKey, rootPub, guard); err != protocol.ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Attack 2: Compromised relay modifies Seq header (AAD/sig tamper) -> MUST be dropped
	tamperedSeq := *env
	tamperedSeq.Seq = 2
	if _, _, err := protocol.OpenMessage(&tamperedSeq, roomID, msgKey, rootPub, guard); err != protocol.ErrInvalidSig {
		t.Fatalf("expected ErrInvalidSig on tampered Seq, got %v", err)
	}

	// Attack 3: Compromised relay flips 1 bit in Ciphertext -> MUST be dropped
	tamperedCT := *env
	ctBytes, _ := base64.StdEncoding.DecodeString(tamperedCT.Ciphertext)
	ctBytes[len(ctBytes)-1] ^= 0xFF
	tamperedCT.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	if _, _, err := protocol.OpenMessage(&tamperedCT, roomID, msgKey, rootPub, guard); err == nil {
		t.Fatalf("expected error on tampered ciphertext, got nil")
	}
}

func TestCapabilityPrivilegeEscalationBlocked(t *testing.T) {
	rootPub, rootPriv, _ := ncrypto.GenerateIdentityKey()
	_, roguePriv, _ := ncrypto.GenerateIdentityKey()

	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, msgKey, _ := ncrypto.DeriveRoomKeys(secret)

	// Root issues a READ-ONLY token
	readOnlyCap, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead, time.Hour)

	// Attack 1: Rogue tries to send a message using READ-ONLY token -> MUST be denied
	env1, _ := protocol.SealMessage(roomID, msgKey, roguePriv, "Rogue", "trying to write", readOnlyCap, 1)
	if _, _, err := protocol.OpenMessage(env1, roomID, msgKey, rootPub, protocol.NewReplayGuard()); err != protocol.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied for read-only token, got %v", err)
	}

	// Attack 2: Rogue escalates Perms bitmask to PermRoot without root's key -> MUST fail signature check
	forgedCap := *readOnlyCap
	forgedCap.Perms = protocol.PermRead | protocol.PermWrite | protocol.PermRoot
	env2, _ := protocol.SealMessage(roomID, msgKey, roguePriv, "Rogue", "i am root now", &forgedCap, 2)
	if _, _, err := protocol.OpenMessage(env2, roomID, msgKey, rootPub, protocol.NewReplayGuard()); err != protocol.ErrInvalidSig {
		t.Fatalf("expected ErrInvalidSig for escalated capability, got %v", err)
	}

	// Attack 3: Rogue mints a brand-new token signed with their OWN key pretending to be root
	selfSignedCap, _ := protocol.MintCapability(roomID, roguePriv, nil, protocol.PermRoot|protocol.PermWrite, time.Hour)
	env3, _ := protocol.SealMessage(roomID, msgKey, roguePriv, "Rogue", "fake root", selfSignedCap, 3)
	if _, _, err := protocol.OpenMessage(env3, roomID, msgKey, rootPub, protocol.NewReplayGuard()); err != protocol.ErrInvalidSig {
		t.Fatalf("expected ErrInvalidSig for forged root key, got %v", err)
	}
}

func TestExpiredInviteAndOversizedEnvelope(t *testing.T) {
	_, rootPriv, _ := ncrypto.GenerateIdentityKey()
	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, _, _ := ncrypto.DeriveRoomKeys(secret)

	// Expired token (-10s TTL)
	expiredCap, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead, -10*time.Second)
	code, err := protocol.EncodeInvite(secret, expiredCap)
	if err != nil {
		t.Fatalf("EncodeInvite failed: %v", err)
	}
	if _, _, _, _, _, err := protocol.DecodeInvite(code); err != protocol.ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Oversized packet (> 4 MiB) -> DoS guard
	huge := make([]byte, protocol.MaxEnvelopeBytes+1024)
	if _, err := protocol.DecodeEnvelope(huge); err != protocol.ErrOversized {
		t.Fatalf("expected ErrOversized, got %v", err)
	}
}

func TestFileTransferPermissionsAndPathTraversal(t *testing.T) {
	rootPub, rootPriv, _ := ncrypto.GenerateIdentityKey()
	_, friendPriv, _ := ncrypto.GenerateIdentityKey()
	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, msgKey, _ := ncrypto.DeriveRoomKeys(secret)

	// 1. User with WRITE but WITHOUT PermFiles must be rejected when sending a file
	noFilesCap, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead|protocol.PermWrite, time.Hour)
	filePayload := protocol.PlainMessage{
		Kind:       "file",
		SenderName: "Friend",
		Body:       "evil",
		File: &protocol.FileAttachment{
			Name:   "../../../etc/passwd",
			Mime:   "text/plain",
			Size:   4,
			SHA256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			Data:   base64.StdEncoding.EncodeToString([]byte("test")),
		},
		Cap: noFilesCap,
	}
	envDenied, err := protocol.SealPayload(roomID, msgKey, friendPriv, filePayload, 10)
	if err != nil {
		t.Fatalf("SealPayload failed: %v", err)
	}
	if _, _, err := protocol.OpenMessage(envDenied, roomID, msgKey, rootPub, protocol.NewReplayGuard()); err != protocol.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied without PermFiles, got %v", err)
	}

	// 2. User WITH PermFiles succeeds AND path traversal filename is neutralized
	withFilesCap, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead|protocol.PermWrite|protocol.PermFiles, time.Hour)
	filePayload.Cap = withFilesCap
	filePayload.TTLSec = 30
	envOK, err := protocol.SealPayload(roomID, msgKey, friendPriv, filePayload, 11)
	if err != nil {
		t.Fatalf("SealPayload with PermFiles failed: %v", err)
	}
	pm, _, err := protocol.OpenMessage(envOK, roomID, msgKey, rootPub, protocol.NewReplayGuard())
	if err != nil {
		t.Fatalf("OpenMessage valid file failed: %v", err)
	}
	if pm.File == nil || pm.File.Name != "passwd" {
		t.Fatalf("path traversal not neutralized: got %+v", pm.File)
	}
	if pm.TTLSec != 30 {
		t.Fatalf("expected TTLSec=30, got %d", pm.TTLSec)
	}
}

func TestTerminalEscapeInjectionSanitized(t *testing.T) {
	rootPub, rootPriv, _ := ncrypto.GenerateIdentityKey()
	_, roguePriv, _ := ncrypto.GenerateIdentityKey()
	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, msgKey, _ := ncrypto.DeriveRoomKeys(secret)
	capTok, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead|protocol.PermWrite, time.Hour)

	// Rogue tries OSC-52 clipboard hijack + CSI screen clear + \r spoofing
	maliciousName := "Evil\x1b[31m\r[ROOT]"
	maliciousBody := "hi\x1b]52;c;cHduZWQ=\x07\x1b[2J\rspoofed"

	env, err := protocol.SealMessage(roomID, msgKey, roguePriv, maliciousName, maliciousBody, capTok, 100)
	if err != nil {
		t.Fatalf("SealMessage failed: %v", err)
	}
	pm, _, err := protocol.OpenMessage(env, roomID, msgKey, rootPub, protocol.NewReplayGuard())
	if err != nil {
		t.Fatalf("OpenMessage failed: %v", err)
	}
	if strings.ContainsAny(pm.SenderName, "\x1b\r\n\x07") || strings.ContainsAny(pm.Body, "\x1b\r\n\x07") {
		t.Fatalf("escape sequences survived sanitization: name=%q body=%q", pm.SenderName, pm.Body)
	}
	if strings.Contains(pm.Body, "cHduZWQ=") {
		t.Fatalf("OSC-52 payload survived sanitization: %q", pm.Body)
	}
}

func TestEncryptedStoreKeyIsolation(t *testing.T) {
	_, privA, _ := ncrypto.GenerateIdentityKey()
	_, privB, _ := ncrypto.GenerateIdentityKey()
	keyA, err := app.DeriveStoreKey(privA)
	if err != nil {
		t.Fatalf("DeriveStoreKey A failed: %v", err)
	}
	keyB, err := app.DeriveStoreKey(privB)
	if err != nil {
		t.Fatalf("DeriveStoreKey B failed: %v", err)
	}
	if bytes.Equal(keyA, keyB) {
		t.Fatalf("different identities produced identical store keys")
	}
	if bytes.Equal(keyA, privA.Seed()) {
		t.Fatalf("store key must be HKDF-derived, not raw seed")
	}
}

func TestEmbeddedRelayEndToEnd(t *testing.T) {
	srv := relay.New()
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("embedded relay start failed: %v", err)
	}
	defer srv.Stop()

	wsURL := "ws://" + srv.Addr() + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c1, err := transport.Dial(ctx, wsURL)
	if err != nil {
		t.Fatalf("dial c1 failed: %v", err)
	}
	defer c1.Close()

	c2, err := transport.Dial(ctx, wsURL)
	if err != nil {
		t.Fatalf("dial c2 failed: %v", err)
	}
	defer c2.Close()

	rootPub, rootPriv, _ := ncrypto.GenerateIdentityKey()
	secret, _ := ncrypto.GenerateRoomSecret()
	roomID, msgKey, _ := ncrypto.DeriveRoomKeys(secret)
	capTok, _ := protocol.MintCapability(roomID, rootPriv, nil, protocol.PermRead|protocol.PermWrite, time.Hour)

	if err := c1.JoinRoom(roomID); err != nil {
		t.Fatalf("c1 join failed: %v", err)
	}
	if err := c2.JoinRoom(roomID); err != nil {
		t.Fatalf("c2 join failed: %v", err)
	}

	got := make(chan string, 1)
	go func() {
		guard := protocol.NewReplayGuard()
		_ = c2.ReadLoop(func(env *protocol.Envelope, _ int) {
			if env.Type != "msg" {
				return
			}
			if pm, _, err := protocol.OpenMessage(env, roomID, msgKey, rootPub, guard); err == nil {
				got <- pm.Body
			}
		})
	}()

	time.Sleep(50 * time.Millisecond)
	env, err := protocol.SealMessage(roomID, msgKey, rootPriv, "Host", "zero-setup works", capTok, 1)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	if err := c1.Send(env); err != nil {
		t.Fatalf("send failed: %v", err)
	}

	select {
	case body := <-got:
		if body != "zero-setup works" {
			t.Fatalf("unexpected message: %q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for relayed E2EE message")
	}
}

func FuzzDecodeEnvelope(f *testing.F) {
	f.Add([]byte(`{"v":1,"t":"join","room":"0123456789abcdef0123456789abcdef"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = protocol.DecodeEnvelope(data)
	})
}
