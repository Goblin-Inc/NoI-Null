// Package app implements the UI-agnostic multi-room NoI::Null client controller.
// All rooms, keys, and chat messages live strictly in volatile RAM and can be wiped instantly.
package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
	"github.com/Goblin-Inc/NoI-Null/internal/identity"
	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"github.com/Goblin-Inc/NoI-Null/internal/relay"
	"github.com/Goblin-Inc/NoI-Null/internal/transport"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	maxMessagesPerRoom = 500
	maxXRayPerRoom     = 120
)

// ProfileInfo is returned to the UI when a vault is unlocked or created.
type ProfileInfo struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	RelayURL    string `json:"relayUrl"`
	VaultPath   string `json:"vaultPath"`
}

// RoomView is a safe, key-free snapshot of a room for UI rendering.
type RoomView struct {
	RoomID        string `json:"roomId"`
	ShortID       string `json:"shortId"`
	Alias         string `json:"alias"`
	RootFP        string `json:"rootFp"`
	PermsLabel    string `json:"permsLabel"`
	IsRoot        bool   `json:"isRoot"`
	CanWrite      bool   `json:"canWrite"`
	CanInvite     bool   `json:"canInvite"`
	Connected     bool   `json:"connected"`
	LastMessage   string `json:"lastMessage"`
	LastTime      string `json:"lastTime"`
	InitialInvite string `json:"initialInvite,omitempty"`
}

// FileView holds safe metadata (and inline data URL for images) of an E2EE attachment.
type FileView struct {
	Name       string `json:"name"`
	Mime       string `json:"mime"`
	Size       int    `json:"size"`
	SHA256     string `json:"sha256"`
	IsImage    bool   `json:"isImage"`
	PreviewURL string `json:"previewUrl,omitempty"`
}

// ChatMessage is a single decrypted in-memory chat item.
type ChatMessage struct {
	ID            string    `json:"id"`
	RoomID        string    `json:"roomId"`
	SenderName    string    `json:"senderName"`
	SenderFP      string    `json:"senderFp"`
	IsSelf        bool      `json:"isSelf"`
	IsRoot        bool      `json:"isRoot"`
	IsSystem      bool      `json:"isSystem"`
	IsSecurity    bool      `json:"isSecurity"`
	Body          string    `json:"body"`
	File          *FileView `json:"file,omitempty"`
	TTLSec        int       `json:"ttlSec,omitempty"`
	ExpiresAtUnix int64     `json:"expiresAtUnix,omitempty"`
	Timestamp     string    `json:"timestamp"`
	Seq           uint64    `json:"seq"`
}

// XRayEvent captures live wire-level cryptographic telemetry for the Crypto Inspector panel.
type XRayEvent struct {
	RoomID     string `json:"roomId"`
	Direction  string `json:"dir"` // "IN" | "OUT" | "DROP"
	Bytes      int    `json:"bytes"`
	Seq        uint64 `json:"seq"`
	CipherHead string `json:"cipherHead"`
	Status     string `json:"status"`
	Timestamp  string `json:"timestamp"`
}

type storedFile struct {
	name   string
	sha256 string
	raw    []byte
}

type roomState struct {
	roomSecret []byte
	roomID     string
	alias      string
	msgKey     []byte
	rootPub    ed25519.PublicKey
	cap        *protocol.CapabilityToken
	client     *transport.Client
	guard      *protocol.ReplayGuard
	lastSeq    uint64
	connected  bool
	createdAt  time.Time
	messages   []ChatMessage
	files      map[string]*storedFile // msgID -> decrypted bytes in RAM only
	xray       []XRayEvent
}

func (r *roomState) nextSeq() uint64 {
	now := uint64(time.Now().UnixMicro())
	if now <= r.lastSeq {
		r.lastSeq++
	} else {
		r.lastSeq = now
	}
	return r.lastSeq
}

func (r *roomState) wipe() {
	if r.client != nil {
		_ = r.client.Close()
		r.client = nil
	}
	ncrypto.ZeroBytes(r.roomSecret)
	ncrypto.ZeroBytes(r.msgKey)
	for k, f := range r.files {
		ncrypto.ZeroBytes(f.raw)
		delete(r.files, k)
	}
	r.messages = nil
	r.xray = nil
	r.connected = false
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

// Service is bound to Wails and owns the live unlocked identity, rooms, and optional embedded relay.
type Service struct {
	ctx           context.Context
	mu            sync.RWMutex
	id            *identity.Identity
	relayURL      string
	vaultPath     string
	rooms         map[string]*roomState
	embeddedRelay *relay.Server
}

func NewService(defaultRelay, defaultVault string) *Service {
	if strings.TrimSpace(defaultRelay) == "" {
		defaultRelay = "ws://127.0.0.1:8787/ws"
	}
	if strings.TrimSpace(defaultVault) == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			defaultVault = filepath.Join(home, ".noi-null", "identity.vault")
		} else {
			defaultVault = "identity.vault"
		}
	}
	return &Service{
		relayURL:  defaultRelay,
		vaultPath: defaultVault,
		rooms:     make(map[string]*roomState),
	}
}

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// EnsureLocalRelay automatically starts an embedded RAM-only relay when relayURL points
// to localhost/127.0.0.1 and no external relay is already listening on that port.
func (s *Service) EnsureLocalRelay(targetURL string) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" {
		return
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return
	}
	port := u.Port()
	if port == "" {
		port = "8787"
	}
	bindAddr := "127.0.0.1:" + port
	if relay.IsPortReachable(bindAddr) {
		return // another window or standalone relay already serves this port
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.embeddedRelay != nil {
		return
	}
	srv := relay.New()
	if err := srv.Start(bindAddr); err == nil {
		s.embeddedRelay = srv
	}
}

// RelayInfo reports whether the embedded relay is running and provides the shareable LAN URL.
func (s *Service) RelayInfo() map[string]any {
	s.mu.RLock()
	srv := s.embeddedRelay
	ru := s.relayURL
	s.mu.RUnlock()

	embedded := srv != nil
	lanMode := srv != nil && srv.IsLAN()
	lanURL := fmt.Sprintf("ws://%s:8787/ws", relay.FirstLANIP())
	return map[string]any{
		"relayUrl": ru,
		"embedded": embedded,
		"lanMode":  lanMode,
		"lanUrl":   lanURL,
	}
}

// ToggleLANHost exposes the embedded zero-knowledge relay on 0.0.0.0:8787 so friends on
// the same Wi-Fi, Tailscale, or ZeroTier can connect directly without running a separate server.
func (s *Service) ToggleLANHost() (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	wantLAN := !(s.embeddedRelay != nil && s.embeddedRelay.IsLAN())
	if s.embeddedRelay != nil {
		s.embeddedRelay.Stop()
		s.embeddedRelay = nil
	}

	bindAddr := "127.0.0.1:8787"
	if wantLAN {
		bindAddr = "0.0.0.0:8787"
	}
	srv := relay.New()
	if err := srv.Start(bindAddr); err != nil {
		return nil, fmt.Errorf("cannot bind %s (is another relay using port 8787?): %w", bindAddr, err)
	}
	s.embeddedRelay = srv

	// Reconnect any active rooms cleanly to the restarted embedded relay
	for _, r := range s.rooms {
		if r.client != nil {
			_ = r.client.Close()
			r.client = nil
			r.connected = false
		}
		_ = s.attachRelayLocked(r)
	}

	lanURL := fmt.Sprintf("ws://%s:8787/ws", relay.FirstLANIP())
	return map[string]any{
		"relayUrl": s.relayURL,
		"embedded": true,
		"lanMode":  wantLAN,
		"lanUrl":   lanURL,
	}, nil
}

func (s *Service) Startup(ctx context.Context) {
	s.ctx = ctx
	s.EnsureLocalRelay(s.relayURL)
}

func (s *Service) Shutdown(_ context.Context) {
	// Normal app exit preserves encrypted local history (unless DisableHistory is on), then wipes RAM.
	s.LockVault()
	s.mu.Lock()
	if s.embeddedRelay != nil {
		s.embeddedRelay.Stop()
		s.embeddedRelay = nil
	}
	s.mu.Unlock()
}

func (s *Service) persistStoreLocked() {
	if s.id == nil || s.vaultPath == "" {
		return
	}
	if s.LoadUISettings().DisableHistory {
		return
	}
	_ = SaveEncryptedStore(s.vaultPath, s.id.PrivateKey, s.rooms)
}

func (s *Service) emit(event string, data any) {
	if s.ctx != nil {
		runtime.EventsEmit(s.ctx, event, data)
	}
}

// Defaults returns the initial relay URL, vault path, and whether the vault file already exists.
func (s *Service) Defaults() map[string]any {
	s.mu.RLock()
	vp := s.vaultPath
	ru := s.relayURL
	s.mu.RUnlock()
	_, err := os.Stat(vp)
	return map[string]any{
		"vaultPath":   vp,
		"relayUrl":    ru,
		"vaultExists": err == nil,
		"version":     "v1.0",
	}
}

// VaultExists checks whether a given path already has an identity.vault file.
func (s *Service) VaultExists(path string) bool {
	path = expandHome(path)
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

// CreateVault creates a brand-new encrypted local identity vault and unlocks it in RAM.
func (s *Service) CreateVault(path, name, password, relayURL string) (ProfileInfo, error) {
	path = expandHome(path)
	relayURL = strings.TrimSpace(relayURL)
	if path == "" {
		path = s.vaultPath
	}
	if relayURL == "" {
		relayURL = "ws://127.0.0.1:8787/ws"
	}
	s.EnsureLocalRelay(relayURL)
	if _, err := os.Stat(path); err == nil {
		return ProfileInfo{}, errors.New("vault already exists at this path — use Unlock Vault or choose a different file")
	}
	name = protocol.SanitizeText(name, protocol.MaxNameRunes)
	id, err := identity.Create(path, name, password)
	if err != nil {
		return ProfileInfo{}, err
	}
	s.mu.Lock()
	for k, r := range s.rooms {
		r.wipe()
		delete(s.rooms, k)
	}
	if s.id != nil {
		s.id.Wipe()
	}
	s.id = id
	s.vaultPath = path
	s.relayURL = relayURL
	s.mu.Unlock()

	return ProfileInfo{
		Name:        id.Name,
		Fingerprint: id.Fingerprint(),
		RelayURL:    relayURL,
		VaultPath:   path,
	}, nil
}

// UnlockVault decrypts an existing local identity vault into RAM and restores encrypted rooms/history.
func (s *Service) UnlockVault(path, password, relayURL string) (ProfileInfo, error) {
	path = expandHome(path)
	relayURL = strings.TrimSpace(relayURL)
	if path == "" {
		path = s.vaultPath
	}
	if relayURL == "" {
		relayURL = "ws://127.0.0.1:8787/ws"
	}
	s.EnsureLocalRelay(relayURL)
	id, err := identity.Unlock(path, password)
	if err != nil {
		return ProfileInfo{}, err
	}

	s.mu.Lock()
	for k, r := range s.rooms {
		r.wipe()
		delete(s.rooms, k)
	}
	if s.id != nil {
		s.id.Wipe()
	}
	s.id = id
	s.vaultPath = path
	s.relayURL = relayURL

	if !s.LoadUISettings().DisableHistory {
		if savedRooms, loadErr := LoadEncryptedStore(path, id.PrivateKey); loadErr == nil {
			for _, r := range savedRooms {
				s.rooms[r.roomID] = r
				_ = s.attachRelayLocked(r) // best-effort auto-reconnect; room still opens if relay offline
			}
		}
	}
	s.mu.Unlock()

	return ProfileInfo{
		Name:        id.Name,
		Fingerprint: id.Fingerprint(),
		RelayURL:    relayURL,
		VaultPath:   path,
	}, nil
}

func (s *Service) makeRoomViewLocked(r *roomState, invite string) RoomView {
	lastMsg := "No messages yet"
	lastTime := r.createdAt.Format("15:04")
	if len(r.messages) > 0 {
		m := r.messages[len(r.messages)-1]
		lastMsg = m.Body
		if len(lastMsg) > 42 {
			lastMsg = lastMsg[:42] + "…"
		}
		lastTime = m.Timestamp
	}
	return RoomView{
		RoomID:        r.roomID,
		ShortID:       r.roomID[:10],
		Alias:         r.alias,
		RootFP:        ncrypto.SafetyFingerprint(r.rootPub),
		PermsLabel:    permLabel(r.cap.Perms),
		IsRoot:        r.cap.Perms&protocol.PermRoot != 0,
		CanWrite:      r.cap.Perms&protocol.PermWrite != 0,
		CanInvite:     r.cap.Perms&(protocol.PermRoot|protocol.PermInvite) != 0,
		Connected:     r.connected,
		LastMessage:   lastMsg,
		LastTime:      lastTime,
		InitialInvite: invite,
	}
}

func (s *Service) attachRelayLocked(r *roomState) error {
	dialCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	client, err := transport.Dial(dialCtx, s.relayURL)
	if err != nil {
		return fmt.Errorf("cannot reach relay %s: %w", s.relayURL, err)
	}
	if err := client.JoinRoom(r.roomID); err != nil {
		_ = client.Close()
		return err
	}
	r.client = client
	r.connected = true

	go s.readRoomLoop(r.roomID, client)
	return nil
}

func (s *Service) readRoomLoop(roomID string, client *transport.Client) {
	err := client.ReadLoop(func(env *protocol.Envelope, rawLen int) {
		if env.Type != "msg" {
			return
		}
		s.mu.Lock()
		r, ok := s.rooms[roomID]
		if !ok {
			s.mu.Unlock()
			return
		}

		ctHead := env.Ciphertext
		if len(ctHead) > 32 {
			ctHead = ctHead[:32] + "…"
		}

		pm, senderPub, decErr := protocol.OpenMessage(env, r.roomID, r.msgKey, r.rootPub, r.guard)
		nowStr := time.Now().Format("15:04:05")

		if decErr != nil {
			xr := XRayEvent{
				RoomID:     roomID,
				Direction:  "DROP",
				Bytes:      rawLen,
				Seq:        env.Seq,
				CipherHead: ctHead,
				Status:     decErr.Error(),
				Timestamp:  nowStr,
			}
			r.xray = appendXRay(r.xray, xr)
			secMsg := ChatMessage{
				ID:         fmt.Sprintf("sec-%d", time.Now().UnixNano()),
				RoomID:     roomID,
				SenderName: "SECURITY",
				IsSystem:   true,
				IsSecurity: true,
				Body:       fmt.Sprintf("Dropped invalid frame: %v", decErr),
				Timestamp:  time.Now().Format("15:04"),
			}
			r.messages = appendMsg(r.messages, secMsg)
			s.mu.Unlock()
			s.emit("room:xray", xr)
			s.emit("room:message", secMsg)
			return
		}

		xr := XRayEvent{
			RoomID:     roomID,
			Direction:  "IN",
			Bytes:      rawLen,
			Seq:        env.Seq,
			CipherHead: ctHead,
			Status:     "Ed25519 ✓ · AEAD ✓ · Replay ✓",
			Timestamp:  nowStr,
		}
		r.xray = appendXRay(r.xray, xr)

		msgID := fmt.Sprintf("in-%d-%d", env.Seq, time.Now().UnixNano())
		var fv *FileView
		if pm.File != nil {
			rawFile, fErr := base64.StdEncoding.DecodeString(pm.File.Data)
			if fErr != nil || len(rawFile) == 0 || len(rawFile) > protocol.MaxFileBytes {
				s.mu.Unlock()
				return
			}
			sum := sha256.Sum256(rawFile)
			actualHash := hex.EncodeToString(sum[:])
			if pm.File.SHA256 != "" && !strings.EqualFold(actualHash, pm.File.SHA256) {
				ncrypto.ZeroBytes(rawFile)
				s.mu.Unlock()
				return
			}
			if r.files == nil {
				r.files = make(map[string]*storedFile)
			}
			r.files[msgID] = &storedFile{name: pm.File.Name, sha256: actualHash, raw: rawFile}
			fv = buildFileView(pm.File.Name, pm.File.Mime, len(rawFile), actualHash, rawFile)
			xr.Status = "Ed25519 ✓ · AEAD ✓ · SHA-256 ✓"
		}

		var expUnix int64
		if pm.TTLSec > 0 {
			expUnix = time.Now().Add(time.Duration(pm.TTLSec) * time.Second).Unix()
		}

		msg := ChatMessage{
			ID:            msgID,
			RoomID:        roomID,
			SenderName:    pm.SenderName,
			SenderFP:      ncrypto.SafetyFingerprint(senderPub)[:9],
			IsSelf:        false,
			IsRoot:        pm.Cap != nil && (pm.Cap.Perms&protocol.PermRoot != 0),
			Body:          pm.Body,
			File:          fv,
			TTLSec:        pm.TTLSec,
			ExpiresAtUnix: expUnix,
			Timestamp:     time.Now().Format("15:04"),
			Seq:           env.Seq,
		}
		r.messages = appendMsg(r.messages, msg)
		if pm.TTLSec == 0 {
			s.persistStoreLocked()
		}
		s.mu.Unlock()

		if pm.TTLSec > 0 {
			s.scheduleBurn(roomID, msgID, time.Duration(pm.TTLSec)*time.Second)
		}

		s.emit("room:xray", xr)
		s.emit("room:message", msg)
	})

	s.mu.Lock()
	r, ok := s.rooms[roomID]
	if ok && r.client == client {
		r.connected = false
		if err != nil {
			sys := ChatMessage{
				ID:         fmt.Sprintf("disc-%d", time.Now().UnixNano()),
				RoomID:     roomID,
				SenderName: "SYSTEM",
				IsSystem:   true,
				Body:       "Disconnected from relay",
				Timestamp:  time.Now().Format("15:04"),
			}
			r.messages = appendMsg(r.messages, sys)
			s.mu.Unlock()
			s.emit("room:message", sys)
			s.emit("room:status", map[string]any{"roomId": roomID, "connected": false})
			return
		}
	}
	s.mu.Unlock()
}

// CreateRoom creates a new E2EE room as ROOT, connects immediately, and returns a default 60m friend invite.
func (s *Service) CreateRoom(alias string) (RoomView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.id == nil {
		return RoomView{}, errors.New("vault is locked")
	}

	secret, err := ncrypto.GenerateRoomSecret()
	if err != nil {
		return RoomView{}, err
	}
	roomID, msgKey, err := ncrypto.DeriveRoomKeys(secret)
	if err != nil {
		ncrypto.ZeroBytes(secret)
		return RoomView{}, err
	}

	rootPerms := protocol.PermRoot | protocol.PermRead | protocol.PermWrite | protocol.PermFiles | protocol.PermInvite
	capTok, err := protocol.MintCapability(roomID, s.id.PrivateKey, s.id.PublicKey, rootPerms, 0)
	if err != nil {
		ncrypto.ZeroBytes(secret)
		ncrypto.ZeroBytes(msgKey)
		return RoomView{}, err
	}

	alias = protocol.SanitizeText(alias, 28)
	if alias == "" {
		alias = "Room #" + roomID[:6]
	}

	r := &roomState{
		roomSecret: secret,
		roomID:     roomID,
		alias:      alias,
		msgKey:     msgKey,
		rootPub:    s.id.PublicKey,
		cap:        capTok,
		guard:      protocol.NewReplayGuard(),
		createdAt:  time.Now(),
	}

	if err := s.attachRelayLocked(r); err != nil {
		r.wipe()
		return RoomView{}, err
	}

	r.messages = append(r.messages, ChatMessage{
		ID:         fmt.Sprintf("sys-%d", time.Now().UnixNano()),
		RoomID:     roomID,
		SenderName: "SYSTEM",
		IsSystem:   true,
		Body:       "E2EE room created. You are connected as ROOT (XChaCha20-Poly1305 + Ed25519).",
		Timestamp:  time.Now().Format("15:04"),
	})

	s.rooms[roomID] = r
	s.persistStoreLocked()

	var invite string
	if friendTok, err := protocol.MintCapability(roomID, s.id.PrivateKey, nil, protocol.PermRead|protocol.PermWrite|protocol.PermFiles, 60*time.Minute); err == nil {
		invite, _ = protocol.EncodeInvite(secret, friendTok)
	}

	return s.makeRoomViewLocked(r, invite), nil
}

// JoinRoom joins an existing room from a NOI1-... invite code after verifying its root signature.
func (s *Service) JoinRoom(inviteCode, alias string) (RoomView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.id == nil {
		return RoomView{}, errors.New("vault is locked")
	}

	secret, roomID, msgKey, rootPub, capTok, err := protocol.DecodeInvite(inviteCode)
	if err != nil {
		return RoomView{}, err
	}

	if existing, exists := s.rooms[roomID]; exists {
		ncrypto.ZeroBytes(secret)
		ncrypto.ZeroBytes(msgKey)
		return s.makeRoomViewLocked(existing, ""), nil
	}

	alias = protocol.SanitizeText(alias, 28)
	if alias == "" {
		alias = "Room #" + roomID[:6]
	}

	r := &roomState{
		roomSecret: secret,
		roomID:     roomID,
		alias:      alias,
		msgKey:     msgKey,
		rootPub:    rootPub,
		cap:        capTok,
		guard:      protocol.NewReplayGuard(),
		createdAt:  time.Now(),
	}

	if err := s.attachRelayLocked(r); err != nil {
		r.wipe()
		return RoomView{}, err
	}

	r.messages = append(r.messages, ChatMessage{
		ID:         fmt.Sprintf("sys-%d", time.Now().UnixNano()),
		RoomID:     roomID,
		SenderName: "SYSTEM",
		IsSystem:   true,
		Body:       fmt.Sprintf("Joined E2EE room · Permissions: %s · Root FP: %s", permLabel(capTok.Perms), ncrypto.SafetyFingerprint(rootPub)),
		Timestamp:  time.Now().Format("15:04"),
	})

	s.rooms[roomID] = r
	s.persistStoreLocked()
	return s.makeRoomViewLocked(r, ""), nil
}

// MintInvite creates a root-signed invite code (mode: "read" | "chat" | "admin", ttlMinutes: 0 = no expiry).
func (s *Service) MintInvite(roomID, mode string, ttlMinutes int) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.id == nil {
		return "", errors.New("vault is locked")
	}
	r, ok := s.rooms[roomID]
	if !ok {
		return "", errors.New("room not found")
	}
	if r.cap.Perms&protocol.PermRoot == 0 {
		return "", errors.New("only room ROOT can mint signed capability invites")
	}

	var perms protocol.Permission
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "read":
		perms = protocol.PermRead
	case "admin":
		perms = protocol.PermRead | protocol.PermWrite | protocol.PermFiles | protocol.PermInvite
	default:
		perms = protocol.PermRead | protocol.PermWrite | protocol.PermFiles
	}

	if ttlMinutes < 0 {
		ttlMinutes = 0
	}
	tok, err := protocol.MintCapability(r.roomID, s.id.PrivateKey, nil, perms, time.Duration(ttlMinutes)*time.Minute)
	if err != nil {
		return "", err
	}
	return protocol.EncodeInvite(r.roomSecret, tok)
}

// SendMessage encrypts, signs, and sends a plaintext message over the blind relay.
func (s *Service) SendMessage(roomID, body string) (ChatMessage, error) {
	return s.SendMessageWithTTL(roomID, body, 0)
}

// SendMessageWithTTL sends an E2EE text message with optional self-destruct TTL in seconds.
func (s *Service) SendMessageWithTTL(roomID, body string, ttlSec int) (ChatMessage, error) {
	body = protocol.SanitizeText(body, protocol.MaxBodyBytes)
	if body == "" {
		return ChatMessage{}, errors.New("empty message")
	}

	s.mu.Lock()
	if s.id == nil {
		s.mu.Unlock()
		return ChatMessage{}, errors.New("vault is locked")
	}
	r, ok := s.rooms[roomID]
	if !ok {
		s.mu.Unlock()
		return ChatMessage{}, errors.New("room not found")
	}
	if r.cap.Perms&protocol.PermWrite == 0 {
		s.mu.Unlock()
		return ChatMessage{}, protocol.ErrPermissionDenied
	}
	if !r.connected || r.client == nil {
		s.mu.Unlock()
		return ChatMessage{}, transport.ErrDisconnected
	}

	seq := r.nextSeq()
	env, err := protocol.SealPayload(r.roomID, r.msgKey, s.id.PrivateKey, protocol.PlainMessage{
		Kind:       "text",
		SenderName: s.id.Name,
		Body:       body,
		TTLSec:     ttlSec,
		Cap:        r.cap,
	}, seq)
	if err != nil {
		s.mu.Unlock()
		return ChatMessage{}, err
	}
	client := r.client
	isRoot := r.cap.Perms&protocol.PermRoot != 0
	selfFP := s.id.Fingerprint()[:9]
	s.mu.Unlock()

	if err := client.Send(env); err != nil {
		return ChatMessage{}, err
	}

	ctHead := env.Ciphertext
	if len(ctHead) > 32 {
		ctHead = ctHead[:32] + "…"
	}
	xr := XRayEvent{
		RoomID:     roomID,
		Direction:  "OUT",
		Bytes:      len(env.Ciphertext),
		Seq:        env.Seq,
		CipherHead: ctHead,
		Status:     "Sealed XChaCha20-Poly1305 + Ed25519",
		Timestamp:  time.Now().Format("15:04:05"),
	}
	msgID := fmt.Sprintf("out-%d-%d", env.Seq, time.Now().UnixNano())
	var expUnix int64
	if ttlSec > 0 {
		expUnix = time.Now().Add(time.Duration(ttlSec) * time.Second).Unix()
	}
	msg := ChatMessage{
		ID:            msgID,
		RoomID:        roomID,
		SenderName:    "You",
		SenderFP:      selfFP,
		IsSelf:        true,
		IsRoot:        isRoot,
		Body:          body,
		TTLSec:        ttlSec,
		ExpiresAtUnix: expUnix,
		Timestamp:     time.Now().Format("15:04"),
		Seq:           env.Seq,
	}

	s.mu.Lock()
	if cur, ok := s.rooms[roomID]; ok {
		cur.messages = appendMsg(cur.messages, msg)
		cur.xray = appendXRay(cur.xray, xr)
		if ttlSec == 0 {
			s.persistStoreLocked()
		}
	}
	s.mu.Unlock()

	if ttlSec > 0 {
		s.scheduleBurn(roomID, msgID, time.Duration(ttlSec)*time.Second)
	}

	s.emit("room:xray", xr)
	return msg, nil
}

// PickAndSendFile opens the native OS file dialog and sends an E2EE file (<= 2 MiB) with SHA-256 verification.
func (s *Service) PickAndSendFile(roomID string, ttlSec int) (ChatMessage, error) {
	if s.ctx == nil {
		return ChatMessage{}, errors.New("desktop context unavailable")
	}
	picked, err := runtime.OpenFileDialog(s.ctx, runtime.OpenDialogOptions{
		Title: "Select file to encrypt & send (max 2 MiB)",
	})
	if err != nil {
		return ChatMessage{}, err
	}
	if strings.TrimSpace(picked) == "" {
		return ChatMessage{}, nil // cancelled
	}
	info, err := os.Stat(picked)
	if err != nil {
		return ChatMessage{}, err
	}
	if info.Size() <= 0 || info.Size() > protocol.MaxFileBytes {
		return ChatMessage{}, fmt.Errorf("file must be between 1 B and %d MiB", protocol.MaxFileBytes/(1024*1024))
	}
	raw, err := os.ReadFile(picked)
	if err != nil {
		return ChatMessage{}, err
	}
	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])
	mime := http.DetectContentType(raw)
	cleanName := protocol.SanitizeFileName(filepath.Base(picked))

	s.mu.Lock()
	if s.id == nil {
		s.mu.Unlock()
		return ChatMessage{}, errors.New("vault is locked")
	}
	r, ok := s.rooms[roomID]
	if !ok {
		s.mu.Unlock()
		return ChatMessage{}, errors.New("room not found")
	}
	if (r.cap.Perms & (protocol.PermWrite | protocol.PermFiles)) != (protocol.PermWrite | protocol.PermFiles) {
		s.mu.Unlock()
		return ChatMessage{}, protocol.ErrPermissionDenied
	}
	if !r.connected || r.client == nil {
		s.mu.Unlock()
		return ChatMessage{}, transport.ErrDisconnected
	}

	seq := r.nextSeq()
	env, err := protocol.SealPayload(r.roomID, r.msgKey, s.id.PrivateKey, protocol.PlainMessage{
		Kind:       "file",
		SenderName: s.id.Name,
		Body:       cleanName,
		TTLSec:     ttlSec,
		File: &protocol.FileAttachment{
			Name:   cleanName,
			Mime:   mime,
			Size:   len(raw),
			SHA256: hashHex,
			Data:   base64.StdEncoding.EncodeToString(raw),
		},
		Cap: r.cap,
	}, seq)
	if err != nil {
		s.mu.Unlock()
		return ChatMessage{}, err
	}
	client := r.client
	isRoot := r.cap.Perms&protocol.PermRoot != 0
	selfFP := s.id.Fingerprint()[:9]
	s.mu.Unlock()

	if err := client.Send(env); err != nil {
		return ChatMessage{}, err
	}

	ctHead := env.Ciphertext
	if len(ctHead) > 32 {
		ctHead = ctHead[:32] + "…"
	}
	xr := XRayEvent{
		RoomID:     roomID,
		Direction:  "OUT",
		Bytes:      len(env.Ciphertext),
		Seq:        env.Seq,
		CipherHead: ctHead,
		Status:     fmt.Sprintf("E2EE File (%s) · SHA-256 ✓", cleanName),
		Timestamp:  time.Now().Format("15:04:05"),
	}
	msgID := fmt.Sprintf("file-%d-%d", env.Seq, time.Now().UnixNano())
	var expUnix int64
	if ttlSec > 0 {
		expUnix = time.Now().Add(time.Duration(ttlSec) * time.Second).Unix()
	}
	fv := buildFileView(cleanName, mime, len(raw), hashHex, raw)
	msg := ChatMessage{
		ID:            msgID,
		RoomID:        roomID,
		SenderName:    "You",
		SenderFP:      selfFP,
		IsSelf:        true,
		IsRoot:        isRoot,
		Body:          cleanName,
		File:          fv,
		TTLSec:        ttlSec,
		ExpiresAtUnix: expUnix,
		Timestamp:     time.Now().Format("15:04"),
		Seq:           env.Seq,
	}

	s.mu.Lock()
	if cur, ok := s.rooms[roomID]; ok {
		if cur.files == nil {
			cur.files = make(map[string]*storedFile)
		}
		cur.files[msgID] = &storedFile{name: cleanName, sha256: hashHex, raw: raw}
		cur.messages = appendMsg(cur.messages, msg)
		cur.xray = appendXRay(cur.xray, xr)
		if ttlSec == 0 {
			s.persistStoreLocked()
		}
	}
	s.mu.Unlock()

	if ttlSec > 0 {
		s.scheduleBurn(roomID, msgID, time.Duration(ttlSec)*time.Second)
	}

	s.emit("room:xray", xr)
	return msg, nil
}

// SaveAttachment verifies SHA-256 and writes a decrypted in-memory file attachment to disk.
func (s *Service) SaveAttachment(roomID, msgID string) (string, error) {
	if s.ctx == nil {
		return "", errors.New("desktop context unavailable")
	}
	s.mu.RLock()
	r, ok := s.rooms[roomID]
	var sf *storedFile
	if ok && r.files != nil {
		sf = r.files[msgID]
	}
	s.mu.RUnlock()
	if sf == nil {
		return "", errors.New("file expired or wiped from RAM")
	}

	dest, err := runtime.SaveFileDialog(s.ctx, runtime.SaveDialogOptions{
		Title:           "Save decrypted E2EE file",
		DefaultFilename: protocol.SanitizeFileName(sf.name),
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(dest) == "" {
		return "", nil
	}
	sum := sha256.Sum256(sf.raw)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), sf.sha256) {
		return "", errors.New("SHA-256 integrity mismatch")
	}
	if err := os.WriteFile(dest, sf.raw, 0o600); err != nil {
		return "", err
	}
	return dest, nil
}

// PickWallpaper opens a native OS image chooser and returns both path and data URL.
func (s *Service) PickWallpaper() (map[string]string, error) {
	if s.ctx == nil {
		return nil, errors.New("desktop context unavailable")
	}
	picked, err := runtime.OpenFileDialog(s.ctx, runtime.OpenDialogOptions{
		Title: "Choose chat wallpaper image",
		Filters: []runtime.FileFilter{
			{DisplayName: "Images (*.png, *.jpg, *.webp)", Pattern: "*.png;*.jpg;*.jpeg;*.webp"},
		},
	})
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(picked) == "" {
		return map[string]string{"path": "", "dataUrl": ""}, nil
	}
	dataURL, err := s.ReadWallpaperDataURL(picked)
	if err != nil {
		return nil, err
	}
	return map[string]string{"path": picked, "dataUrl": dataURL}, nil
}

func (s *Service) scheduleBurn(roomID, msgID string, d time.Duration) {
	time.AfterFunc(d, func() {
		s.mu.Lock()
		r, ok := s.rooms[roomID]
		if ok {
			if r.files != nil {
				if sf, exists := r.files[msgID]; exists {
					ncrypto.ZeroBytes(sf.raw)
					delete(r.files, msgID)
				}
			}
			filtered := r.messages[:0]
			for _, m := range r.messages {
				if m.ID != msgID {
					filtered = append(filtered, m)
				}
			}
			r.messages = filtered
		}
		s.mu.Unlock()
		s.emit("room:burn", map[string]string{"roomId": roomID, "msgId": msgID})
	})
}

func buildFileView(name, mime string, size int, shaHex string, raw []byte) *FileView {
	isImg := strings.HasPrefix(mime, "image/") && (strings.Contains(mime, "png") || strings.Contains(mime, "jpeg") || strings.Contains(mime, "webp") || strings.Contains(mime, "gif"))
	fv := &FileView{
		Name:    name,
		Mime:    mime,
		Size:    size,
		SHA256:  shaHex,
		IsImage: isImg,
	}
	if isImg && len(raw) <= protocol.MaxFileBytes {
		fv.PreviewURL = "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)
	}
	return fv
}

// ListRooms returns all active rooms sorted by creation time.
func (s *Service) ListRooms() []RoomView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := make([]*roomState, 0, len(s.rooms))
	for _, r := range s.rooms {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].createdAt.After(list[j].createdAt)
	})
	out := make([]RoomView, 0, len(list))
	for _, r := range list {
		out = append(out, s.makeRoomViewLocked(r, ""))
	}
	return out
}

// GetMessages returns the volatile in-memory message history for a room.
func (s *Service) GetMessages(roomID string) []ChatMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.rooms[roomID]
	if !ok {
		return []ChatMessage{}
	}
	out := make([]ChatMessage, len(r.messages))
	copy(out, r.messages)
	return out
}

// GetXRayLog returns recent wire-level crypto telemetry for a room.
func (s *Service) GetXRayLog(roomID string) []XRayEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.rooms[roomID]
	if !ok {
		return []XRayEvent{}
	}
	out := make([]XRayEvent, len(r.xray))
	copy(out, r.xray)
	return out
}

// LeaveRoom disconnects from a room and wipes its secret keys & messages from RAM and store.
func (s *Service) LeaveRoom(roomID string) {
	s.mu.Lock()
	if r, ok := s.rooms[roomID]; ok {
		r.wipe()
		delete(s.rooms, roomID)
		s.persistStoreLocked()
	}
	s.mu.Unlock()
}

// LockVault saves encrypted local history (if enabled), zeroes RAM, and locks the vault.
func (s *Service) LockVault() {
	s.mu.Lock()
	s.persistStoreLocked()
	for id, r := range s.rooms {
		r.wipe()
		delete(s.rooms, id)
	}
	if s.id != nil {
		s.id.Wipe()
		s.id = nil
	}
	s.mu.Unlock()
}

// PanicWipe permanently deletes encrypted local history from disk, zeroes all keys in RAM, and locks.
func (s *Service) PanicWipe() {
	s.mu.Lock()
	vp := s.vaultPath
	for id, r := range s.rooms {
		r.wipe()
		delete(s.rooms, id)
	}
	if s.id != nil {
		s.id.Wipe()
		s.id = nil
	}
	s.mu.Unlock()
	DestroyEncryptedStore(vp)
}

func appendMsg(list []ChatMessage, m ChatMessage) []ChatMessage {
	list = append(list, m)
	if len(list) > maxMessagesPerRoom {
		list = list[len(list)-maxMessagesPerRoom:]
	}
	return list
}

func appendXRay(list []XRayEvent, e XRayEvent) []XRayEvent {
	list = append(list, e)
	if len(list) > maxXRayPerRoom {
		list = list[len(list)-maxXRayPerRoom:]
	}
	return list
}
