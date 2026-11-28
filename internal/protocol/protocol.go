// Package protocol defines NoI::Null's wire framing, root-signed capability tokens,
// E2EE message envelopes, output sanitization, and replay-attack protection.
package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
)

const (
	ProtocolVersion  = 1
	MaxEnvelopeBytes = 4 * 1024 * 1024 // 4 MiB hard wire cap (supports ~2.5 MiB E2EE files)
	MaxBodyBytes     = 16 * 1024       // 16 KiB max plaintext message
	MaxFileBytes     = 2 * 1024 * 1024 // 2 MiB max raw file attachment in v1.0
	MaxNameRunes     = 32
	MaxClockSkew     = 5 * time.Minute
	InvitePrefix     = "NOI1-"
)

// Permission bitmask for capability-based access control (no rigid roles; only root + permissions).
type Permission uint32

const (
	PermRead   Permission = 1 << 0
	PermWrite  Permission = 1 << 1
	PermFiles  Permission = 1 << 2
	PermInvite Permission = 1 << 3
	PermRoot   Permission = 1 << 31
)

var (
	ErrOversized        = errors.New("protocol: packet exceeds hard byte limit")
	ErrBadVersion       = errors.New("protocol: unsupported protocol version")
	ErrInvalidSig       = errors.New("protocol: invalid Ed25519 signature")
	ErrTokenExpired     = errors.New("protocol: capability token expired")
	ErrPermissionDenied = errors.New("protocol: missing required permission")
	ErrReplayDetected   = errors.New("protocol: replayed or out-of-order sequence number")
	ErrClockSkew        = errors.New("protocol: message timestamp outside allowed skew")
	ErrInvalidInvite    = errors.New("protocol: malformed invite code")
	ErrRoomMismatch     = errors.New("protocol: room ID mismatch")
)

// CapabilityToken is a root-signed access grant for a specific room.
type CapabilityToken struct {
	Version   int        `json:"v"`
	RoomID    string     `json:"room_id"`
	RootPub   string     `json:"root_pub"`             // hex Ed25519 pubkey of room root
	Subject   string     `json:"subject,omitempty"`    // optional hex Ed25519 pubkey (empty = bearer invite)
	Perms     Permission `json:"perms"`
	IssuedAt  int64      `json:"iat"`
	ExpiresAt int64      `json:"exp"` // 0 = no expiry
	Nonce     string     `json:"nonce"`
	Signature string     `json:"sig"`
}

func (c *CapabilityToken) signingBytes() []byte {
	var buf []byte
	buf = append(buf, []byte("noinull-cap-v1|")...)
	buf = append(buf, []byte(fmt.Sprintf("%d|%s|%s|%s|%d|%d|%d|%s",
		c.Version, c.RoomID, c.RootPub, c.Subject, c.Perms, c.IssuedAt, c.ExpiresAt, c.Nonce))...)
	return buf
}

// MintCapability creates a new capability token signed by the room root's Ed25519 private key.
func MintCapability(roomID string, rootPriv ed25519.PrivateKey, subjectPub ed25519.PublicKey, perms Permission, ttl time.Duration) (*CapabilityToken, error) {
	nonceBytes, err := ncrypto.RandomBytes(12)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	var exp int64
	if ttl != 0 {
		exp = now + int64(ttl.Seconds())
	}
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	subjHex := ""
	if len(subjectPub) == ed25519.PublicKeySize {
		subjHex = hex.EncodeToString(subjectPub)
	}
	tok := &CapabilityToken{
		Version:   ProtocolVersion,
		RoomID:    roomID,
		RootPub:   hex.EncodeToString(rootPub),
		Subject:   subjHex,
		Perms:     perms,
		IssuedAt:  now,
		ExpiresAt: exp,
		Nonce:     hex.EncodeToString(nonceBytes),
	}
	sig := ed25519.Sign(rootPriv, tok.signingBytes())
	tok.Signature = base64.StdEncoding.EncodeToString(sig)
	return tok, nil
}

// Verify validates a capability token's signature, room binding, expiry, subject binding, and required permissions.
func (c *CapabilityToken) Verify(expectedRoomID string, expectedRootPub ed25519.PublicKey, senderPub ed25519.PublicKey, required Permission, now time.Time) error {
	if c == nil || c.Version != ProtocolVersion {
		return ErrBadVersion
	}
	if c.RoomID != expectedRoomID {
		return ErrRoomMismatch
	}
	rootPubBytes, err := hex.DecodeString(c.RootPub)
	if err != nil || len(rootPubBytes) != ed25519.PublicKeySize {
		return ErrInvalidSig
	}
	if len(expectedRootPub) == ed25519.PublicKeySize && hex.EncodeToString(expectedRootPub) != c.RootPub {
		return ErrInvalidSig
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSig
	}
	if !ed25519.Verify(ed25519.PublicKey(rootPubBytes), c.signingBytes(), sig) {
		return ErrInvalidSig
	}
	if c.ExpiresAt > 0 && now.Unix() > c.ExpiresAt {
		return ErrTokenExpired
	}
	if c.Subject != "" && len(senderPub) == ed25519.PublicKeySize {
		if c.Subject != hex.EncodeToString(senderPub) {
			return ErrPermissionDenied
		}
	}
	if (c.Perms & required) != required {
		return ErrPermissionDenied
	}
	return nil
}

// InviteBundle packages a room secret + root-signed capability into a copyable code (NOIA1-...).
type InviteBundle struct {
	Version    int              `json:"v"`
	RoomSecret string           `json:"s"` // base64url 32-byte secret
	Cap        *CapabilityToken `json:"c"`
}

// EncodeInvite creates a shareable NOIA1-... invite code.
func EncodeInvite(roomSecret []byte, cap *CapabilityToken) (string, error) {
	if len(roomSecret) != ncrypto.RoomSecretSize || cap == nil {
		return "", ErrInvalidInvite
	}
	raw, err := json.Marshal(InviteBundle{
		Version:    ProtocolVersion,
		RoomSecret: base64.RawURLEncoding.EncodeToString(roomSecret),
		Cap:        cap,
	})
	if err != nil {
		return "", err
	}
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeInvite parses a NOIA1-... invite code and verifies its capability signature.
func DecodeInvite(code string) (roomSecret []byte, roomID string, msgKey []byte, rootPub ed25519.PublicKey, cap *CapabilityToken, err error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, InvitePrefix) {
		return nil, "", nil, nil, nil, ErrInvalidInvite
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, InvitePrefix))
	if err != nil || len(raw) > MaxEnvelopeBytes {
		return nil, "", nil, nil, nil, ErrInvalidInvite
	}
	var b InviteBundle
	if err := json.Unmarshal(raw, &b); err != nil || b.Version != ProtocolVersion || b.Cap == nil {
		return nil, "", nil, nil, nil, ErrInvalidInvite
	}
	roomSecret, err = base64.RawURLEncoding.DecodeString(b.RoomSecret)
	if err != nil || len(roomSecret) != ncrypto.RoomSecretSize {
		return nil, "", nil, nil, nil, ErrInvalidInvite
	}
	roomID, msgKey, err = ncrypto.DeriveRoomKeys(roomSecret)
	if err != nil {
		return nil, "", nil, nil, nil, err
	}
	rootPubBytes, err := hex.DecodeString(b.Cap.RootPub)
	if err != nil || len(rootPubBytes) != ed25519.PublicKeySize {
		return nil, "", nil, nil, nil, ErrInvalidSig
	}
	rootPub = ed25519.PublicKey(rootPubBytes)
	if err := b.Cap.Verify(roomID, rootPub, nil, PermRead, time.Now()); err != nil {
		return nil, "", nil, nil, nil, err
	}
	return roomSecret, roomID, msgKey, rootPub, b.Cap, nil
}

// FileAttachment carries an end-to-end encrypted file inside PlainMessage.
type FileAttachment struct {
	Name   string `json:"name"`
	Mime   string `json:"mime"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	Data   string `json:"data"` // base64 raw bytes (encrypted inside outer XChaCha20-Poly1305)
}

// PlainMessage is the decrypted inner payload (never visible to the relay).
type PlainMessage struct {
	Kind       string           `json:"kind,omitempty"` // "" / "text" | "file"
	SenderName string           `json:"name"`
	Body       string           `json:"body"`
	TTLSec     int              `json:"ttl,omitempty"` // >0 = self-destruct seconds
	File       *FileAttachment  `json:"file,omitempty"`
	Cap        *CapabilityToken `json:"cap"`
}

// Envelope is the outer wire packet routed by the blind relay.
type Envelope struct {
	Version    int    `json:"v"`
	Type       string `json:"t"` // "join" | "msg"
	RoomID     string `json:"room"`
	SenderPub  string `json:"sender,omitempty"` // hex Ed25519 pubkey
	Seq        uint64 `json:"seq,omitempty"`
	Timestamp  int64  `json:"ts,omitempty"`
	Ciphertext string `json:"ct,omitempty"`  // base64 XChaCha20-Poly1305
	Signature  string `json:"sig,omitempty"` // base64 Ed25519 signature over AAD + ct
}

func envelopeAAD(version int, roomID, senderPub string, seq uint64, ts int64) []byte {
	var b []byte
	b = append(b, []byte("noinull-env-v1|")...)
	b = append(b, byte(version))
	b = append(b, '|')
	b = append(b, []byte(roomID)...)
	b = append(b, '|')
	b = append(b, []byte(senderPub)...)
	var num [16]byte
	binary.BigEndian.PutUint64(num[0:8], seq)
	binary.BigEndian.PutUint64(num[8:16], uint64(ts))
	b = append(b, num[:]...)
	return b
}

func envelopeSignInput(aad, ct []byte) []byte {
	out := make([]byte, 0, len(aad)+len(ct)+1)
	out = append(out, aad...)
	out = append(out, '|')
	out = append(out, ct...)
	return out
}

// SealMessage encrypts and signs a text message envelope for a room.
func SealMessage(roomID string, msgKey []byte, senderPriv ed25519.PrivateKey, senderName, body string, cap *CapabilityToken, seq uint64) (*Envelope, error) {
	return SealPayload(roomID, msgKey, senderPriv, PlainMessage{
		Kind:       "text",
		SenderName: senderName,
		Body:       body,
		Cap:        cap,
	}, seq)
}

// SealPayload encrypts and signs a full PlainMessage (text, TTL, or E2EE file) for a room.
func SealPayload(roomID string, msgKey []byte, senderPriv ed25519.PrivateKey, pm PlainMessage, seq uint64) (*Envelope, error) {
	if len(pm.Body) > MaxBodyBytes {
		return nil, ErrOversized
	}
	if pm.TTLSec < 0 {
		pm.TTLSec = 0
	}
	if pm.TTLSec > 86400 {
		pm.TTLSec = 86400
	}
	if pm.File != nil {
		if pm.File.Size <= 0 || pm.File.Size > MaxFileBytes {
			return nil, ErrOversized
		}
		pm.Kind = "file"
		pm.File.Name = SanitizeFileName(pm.File.Name)
	} else if pm.Kind == "" {
		pm.Kind = "text"
	}

	senderPubHex := hex.EncodeToString(senderPriv.Public().(ed25519.PublicKey))
	ts := time.Now().Unix()

	plainBytes, err := json.Marshal(pm)
	if err != nil {
		return nil, err
	}
	defer ncrypto.ZeroBytes(plainBytes)

	aad := envelopeAAD(ProtocolVersion, roomID, senderPubHex, seq, ts)
	ct, err := ncrypto.Seal(msgKey, plainBytes, aad)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(senderPriv, envelopeSignInput(aad, ct))

	return &Envelope{
		Version:    ProtocolVersion,
		Type:       "msg",
		RoomID:     roomID,
		SenderPub:  senderPubHex,
		Seq:        seq,
		Timestamp:  ts,
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
		Signature:  base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// OpenMessage verifies signature, replay protection, AEAD integrity, and sender capability token.
func OpenMessage(env *Envelope, expectedRoomID string, msgKey []byte, expectedRootPub ed25519.PublicKey, guard *ReplayGuard) (*PlainMessage, ed25519.PublicKey, error) {
	if env == nil || env.Version != ProtocolVersion || env.Type != "msg" {
		return nil, nil, ErrBadVersion
	}
	if env.RoomID != expectedRoomID {
		return nil, nil, ErrRoomMismatch
	}
	now := time.Now()
	skew := now.Sub(time.Unix(env.Timestamp, 0))
	if skew < -MaxClockSkew || skew > MaxClockSkew {
		return nil, nil, ErrClockSkew
	}

	senderPubBytes, err := hex.DecodeString(env.SenderPub)
	if err != nil || len(senderPubBytes) != ed25519.PublicKeySize {
		return nil, nil, ErrInvalidSig
	}
	senderPub := ed25519.PublicKey(senderPubBytes)

	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, nil, ErrInvalidSig
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, ErrInvalidSig
	}

	aad := envelopeAAD(env.Version, env.RoomID, env.SenderPub, env.Seq, env.Timestamp)
	if !ed25519.Verify(senderPub, envelopeSignInput(aad, ct), sig) {
		return nil, nil, ErrInvalidSig
	}

	// Verify AEAD BEFORE advancing replay state so invalid ciphertext cannot poison sequence tracking.
	pt, err := ncrypto.Open(msgKey, ct, aad)
	if err != nil {
		return nil, nil, err
	}
	defer ncrypto.ZeroBytes(pt)

	var pm PlainMessage
	if err := json.Unmarshal(pt, &pm); err != nil {
		return nil, nil, err
	}

	requiredPerm := PermWrite
	if pm.File != nil || pm.Kind == "file" {
		requiredPerm |= PermFiles
	}
	if err := pm.Cap.Verify(expectedRoomID, expectedRootPub, senderPub, requiredPerm, now); err != nil {
		return nil, nil, err
	}

	pm.SenderName = SanitizeText(pm.SenderName, MaxNameRunes)
	if pm.SenderName == "" {
		pm.SenderName = "anon"
	}
	pm.Body = SanitizeText(pm.Body, MaxBodyBytes)
	if pm.TTLSec < 0 {
		pm.TTLSec = 0
	}
	if pm.File != nil {
		if pm.File.Size <= 0 || pm.File.Size > MaxFileBytes {
			return nil, nil, ErrOversized
		}
		pm.File.Name = SanitizeFileName(pm.File.Name)
		pm.File.Mime = SanitizeText(pm.File.Mime, 64)
	}

	if guard != nil {
		if !guard.Accept(env.SenderPub, env.Seq) {
			return nil, nil, ErrReplayDetected
		}
	}

	return &pm, senderPub, nil
}

// SanitizeFileName neutralizes path traversal (../, \, /) and control bytes from attachment names.
func SanitizeFileName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		name = name[idx+1:]
	}
	name = SanitizeText(name, 96)
	name = strings.TrimLeft(name, ".")
	name = strings.ReplaceAll(name, "..", "_")
	if name == "" {
		return "file.bin"
	}
	return name
}

// ansiEscapeRe matches CSI, OSC (including OSC-52 clipboard hijack), and 2-byte ESC sequences.
var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])`)

// SanitizeText strips ANSI terminal escape sequences and ASCII/Unicode control characters
// to prevent terminal spoofing (\r overwrite), screen clearing, and OSC-52 clipboard injection.
func SanitizeText(s string, maxRunes int) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if r == '\t' {
			r = ' '
		}
		if unicode.IsControl(r) || r == '\u202e' || r == '\u202d' || r == '\u200f' {
			continue
		}
		b.WriteRune(r)
		count++
		if maxRunes > 0 && count >= maxRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// DecodeEnvelope parses raw wire bytes enforcing MaxEnvelopeBytes.
func DecodeEnvelope(raw []byte) (*Envelope, error) {
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes {
		return nil, ErrOversized
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Version != ProtocolVersion {
		return nil, ErrBadVersion
	}
	return &env, nil
}

// ReplayGuard tracks the highest accepted monotonic sequence per sender pubkey.
type ReplayGuard struct {
	mu      sync.Mutex
	highest map[string]uint64
}

func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{highest: make(map[string]uint64)}
}

// Accept returns true if seq is strictly greater than any previously seen seq for sender.
func (g *ReplayGuard) Accept(senderPub string, seq uint64) bool {
	if seq == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, ok := g.highest[senderPub]; ok && seq <= prev {
		return false
	}
	g.highest[senderPub] = seq
	return true
}
