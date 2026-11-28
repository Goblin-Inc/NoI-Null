// Package crypto provides audited, zero-custom cryptographic primitives for NoI::Null.
// It has zero knowledge of networking, disk storage, or UI.
package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	KeySize        = chacha20poly1305.KeySize   // 32 bytes
	XNonceSize     = chacha20poly1305.NonceSizeX // 24 bytes (192-bit random nonce)
	SaltSize       = 16
	RoomSecretSize = 32
	RoomIDSize     = 16 // 128-bit public routing ID derived via HKDF (never exposes secret)
)

var (
	ErrDecryptFailed = errors.New("crypto: authentication or decryption failed")
	ErrInvalidKey    = errors.New("crypto: invalid key length")
	ErrCipherShort   = errors.New("crypto: ciphertext too short")
)

// RandomBytes fills a new slice of length n using crypto/rand.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("crypto: rand failed: %w", err)
	}
	return b, nil
}

// ZeroBytes overwrites sensitive byte slices in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// GenerateIdentityKey creates a fresh Ed25519 keypair.
func GenerateIdentityKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// GenerateRoomSecret creates a 256-bit cryptographic secret for a new room.
func GenerateRoomSecret() ([]byte, error) {
	return RandomBytes(RoomSecretSize)
}

// DeriveRoomKeys derives strictly domain-separated subkeys from a 32-byte room secret:
//   - roomID: safe public hex identifier sent to the blind relay (cannot be reversed to secret)
//   - msgKey: 32-byte XChaCha20-Poly1305 key used strictly for message encryption
func DeriveRoomKeys(roomSecret []byte) (roomID string, msgKey []byte, err error) {
	if len(roomSecret) != RoomSecretSize {
		return "", nil, ErrInvalidKey
	}

	idReader := hkdf.New(sha256.New, roomSecret, nil, []byte("noinull-v1-room-id"))
	idBytes := make([]byte, RoomIDSize)
	if _, err := io.ReadFull(idReader, idBytes); err != nil {
		return "", nil, err
	}

	keyReader := hkdf.New(sha256.New, roomSecret, nil, []byte("noinull-v1-room-msg-key"))
	msgKey = make([]byte, KeySize)
	if _, err := io.ReadFull(keyReader, msgKey); err != nil {
		return "", nil, err
	}

	return hex.EncodeToString(idBytes), msgKey, nil
}

// DeriveVaultKey derives a 32-byte encryption key from a user password using Argon2id.
func DeriveVaultKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, KeySize)
}

// Seal encrypts plaintext using XChaCha20-Poly1305 with a fresh 192-bit random nonce.
// Output format: nonce (24 bytes) || ciphertext || poly1305 tag (16 bytes).
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce, err := RandomBytes(XNonceSize)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, XNonceSize+len(plaintext)+aead.Overhead())
	out = append(out, nonce...)
	out = aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Open verifies and decrypts an XChaCha20-Poly1305 sealed payload.
func Open(key, sealed, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < XNonceSize+aead.Overhead() {
		return nil, ErrCipherShort
	}
	nonce := sealed[:XNonceSize]
	ct := sealed[XNonceSize:]
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}

// SafetyFingerprint formats a short human-verifiable fingerprint of a public key
// so peers can verify identities out-of-band against MITM.
func SafetyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	raw := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return fmt.Sprintf("%s-%s-%s-%s", raw[0:4], raw[4:8], raw[8:12], raw[12:16])
}
