// Package app: compartmentalized encrypted local session store (<vault>.sessions.enc).
// Uses a strictly separate HKDF-SHA256 subkey derived from the unlocked Ed25519 seed
// and XChaCha20-Poly1305 AEAD. TTL self-destructing messages are NEVER written to disk.
package app

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
	"github.com/Goblin-Inc/NoI-Null/internal/protocol"
	"golang.org/x/crypto/hkdf"
)

const (
	storeVersion = 1
	storeAAD     = "noinull-sessions-store-v1"
)

type persistedStore struct {
	Version int             `json:"v"`
	Rooms   []persistedRoom `json:"rooms"`
}

type persistedRoom struct {
	RoomID     string                    `json:"roomId"`
	Alias      string                    `json:"alias"`
	RoomSecret string                    `json:"roomSecret"` // base64
	RootPub    string                    `json:"rootPub"`    // hex
	Cap        *protocol.CapabilityToken `json:"cap"`
	CreatedAt  int64                     `json:"createdAt"`
	Messages   []ChatMessage             `json:"messages"`
}

func storePathForVault(vaultPath string) string {
	dir := filepath.Dir(vaultPath)
	base := strings.TrimSuffix(filepath.Base(vaultPath), ".vault")
	if base == "" {
		base = "identity"
	}
	return filepath.Join(dir, base+".sessions.enc")
}

// DeriveStoreKey derives a domain-separated 32-byte key strictly for encrypting local session history.
func DeriveStoreKey(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ncrypto.ErrInvalidKey
	}
	r := hkdf.New(sha256.New, priv.Seed(), nil, []byte("noinull-v1-local-session-store"))
	key := make([]byte, ncrypto.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// SaveEncryptedStore writes non-TTL rooms and messages encrypted with XChaCha20-Poly1305 (0600).
func SaveEncryptedStore(vaultPath string, priv ed25519.PrivateKey, rooms map[string]*roomState) error {
	key, err := DeriveStoreKey(priv)
	if err != nil {
		return err
	}
	defer ncrypto.ZeroBytes(key)

	ps := persistedStore{
		Version: storeVersion,
		Rooms:   make([]persistedRoom, 0, len(rooms)),
	}

	for _, r := range rooms {
		if len(r.roomSecret) != ncrypto.RoomSecretSize || r.cap == nil {
			continue
		}
		// Never persist TTL self-destructing messages or raw file preview payloads > 512 KiB
		savedMsgs := make([]ChatMessage, 0, len(r.messages))
		for _, m := range r.messages {
			if m.TTLSec > 0 || m.ExpiresAtUnix > 0 {
				continue
			}
			// Strip large inline preview data URLs on disk to keep store compact & fast
			if m.File != nil && len(m.File.PreviewURL) > 512*1024 {
				cp := m
				fc := *m.File
				fc.PreviewURL = ""
				cp.File = &fc
				savedMsgs = append(savedMsgs, cp)
				continue
			}
			savedMsgs = append(savedMsgs, m)
		}
		if len(savedMsgs) > 200 {
			savedMsgs = savedMsgs[len(savedMsgs)-200:]
		}
		ps.Rooms = append(ps.Rooms, persistedRoom{
			RoomID:     r.roomID,
			Alias:      r.alias,
			RoomSecret: base64.StdEncoding.EncodeToString(r.roomSecret),
			RootPub:    hex.EncodeToString(r.rootPub),
			Cap:        r.cap,
			CreatedAt:  r.createdAt.Unix(),
			Messages:   savedMsgs,
		})
	}

	plain, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	defer ncrypto.ZeroBytes(plain)

	sealed, err := ncrypto.Seal(key, plain, []byte(storeAAD))
	if err != nil {
		return err
	}

	dest := storePathForVault(vaultPath)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// LoadEncryptedStore decrypts and restores saved rooms and non-TTL messages.
func LoadEncryptedStore(vaultPath string, priv ed25519.PrivateKey) ([]*roomState, error) {
	src := storePathForVault(vaultPath)
	sealed, err := os.ReadFile(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	key, err := DeriveStoreKey(priv)
	if err != nil {
		return nil, err
	}
	defer ncrypto.ZeroBytes(key)

	plain, err := ncrypto.Open(key, sealed, []byte(storeAAD))
	if err != nil {
		return nil, errors.New("cannot decrypt local session store")
	}
	defer ncrypto.ZeroBytes(plain)

	var ps persistedStore
	if err := json.Unmarshal(plain, &ps); err != nil || ps.Version != storeVersion {
		return nil, errors.New("unsupported local session store")
	}

	out := make([]*roomState, 0, len(ps.Rooms))
	now := time.Now()
	for _, pr := range ps.Rooms {
		secret, err := base64.StdEncoding.DecodeString(pr.RoomSecret)
		if err != nil || len(secret) != ncrypto.RoomSecretSize {
			continue
		}
		roomID, msgKey, err := ncrypto.DeriveRoomKeys(secret)
		if err != nil || roomID != pr.RoomID {
			ncrypto.ZeroBytes(secret)
			continue
		}
		rootBytes, err := hex.DecodeString(pr.RootPub)
		if err != nil || len(rootBytes) != ed25519.PublicKeySize {
			ncrypto.ZeroBytes(secret)
			ncrypto.ZeroBytes(msgKey)
			continue
		}
		// Skip rooms whose capability token has expired
		if pr.Cap == nil || pr.Cap.Verify(roomID, ed25519.PublicKey(rootBytes), nil, protocol.PermRead, now) != nil {
			ncrypto.ZeroBytes(secret)
			ncrypto.ZeroBytes(msgKey)
			continue
		}
		created := time.Unix(pr.CreatedAt, 0)
		if pr.CreatedAt == 0 {
			created = now
		}
		out = append(out, &roomState{
			roomSecret: secret,
			roomID:     roomID,
			alias:      pr.Alias,
			msgKey:     msgKey,
			rootPub:    ed25519.PublicKey(rootBytes),
			cap:        pr.Cap,
			guard:      protocol.NewReplayGuard(),
			createdAt:  created,
			messages:   pr.Messages,
			files:      make(map[string]*storedFile),
		})
	}
	return out, nil
}

// DestroyEncryptedStore deletes the encrypted session store file from disk (used by Panic Wipe).
func DestroyEncryptedStore(vaultPath string) {
	_ = os.Remove(storePathForVault(vaultPath))
	_ = os.Remove(storePathForVault(vaultPath) + ".tmp")
}
