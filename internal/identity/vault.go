// Package identity manages the compartmentalized local identity vault.
// The vault file stores ONLY the user's Ed25519 seed and display name,
// encrypted with Argon2id + XChaCha20-Poly1305. Zero room keys, zero server URLs,
// and zero message history are ever stored here.
package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	ncrypto "github.com/Goblin-Inc/NoI-Null/internal/crypto"
)

const (
	vaultVersion = 1
	vaultAAD     = "noinull-identity-vault-v1"
	minPassLen   = 6
)

var (
	ErrEmptyName     = errors.New("identity: display name cannot be empty")
	ErrWeakPassword  = errors.New("identity: password must be at least 6 characters")
	ErrInvalidVault  = errors.New("identity: corrupted or unsupported vault file")
	ErrWrongPassword = errors.New("identity: wrong password or tampered vault")
)

// Identity represents an unlocked in-memory cryptographic identity.
type Identity struct {
	Name       string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// Fingerprint returns the human-verifiable safety fingerprint.
func (id *Identity) Fingerprint() string {
	return ncrypto.SafetyFingerprint(id.PublicKey)
}

// Wipe clears private key material from memory.
func (id *Identity) Wipe() {
	if id == nil {
		return
	}
	ncrypto.ZeroBytes(id.PrivateKey)
	id.PrivateKey = nil
}

type vaultFile struct {
	Version    int    `json:"v"`
	Salt       string `json:"salt"`
	Ciphertext string `json:"ct"`
}

type vaultPayload struct {
	Name string `json:"name"`
	Seed []byte `json:"seed"`
}

// Create generates a brand-new Ed25519 identity and writes an encrypted vault (0600).
func Create(path, name, password string) (*Identity, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 32 {
		return nil, ErrEmptyName
	}
	if len(password) < minPassLen {
		return nil, ErrWeakPassword
	}

	pub, priv, err := ncrypto.GenerateIdentityKey()
	if err != nil {
		return nil, err
	}

	salt, err := ncrypto.RandomBytes(ncrypto.SaltSize)
	if err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}

	key := ncrypto.DeriveVaultKey(password, salt)
	defer ncrypto.ZeroBytes(key)

	payloadBytes, err := json.Marshal(vaultPayload{
		Name: name,
		Seed: priv.Seed(),
	})
	if err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}
	defer ncrypto.ZeroBytes(payloadBytes)

	sealed, err := ncrypto.Seal(key, payloadBytes, []byte(vaultAAD))
	if err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}

	vf := vaultFile{
		Version:    vaultVersion,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}
	raw, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}

	// Atomic write with strict 0600 permissions.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		ncrypto.ZeroBytes(priv)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		ncrypto.ZeroBytes(priv)
		return nil, err
	}

	return &Identity{
		Name:       name,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// Unlock decrypts an existing identity.vault using the local password.
func Unlock(path, password string) (*Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: cannot read vault: %w", err)
	}

	var vf vaultFile
	if err := json.Unmarshal(raw, &vf); err != nil || vf.Version != vaultVersion {
		return nil, ErrInvalidVault
	}

	salt, err := base64.StdEncoding.DecodeString(vf.Salt)
	if err != nil || len(salt) != ncrypto.SaltSize {
		return nil, ErrInvalidVault
	}
	sealed, err := base64.StdEncoding.DecodeString(vf.Ciphertext)
	if err != nil {
		return nil, ErrInvalidVault
	}

	key := ncrypto.DeriveVaultKey(password, salt)
	defer ncrypto.ZeroBytes(key)

	pt, err := ncrypto.Open(key, sealed, []byte(vaultAAD))
	if err != nil {
		return nil, ErrWrongPassword
	}
	defer ncrypto.ZeroBytes(pt)

	var vp vaultPayload
	if err := json.Unmarshal(pt, &vp); err != nil || len(vp.Seed) != ed25519.SeedSize {
		return nil, ErrInvalidVault
	}
	defer ncrypto.ZeroBytes(vp.Seed)

	priv := ed25519.NewKeyFromSeed(vp.Seed)
	pub := priv.Public().(ed25519.PublicKey)

	return &Identity{
		Name:       vp.Name,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}
