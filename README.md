<div align="center">

<img src="docs/assets/banner.svg" alt="NoI::Null — Zero-Knowledge E2EE Messenger" width="100%" />

<br />

[![CI](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml/badge.svg)](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Goblin-Inc/NoI-Null?style=flat-square&color=8b7cf6)](https://github.com/Goblin-Inc/NoI-Null/releases)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Wails v2](https://img.shields.io/badge/Desktop-Wails%20v2-df0000?style=flat-square)](https://wails.io/)
[![Crypto](https://img.shields.io/badge/Crypto-XChaCha20--Poly1305%20%2B%20Ed25519-5ce68a?style=flat-square)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-9aa3ba?style=flat-square)](LICENSE)

**English** · [Русский](README_RU.md) · [Threat Model & Security Audit](SECURITY.md)

<br />

> ***No I. Null.*** — A zero-account, zero-log, end-to-end encrypted messenger written in **Go**, designed from day one around **AppSec compartmentalization**, cryptographic **`root` capabilities**, and a live **X-Ray Wire Inspector**.

</div>

---

## Live Preview — Chat + X-Ray Crypto Inspector

<div align="center">
  <img src="docs/assets/hero-xray.png" alt="NoI::Null Desktop Chat with Live X-Ray Crypto Inspector" width="100%" />
  <sub>Real-time E2EE chat paired with the collapsible <b>X-Ray Inspector</b> displaying raw wire byte sizes, monotonic sequence numbers, truncated <code>XChaCha20-Poly1305</code> ciphertext, and signature/AEAD verification state.</sub>
</div>

---

## Compact Feature Gallery

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/vault-create.jpg" alt="Zero-Account Argon2id Vault" />
      <br />
      <b>Zero-Account Encrypted Vault</b><br />
      <sub>Local <code>Ed25519</code> identity encrypted with <code>Argon2id</code> (64 MiB) + <code>XChaCha20-Poly1305</code> (<code>0600</code>). No email, phone, or server DB.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/chat-root.png" alt="Active ROOT E2EE Room" />
      <br />
      <b>Multi-Room E2EE + Lock / Panic Burn</b><br />
      <sub>Telegram-inspired workflow with Safety Fingerprints, <code>🔒</code> Lock (keeps encrypted <code>sessions.enc</code>), and <code>🔥</code> Panic Burn (wipes disk &amp; RAM).</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/invite-mint.png" alt="Root-Signed Capability Invites" />
      <br />
      <b>Cryptographic <code>root</code> Capabilities</b><br />
      <sub>Mint signed <code>NOI1-...</code> invites with exact permissions: <code>Chat (R+W)</code>, <code>Channel (Read-Only)</code>, or <code>Admin (+Inv)</code> + configurable TTL.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/customization.png" alt="Appearance & Customization Studio" />
      <br />
      <b>Customization Studio &amp; Omarchy Sync</b><br />
      <sub>Isolated <code>ui.json</code> (zero keys): custom fonts, colors, patterns, blurred chat wallpapers, presets, and 1-click <b>Omarchy</b> theme sync.</sub>
    </td>
  </tr>
</table>

---

## Core Engineering & Security Highlights

- **Zero-Knowledge RAM-Only Relay (`cmd/relay`):** Routes opaque envelopes strictly in volatile RAM. Zero databases, zero disk writes, zero IP/content logs. Protected with `maxTotalConns`, per-connection token-bucket rate limiting, strict packet caps (`4 MiB`), and WebSocket `Ping`/`Pong` keepalive.
- **Unforgeable Access Control (`root` + Capabilities):** No rigid server-side roles. The room creator (`ROOT`) signs `CapabilityToken` bitmasks (`PermRead`, `PermWrite`, `PermFiles`, `PermInvite`, `PermRoot`) with their `Ed25519` private key. Even a compromised relay cannot escalate privileges.
- **Compartmentalized Storage on Disk:**
  - `identity.vault` — *only* your `Ed25519` seed + display name (`Argon2id` + `XChaCha20-Poly1305`, `0600`).
  - `sessions.enc` — optional encrypted local rooms & non-TTL chat cache encrypted with a **separate HKDF-SHA256 subkey** (`noinull-v1-local-session-store`). Destroyed instantaneously by `🔥 Panic Burn`.
  - `ui.json` — *only* cosmetic appearance settings. Zero cryptographic material.
- **E2EE Encrypted Files + SHA-256 + Path Traversal Defense:** Send encrypted files & inline image previews up to `2 MiB` inside the outer AEAD envelope, enforced by `PermFiles`, verified by SHA-256 on receipt & save, with filename traversal neutralization (`../../../etc/passwd` → `passwd`).
- **Self-Destructing Messages (TTL):** `15s` / `1m` / `5m` timer armed per message. TTL messages are **never written to disk** and automatically burn from RAM & UI on both ends.
- **Zero-`node_modules` Desktop App:** Built with **Go + Wails v2** and a pure vanilla JS frontend using strictly `textContent` (zero `innerHTML`) and a locked-down CSP (`default-src 'self'`) — immune to XSS and npm supply-chain bloat.

---

## Compartmentalized Architecture

```mermaid
flowchart LR
  subgraph Client["Local Device (Zero Trust Boundary)"]
    V["identity.vault<br/>Argon2id + XChaCha20 (0600)<br/>Ed25519 Seed Only"]
    S["sessions.enc<br/>HKDF Subkey + XChaCha20<br/>Rooms &amp; Non-TTL History"]
    U["ui.json<br/>Theme, Fonts, Wallpaper<br/>Zero Keys"]
    CORE["Go Core Engine<br/>internal/crypto · protocol · app"]
    UI["Desktop (Wails v2) / CLI<br/>XSS-Safe UI + X-Ray Inspector"]
    V -->|Unlock in RAM| CORE
    S <-->|Optional Encrypted Sync| CORE
    U --> UI
    CORE <--> UI
  end

  subgraph Relay["Blind Relay Server (cmd/relay)"]
    HUB["Volatile RAM Hub<br/>Zero Logs · Zero Disk<br/>Rate Limit + 4 MiB Cap"]
  end

  CORE <==>|"WebSocket · Opaque Ciphertext + Ed25519 Sig"| HUB
  HUB <==>|"Encrypted Envelopes Only"| PEER["Peer Device (NoI::Null)"]
```

---

## Automated Red-Team Security Suite

Security is verified on every build via `go test -race -v ./...` and native Go fuzzing (`tests/security_test.go`). See the full Threat Model in **[SECURITY.md](SECURITY.md)**.

| Test Case | Attack Vector Simulated | Result |
|---|---|---|
| `TestVaultWrongPasswordAndTamper` | Wrong passphrase + 1-bit vault ciphertext flip + `0600` permission audit | **PASS** |
| `TestE2EEMessageRoundTripAndRelayTamper` | Compromised relay modifying `Seq` (AAD tamper), flipping ciphertext bits, and replaying packets | **PASS** |
| `TestCapabilityPrivilegeEscalationBlocked` | `READ`-only peer trying to write, forging `PermRoot`, or self-signing fake `root` token | **PASS** |
| `TestExpiredInviteAndOversizedEnvelope` | Expired `NOI1-...` invite token + `> 4 MiB` DoS envelope | **PASS** |
| `TestFileTransferPermissionsAndPathTraversal` | Sending files without `PermFiles` + `../../../etc/passwd` filename injection + TTL preservation | **PASS** |
| `TestTerminalEscapeInjectionSanitized` | OSC-52 clipboard hijack (`\x1b]52;`), CSI screen clear, and `\r` `[ROOT]` spoofing | **PASS** |
| `TestEncryptedStoreKeyIsolation` | Verifies HKDF store subkeys differ from raw identity seed and across identities | **PASS** |
| `FuzzDecodeEnvelope` | `150,000+` mutated/random wire inputs in 3s (`go test -fuzz`) | **0 crashes** |

---

## Quick Start

### Prerequisites
- **Go 1.24+**
- **Linux Desktop build:** `gtk3` and `webkit2gtk-4.1` (`sudo pacman -S gtk3 webkit2gtk-4.1` on Arch / Omarchy)

### Build & Run
```bash
git clone https://github.com/Goblin-Inc/NoI-Null.git
cd NoI-Null

# Build relay, CLI, and desktop binaries
make all

# 1. Start the zero-knowledge RAM-only relay
./bin/noi-null-relay

# 2. Launch the Desktop app (or use ./bin/noi-null for terminal mode)
./bin/noi-null-desktop &

# Optional: launch a second window with a separate vault to test side-by-side
./bin/noi-null-desktop --vault /tmp/friend.vault &
```

### Run Security Tests & Fuzzing
```bash
make vet
make test
make fuzz
```

---

## Project Layout

```text
NoI-Null/
├── SECURITY.md                 # Full Threat Model, cryptographic spec & audit checklist
├── Makefile                    # One-command build, vet, race tests & fuzzing
├── internal/
│   ├── crypto/                 # Audited primitives: Ed25519, XChaCha20-Poly1305, HKDF, Argon2id
│   ├── identity/               # Isolated encrypted local vault (identity.vault)
│   ├── protocol/               # Wire framing, root CapabilityTokens, ReplayGuard, SanitizeText
│   ├── transport/              # Dumb WebSocket I/O (sees opaque ciphertext only)
│   └── app/                    # Multi-room controller, encrypted sessions.enc store, ui.json
├── cmd/
│   ├── relay/                  # Standalone RAM-only zero-knowledge relay binary
│   ├── cli/                    # Terminal E2EE client (/new, /invite, /join, /xray)
│   └── desktop/                # Wails v2 Desktop app + zero-dependency XSS-safe frontend
└── tests/                      # Automated red-team security regression & fuzzing suite
```

---

<div align="center">
  <sub>Built by <a href="https://github.com/Goblin-Inc">Goblin-Inc</a> · Focused on AppSec, Offensive/Defensive Security &amp; Clean Systems Engineering.</sub>
</div>
