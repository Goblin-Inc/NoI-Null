# Security Architecture & Threat Model — NoI::Null

> **Philosophy:** *No I. Null.*  
> Every layer is compartmentalized so that compromising any single file or network hop yields zero plaintext, zero identity correlation, and zero forgeable privileges.

---

## 1. Security Goals

1. **Confidentiality (E2EE):** Text messages and file attachments are encrypted end-to-end on sender devices using `XChaCha20-Poly1305` (192-bit random nonces) with room keys derived via `HKDF-SHA256` with strict domain separation (`noinull-v1-room-id` vs `noinull-v1-room-msg-key`). The relay never learns room secrets or message keys.
2. **Authenticity & Integrity:** Every envelope is authenticated with AEAD (`Poly1305`, binding `version || roomID || senderPub || seq || timestamp` as AAD) and signed with the sender's `Ed25519` private key. File attachments carry an additional inner `SHA-256` digest verified on both receive and disk save.
3. **Zero-Account / Zero-Log Relay:** The relay stores **no database, no user accounts, no IP-to-identity logs, and no messages on disk**. All routing tables live strictly in volatile RAM and vanish on shutdown.
4. **Unforgeable Access Control (`root` + Capabilities):** Room administration uses cryptographic capability tokens signed by the room `root`'s `Ed25519` private key (`PermRead`, `PermWrite`, `PermFiles`, `PermInvite`, `PermRoot`) with optional expiry. Clients verify tokens independently; even a compromised relay cannot escalate privileges.
5. **Compartmentalization on Disk:**
   - `identity.vault` (`0600`) — contains *only* the user's `Ed25519` seed + display name encrypted with `Argon2id` (`64 MiB`, `3` iterations, `4` threads) + `XChaCha20-Poly1305`.
   - `<vault>.sessions.enc` (`0600`, optional) — stores saved rooms and **non-TTL** messages encrypted with a **separate HKDF-SHA256 subkey** (`noinull-v1-local-session-store`). Destroyed permanently on `Panic Burn` or when history is disabled.
   - `ui.json` (`0600`) — stores *only* cosmetic preferences (colors, font, wallpaper). Contains zero key material.
   - **Self-Destructing (TTL) Messages:** Strictly RAM-only; never serialized to `sessions.enc` and zeroed/removed on expiration.
6. **Replay, Injection & DoS Defenses:**
   - Strictly monotonic microsecond sequence numbers (`ReplayGuard`) + `±5m` timestamp skew window block replay attacks while remaining reconnect-safe.
   - `protocol.SanitizeText` strips ANSI/CSI/OSC-52 escape sequences, `\r`, and Bidi overrides to prevent terminal hijacking and spoofing.
   - `protocol.SanitizeFileName` strips directory traversal sequences (`../`, `\`, `/`) from attachment names.
   - Desktop frontend renders all untrusted strings strictly via `textContent` (zero `innerHTML`) under a strict Content-Security-Policy (`default-src 'self'`).
   - Relay enforces `maxTotalConns` (`512`), `maxClientsPerRoom` (`64`), `MaxEnvelopeBytes` (`4 MiB`), per-connection token-bucket rate limiting, and `Ping`/`Pong` read deadlines.

---

## 2. Threat Model

| Adversary | Capabilities | Mitigation in NoI::Null |
|---|---|---|
| **Network Sniffer / Wi-Fi MITM** | Observes, modifies, drops, or replays packets on the wire | WSS/TLS + E2EE `XChaCha20-Poly1305` + `Ed25519` signatures + AAD header binding + `ReplayGuard` + Safety Fingerprints |
| **Compromised / Malicious Relay** | Sees all routed envelopes, can inject/modify/replay frames | Relay sees only opaque ciphertext and HKDF-derived `roomID`. Cannot decrypt, cannot forge `Ed25519` signatures, cannot tamper headers (AAD failure), cannot mint `root` capabilities |
| **Rogue Room Participant** | Holds valid `READ` or `CHAT` invite, attempts privilege escalation, file injection, or XSS/ANSI injection | `CapabilityToken` verified against `rootPub` (`PermWrite` / `PermFiles` / `PermRoot`); ANSI & Path Traversal sanitized; frontend uses `textContent` only |
| **Stolen Disk File (`identity.vault` / `sessions.enc`)** | Offline brute-force or partial file leak | `Argon2id` (`64 MiB`) + 128-bit salt + `XChaCha20-Poly1305`; `sessions.enc` uses separate HKDF subkey and never contains TTL messages; `ui.json` leaks zero secrets |
| **Slowloris / Malformed Fuzz Input** | Opens idle sockets or sends huge/corrupted frames | Global connection cap (`512`), token-bucket rate limiter, `4 MiB` wire cap, verified by `go test -fuzz` (`150,000+` inputs, 0 panics) |

### Out of Scope (Honest Boundaries)
- **Compromised Endpoint (Keylogger / OS Malware):** If an attacker controls the participant's OS, no E2EE messenger can protect plaintext shown on screen.
- **Global Traffic Timing Correlation:** A relay-based architecture does not replace Tor/mixnets against a global passive traffic-analysis adversary.

---

## 3. Cryptographic Primitives (Zero Custom Crypto)

All primitives come strictly from Go's standard library (`crypto/*`) and `golang.org/x/crypto`:
- **Identity & Capability Signing:** `crypto/ed25519`
- **AEAD Encryption:** `golang.org/x/crypto/chacha20poly1305` (`NewX` / 192-bit nonces)
- **Key Derivation:** `golang.org/x/crypto/hkdf` + `crypto/sha256`
- **Vault Password KDF:** `golang.org/x/crypto/argon2` (`IDKey`: t=3, m=64 MiB, p=4)
- **CSPRNG:** `crypto/rand` only
- **Memory Hygiene:** Explicit `crypto.ZeroBytes` wiping on lock, leave, TTL burn, and panic wipe.

---

## 4. Security Verification Checklist (v1.0.0)

- [x] Threat model documented before implementation
- [x] Automated red-team suite (`tests/security_test.go`): vault tamper/wrong password, relay header/ciphertext tamper, replay attack, `root` privilege escalation, expired invite, DoS oversized envelope, `PermFiles` & Path Traversal, ANSI/OSC-52 escape injection, HKDF store key isolation
- [x] Race detector clean (`go test -race -v ./...`)
- [x] Envelope decoder fuzzed (`go test -fuzz=FuzzDecodeEnvelope`) — 0 crashes
- [x] Automated GitHub Actions Security CI (`.github/workflows/ci.yml`)
