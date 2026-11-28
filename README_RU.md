<div align="center">

<img src="docs/assets/banner.svg" alt="NoI::Null — Zero-Knowledge E2EE Мессенджер" width="100%" />

<br />

[![CI](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml/badge.svg)](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Goblin-Inc/NoI-Null?style=flat-square&color=8b7cf6)](https://github.com/Goblin-Inc/NoI-Null/releases)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows-5ce68a?style=flat-square)](https://github.com/Goblin-Inc/NoI-Null/releases)
[![Wails v2](https://img.shields.io/badge/Desktop-Wails%20v2-df0000?style=flat-square)](https://wails.io/)
[![Crypto](https://img.shields.io/badge/Crypto-XChaCha20--Poly1305%20%2B%20Ed25519-5ce68a?style=flat-square)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-9aa3ba?style=flat-square)](LICENSE)

[English](README.md) · **Русский** · [Модель угроз и аудит (SECURITY.md)](SECURITY.md)

<br />

> ***No I. Null.*** — Анонимный мессенджер со сквозным шифрованием (E2EE) на **Go**, построенный с нуля вокруг **AppSec-изоляции данных**, криптографических прав **`root`** и живого **X-Ray инспектора трафика**.

</div>

---

## Живой интерфейс — Чат + X-Ray Crypto Inspector

<div align="center">
  <img src="docs/assets/hero-xray.png" alt="NoI::Null Desktop с живой панелью X-Ray Crypto Inspector" width="100%" />
  <sub>Чат в стиле чистого Telegram с выдвижной панелью <b>X-Ray Inspector</b>, которая в реальном времени показывает размер пакета на проводе, монотонный номер <code>seq</code>, сырой шифротекст <code>XChaCha20-Poly1305</code> и статус проверки <code>Ed25519</code>/AEAD.</sub>
</div>

---

## Компактная галерея

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/vault-create.jpg" alt="Создание зашифрованного Vault" />
      <br />
      <b>Регистрация без серверов и БД</b><br />
      <sub>Локальный ключ <code>Ed25519</code> шифруется через <code>Argon2id</code> (64 MiB) + <code>XChaCha20-Poly1305</code> (<code>0600</code>). Никаких почт, телефонов и баз пользователей.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/chat-root.png" alt="Активная E2EE-комната ROOT с Lock и Panic Burn" />
      <br />
      <b>Мульти-комнаты + 🔒 Lock / 🔥 Panic Burn</b><br />
      <sub>Привычный интерфейс с отпечатками ключей (Safety Fingerprints), кнопкой <code>🔒</code> Lock (сохраняет шифрованный <code>sessions.enc</code>) и <code>🔥</code> Panic Burn (стирает диск и RAM).</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/invite-mint.png" alt="Генератор подписанных инвайтов ROOT" />
      <br />
      <b>Криптографические права <code>root</code></b><br />
      <sub>Генерация подписанных инвайтов <code>NOI1-...</code> с точными правами: <code>Chat (R+W)</code>, <code>Channel (только чтение)</code>, <code>Admin (+Inv)</code> и настраиваемым сроком действия TTL.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/customization.png" alt="Студия кастомизации и синк с Omarchy" />
      <br />
      <b>Студия кастомизации и синк с Omarchy</b><br />
      <sub>Изолированный <code>ui.json</code> (ноль ключей): шрифты, цвета, паттерны, свои обои чата с блюром, пресеты и синхронизация с темой <b>Omarchy</b> в 1 клик.</sub>
    </td>
  </tr>
</table>

---

## Ключевые инженерные и AppSec-особенности

- **Встроенный авто-Relay (Zero-Setup) + кнопка `LAN` (`internal/relay` и `cmd/relay`):** просто открой приложение — если порт `127.0.0.1:8787` свободен, **NoI::Null сам тихо поднимает встроенный RAM-only ретранслятор внутри себя**. Нажми **`LAN`** в сайдбаре, чтобы открыть `0.0.0.0:8787` и скопировать ссылку `ws://<LAN-IP>:8787/ws` для друзей в Wi-Fi / Tailscale / ZeroTier, либо подними отдельный `noi-null-relay` на любом VPS. Ноль БД, ноль записей на диск, ноль логов IP и переписок, rate-limit и лимит `4 MiB` на пакет.
- **Неподделываемые права (`root` + Capabilities):** вместо жёстких серверных ролей создатель комнаты (`ROOT`) подписывает битовую маску прав (`PermRead`, `PermWrite`, `PermFiles`, `PermInvite`, `PermRoot`) ключом `Ed25519`. Даже взломанный relay-сервер не способен повысить права участника.
- **Изоляция данных на диске (Compartmentalization):**
  - `identity.vault` (`0600`) — *только* твой `Ed25519` ключ и ник (`Argon2id` + `XChaCha20-Poly1305`).
  - `sessions.enc` (`0600`, опционально) — зашифрованные комнаты и не-TTL сообщения на **отдельном HKDF-SHA256 подключе** (`noinull-v1-local-session-store`). Мгновенно уничтожается по `🔥 Panic Burn`.
  - `ui.json` (`0600`) — *только* визуальные настройки. Никакой криптографии.
- **E2EE-файлы + SHA-256 + защита от Path Traversal:** зашифрованная пересылка файлов и превью картинок до `2 MiB` внутри внешнего AEAD-конверта, проверка права `PermFiles`, контроль целостности SHA-256 при получении и сохранении, и очистка путей (`../../../etc/passwd` → `passwd`).
- **Исчезающие сообщения (TTL):** таймер `15s` / `1m` / `5m` на сообщение. TTL-сообщения **никогда не пишутся на диск** и автоматически сгорают из RAM и интерфейса у обоих собеседников.
- **Десктоп без `node_modules`:** Go + Wails v2 + чистый фронтенд строго через `textContent` (ноль `innerHTML`, строгий CSP `default-src 'self'`) — защита от XSS и ноль раздутых npm-зависимостей.

---

## Изолированная архитектура

```mermaid
flowchart LR
  subgraph Client["Локальное устройство (Граница доверия)"]
    V["identity.vault<br/>Argon2id + XChaCha20 (0600)<br/>Только Ed25519 Seed"]
    S["sessions.enc<br/>Отдельный HKDF-ключ + XChaCha20<br/>Комнаты и не-TTL история"]
    U["ui.json<br/>Тема, шрифты, обои<br/>Ноль ключей"]
    CORE["Go-ядро<br/>internal/crypto · protocol · app"]
    UI["Desktop (Wails v2) / CLI<br/>XSS-Safe UI + X-Ray Inspector"]
    V -->|Расшифровка в RAM| CORE
    S <-->|Опциональный синк| CORE
    U --> UI
    CORE <--> UI
  end

  subgraph Relay["Слепой Relay (Встроенный или VPS cmd/relay)"]
    HUB["RAM-only Маршрутизатор<br/>Ноль логов · Ноль диска<br/>Rate Limit + лимит 4 MiB"]
  end

  CORE <==>|"WebSocket · Шифротекст + подпись Ed25519"| HUB
  HUB <==>|"Только зашифрованные конверты"| PEER["Устройство собеседника (NoI::Null)"]
```

---

## Автоматизированный набор Red-Team тестов

Безопасность проверяется на каждой сборке через `go test -race -v ./...` и встроенный фаззинг Go (`tests/security_test.go`). Полная модель угроз — в **[SECURITY.md](SECURITY.md)**.

| Тест | Имитируемая атака | Результат |
|---|---|---|
| `TestVaultWrongPasswordAndTamper` | Неверный пароль + подмена 1 бита шифротекста `identity.vault` + проверка прав `0600` | **PASS** |
| `TestE2EEMessageRoundTripAndRelayTamper` | Подмена заголовка `Seq` (AAD) со стороны relay, порча шифротекста и replay-атака | **PASS** |
| `TestCapabilityPrivilegeEscalationBlocked` | Попытка участника `READ` написать сообщение, подделать `PermRoot` или выпустить фейковый ключ `root` | **PASS** |
| `TestExpiredInviteAndOversizedEnvelope` | Истёкший инвайт `NOI1-...` + DoS-пакет размером `> 4 MiB` | **PASS** |
| `TestFileTransferPermissionsAndPathTraversal` | Отправка файла без права `PermFiles` + Path Traversal `../../../etc/passwd` + проверка TTL | **PASS** |
| `TestTerminalEscapeInjectionSanitized` | Перехват буфера обмена OSC-52 (`\x1b]52;`), очистка экрана CSI и спуфинг `[ROOT]` через `\r` | **PASS** |
| `TestEncryptedStoreKeyIsolation` | Проверка, что HKDF-ключ `sessions.enc` изолирован от сырого seed и уникален для каждой личности | **PASS** |
| `TestEmbeddedRelayEndToEnd` | Полный E2EE-обмен через WebSocket со встроенным авто-relay | **PASS** |
| `FuzzDecodeEnvelope` | `150 000+` случайных/мутированных пакетов за 3 сек (`go test -fuzz`) | **0 падений** |

---

## Быстрый старт

### Требования
- **Go 1.24+**
- **Для сборки Linux Desktop:** `gtk3` и `webkit2gtk-4.1` (`sudo pacman -S gtk3 webkit2gtk-4.1` на Arch / Omarchy)

### Сборка и запуск (Zero-Setup — отдельный сервер не нужен!)
```bash
git clone https://github.com/Goblin-Inc/NoI-Null.git
cd NoI-Null

# Сборка десктопа, CLI и опционального отдельного VPS-сервера
make all

# Просто запусти десктоп — встроенный RAM-only relay стартует сам!
./bin/noi-null-desktop &

# Для теста в двух окнах рядом (отдельный vault):
./bin/noi-null-desktop --vault /tmp/friend.vault &

# Опционально: запуск отдельного headless-сервера на 24/7 VPS
./bin/noi-null-relay -addr :8787
```

> **Подсказка (чат с друзьями по Wi-Fi / Tailscale / ZeroTier):** просто нажми кнопку **`LAN`** в сайдбаре — NoI::Null откроет встроенный relay на `0.0.0.0:8787` и сам скопирует твою ссылку `ws://<LAN-IP>:8787/ws` в буфер обмена!

### Прогон тестов безопасности и фаззинга
```bash
make vet
make test
make fuzz
```

---

## Структура проекта

```text
NoI-Null/
├── SECURITY.md                 # Модель угроз, криптографическая спецификация и чек-лист аудита
├── Makefile                    # Сборка, vet, race-тесты и фаззинг одной командой
├── internal/
│   ├── crypto/                 # Проверенные примитивы: Ed25519, XChaCha20-Poly1305, HKDF, Argon2id
│   ├── identity/               # Изолированный локальный vault (identity.vault)
│   ├── protocol/               # Конверты, root-токены CapabilityToken, ReplayGuard, SanitizeText
│   ├── relay/                  # Переиспользуемый RAM-only слепой relay (встроенный + VPS)
│   ├── transport/              # «Тупой» WebSocket-слой (видит только шифротекст)
│   └── app/                    # Мульти-комнатный движок, шифрованный sessions.enc, ui.json
├── cmd/
│   ├── relay/                  # Отдельный бинарник для 24/7 VPS
│   ├── cli/                    # Терминальный E2EE-клиент (авто-relay, /new, /invite, /join, /xray)
│   └── desktop/                # Десктоп-приложение Wails v2 + XSS-безопасный фронтенд
└── tests/                      # Автоматизированные красные security-тесты и фаззинг
```

---

<div align="center">
  <sub>Сделано <a href="https://github.com/Goblin-Inc">Goblin-Inc</a> · AppSec, Pentest &amp; Systems Engineering.</sub>
</div>
