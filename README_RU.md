<div align="center">

<img src="docs/assets/banner.svg" alt="NoI::Null — Zero-Knowledge E2EE Мессенджер" width="100%" />

<br />

[![CI](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml/badge.svg)](https://github.com/Goblin-Inc/NoI-Null/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Goblin-Inc/NoI-Null?style=flat-square&color=8b7cf6)](https://github.com/Goblin-Inc/NoI-Null/releases)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Wails v2](https://img.shields.io/badge/Desktop-Wails%20v2-df0000?style=flat-square)](https://wails.io/)
[![License](https://img.shields.io/badge/License-MIT-9aa3ba?style=flat-square)](LICENSE)

[English](README.md) · **Русский** · [Модель угроз (SECURITY.md)](SECURITY.md)

<br />

> ***No I. Null.*** — Анонимный мессенджер со сквозным шифрованием (E2EE) на **Go**, построенный по принципам **AppSec-изоляции**, криптографических прав **`root`** и живого **X-Ray инспектора трафика**.

</div>

---

## Живой интерфейс + X-Ray Crypto Inspector

<div align="center">
  <img src="docs/assets/hero-xray.png" alt="NoI::Null Desktop с панелью X-Ray" width="100%" />
  <sub>Чат в стиле чистого Telegram с выдвижной панелью <b>X-Ray Inspector</b>, показывающей реальный шифротекст <code>XChaCha20-Poly1305</code>, номер пакета <code>seq</code> и статус проверки подписей <code>Ed25519</code> в реальном времени.</sub>
</div>

---

## Компактная галерея

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/vault-create.jpg" alt="Создание зашифрованного Vault" />
      <br />
      <b>Регистрация без серверов и БД</b><br />
      <sub>Локальный ключ <code>Ed25519</code> шифруется через <code>Argon2id</code> (64 MiB) + <code>XChaCha20-Poly1305</code> (<code>0600</code>). Только имя и локальный пароль.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/chat-root.png" alt="Чат ROOT с Lock и Panic Burn" />
      <br />
      <b>Мульти-комнаты + 🔒 Lock / 🔥 Panic Burn</b><br />
      <sub>Отпечатки ключей (Safety Fingerprints), сохранение шифрованной истории в <code>sessions.enc</code> и мгновенный <b>Panic Burn</b> с очисткой диска и RAM.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/invite-mint.png" alt="Генератор подписанных инвайтов" />
      <br />
      <b>Криптографические права <code>root</code></b><br />
      <sub>Подписанные инвайты <code>NOI1-...</code> с точными правами: <code>Chat (R+W)</code>, <code>Channel (только чтение)</code>, <code>Admin (+Inv)</code> и сроком действия TTL.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/customization.png" alt="Студия кастомизации" />
      <br />
      <b>Кастомизация уровня «ТГ+» и синк с Omarchy</b><br />
      <sub>Изолированный <code>ui.json</code> (без ключей): шрифты, цвета, паттерны, свои обои чата с блюром и синхронизация с темой <b>Omarchy</b> в 1 клик.</sub>
    </td>
  </tr>
</table>

---

## Ключевые особенности безопасности

- **«Слепой» Relay-сервер только в RAM (`cmd/relay`):** ноль баз данных, ноль логов, ноль записей на диск. Сервер видит только непрозрачный шифротекст и защищён лимитом соединений (`512`), rate-limiter'ом и ограничением размера пакета (`4 MiB`).
- **Неподделываемые права (`root` + Capabilities):** создатель комнаты (`ROOT`) подписывает битовую маску прав (`PermRead`, `PermWrite`, `PermFiles`, `PermInvite`, `PermRoot`) ключом `Ed25519`. Даже взломанный сервер не способен выдать чужие права.
- **Строгая изоляция файлов (Compartmentalization):**
  - `identity.vault` — только твой `Ed25519` ключ и ник (`Argon2id` + `XChaCha20-Poly1305`).
  - `sessions.enc` — зашифрованные комнаты и не-TTL сообщения на **отдельном HKDF-подключе** (удаляется по `🔥 Panic Burn` или отключается в настройках).
  - `ui.json` — только визуальные настройки. Никакой криптографии.
- **E2EE-файлы + SHA-256 + защита от Path Traversal:** зашифрованная пересылка файлов и превью картинок до `2 MiB` с проверкой `PermFiles`, контролем SHA-256 и очисткой имён (`../../../etc/passwd` → `passwd`).
- **Исчезающие сообщения (TTL):** `15s` / `1m` / `5m` — никогда не сохраняются на диск и сгорают из памяти автоматически.
- **Десктоп без `node_modules`:** Go + Wails v2 + чистый фронтенд строго на `textContent` (ноль `innerHTML`, жёсткий CSP) — ноль XSS и ноль npm-зависимостей.

---

## Быстрый старт

```bash
git clone https://github.com/Goblin-Inc/NoI-Null.git
cd NoI-Null

# Сборка relay, CLI и десктоп-версии (Arch/Omarchy: нужны gtk3 и webkit2gtk-4.1)
make all

# 1. Запуск слепого RAM-only сервера
./bin/noi-null-relay

# 2. Запуск десктоп-приложения (или ./bin/noi-null для терминала)
./bin/noi-null-desktop &
```

### Прогон красных тестов безопасности и фаззинга
```bash
make vet && make test && make fuzz
```

---

<div align="center">
  <sub>Сделано <a href="https://github.com/Goblin-Inc">Goblin-Inc</a> · AppSec, Pentest &amp; Systems Engineering.</sub>
</div>
