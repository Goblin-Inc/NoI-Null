// NoI::Null v1.0 Frontend — strictly XSS-safe (textContent only, zero innerHTML).
(() => {
  const svc = () => window.go.app.Service;
  const rt = () => window.runtime;
  const $ = (id) => document.getElementById(id);

  const TTL_STEPS = [
    { sec: 0, label: "⏱ ∞" },
    { sec: 15, label: "⏱ 15s" },
    { sec: 60, label: "⏱ 1m" },
    { sec: 300, label: "⏱ 5m" },
  ];

  const PRESETS = {
    obsidian: { bgColor: "#0d0f16", panelColor: "#11141e", accentColor: "#8b7cf6", textColor: "#edf0f7", chatPattern: "mesh" },
    cp2077:   { bgColor: "#090b10", panelColor: "#0f141e", accentColor: "#fcee0a", textColor: "#e6f4ff", chatPattern: "grid" },
    jojo:     { bgColor: "#130d1c", panelColor: "#1b1228", accentColor: "#ff3ec9", textColor: "#f6eeff", chatPattern: "mesh" },
    ice:      { bgColor: "#0a1019", panelColor: "#101927", accentColor: "#7dd3fc", textColor: "#e8f3ff", chatPattern: "dots" },
    forest:   { bgColor: "#111714", panelColor: "#171f1b", accentColor: "#98b87e", textColor: "#e9efe7", chatPattern: "none" },
  };

  const FONTS = {
    sans: '"Inter", "Cantarell", "Noto Sans", system-ui, -apple-system, sans-serif',
    mono: '"JetBrainsMono Nerd Font", "JetBrains Mono", monospace',
    rounded: '"Quicksand", "Nunito", "Cantarell", system-ui, sans-serif',
    serif: '"Newsreader", "Georgia", "Noto Serif", serif',
  };

  const state = {
    mode: "unlock",
    profile: null,
    rooms: [],
    activeRoomId: null,
    xrayOpen: false,
    inviteMode: "chat",
    ttlIndex: 0,
    ui: null,
    wpDataUrl: "",
  };

  // Prevent accidental WebKitGTK context-menu / libenchant spam outside text inputs
  document.addEventListener("contextmenu", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    if (tag !== "INPUT" && tag !== "TEXTAREA") e.preventDefault();
  });

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2500);
  }

  function showError(id, err) {
    const box = $(id);
    if (!err) {
      box.classList.add("hidden");
      box.textContent = "";
      return;
    }
    box.textContent = String(err);
    box.classList.remove("hidden");
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function hexToRgbTriplet(hex) {
    const clean = (hex || "#8b7cf6").replace("#", "");
    if (clean.length !== 6) return "139, 124, 246";
    return `${parseInt(clean.slice(0, 2), 16)}, ${parseInt(clean.slice(2, 4), 16)}, ${parseInt(clean.slice(4, 6), 16)}`;
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label || "Copied to clipboard");
    } catch {
      showToast("Copy failed — select manually");
    }
  }

  // ==================== UI CUSTOMIZATION ENGINE ====================
  function applyUISettings(cfg) {
    if (!cfg) return;
    state.ui = cfg;
    const root = document.documentElement.style;
    root.setProperty("--bg", cfg.bgColor);
    root.setProperty("--bg-panel", cfg.panelColor);
    root.setProperty("--accent", cfg.accentColor);
    root.setProperty("--accent-rgb", hexToRgbTriplet(cfg.accentColor));
    root.setProperty("--fg", cfg.textColor);
    root.setProperty("--font-ui", FONTS[cfg.fontFamily] || FONTS.sans);
    root.setProperty("--font-size", (cfg.fontSize || 14) + "px");
    root.setProperty("--bubble-radius", (cfg.bubbleRadius || 13) + "px");
    root.setProperty("--wp-opacity", String(cfg.wallpaperOpacity ?? 0.24));
    root.setProperty("--wp-blur", (cfg.wallpaperBlur ?? 6) + "px");

    const stage = $("chat-stage");
    stage.classList.remove("pattern-mesh", "pattern-grid", "pattern-dots", "pattern-none");
    stage.classList.add("pattern-" + (cfg.chatPattern || "mesh"));

    const wp = $("chat-wallpaper-layer");
    if (state.wpDataUrl) {
      wp.style.backgroundImage = `url("${state.wpDataUrl}")`;
      wp.classList.add("visible");
    } else {
      wp.style.backgroundImage = "";
      wp.classList.remove("visible");
    }
  }

  function syncSettingsForm(cfg) {
    if (!cfg) return;
    $("set-bg").value = cfg.bgColor;
    $("set-panel").value = cfg.panelColor;
    $("set-accent").value = cfg.accentColor;
    $("set-text").value = cfg.textColor;
    $("set-font").value = cfg.fontFamily;
    $("set-pattern").value = cfg.chatPattern;
    $("set-fontsize").value = cfg.fontSize;
    $("lbl-fontsize").textContent = cfg.fontSize + "px";
    $("set-radius").value = cfg.bubbleRadius;
    $("lbl-radius").textContent = cfg.bubbleRadius + "px";
    const opPct = Math.round((cfg.wallpaperOpacity ?? 0.24) * 100);
    $("set-wp-op").value = opPct;
    $("lbl-wp-op").textContent = opPct + "%";
    $("set-wp-blur").value = cfg.wallpaperBlur ?? 6;
    $("lbl-wp-blur").textContent = (cfg.wallpaperBlur ?? 6) + "px";
    $("lbl-wp-name").textContent = cfg.wallpaperPath ? cfg.wallpaperPath.split(/[\\/]/).pop() : "None";
    $("set-save-history").checked = !cfg.disableHistory;

    for (const chip of document.querySelectorAll(".preset-chip")) {
      chip.classList.toggle("active", chip.dataset.preset === cfg.preset);
    }
  }

  async function persistUI(patch) {
    const next = Object.assign({}, state.ui, patch);
    applyUISettings(next);
    syncSettingsForm(next);
    try {
      state.ui = await svc().SaveUISettings(next);
    } catch {}
  }

  // ==================== VAULT LOGIC ====================
  function setVaultMode(mode) {
    state.mode = mode;
    $("tab-unlock").classList.toggle("active", mode === "unlock");
    $("tab-create").classList.toggle("active", mode === "create");
    $("field-name").classList.toggle("hidden", mode !== "create");
    $("field-confirm").classList.toggle("hidden", mode !== "create");
    $("vault-submit").textContent = mode === "create" ? "Create Encrypted Vault" : "Unlock Vault";
    showError("vault-error", null);
  }

  $("tab-unlock").addEventListener("click", () => setVaultMode("unlock"));
  $("tab-create").addEventListener("click", () => setVaultMode("create"));

  $("btn-toggle-pass").addEventListener("click", () => {
    const inp = $("input-password");
    const conf = $("input-confirm");
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    conf.type = show ? "text" : "password";
    $("btn-toggle-pass").textContent = show ? "🙈" : "👁";
  });

  $("input-vault-path").addEventListener("blur", async () => {
    const p = $("input-vault-path").value.trim();
    if (!p) return;
    try {
      const exists = await svc().VaultExists(p);
      setVaultMode(exists ? "unlock" : "create");
    } catch {}
  });

  $("vault-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("vault-error", null);

    const path = $("input-vault-path").value.trim();
    const relay = $("input-relay").value.trim();
    const pass = $("input-password").value;
    const confirmPass = $("input-confirm").value;
    const name = $("input-name").value.trim();

    if (state.mode === "create") {
      if (!name) {
        showError("vault-error", "Please enter a display name");
        return;
      }
      if (pass !== confirmPass) {
        showError("vault-error", "Passwords do not match — click 👁 to check layout (EN/RU)");
        return;
      }
    }

    const btn = $("vault-submit");
    btn.disabled = true;

    try {
      const profile =
        state.mode === "create"
          ? await svc().CreateVault(path, name, pass, relay)
          : await svc().UnlockVault(path, pass, relay);
      $("input-password").value = "";
      $("input-confirm").value = "";
      $("input-password").type = "password";
      $("input-confirm").type = "password";
      $("btn-toggle-pass").textContent = "👁";
      enterApp(profile);
    } catch (err) {
      showError("vault-error", err);
    } finally {
      btn.disabled = false;
    }
  });

  function enterApp(profile) {
    state.profile = profile;
    $("vault-screen").classList.add("hidden");
    $("app-screen").classList.remove("hidden");

    $("profile-name").textContent = profile.name;
    $("profile-avatar").textContent = (profile.name[0] || "?").toUpperCase();
    $("profile-fp").textContent = profile.fingerprint;
    $("relay-label").textContent = profile.relayUrl;

    refreshRelayBadge();
    refreshRooms();
  }

  async function refreshRelayBadge() {
    try {
      const info = await svc().RelayInfo();
      const btn = $("btn-toggle-lan");
      if (!info) return;
      btn.classList.toggle("on", !!info.lanMode);
      btn.textContent = info.lanMode ? "LAN ON" : "LAN";
      $("relay-label").textContent = info.lanMode
        ? info.lanUrl
        : (info.embedded ? "built-in · " + info.relayUrl : info.relayUrl);
    } catch {}
  }

  $("btn-toggle-lan").addEventListener("click", async () => {
    try {
      const info = await svc().ToggleLANHost();
      await refreshRelayBadge();
      if (info && info.lanMode) {
        await copyText(info.lanUrl, "LAN Relay ON · Copied " + info.lanUrl);
      } else {
        showToast("Relay returned to local-only (127.0.0.1)");
      }
    } catch (err) {
      showToast(String(err));
    }
  });

  $("profile-fp").addEventListener("click", () => {
    if (state.profile) copyText(state.profile.fingerprint, "Safety Fingerprint copied");
  });

  function resetToVaultScreen(msg) {
    state.profile = null;
    state.rooms = [];
    state.activeRoomId = null;
    state.xrayOpen = false;
    $("xray-drawer").classList.add("hidden");
    $("app-screen").classList.add("hidden");
    $("vault-screen").classList.remove("hidden");
    $("active-chat").classList.add("hidden");
    $("empty-stage").classList.remove("hidden");
    setVaultMode("unlock");
    showToast(msg);
  }

  $("btn-lock").addEventListener("click", async () => {
    await svc().LockVault();
    resetToVaultScreen("Vault locked (encrypted chats preserved)");
  });

  $("btn-panic").addEventListener("click", async () => {
    await svc().PanicWipe();
    resetToVaultScreen("🔥 Panic Burn: local history deleted & RAM wiped");
  });

  // ==================== ROOMS & MESSAGES ====================
  async function refreshRooms() {
    state.rooms = (await svc().ListRooms()) || [];
    renderRoomList();
    if (state.activeRoomId && !state.rooms.some((r) => r.roomId === state.activeRoomId)) {
      state.activeRoomId = state.rooms.length ? state.rooms[0].roomId : null;
    }
    if (state.activeRoomId) {
      await openRoom(state.activeRoomId);
    } else {
      $("active-chat").classList.add("hidden");
      $("empty-stage").classList.remove("hidden");
    }
  }

  function badgeClass(room) {
    if (room.isRoot) return "badge root";
    if (!room.canWrite) return "badge read";
    return "badge chat";
  }

  function badgeShort(room) {
    if (room.isRoot) return "ROOT";
    if (!room.canWrite) return "READ";
    return "CHAT";
  }

  function renderRoomList() {
    const list = $("room-list");
    list.textContent = "";
    if (!state.rooms.length) {
      const empty = document.createElement("div");
      empty.className = "empty-rooms";
      empty.textContent = "No active rooms. Click + New or Join.";
      list.appendChild(empty);
      return;
    }

    for (const r of state.rooms) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "room-item" + (r.roomId === state.activeRoomId ? " active" : "");
      item.addEventListener("click", () => openRoom(r.roomId));

      const top = document.createElement("div");
      top.className = "room-item-top";

      const name = document.createElement("span");
      name.className = "room-item-name";
      name.textContent = r.alias;

      const time = document.createElement("span");
      time.className = "room-item-time";
      time.textContent = r.lastTime;

      top.append(name, time);

      const bottom = document.createElement("div");
      bottom.className = "room-item-bottom";

      const prev = document.createElement("span");
      prev.className = "room-item-preview";
      prev.textContent = r.lastMessage;

      const badge = document.createElement("span");
      badge.className = badgeClass(r);
      badge.textContent = badgeShort(r);

      bottom.append(prev, badge);
      item.append(top, bottom);
      list.appendChild(item);
    }
  }

  async function openRoom(roomId) {
    state.activeRoomId = roomId;
    const room = state.rooms.find((r) => r.roomId === roomId);
    if (!room) return;

    renderRoomList();
    $("empty-stage").classList.add("hidden");
    $("active-chat").classList.remove("hidden");

    $("chat-alias").textContent = room.alias;
    $("chat-conn-dot").className = "dot " + (room.connected ? "online" : "offline");
    const badge = $("chat-perms-badge");
    badge.className = badgeClass(room);
    badge.textContent = room.permsLabel;

    $("chat-room-id").textContent = "room:" + room.shortId + "…";
    $("chat-root-fp").textContent = "root:" + room.rootFp;

    $("btn-open-invite").classList.toggle("hidden", !room.isRoot);
    $("composer-form").classList.toggle("hidden", !room.canWrite);
    $("readonly-banner").classList.toggle("hidden", room.canWrite);

    const msgs = (await svc().GetMessages(roomId)) || [];
    const feed = $("messages-feed");
    feed.textContent = "";
    for (const m of msgs) appendMessageDOM(m);
    feed.scrollTop = feed.scrollHeight;

    const xrays = (await svc().GetXRayLog(roomId)) || [];
    const xfeed = $("xray-feed");
    xfeed.textContent = "";
    for (const x of xrays) appendXRayDOM(x);
    xfeed.scrollTop = xfeed.scrollHeight;

    if (room.canWrite) $("composer-input").focus();
  }

  function appendMessageDOM(m) {
    const feed = $("messages-feed");
    const row = document.createElement("div");
    row.dataset.msgId = m.id;

    if (m.isSystem) {
      row.className = "msg-row system";
      const pill = document.createElement("div");
      pill.className = "sys-pill" + (m.isSecurity ? " security" : "");
      pill.textContent = m.body;
      row.appendChild(pill);
      feed.appendChild(row);
      return;
    }

    row.className = "msg-row " + (m.isSelf ? "self" : "peer");
    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";

    const head = document.createElement("div");
    head.className = "msg-head";

    const sender = document.createElement("span");
    sender.className = "msg-sender";
    sender.textContent = m.senderName;
    head.appendChild(sender);

    if (m.isRoot) {
      const rb = document.createElement("span");
      rb.className = "badge root";
      rb.textContent = "ROOT";
      head.appendChild(rb);
    }
    if (m.senderFp) {
      const fp = document.createElement("span");
      fp.className = "msg-fp";
      fp.textContent = m.senderFp;
      head.appendChild(fp);
    }
    bubble.appendChild(head);

    if (m.file) {
      const card = document.createElement("div");
      card.className = "file-card";

      if (m.file.isImage && m.file.previewUrl) {
        const img = document.createElement("img");
        img.className = "file-preview";
        img.src = m.file.previewUrl;
        img.alt = m.file.name;
        card.appendChild(img);
      }

      const bar = document.createElement("div");
      bar.className = "file-bar";

      const info = document.createElement("div");
      info.className = "file-info";

      const fn = document.createElement("div");
      fn.className = "file-name";
      fn.textContent = "📎 " + m.file.name;

      const meta = document.createElement("div");
      meta.className = "file-meta";
      meta.textContent = `${formatBytes(m.file.size)} · sha256:${(m.file.sha256 || "").slice(0, 10)}…`;

      info.append(fn, meta);

      const saveBtn = document.createElement("button");
      saveBtn.type = "button";
      saveBtn.className = "btn-chip accent";
      saveBtn.textContent = "Save";
      saveBtn.addEventListener("click", async () => {
        try {
          const dest = await svc().SaveAttachment(m.roomId, m.id);
          if (dest) showToast("Saved (SHA-256 verified ✓)");
        } catch (err) {
          showToast("Save failed: " + err);
        }
      });

      bar.append(info, saveBtn);
      card.appendChild(bar);
      bubble.appendChild(card);
    } else {
      const body = document.createElement("div");
      body.className = "msg-body";
      body.textContent = m.body;
      bubble.appendChild(body);
    }

    const foot = document.createElement("div");
    foot.className = "msg-foot";

    if (m.expiresAtUnix > 0) {
      const ttlBadge = document.createElement("span");
      ttlBadge.className = "badge ttl";
      ttlBadge.dataset.exp = String(m.expiresAtUnix);
      const left = Math.max(0, m.expiresAtUnix - Math.floor(Date.now() / 1000));
      ttlBadge.textContent = `⏱ ${left}s`;
      foot.appendChild(ttlBadge);
    }

    const ts = document.createElement("span");
    ts.textContent = m.timestamp + (m.isSelf ? " · E2EE ✓" : "");
    foot.appendChild(ts);

    bubble.appendChild(foot);
    row.appendChild(bubble);
    feed.appendChild(row);
  }

  // Live 1s countdown updater for visible self-destruct badges
  setInterval(() => {
    const now = Math.floor(Date.now() / 1000);
    for (const el of document.querySelectorAll(".badge.ttl[data-exp]")) {
      const exp = parseInt(el.dataset.exp || "0", 10);
      const left = Math.max(0, exp - now);
      el.textContent = `⏱ ${left}s`;
    }
  }, 1000);

  function appendXRayDOM(x) {
    const xfeed = $("xray-feed");
    const item = document.createElement("div");
    item.className = "xray-item" + (x.dir === "DROP" ? " drop" : "");

    const top = document.createElement("div");
    top.className = "xray-item-top";

    const dir = document.createElement("span");
    dir.className = "xray-dir " + x.dir.toLowerCase();
    dir.textContent = `[${x.dir}] ${x.bytes}B · seq:${x.seq}`;

    const ts = document.createElement("span");
    ts.textContent = x.timestamp;
    top.append(dir, ts);

    const ct = document.createElement("div");
    ct.className = "xray-ct";
    ct.textContent = "ct=" + x.cipherHead;

    const st = document.createElement("div");
    st.className = "xray-status";
    st.textContent = x.status;

    item.append(top, ct, st);
    xfeed.appendChild(item);
  }

  // ==================== COMPOSER, TTL & FILES ====================
  $("btn-ttl-cycle").addEventListener("click", () => {
    state.ttlIndex = (state.ttlIndex + 1) % TTL_STEPS.length;
    const step = TTL_STEPS[state.ttlIndex];
    const btn = $("btn-ttl-cycle");
    btn.textContent = step.label;
    btn.classList.toggle("armed", step.sec > 0);
    showToast(step.sec > 0 ? `Self-destruct armed: ${step.sec}s` : "Self-destruct timer off");
  });

  $("composer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeRoomId) return;
    const input = $("composer-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";

    const ttlSec = TTL_STEPS[state.ttlIndex].sec;
    try {
      const msg = await svc().SendMessageWithTTL(state.activeRoomId, text, ttlSec);
      appendMessageDOM(msg);
      const feed = $("messages-feed");
      feed.scrollTop = feed.scrollHeight;
      updateRoomPreview(state.activeRoomId, msg.body, msg.timestamp);
    } catch (err) {
      showToast("Send failed: " + err);
    }
  });

  $("btn-attach-file").addEventListener("click", async () => {
    if (!state.activeRoomId) return;
    const ttlSec = TTL_STEPS[state.ttlIndex].sec;
    try {
      const msg = await svc().PickAndSendFile(state.activeRoomId, ttlSec);
      if (!msg || !msg.id) return; // cancelled
      appendMessageDOM(msg);
      const feed = $("messages-feed");
      feed.scrollTop = feed.scrollHeight;
      updateRoomPreview(state.activeRoomId, "📎 " + msg.body, msg.timestamp);
      showToast("Encrypted file sent ✓");
    } catch (err) {
      showToast("File send failed: " + err);
    }
  });

  function updateRoomPreview(roomId, body, ts) {
    const r = state.rooms.find((x) => x.roomId === roomId);
    if (!r) return;
    r.lastMessage = body.length > 42 ? body.slice(0, 42) + "…" : body;
    r.lastTime = ts;
    renderRoomList();
  }

  // ==================== X-RAY DRAWER ====================
  function setXRayOpen(open) {
    state.xrayOpen = open;
    $("xray-drawer").classList.toggle("hidden", !open);
    $("btn-toggle-xray").classList.toggle("active", open);
  }
  $("btn-toggle-xray").addEventListener("click", () => setXRayOpen(!state.xrayOpen));
  $("btn-close-xray").addEventListener("click", () => setXRayOpen(false));

  $("btn-leave-room").addEventListener("click", async () => {
    if (!state.activeRoomId) return;
    await svc().LeaveRoom(state.activeRoomId);
    state.activeRoomId = null;
    await refreshRooms();
    showToast("Left room — keys wiped from RAM");
  });

  // ==================== MODALS ====================
  function openModal(id) {
    $("modal-backdrop").classList.remove("hidden");
    for (const m of document.querySelectorAll(".modal")) m.classList.add("hidden");
    $(id).classList.remove("hidden");
  }
  function closeModals() {
    $("modal-backdrop").classList.add("hidden");
    for (const m of document.querySelectorAll(".modal")) m.classList.add("hidden");
  }
  for (const btn of document.querySelectorAll(".modal-cancel")) btn.addEventListener("click", closeModals);
  $("modal-backdrop").addEventListener("click", (e) => {
    if (e.target === $("modal-backdrop")) closeModals();
  });

  const openNewModal = () => {
    $("new-room-alias").value = "";
    showError("new-room-error", null);
    openModal("modal-new");
    $("new-room-alias").focus();
  };
  const openJoinModal = () => {
    $("join-invite-code").value = "";
    $("join-room-alias").value = "";
    showError("join-room-error", null);
    openModal("modal-join");
    $("join-invite-code").focus();
  };

  $("btn-open-new").addEventListener("click", openNewModal);
  $("btn-empty-new").addEventListener("click", openNewModal);
  $("btn-open-join").addEventListener("click", openJoinModal);
  $("btn-empty-join").addEventListener("click", openJoinModal);
  $("btn-open-settings").addEventListener("click", () => {
    syncSettingsForm(state.ui);
    openModal("modal-settings");
  });

  $("btn-confirm-new").addEventListener("click", async () => {
    showError("new-room-error", null);
    const alias = $("new-room-alias").value.trim();
    try {
      const rv = await svc().CreateRoom(alias);
      closeModals();
      state.activeRoomId = rv.roomId;
      await refreshRooms();
      if (rv.initialInvite) {
        $("invite-output").value = rv.initialInvite;
        openModal("modal-invite");
      }
      showToast("Room created & connected as ROOT");
    } catch (err) {
      showError("new-room-error", err);
    }
  });

  $("btn-confirm-join").addEventListener("click", async () => {
    showError("join-room-error", null);
    const code = $("join-invite-code").value.trim();
    const alias = $("join-room-alias").value.trim();
    try {
      const rv = await svc().JoinRoom(code, alias);
      closeModals();
      state.activeRoomId = rv.roomId;
      await refreshRooms();
      showToast("Joined room (" + rv.permsLabel + ")");
    } catch (err) {
      showError("join-room-error", err);
    }
  });

  $("btn-open-invite").addEventListener("click", async () => {
    showError("invite-error", null);
    openModal("modal-invite");
    await generateInvite();
  });

  for (const seg of document.querySelectorAll("#invite-mode-group .seg")) {
    seg.addEventListener("click", () => {
      for (const s of document.querySelectorAll("#invite-mode-group .seg")) s.classList.remove("active");
      seg.classList.add("active");
      state.inviteMode = seg.dataset.mode;
      generateInvite();
    });
  }

  async function generateInvite() {
    if (!state.activeRoomId) return;
    showError("invite-error", null);
    const ttl = parseInt($("invite-ttl").value || "60", 10) || 0;
    try {
      const code = await svc().MintInvite(state.activeRoomId, state.inviteMode, ttl);
      $("invite-output").value = code;
    } catch (err) {
      showError("invite-error", err);
    }
  }
  $("btn-mint-invite").addEventListener("click", generateInvite);
  $("btn-copy-invite").addEventListener("click", () => {
    const val = $("invite-output").value.trim();
    if (val) copyText(val, "Signed invite code copied!");
  });

  // ==================== SETTINGS CONTROLS ====================
  for (const chip of document.querySelectorAll(".preset-chip")) {
    chip.addEventListener("click", () => {
      const p = PRESETS[chip.dataset.preset];
      if (p) persistUI(Object.assign({ preset: chip.dataset.preset }, p));
    });
  }

  $("btn-sync-omarchy").addEventListener("click", async () => {
    try {
      const cfg = await svc().ReadOmarchyTheme();
      await persistUI(cfg);
      showToast("Synced with active Omarchy theme ✓");
    } catch (err) {
      showToast(String(err));
    }
  });

  $("set-bg").addEventListener("input", (e) => persistUI({ preset: "custom", bgColor: e.target.value }));
  $("set-panel").addEventListener("input", (e) => persistUI({ preset: "custom", panelColor: e.target.value }));
  $("set-accent").addEventListener("input", (e) => persistUI({ preset: "custom", accentColor: e.target.value }));
  $("set-text").addEventListener("input", (e) => persistUI({ preset: "custom", textColor: e.target.value }));
  $("set-font").addEventListener("change", (e) => persistUI({ fontFamily: e.target.value }));
  $("set-pattern").addEventListener("change", (e) => persistUI({ chatPattern: e.target.value }));
  $("set-fontsize").addEventListener("input", (e) => persistUI({ fontSize: parseInt(e.target.value, 10) }));
  $("set-radius").addEventListener("input", (e) => persistUI({ bubbleRadius: parseInt(e.target.value, 10) }));
  $("set-wp-op").addEventListener("input", (e) => persistUI({ wallpaperOpacity: parseInt(e.target.value, 10) / 100 }));
  $("set-wp-blur").addEventListener("input", (e) => persistUI({ wallpaperBlur: parseInt(e.target.value, 10) }));
  $("set-save-history").addEventListener("change", (e) => {
    persistUI({ disableHistory: !e.target.checked });
    showToast(e.target.checked ? "Encrypted local history enabled" : "History disabled & wiped from disk");
  });

  $("btn-pick-wp").addEventListener("click", async () => {
    try {
      const res = await svc().PickWallpaper();
      if (!res || !res.path) return;
      state.wpDataUrl = res.dataUrl || "";
      await persistUI({ wallpaperPath: res.path });
      showToast("Chat wallpaper updated ✓");
    } catch (err) {
      showToast("Wallpaper error: " + err);
    }
  });

  $("btn-clear-wp").addEventListener("click", async () => {
    state.wpDataUrl = "";
    await persistUI({ wallpaperPath: "" });
    showToast("Wallpaper cleared");
  });

  $("btn-reset-settings").addEventListener("click", async () => {
    state.wpDataUrl = "";
    await persistUI({
      preset: "obsidian",
      bgColor: "#0d0f16",
      panelColor: "#11141e",
      accentColor: "#8b7cf6",
      textColor: "#edf0f7",
      fontFamily: "sans",
      fontSize: 14,
      bubbleRadius: 13,
      chatPattern: "mesh",
      wallpaperPath: "",
      wallpaperOpacity: 0.24,
      wallpaperBlur: 6,
    });
    showToast("Appearance reset to Obsidian defaults");
  });

  // ==================== REALTIME WAILS EVENTS ====================
  function wireEvents() {
    rt().EventsOn("room:message", (msg) => {
      if (!msg) return;
      updateRoomPreview(msg.roomId, msg.file ? "📎 " + msg.body : msg.body, msg.timestamp);
      if (msg.roomId === state.activeRoomId) {
        appendMessageDOM(msg);
        const feed = $("messages-feed");
        feed.scrollTop = feed.scrollHeight;
      }
    });

    rt().EventsOn("room:burn", (ev) => {
      if (!ev || ev.roomId !== state.activeRoomId) return;
      const node = document.querySelector(`.msg-row[data-msg-id="${CSS.escape(ev.msgId)}"]`);
      if (node) node.remove();
    });

    rt().EventsOn("room:xray", (x) => {
      if (!x) return;
      if (x.roomId === state.activeRoomId) {
        appendXRayDOM(x);
        const xfeed = $("xray-feed");
        xfeed.scrollTop = xfeed.scrollHeight;
      }
    });

    rt().EventsOn("room:status", (st) => {
      if (!st) return;
      const r = state.rooms.find((x) => x.roomId === st.roomId);
      if (r) r.connected = !!st.connected;
      if (st.roomId === state.activeRoomId) {
        $("chat-conn-dot").className = "dot " + (st.connected ? "online" : "offline");
      }
    });
  }

  // ==================== BOOTSTRAP ====================
  window.addEventListener("DOMContentLoaded", async () => {
    wireEvents();
    try {
      const uiCfg = await svc().LoadUISettings();
      if (uiCfg && uiCfg.wallpaperPath) {
        try {
          state.wpDataUrl = await svc().ReadWallpaperDataURL(uiCfg.wallpaperPath);
        } catch {
          state.wpDataUrl = "";
        }
      }
      applyUISettings(uiCfg);

      const def = await svc().Defaults();
      $("input-relay").value = def.relayUrl || "ws://127.0.0.1:8787/ws";
      $("input-vault-path").value = def.vaultPath || "";
      setVaultMode(def.vaultExists ? "unlock" : "create");
    } catch (err) {
      showError("vault-error", "Init error: " + err);
    }
  });
})();
