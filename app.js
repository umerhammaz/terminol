import M3X from "[https://m3x.umer.ai/cdn/v1/m3x.esm.min.js](https://m3x.umer.ai/cdn/v1/m3x.esm.min.js)";
import { Terminal } from "[https://cdn.jsdelivr.net/npm/@xterm/xterm@6.0.0/+esm](https://cdn.jsdelivr.net/npm/@xterm/xterm@6.0.0/+esm)";
import { FitAddon } from "[https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.11.0/+esm](https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.11.0/+esm)";
import { WebglAddon } from "[https://cdn.jsdelivr.net/npm/@xterm/addon-webgl@0.19.0/+esm](https://cdn.jsdelivr.net/npm/@xterm/addon-webgl@0.19.0/+esm)";
import {
  CMD_INPUT,
  CMD_PAUSE,
  CMD_RESUME,
  FLOW_HIGH_WATER,
  FLOW_LOW_WATER,
  SRV_OUTPUT,
  SRV_SET_TITLE,
  TTYD_SUBPROTOCOL,
  decodeServerFrame,
  decodeText,
  encodeAuthToken,
  encodeCommand,
  encodeInitFrame,
  encodeResize,
  normalizeTtydUrl,
  parseCwdSignal,
  parseShellExit,
} from "./protocol.js";
import { detectShellKind, getCheckDefinitions, runSelfTestSuite } from "./selftest.js";
import {
  DEFAULT_SESSIONS,
  DEFAULT_SNIPPETS,
  buildPairVmCommand,
  buildSessionCommand,
  createSyntaxHighlighter,
  createTranscript,
  createTunnelManager,
  downloadTextFile,
  isPrivateLanHost,
  makeSshAlias,
  normalizeVncUrl,
  parseLanEndpoint,
  parseSshCommand,
  readStore,
  writeStore,
} from "./moba.js";
import { createShadowClient } from "./shadow.js";
import { base64ToBytes, convertPpkToOpenSsh, inspectKeyInput } from "./keys.js";
import {
  IDLE_LOCK_MS,
  createVault,
  exportVaultJson,
  hasVault,
  importVaultJson,
  saveVault,
  unlockVault,
  wipePlaintextKeys,
} from "./vault.js";

const DEFAULT_LOCAL_URL = "ws://127.0.0.1:7681/ws";
const DEFAULT_TUNNEL_URL = "wss://[your-tunnel.trycloudflare.com/ws](https://your-tunnel.trycloudflare.com/ws)";
const SESSIONS_KEY = "webterm.sessions.v1";
const SNIPPETS_KEY = "webterm.snippets.v1";
const MACROS_KEY = "webterm.macros.v1";
const TUNNELS_KEY = "webterm.tunnels.v1";
const MONITOR_INTERVAL_MS = 5000;
const SESSION_READY_SETTLE_MS = 120;
const SESSION_BOOT_FALLBACK_MS = 900;
const BRIDGE_PROBE_TIMEOUT_MS = 1400;
const PREVIEW_TUNNEL_ID = "__preview__";
const PREVIEW_BOOT_DELAY_MS = 1100;
const NOVNC_RFB_CDN = "[https://cdn.jsdelivr.net/npm/@novnc/novnc@1.5.0/lib/rfb.js](https://cdn.jsdelivr.net/npm/@novnc/novnc@1.5.0/lib/rfb.js)";
const PLAINTEXT_KEYS = [SESSIONS_KEY, SNIPPETS_KEY, MACROS_KEY, TUNNELS_KEY];
const DEFAULT_PORTS = { ssh: "22", rdp: "3389", vnc: "6080", serial: "115200" };

const CONNECTION_GUARDED_IDS = [
  "rail-new-pane-btn",
  "rail-files-btn",
  "rail-tunnels-btn",
  "mob-files-btn",
  "mob-tunnels-btn",
  "quickrun-btn",
];

const el = (id) => document.getElementById(id);

M3X.initTheme();
M3X.init(document);

const shadow = createShadowClient();
const tunnelMgr = createTunnelManager(() => {
  renderTunnels();
  el("mon-tunnels").textContent = `Tunnels ${tunnelMgr.activeCount()}`;
  updateHostMeta();
});

const state = {
  wsUrl: "",
  authToken: "",
  hostLabel: "",
  nextPaneId: 1,
  activePaneId: null,
  panes: new Map(),
  broadcast: false,
  syntaxEnabled: true,
  recording: false,
  recordedKeys: "",
  cwd: "",
  activeFile: "",
  monitorPaused: false,
  monitorTimer: null,
  lastCpu: null,
  fileMode: "local",
  sessionFilter: "",
  quickrunFilter: "",
  vaultKey: null,
  vaultSalt: "",
  vaultTimer: null,
  vncRfb: null,
  pendingPem: null,
  pendingCert: null,
  pendingLocalKey: null,
  pendingHostKey: null,
  pendingKeyPass: null,
  sessions: hasVault() ? [] : readStore(SESSIONS_KEY, DEFAULT_SESSIONS),
  snippets: hasVault() ? [] : readStore(SNIPPETS_KEY, DEFAULT_SNIPPETS),
  macros: hasVault() ? [] : readStore(MACROS_KEY, []),
  tunnels: hasVault() ? [] : readStore(TUNNELS_KEY, []),
  testShell: detectClientDefaultShell(),
  testAbort: null,
};

function selectButtonGroupValue(groupId, value) {
  const group = el(groupId);
  const item = group?.querySelector(`.m3-button-group__item[data-value="${value}"]`);
  if (!item) return;
  const inst = M3X.getInstance(group, "button-group");
  if (inst?.selectItem) {
    inst.selectItem(item);
    return;
  }
  for (const btn of group.querySelectorAll(".m3-button-group__item")) {
    const active = btn === item;
    btn.setAttribute("aria-checked", String(active));
    btn.classList.toggle("is-selected", active);
  }
}

function downloadBase64File(filename, b64) {
  const bytes = base64ToBytes(b64);
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function currentVaultPayload() {
  return {
    sessions: state.sessions,
    snippets: state.snippets,
    macros: state.macros,
    tunnels: state.tunnels,
  };
}

function persistWorkspace(key, value) {
  if (hasVault()) {
    if (state.vaultKey) {
      saveVault(state.vaultKey, state.vaultSalt, currentVaultPayload()).catch(() => {});
    }
    return;
  }
  writeStore(key, value);
}

function refreshVaultUI() {
  const configured = hasVault();
  const unlocked = Boolean(state.vaultKey);
  const pill = el("vault-pill");
  const submit = el("vault-submit-btn");
  const lockBtn = el("vault-lock-btn");
  const desc = el("vault-desc");
  const inlineGate = el("inline-vault-box");

  if (!configured) {
    pill.textContent = "Vault: Off";
    submit.querySelector(".m3-button__label").textContent = "Enable Vault";
    lockBtn.hidden = true;
    inlineGate.hidden = true;
    desc.textContent = "Encrypt saved sessions, tunnels, macros, and snippets locally with AES-256-GCM.";
  } else if (unlocked) {
    pill.textContent = "Vault: Unlocked";
    submit.querySelector(".m3-button__label").textContent = "Re-Key Vault";
    lockBtn.hidden = false;
    inlineGate.hidden = true;
    desc.textContent = "Vault is unlocked. Changes auto-encrypt and auto-lock after 15 min idle.";
  } else {
    pill.textContent = "Vault: Locked";
    submit.querySelector(".m3-button__label").textContent = "Unlock Vault";
    lockBtn.hidden = true;
    inlineGate.hidden = false;
    desc.textContent = "Enter your master password to decrypt saved sessions, tunnels, and macros.";
  }
}

function resetVaultIdleTimer() {
  if (state.vaultTimer) clearTimeout(state.vaultTimer);
  if (!state.vaultKey) return;
  state.vaultTimer = setTimeout(() => lockVaultSession(true), IDLE_LOCK_MS);
}

function lockVaultSession(dueToIdle = false) {
  if (!hasVault()) return;
  state.vaultKey = null;
  state.vaultSalt = "";
  if (state.vaultTimer) {
    clearTimeout(state.vaultTimer);
    state.vaultTimer = null;
  }
  state.sessions = [];
  state.snippets = [];
  state.macros = [];
  state.tunnels = [];
  renderSessions();
  renderPinnedSessions();
  renderSnippets();
  renderMacros();
  renderTunnels();
  refreshVaultUI();
  M3X.toast({ message: dueToIdle ? "Vault auto-locked after 15 min idle" : "Vault locked" });
}

function openSettingsTab(tabIndex) {
  M3X.openSheet("#settings-sheet");
  requestAnimationFrame(() => {
    M3X.getInstance(el("settings-tabs"), "tabs")?.select(tabIndex);
  });
}

function detectClientDefaultShell() {
  return navigator.userAgent.toLowerCase().includes("windows") ? "powershell" : "unix";
}

function selectInitialOsTab() {
  const ua = navigator.userAgent.toLowerCase();
  const idx = ua.includes("mac") ? 1 : ua.includes("linux") ? 2 : 0;
  M3X.getInstance(el("setup-tabs"), "tabs")?.select(idx);
}

function probeLocalBridge() {
  const badge = el("bridge-probe-badge");
  const text = el("bridge-probe-text");
  let settled = false;
  try {
    const ws = new WebSocket(DEFAULT_LOCAL_URL, [TTYD_SUBPROTOCOL]);
    const finish = (online) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        ws.close(1000, "probe");
      } catch {
        // already closed
      }
      badge.classList.remove("term-check-badge--pass", "m3-badge--tonal");
      if (online) {
        badge.textContent = "Bridge Live";
        badge.classList.add("term-check-badge--pass");
        text.textContent = "Local terminal bridge detected on 127.0.0.1:7681 — ready to connect.";
        el("setup-details").open = false;
      } else {
        badge.textContent = "Bridge Offline";
        badge.classList.add("m3-badge--tonal");
        text.textContent = "Start the 2-command local bridge below, then connect.";
        el("setup-details").open = true;
      }
    };
    const timer = setTimeout(() => finish(false), BRIDGE_PROBE_TIMEOUT_MS);
    ws.addEventListener("open", () => finish(true));
    ws.addEventListener("error", () => finish(false));
  } catch {
    badge.textContent = "Bridge Offline";
    text.textContent = "Start the 2-command local bridge below, then connect.";
  }
}

function readTerminalTheme() {
  const styles = getComputedStyle(document.documentElement);
  return {
    background: styles.getPropertyValue("--md-sys-color-surface-container-lowest").trim(),
    foreground: styles.getPropertyValue("--md-sys-color-on-surface").trim(),
    cursor: styles.getPropertyValue("--md-sys-color-primary").trim(),
    selectionBackground: styles.getPropertyValue("--md-sys-color-secondary-container").trim(),
  };
}

function createTerminalAdapter(hostEl, onData, onResize) {
  const term = new Terminal({
    cursorBlink: true,
    fontSize: 13,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    theme: readTerminalTheme(),
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(hostEl);
  try {
    term.loadAddon(new WebglAddon());
  } catch {
    // Fallback to canvas renderer when WebGL is unavailable.
  }
  fit.fit();
  term.onData(onData);

  const ro = new ResizeObserver(() => {
    fit.fit();
    onResize(term.cols, term.rows);
  });
  ro.observe(hostEl);

  return {
    write: (data, cb) => term.write(data, cb),
    focus: () => term.focus(),
    cols: () => term.cols,
    rows: () => term.rows,
    applyTheme: () => {
      term.options.theme = readTerminalTheme();
    },
    dispose: () => {
      ro.disconnect();
      term.dispose();
    },
  };
}

function updateHostMeta() {
  const meta = el("host-meta");
  if (!state.wsUrl) {
    meta.hidden = true;
    return;
  }
  const bits = [];
  if (state.lastCpu !== null) bits.push(`CPU ${state.lastCpu}%`);
  const tCount = tunnelMgr.activeCount();
  if (tCount > 0) bits.push(`T:${tCount}`);
  if (state.broadcast) bits.push("SYNC");
  if (state.recording) bits.push("REC");
  meta.textContent = bits.length ? `· ${bits.join(" ")}` : "";
  meta.hidden = bits.length === 0;
}

function setConnectedUI(connected, label) {
  el("host-pill").classList.toggle("is-online", connected);
  el("host-badge").textContent = label;
  el("disconnect-btn").hidden = !connected;
  el("launchpad").hidden = connected;
  el("pane-grid").hidden = !connected;
  if (!connected) state.lastCpu = null;
  updateHostMeta();

  for (const id of CONNECTION_GUARDED_IDS) {
    el(id).disabled = !connected;
  }
}

function focusPane(id) {
  state.activePaneId = id;
  for (const [paneId, pane] of state.panes.entries()) {
    pane.card.classList.toggle("is-focused", paneId === id);
  }
  const active = state.panes.get(id);
  if (active?.sshTarget) {
    el("sftp-target").value = active.sshTarget;
    el("sftp-port").value = String(active.sshPort || 22);
  }
}

function sendInputToPane(pane, text) {
  if (pane.ws.readyState !== WebSocket.OPEN) return;
  pane.ws.send(encodeCommand(CMD_INPUT, text));
}

function dispatchInput(sourceId, text) {
  if (state.recording) {
    state.recordedKeys += text;
  }
  if (state.broadcast) {
    for (const pane of state.panes.values()) {
      if (pane.multiExec) sendInputToPane(pane, text);
    }
    return;
  }
  const target = state.panes.get(sourceId);
  if (target) sendInputToPane(target, text);
}

function startMonitorLoop() {
  stopMonitorLoop();
  const tick = async () => {
    if (state.monitorPaused || document.hidden || !shadow.isConnected()) return;
    try {
      const sample = await shadow.probeTelemetry();
      if (!sample) return;
      state.lastCpu = sample.cpu;
      el("mon-cpu").textContent = `CPU ${sample.cpu}%`;
      el("mon-ram").textContent = `RAM ${sample.ram}%`;
      el("mon-disk").textContent = `Disk ${sample.disk}%`;
      updateHostMeta();
    } catch {
      // Skip transient probe errors while host is busy.
    }
  };
  tick();
  state.monitorTimer = setInterval(tick, MONITOR_INTERVAL_MS);
}

function stopMonitorLoop() {
  if (state.monitorTimer) {
    clearInterval(state.monitorTimer);
    state.monitorTimer = null;
  }
}

function openHost(rawEndpoint, credential, initialSession = null) {
  let wsUrl;
  try {
    wsUrl = normalizeTtydUrl(rawEndpoint);
  } catch (err) {
    M3X.toast({ message: err.message });
    return;
  }

  disconnectAll(false);
  state.wsUrl = wsUrl;
  state.authToken = encodeAuthToken(credential);
  state.hostLabel = new URL(wsUrl).host;

  shadow
    .connect(wsUrl, state.authToken, state.testShell)
    .then(() => startMonitorLoop())
    .catch(() => {});

  spawnPane(initialSession);
}

function spawnPane(session = null, overrideCmd = "") {
  if (!state.wsUrl) return;
  let bootCmd = overrideCmd;
  if (!bootCmd && session) {
    try {
      bootCmd = buildSessionCommand(session);
    } catch (err) {
      M3X.toast({ message: err.message });
      return;
    }
  }

  const id = state.nextPaneId++;
  const label = session ? session.name : state.hostLabel;

  const titleEl = M3X.el("span", { className: "m3-label-large" }, [`#${id} · ${label}`]);
  const statusEl = M3X.el("span", { className: "m3-badge m3-badge--text m3-badge--tonal" }, ["CONNECTING"]);

  const multiCb = M3X.el("input", { type: "checkbox", checked: true, "aria-label": `Include pane ${id} in MultiExec` });
  const multiWrap = M3X.el("label", { className: "term-multi-pick", hidden: !state.broadcast }, [multiCb, "Sync"]);

  const makePaneBtn = (text, aria, onClick) => {
    const b = M3X.el(
      "button",
      { type: "button", className: "m3-button m3-button--text m3-button--xs term-pane__hover-btn", "aria-label": aria },
      [M3X.el("span", { className: "m3-button__label" }, [text])]
    );
    b.addEventListener("click", onClick);
    return b;
  };

  const paneActions = [multiWrap];
  paneActions.push(makePaneBtn("Split", `Split pane ${id}`, () => spawnPane(session)));
  if (session?.protocol === "ssh") {
    paneActions.push(makePaneBtn("Files", `Browse files on ${label}`, () => openSessionFiles(session)));
    paneActions.push(makePaneBtn("Preview", `Preview web port from ${label}`, () => openPreviewForSession(session)));
  }

  const logBtn = makePaneBtn("Log", `Download log for pane ${id}`, () => {
    const safeName = pane.label.replace(/[^A-Za-z0-9._-]+/g, "_");
    downloadTextFile(`webterm-${safeName}-pane${id}.txt`, pane.transcript.read());
    M3X.toast({ message: `Saved pane #${id} log` });
  });
  paneActions.push(logBtn);

  const closeBtn = M3X.el(
    "button",
    {
      type: "button",
      className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs term-pane__close",
      "aria-label": `Close pane ${id}`,
    },
    ["×"]
  );
  paneActions.push(closeBtn);

  const bar = M3X.el("div", { className: "term-pane__bar" }, [
    M3X.el("div", { className: "term-pane__meta" }, [titleEl, statusEl]),
    M3X.el("div", { className: "term-pane__actions" }, paneActions),
  ]);
  const body = M3X.el("div", { className: "term-pane__body" });
  const card = M3X.el("article", { className: "term-pane" }, [bar, body]);

  setConnectedUI(true, state.hostLabel);
  el("pane-grid").appendChild(card);
  M3X.init(card);

  const ws = new WebSocket(state.wsUrl, [TTYD_SUBPROTOCOL]);
  ws.binaryType = "arraybuffer";

  const sshTarget = session?.protocol === "ssh"
    ? (session.alias || (session.user ? `${session.user}@${session.host}` : session.host))
    : "";

  const pane = {
    id,
    label,
    sshTarget,
    sshPort: session?.port || 22,
    ws,
    card,
    titleEl,
    statusEl,
    multiWrap,
    multiExec: true,
    adapter: null,
    highlighter: createSyntaxHighlighter(),
    transcript: createTranscript(),
    pendingBytes: 0,
    paused: false,
    shellKind: state.testShell,
    listeners: new Set(),
  };

  multiCb.addEventListener("change", () => {
    pane.multiExec = multiCb.checked;
  });

  pane.adapter = createTerminalAdapter(
    body,
    (data) => dispatchInput(id, data),
    (cols, rows) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(encodeResize(cols, rows));
      }
    }
  );

  card.addEventListener("pointerdown", () => focusPane(id));
  closeBtn.addEventListener("click", () => removePane(id));

  let bootSent = !bootCmd;
  let bootTimer = null;
  const fireBootCmd = () => {
    if (bootSent || ws.readyState !== WebSocket.OPEN) return;
    bootSent = true;
    if (bootTimer) clearTimeout(bootTimer);
    sendInputToPane(pane, `${bootCmd}\r`);
  };

  ws.addEventListener("open", () => {
    statusEl.textContent = "LIVE";
    ws.send(encodeInitFrame(state.authToken, pane.adapter.cols(), pane.adapter.rows()));
    pane.adapter.focus();
    focusPane(id);
    if (!bootSent) {
      bootTimer = setTimeout(fireBootCmd, SESSION_BOOT_FALLBACK_MS);
    }
  });

  ws.addEventListener("message", (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    const frame = decodeServerFrame(ev.data);
    if (!frame) return;

    if (frame.cmd === SRV_OUTPUT) {
      if (!bootSent) {
        if (bootTimer) clearTimeout(bootTimer);
        bootTimer = setTimeout(fireBootCmd, SESSION_READY_SETTLE_MS);
      }
      const len = frame.payload.byteLength;
      pane.pendingBytes += len;
      if (!pane.paused && pane.pendingBytes >= FLOW_HIGH_WATER && ws.readyState === WebSocket.OPEN) {
        pane.paused = true;
        ws.send(encodeCommand(CMD_PAUSE));
      }

      const chunkText = decodeText(frame.payload);
      pane.transcript.append(chunkText);
      const rendered = state.syntaxEnabled ? pane.highlighter.transform(chunkText) : frame.payload;

      pane.adapter.write(rendered, () => {
        pane.pendingBytes = Math.max(0, pane.pendingBytes - len);
        if (pane.paused && pane.pendingBytes <= FLOW_LOW_WATER && ws.readyState === WebSocket.OPEN) {
          pane.paused = false;
          ws.send(encodeCommand(CMD_RESUME));
        }
      });

      for (const listener of pane.listeners) {
        listener(chunkText);
      }
      const exitCode = parseShellExit(chunkText);
      if (exitCode !== null) {
        statusEl.textContent = exitCode === 0 ? "OK" : `ERR ${exitCode}`;
      }
      const cwd = parseCwdSignal(chunkText);
      if (state.fileMode === "local" && cwd && cwd !== state.cwd) {
        state.cwd = cwd;
        el("cwd-input").value = cwd;
        if (!el("files-sheet").hidden) refreshFileList(cwd);
      }
      return;
    }

    if (frame.cmd === SRV_SET_TITLE) {
      const title = decodeText(frame.payload).trim();
      if (title) {
        titleEl.textContent = `#${id} · ${title}`;
        pane.shellKind = detectShellKind(title);
        if (state.activePaneId === id) syncTestShellSelector(pane.shellKind);
      }
    }
  });

  ws.addEventListener("error", () => {
    M3X.toast({ message: `Cannot reach ttyd at ${state.hostLabel}` });
  });

  ws.addEventListener("close", (ev) => {
    if (!state.panes.has(id)) return;
    if (ev.code !== 1000) {
      M3X.toast({ message: `Pane #${id} closed (${ev.code})` });
    }
    removePane(id);
  });

  state.panes.set(id, pane);
  focusPane(id);
}

function removePane(id) {
  const pane = state.panes.get(id);
  if (!pane) return;
  state.panes.delete(id);
  if (pane.ws.readyState === WebSocket.OPEN || pane.ws.readyState === WebSocket.CONNECTING) {
    pane.ws.close(1000, "closed by user");
  }
  pane.adapter.dispose();
  pane.card.remove();

  if (state.panes.size === 0) {
    cleanupConnection();
  } else if (state.activePaneId === id) {
    focusPane(state.panes.keys().next().value);
  }
}

function cleanupConnection() {
  if (state.testAbort) {
    state.testAbort.abort();
    state.testAbort = null;
  }
  stopMonitorLoop();
  tunnelMgr.stopAll();
  shadow.disconnect();
  state.activePaneId = null;
  setConnectedUI(false, "Offline");
  probeLocalBridge();
}

function disconnectAll(notify = true) {
  for (const id of [...state.panes.keys()]) {
    removePane(id);
  }
  cleanupConnection();
  if (notify) M3X.toast({ message: "Disconnected" });
}

function showDoctor(status, message, copyCmd = "") {
  const banner = el("doctor-banner");
  const badge = el("doctor-badge");
  badge.classList.remove("term-check-badge--pass", "term-check-badge--fail", "m3-badge--tonal");
  if (status === "pass") {
    badge.textContent = "OK";
    badge.classList.add("term-check-badge--pass");
  } else if (status === "fail") {
    badge.textContent = "FIX NEEDED";
    badge.classList.add("term-check-badge--fail");
  } else {
    badge.textContent = "TESTING";
    badge.classList.add("m3-badge--tonal");
  }
  el("doctor-msg").textContent = message;
  const cmdWrap = el("doctor-cmd-wrap");
  if (copyCmd) {
    el("doctor-cmd").textContent = copyCmd;
    cmdWrap.hidden = false;
  } else {
    cmdWrap.hidden = true;
  }
  banner.hidden = false;
}

async function runAwsDoctor(sess) {
  if (!shadow.isConnected()) {
    showDoctor("fail", "Connect to your local terminal bridge first to run server checks.");
    return;
  }
  showDoctor("run", `Testing ${sess.name} (${sess.host})...`);
  try {
    const res = await shadow.diagnoseSsh({
      alias: sess.alias,
      host: sess.host,
      user: sess.user,
      port: sess.port,
    });
    const port = sess.port || 22;
    const isLan = res.isLan || isPrivateLanHost(sess.host);
    if (res.ok) {
      showDoctor("pass", `Connected cleanly to ${sess.name}! Shell, Remote SFTP, and Tunnels are ready.`);
      return;
    }
    if (res.code === "PORT_REFUSED") {
      const bootCmd = `sudo apt update && sudo apt install -y openssh-server && sudo ufw allow ${port}`;
      showDoctor("fail", `${sess.host} is reachable, but SSH (port ${port}) is off. Run inside Ubuntu:`, bootCmd);
      return;
    }
    if (res.code === "PORT_BLOCKED") {
      if (isLan) {
        showDoctor("fail", `Windows cannot reach ${sess.host}:${port}. In VirtualBox → Settings → Network, switch to Bridged Adapter (or add NAT Port Forwarding 127.0.0.1:2222 → 22).`);
        return;
      }
      const ipNote = res.ip ? ` from your IP (${res.ip})` : "";
      showDoctor("fail", `Port ${port} is blocked — open AWS Security Group Inbound TCP ${port}${ipNote}.`);
      return;
    }
    if (res.code === "HOST_KEY" && res.keyLine) {
      state.pendingHostKey = { sess, keyLine: res.keyLine };
      el("hostkey-fp").textContent = res.fp || res.keyLine;
      showDoctor("fail", "New server fingerprint detected — confirm trust in the popup to continue.");
      M3X.openDialog("#hostkey-dialog");
      return;
    }
    if (res.code === "KEY_LOCKED") {
      const quoted = res.keyPath ? `"${res.keyPath}"` : "";
      const unlockCmd = `ssh-add ${quoted}`.trim();
      showDoctor("fail", `Private key requires a passphrase. Unlock it in ssh-agent once to enable Shell, SFTP, and Tunnels:`, unlockCmd);
      if (res.keyPath) {
        M3X.closeSheet("#sessions-sheet");
        spawnPane({ ...sess, name: `Unlock · ${sess.name}` }, unlockCmd);
      }
      return;
    }
    if (res.code === "AUTH_DENIED") {
      if (isLan) {
        showDoctor("fail", `SSH is live on ${sess.host}! Click Pair on this VM to enter your password once and unlock passwordless Shell, SFTP Files, and Tunnels.`);
        return;
      }
      const u = sess.user || "default user";
      showDoctor("fail", `Key rejected for "${u}" — try switching username (ubuntu / ec2-user) or re-dropping your private key.`);
      return;
    }
    showDoctor("fail", res.detail || "Unable to reach server.");
  } catch (err) {
    showDoctor("fail", err.message);
  }
}

async function pairVmSession(sess) {
  if (!shadow.isConnected()) {
    M3X.toast({ message: "Connect to your local terminal bridge first" });
    return;
  }
  showDoctor("run", `Preparing Ed25519 key for ${sess.name}...`);
  try {
    const { pubKey, keyPath } = await shadow.ensureLocalEd25519Key();
    const alias = sess.alias || makeSshAlias(sess.name, sess.host);
    await shadow.installSshKeyAndConfig({
      alias,
      host: sess.host,
      user: sess.user,
      port: sess.port,
      jump: sess.jump,
      identityFile: keyPath,
    });
    sess.alias = alias;
    sess.keyName = "id_ed25519";
    sess.keyManaged = false;
    persistWorkspace(SESSIONS_KEY, state.sessions);
    renderSessions();

    const pairCmd = buildPairVmCommand(sess, pubKey);
    M3X.closeSheet("#sessions-sheet");
    spawnPane({ ...sess, name: `Pair · ${sess.name}` }, pairCmd);
    M3X.toast({ message: "Enter your VM password once — pairing completes automatically" });
  } catch (err) {
    showDoctor("fail", `Pairing failed: ${err.message}`);
  }
}

async function discoverAndRenderVms() {
  if (!shadow.isConnected()) {
    M3X.toast({ message: "Connect to your local terminal bridge first" });
    return;
  }
  const btn = el("find-vms-btn");
  btn.disabled = true;
  try {
    const vms = await shadow.discoverLocalVms();
    const wrap = el("discovered-vms-wrap");
    const list = el("discovered-vms-list");
    list.textContent = "";
    if (!vms.length) {
      wrap.hidden = true;
      M3X.toast({ message: "No running VirtualBox VMs or WSL distros found" });
      return;
    }
    for (const vm of vms) {
      const sub = vm.protocol === "wsl"
        ? `WSL distro · ${vm.distro}`
        : `${vm.source} · ${vm.host || "IP not reported (add Guest Additions or enter IP)"}`;
      const btnRow = M3X.el("button", { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" }, [
        M3X.el("span", { className: "m3-list-item__content" }, [
          M3X.el("span", { className: "m3-list-item__headline" }, [vm.name]),
          M3X.el("span", { className: "m3-list-item__supporting" }, [sub]),
        ]),
        M3X.el("span", { className: "m3-list-item__trailing" }, [
          M3X.el("span", { className: "m3-badge m3-badge--text m3-badge--tonal" }, ["+ Add"]),
        ]),
      ]);
      btnRow.addEventListener("click", () => {
        if (vm.protocol === "wsl") {
          state.sessions.push({
            id: `s-${Date.now()}`,
            protocol: "wsl",
            folder: "Local VMs",
            name: vm.name,
            distro: vm.distro,
          });
          persistWorkspace(SESSIONS_KEY, state.sessions);
          renderSessions();
          renderPinnedSessions();
          M3X.toast({ message: `Added ${vm.name}` });
          return;
        }
        resetSessionForm();
        el("sess-name").value = vm.name;
        el("sess-host").value = vm.host || "";
        el("sess-folder").value = "Local VMs";
        el("sess-advanced").open = true;
        el("sess-accordion").open = true;
        el("sess-user").focus();
        M3X.toast({ message: `Filled ${vm.name} — enter Ubuntu username and click Save` });
      });
      list.appendChild(M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [btnRow]));
    }
    wrap.hidden = false;
    M3X.init(list);
  } catch (err) {
    M3X.toast({ message: `VM lookup failed: ${err.message}` });
  } finally {
    btn.disabled = false;
  }
}

function populatePreviewVmSelect(preferredId = "") {
  const host = el("preview-vm-select");
  const list = el("preview-vm-list");
  const valSpan = el("preview-vm-val");
  const hiddenInput = el("preview-vm-input");
  list.textContent = "";

  const sshList = state.sessions.filter((s) => s.protocol === "ssh" && (s.alias || s.host));
  if (!sshList.length) {
    hiddenInput.value = "";
    valSpan.textContent = "No SSH / VM sessions";
    el("preview-forward-btn").disabled = true;
    M3X.getInstance(host, "select")?.refresh();
    return;
  }

  el("preview-forward-btn").disabled = !state.wsUrl;
  const chosen = sshList.find((s) => s.id === preferredId) || sshList[0];
  for (const s of sshList) {
    const selected = s.id === chosen.id;
    list.appendChild(
      M3X.el(
        "li",
        { className: "m3-select__option", role: "option", "data-value": s.id, "aria-selected": String(selected) },
        [M3X.el("span", { className: "m3-select__option-text" }, [`${s.name} (${s.host})`])]
      )
    );
  }
  hiddenInput.value = chosen.id;
  valSpan.textContent = `${chosen.name} (${chosen.host})`;
  const selInst = M3X.getInstance(host, "select");
  if (selInst) {
    selInst.refresh();
    selInst.value = chosen.id;
  }
}

function openPreviewForSession(sess) {
  M3X.openDialog("#preview-dialog");
  requestAnimationFrame(() => populatePreviewVmSelect(sess?.id || ""));
}

function openSessionFiles(sess) {
  const target = sess.alias || (sess.user ? `${sess.user}@${sess.host}` : sess.host);
  state.fileMode = "sftp";
  selectButtonGroupValue("files-mode-group", "sftp");
  el("sftp-target-box").hidden = false;
  el("sftp-target").value = target;
  el("sftp-port").value = String(sess.port || 22);
  el("cwd-input").value = "~";
  M3X.closeSheet("#sessions-sheet");
  M3X.openSheet("#files-sheet");
}

function openSessionTunnel(sess) {
  el("tun-name").value = `${sess.name} Forward`;
  el("tun-ssh-host").value = sess.alias || sess.host;
  el("tun-ssh-user").value = sess.alias ? "" : (sess.user || "");
  M3X.closeSheet("#sessions-sheet");
  M3X.openSheet("#tunnels-sheet");
}

function setSessionProtocolUI(proto) {
  el("session-form").querySelector('input[name="protocol"]').value = proto;
  selectButtonGroupValue("session-proto-group", proto);
  el("sess-ssh-fields").hidden = proto === "local" || proto === "wsl";
  el("sess-cloud-only").hidden = proto !== "ssh";
  el("sess-host-label").textContent = proto === "ssh"
    ? "Paste ssh -i, user@host, IP, vnc://, rdp://, COM3"
    : "Host / IP (or COM3)";
  if (proto === "rdp" || proto === "vnc" || proto === "serial") {
    el("sess-advanced").open = true;
  }
}

function resetSessionForm() {
  el("session-form").reset();
  el("sess-edit-id").value = "";
  el("sess-form-title").textContent = "+ Add Cloud / Session";
  el("sess-save-btn").querySelector(".m3-button__label").textContent = "Save & Configure";
  el("sess-cancel-edit-btn").hidden = true;
  el("sess-folder").value = "Cloud & Servers";
  el("sess-port").value = "22";
  setSessionProtocolUI("ssh");
  resetPemPicker();
}

function editSession(sess) {
  resetSessionForm();
  el("sess-edit-id").value = sess.id;
  el("sess-form-title").textContent = `Edit · ${sess.name}`;
  el("sess-save-btn").querySelector(".m3-button__label").textContent = "Update Session";
  el("sess-cancel-edit-btn").hidden = false;
  setSessionProtocolUI(sess.protocol || "ssh");
  el("sess-name").value = sess.name || "";
  el("sess-host").value = sess.host || "";
  el("sess-user").value = sess.user || "";
  el("sess-port").value = String(sess.port || DEFAULT_PORTS[sess.protocol] || 22);
  el("sess-folder").value = sess.folder || "Cloud & Servers";
  el("sess-jump").value = sess.jump || "";
  if (sess.keyName) {
    el("pem-drop-label").textContent = `Current key: ${sess.keyName} (drop new key to replace)`;
  }
  el("sess-advanced").open = true;
  el("sess-accordion").open = true;
  el("sess-name").focus();
}

function launchSession(sess) {
  if (sess.protocol === "vnc") {
    openVncSession(sess);
    return;
  }
  if (state.wsUrl) {
    spawnPane(sess);
  } else {
    openHost(el("lp-endpoint").value, el("lp-secret").value, sess);
  }
}

function renderPinnedSessions() {
  const wrap = el("lp-pinned-wrap");
  const list = el("lp-pinned-list");
  list.textContent = "";
  const top = state.sessions.slice(0, 6);
  if (!top.length) {
    wrap.hidden = true;
    return;
  }
  for (const sess of top) {
    const chip = M3X.el(
      "button",
      { type: "button", className: "m3-chip m3-chip--assist m3-state-layer", "data-m3-ripple": "" },
      [M3X.el("span", { className: "m3-chip__label" }, [sess.name])]
    );
    chip.addEventListener("click", () => launchSession(sess));
    list.appendChild(chip);
  }
  wrap.hidden = false;
  M3X.init(list);
}

function renderSessions() {
  const host = el("sessions-tree");
  host.textContent = "";
  const q = state.sessionFilter.trim().toLowerCase();
  const grouped = new Map();
  for (const sess of state.sessions) {
    const hay = `${sess.name} ${sess.host || ""} ${sess.user || ""} ${sess.folder || ""} ${sess.protocol}`.toLowerCase();
    if (q && !hay.includes(q)) continue;
    const folder = sess.folder || "General";
    if (!grouped.has(folder)) grouped.set(folder, []);
    grouped.get(folder).push(sess);
  }

  for (const [folder, items] of grouped.entries()) {
    host.appendChild(M3X.el("h3", { className: "m3-label-medium term-folder-title" }, [folder]));
    const ul = M3X.el("ul", { className: "m3-list m3-list--segmented", role: "list" });

    for (const sess of items) {
      const keyTag = sess.keyName ? ` · ${sess.keyName}` : "";
      const sub =
        sess.protocol === "ssh"
          ? `${sess.user ? `${sess.user}@` : ""}${sess.host}${keyTag}`
          : sess.protocol.toUpperCase();

      const makeMicro = (text, aria, onClick) => {
        const b = M3X.el("button", { type: "button", className: "m3-button m3-button--text m3-button--xs", "aria-label": aria }, [
          M3X.el("span", { className: "m3-button__label" }, [text]),
        ]);
        b.addEventListener("click", (ev) => {
          ev.stopPropagation();
          onClick();
        });
        return b;
      };

      const actions = [];
      if (sess.protocol === "ssh") {
        actions.push(makeMicro("Test", `Test ${sess.name}`, () => runAwsDoctor(sess)));
        if (isPrivateLanHost(sess.host) && !sess.keyName) {
          actions.push(makeMicro("Pair", `Pair Ed25519 key with ${sess.name}`, () => pairVmSession(sess)));
        }
        actions.push(makeMicro("Files", `Browse SFTP files on ${sess.name}`, () => openSessionFiles(sess)));
        actions.push(makeMicro("Tun", `Create SSH tunnel via ${sess.name}`, () => openSessionTunnel(sess)));
      }
      actions.push(makeMicro("Edit", `Edit ${sess.name}`, () => editSession(sess)));

      const delBtn = M3X.el(
        "button",
        { type: "button", className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs", "aria-label": `Delete ${sess.name}` },
        ["×"]
      );
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        state.sessions = state.sessions.filter((s) => s.id !== sess.id);
        persistWorkspace(SESSIONS_KEY, state.sessions);
        if (sess.alias && shadow.isConnected()) {
          const ownedKey = sess.keyManaged ? sess.keyName : "";
          shadow.removeSshKeyAndConfig(sess.alias, ownedKey, sess.certName || "").catch(() => {});
        }
        renderSessions();
        renderPinnedSessions();
      });
      actions.push(delBtn);

      const launchBtn = M3X.el(
        "button",
        { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" },
        [
          M3X.el("span", { className: "m3-list-item__content" }, [
            M3X.el("span", { className: "m3-list-item__headline" }, [sess.name]),
            M3X.el("span", { className: "m3-list-item__supporting" }, [sub]),
          ]),
          M3X.el("span", { className: "m3-list-item__trailing term-sess-actions" }, actions),
        ]
      );

      launchBtn.addEventListener("click", () => {
        M3X.closeSheet("#sessions-sheet");
        launchSession(sess);
      });

      ul.appendChild(M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [launchBtn]));
    }
    host.appendChild(ul);
  }
  M3X.init(host);
}

async function refreshFileList(dirPath) {
  if (!shadow.isConnected()) {
    M3X.toast({ message: "Host file channel is connecting..." });
    return;
  }
  const isRemote = state.fileMode === "sftp";
  const target = el("sftp-target").value.trim();
  const port = Number(el("sftp-port").value) || 22;
  try {
    const res = isRemote
      ? await shadow.listRemoteDir(target, port, dirPath || "~")
      : await shadow.listDir(dirPath);
    state.cwd = res.path;
    el("cwd-input").value = res.path;
    const list = el("file-list");
    list.textContent = "";

    const joinPath = (base, name) => (base.includes("\\") ? `${base.replace(/\\+$/, "")}\\${name}` : `${base.replace(/\/+$/, "")}/${name}`);
    const makeRow = (name, sub, onClick, trailing = []) => {
      const btn = M3X.el("button", { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" }, [
        M3X.el("span", { className: "m3-list-item__content" }, [
          M3X.el("span", { className: "m3-list-item__headline" }, [name]),
          M3X.el("span", { className: "m3-list-item__supporting" }, [sub]),
        ]),
        ...(trailing.length ? [M3X.el("span", { className: "m3-list-item__trailing term-sess-actions" }, trailing)] : []),
      ]);
      btn.addEventListener("click", onClick);
      return M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [btn]);
    };

    list.appendChild(makeRow("..", "Parent folder", () => refreshFileList(joinPath(res.path, ".."))));
    for (const entry of res.entries || []) {
      const full = joinPath(res.path, entry.name);
      const trailing = [];
      if (!entry.isDir) {
        const dlBtn = M3X.el(
          "button",
          { type: "button", className: "m3-button m3-button--text m3-button--xs", "aria-label": `Download ${entry.name}` },
          [M3X.el("span", { className: "m3-button__label" }, ["DL"])]
        );
        dlBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          try {
            const b64 = isRemote
              ? await shadow.readRemoteFileBase64(target, port, full)
              : await shadow.readFileBase64(full);
            downloadBase64File(entry.name, b64);
            M3X.toast({ message: `Downloaded ${entry.name}` });
          } catch (err) {
            M3X.toast({ message: err.message });
          }
        });
        const rmBtn = M3X.el(
          "button",
          { type: "button", className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs", "aria-label": `Delete ${entry.name}` },
          ["×"]
        );
        rmBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          try {
            if (isRemote) await shadow.deleteRemoteFile(target, port, full);
            else await shadow.deleteFile(full);
            M3X.toast({ message: `Deleted ${entry.name}` });
            refreshFileList(state.cwd);
          } catch (err) {
            M3X.toast({ message: err.message });
          }
        });
        trailing.push(dlBtn, rmBtn);
      }

      list.appendChild(
        makeRow(
          entry.name,
          entry.isDir ? "Folder" : `${entry.size} B`,
          async () => {
            if (entry.isDir) {
              refreshFileList(full);
            } else {
              try {
                const text = isRemote
                  ? await shadow.readRemoteFile(target, port, full)
                  : await shadow.readFile(full);
                state.activeFile = full;
                el("editor-path").textContent = entry.name;
                el("editor-area").value = text;
                el("editor-box").hidden = false;
              } catch (err) {
                M3X.toast({ message: err.message });
              }
            }
          },
          trailing
        )
      );
    }
    M3X.init(list);
  } catch (err) {
    M3X.toast({ message: `Files error: ${err.message}` });
  }
}

function disconnectVnc() {
  if (state.vncRfb) {
    try {
      state.vncRfb.disconnect();
    } catch {
      // already disconnected
    }
    state.vncRfb = null;
  }
  el("vnc-cad-btn").disabled = true;
}

async function connectVnc(url, password) {
  disconnectVnc();
  const screen = el("vnc-screen");
  screen.textContent = "";
  try {
    const mod = await import(NOVNC_RFB_CDN);
    const RFB = mod.default;
    const rfb = new RFB(screen, url, password ? { credentials: { password } } : {});
    rfb.scaleViewport = true;
    rfb.resizeSession = true;
    rfb.addEventListener("connect", () => {
      el("vnc-cad-btn").disabled = false;
      M3X.toast({ message: "VNC connected" });
    });
    rfb.addEventListener("disconnect", () => {
      el("vnc-cad-btn").disabled = true;
    });
    state.vncRfb = rfb;
  } catch (err) {
    M3X.toast({ message: `VNC error: ${err.message}` });
  }
}

function openVncSession(sess) {
  try {
    el("vnc-url").value = normalizeVncUrl(sess.host, sess.port);
  } catch (err) {
    M3X.toast({ message: err.message });
    return;
  }
  M3X.openDialog("#vnc-dialog");
}

function renderTunnels() {
  const list = el("tunnel-list");
  list.textContent = "";
  if (state.tunnels.length === 0) {
    list.appendChild(
      M3X.el("li", { className: "m3-list-item m3-list-item--one-line" }, [
        M3X.el("div", { className: "m3-list-item__action" }, [
          M3X.el("span", { className: "m3-list-item__supporting" }, ["No tunnels saved yet."]),
        ]),
      ])
    );
    return;
  }

  for (const tun of state.tunnels) {
    const live = tunnelMgr.getState(tun.id);
    const isOn = Boolean(live);
    const spec =
      tun.type === "D"
        ? `SOCKS :${tun.localPort} via ${tun.sshHost}`
        : `-${tun.type} :${tun.localPort} → ${tun.remoteHost}:${tun.remotePort} (${tun.sshHost})`;

    const toggleBtn = M3X.el(
      "button",
      { type: "button", className: `m3-button m3-button--xs ${isOn ? "m3-button--filled" : "m3-button--outlined"}` },
      [M3X.el("span", { className: "m3-button__label" }, [isOn ? (live.status === "error" ? "Err · Stop" : "Stop") : "Start"])]
    );
    toggleBtn.addEventListener("click", () => {
      if (isOn) {
        tunnelMgr.stop(tun.id);
      } else {
        try {
          tunnelMgr.start(tun, state.wsUrl, state.authToken);
        } catch (err) {
          M3X.toast({ message: err.message });
        }
      }
    });

    const delBtn = M3X.el(
      "button",
      { type: "button", className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs", "aria-label": `Delete ${tun.name}` },
      ["×"]
    );
    delBtn.addEventListener("click", () => {
      tunnelMgr.stop(tun.id);
      state.tunnels = state.tunnels.filter((t) => t.id !== tun.id);
      persistWorkspace(TUNNELS_KEY, state.tunnels);
      renderTunnels();
    });

    const row = M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [
      M3X.el("div", { className: "m3-list-item__action" }, [
        M3X.el("span", { className: "m3-list-item__content" }, [
          M3X.el("span", { className: "m3-list-item__headline" }, [tun.name]),
          M3X.el("span", { className: "m3-list-item__supporting" }, [live?.lastLog || spec]),
        ]),
        M3X.el("span", { className: "m3-list-item__trailing" }, [toggleBtn, delBtn]),
      ]),
    ]);
    list.appendChild(row);
  }
  M3X.init(list);
}

function renderMacros() {
  const list = el("macro-list");
  list.textContent = "";
  const q = state.quickrunFilter.trim().toLowerCase();
  const items = state.macros.filter((m) => !q || `${m.name} ${m.keys}`.toLowerCase().includes(q));
  if (items.length === 0) {
    list.appendChild(
      M3X.el("li", { className: "m3-list-item m3-list-item--one-line" }, [
        M3X.el("div", { className: "m3-list-item__action" }, [
          M3X.el("span", { className: "m3-list-item__supporting" }, [q ? "No matching macros." : "No recorded macros yet."]),
        ]),
      ])
    );
    return;
  }

  for (const macro of items) {
    const delBtn = M3X.el(
      "button",
      { type: "button", className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs", "aria-label": `Delete ${macro.name}` },
      ["×"]
    );
    delBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      state.macros = state.macros.filter((m) => m.id !== macro.id);
      persistWorkspace(MACROS_KEY, state.macros);
      renderMacros();
    });

    const preview = macro.keys.replace(/\r/g, " ↵ ").slice(0, 64);
    const btn = M3X.el("button", { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" }, [
      M3X.el("span", { className: "m3-list-item__content" }, [
        M3X.el("span", { className: "m3-list-item__headline" }, [macro.name]),
        M3X.el("span", { className: "m3-list-item__supporting" }, [preview]),
      ]),
      M3X.el("span", { className: "m3-list-item__trailing term-sess-actions" }, [delBtn]),
    ]);
    btn.addEventListener("click", () => {
      const targetId = state.activePaneId ?? state.panes.keys().next().value;
      if (targetId === undefined) return;
      dispatchInput(targetId, macro.keys);
      M3X.getInstance(el("quickrun-popover"), "popover")?.close();
      state.panes.get(targetId)?.adapter.focus();
    });
    list.appendChild(M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [btn]));
  }
  M3X.init(list);
}

function toggleMacroRecording() {
  const btn = el("record-macro-btn");
  const label = el("record-macro-label");
  if (!state.recording) {
    state.recording = true;
    state.recordedKeys = "";
    btn.setAttribute("aria-pressed", "true");
    btn.classList.add("term-recording");
    label.textContent = "Stop Rec";
    updateHostMeta();
    M3X.getInstance(el("quickrun-popover"), "popover")?.close();
    M3X.toast({ message: "Recording keystrokes... open Snippets & Macros to stop" });
    return;
  }

  state.recording = false;
  btn.setAttribute("aria-pressed", "false");
  btn.classList.remove("term-recording");
  label.textContent = "Record";
  updateHostMeta();

  if (!state.recordedKeys) {
    M3X.toast({ message: "No keystrokes recorded" });
    return;
  }
  const name = `Macro #${state.macros.length + 1}`;
  state.macros.unshift({ id: `m-${Date.now()}`, name, keys: state.recordedKeys });
  state.recordedKeys = "";
  persistWorkspace(MACROS_KEY, state.macros);
  renderMacros();
  M3X.toast({ message: `Saved ${name} in Macros` });
}

function syncTestShellSelector(kind) {
  state.testShell = kind;
  selectButtonGroupValue("selftest-shell-group", kind);
  renderSelfTestIdle();
}

function renderSelfTestIdle() {
  const list = el("selftest-list");
  list.textContent = "";
  const defs = getCheckDefinitions(state.testShell);
  for (const def of defs) {
    const badge = M3X.el("span", { className: "m3-badge m3-badge--text m3-badge--tonal", "data-check-badge": def.id }, ["IDLE"]);
    const detail = M3X.el("span", { className: "m3-list-item__supporting", "data-check-detail": def.id }, ["Waiting to run"]);
    const row = M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [
      M3X.el("div", { className: "m3-list-item__action" }, [
        M3X.el("span", { className: "m3-list-item__content" }, [
          M3X.el("span", { className: "m3-list-item__headline" }, [def.name]),
          detail,
        ]),
        M3X.el("span", { className: "m3-list-item__trailing" }, [badge]),
      ]),
    ]);
    list.appendChild(row);
  }
  el("selftest-summary").textContent = `Ready · ${defs.length} checks`;
  M3X.getInstance(el("selftest-progress"), "progress-indicator")?.setValue(0);
}

function updateCheckRow(id, status, detail) {
  const badge = el("selftest-list").querySelector(`[data-check-badge="${id}"]`);
  const detailEl = el("selftest-list").querySelector(`[data-check-detail="${id}"]`);
  if (detailEl) detailEl.textContent = detail;
  if (!badge) return;
  badge.classList.remove("term-check-badge--pass", "term-check-badge--fail", "m3-badge--tonal");
  if (status === "pass") {
    badge.textContent = "PASS";
    badge.classList.add("term-check-badge--pass");
  } else if (status === "fail") {
    badge.textContent = "FAIL";
    badge.classList.add("term-check-badge--fail");
  } else {
    badge.textContent = "RUN";
    badge.classList.add("m3-badge--tonal");
  }
}

async function startSelfTest() {
  const targetId = state.activePaneId ?? state.panes.keys().next().value;
  const pane = state.panes.get(targetId);
  if (!pane || pane.ws.readyState !== WebSocket.OPEN) {
    M3X.toast({ message: "Connect a live terminal pane first" });
    return;
  }

  if (state.testAbort) state.testAbort.abort();
  const controller = new AbortController();
  state.testAbort = controller;

  const runBtn = el("run-selftest-btn");
  runBtn.disabled = true;
  renderSelfTestIdle();
  const progress = M3X.getInstance(el("selftest-progress"), "progress-indicator");

  const { passed, total } = await runSelfTestSuite({
    kind: state.testShell,
    send: (cmd) => sendInputToPane(pane, cmd),
    subscribe: (fn) => {
      pane.listeners.add(fn);
      return () => pane.listeners.delete(fn);
    },
    signal: controller.signal,
    onUpdate: ({ index, total: count, id, status, detail }) => {
      updateCheckRow(id, status, detail);
      progress?.setValue(Math.round((index / count) * 100));
      el("selftest-summary").textContent = `Testing ${index} / ${count}...`;
    },
  });

  runBtn.disabled = false;
  if (state.testAbort === controller) state.testAbort = null;

  el("selftest-summary").textContent = `${passed} / ${total} passed`;
  M3X.toast({
    message: passed === total ? `All ${total} checks passed` : `${passed} of ${total} checks passed`,
  });
}

function renderSnippets() {
  const list = el("snippet-list");
  list.textContent = "";
  const q = state.quickrunFilter.trim().toLowerCase();
  const items = state.snippets.filter((s) => !q || `${s.name} ${s.cmd}`.toLowerCase().includes(q));
  if (!items.length) {
    list.appendChild(
      M3X.el("li", { className: "m3-list-item m3-list-item--one-line" }, [
        M3X.el("div", { className: "m3-list-item__action" }, [
          M3X.el("span", { className: "m3-list-item__supporting" }, ["No matching snippets."]),
        ]),
      ])
    );
    return;
  }
  for (const snippet of items) {
    const btn = M3X.el(
      "button",
      { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" },
      [
        M3X.el("span", { className: "m3-list-item__content" }, [
          M3X.el("span", { className: "m3-list-item__headline" }, [snippet.name]),
          M3X.el("span", { className: "m3-list-item__supporting" }, [snippet.cmd]),
        ]),
      ]
    );
    btn.addEventListener("click", () => {
      const targetId = state.activePaneId ?? state.panes.keys().next().value;
      if (targetId === undefined) return;
      dispatchInput(targetId, `${snippet.cmd}\r`);
      M3X.getInstance(el("quickrun-popover"), "popover")?.close();
      state.panes.get(targetId)?.adapter.focus();
    });
    list.appendChild(M3X.el("li", { className: "m3-list-item m3-list-item--two-line" }, [btn]));
  }
  M3X.init(list);
}

function wireConnectForm(formId, endpointId, closeDialog) {
  const form = el(formId);
  const modeInput = form.querySelector('input[name="mode"]');
  const modeGroup = form.querySelector("[data-mode-group]");

  modeGroup.addEventListener("m3:change", (ev) => {
    const mode = ev.detail?.value || ev.detail?.values?.[0] || "local";
    modeInput.value = mode;
    el(endpointId).value = mode === "local" ? DEFAULT_LOCAL_URL : DEFAULT_TUNNEL_URL;
  });

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const data = new FormData(form);
    const rawEndpoint = String(data.get("endpoint") || "");
    const secret = String(data.get("secret") || "");
    if (closeDialog) M3X.closeDialog("#connect-dialog", "connect");

    const lanVm = modeInput.value === "local" ? parseLanEndpoint(rawEndpoint) : null;
    if (lanVm) {
      let existing = state.sessions.find((s) => s.protocol === "ssh" && s.host === lanVm.host);
      if (!existing) {
        existing = {
          id: `s-${Date.now()}`,
          protocol: "ssh",
          folder: "Local VMs",
          name: `VM ${lanVm.host}`,
          host: lanVm.host,
          port: lanVm.port,
          user: lanVm.user,
          jump: "",
          alias: "",
          keyName: "",
        };
        state.sessions.push(existing);
        persistWorkspace(SESSIONS_KEY, state.sessions);
        renderSessions();
        renderPinnedSessions();
      }
      M3X.toast({ message: `Routing ${lanVm.host} via local bridge (127.0.0.1:7681)` });
      openHost(DEFAULT_LOCAL_URL, secret, existing);
      return;
    }

    openHost(rawEndpoint, secret);
  });
}

function resetPemPicker(hint = "") {
  state.pendingPem = null;
  state.pendingCert = null;
  state.pendingLocalKey = null;
  el("pem-file-input").value = "";
  el("pem-dropzone").classList.remove("has-key");
  el("pem-clear-btn").hidden = true;
  el("cert-status-badge").hidden = true;
  el("key-paste-wrap").hidden = true;
  el("key-paste-area").value = "";
  el("pem-drop-label").textContent = hint
    ? `Drop ${hint} here or click to pick (supports .pem, .ppk, .p12, .der, .ssh2)`
    : "Drop any key (.pem, .ppk, .key, .p12, .der, .ssh2, *-cert.pub)";
}

function askKeyPassphrase(title, desc) {
  el("keypass-dialog-title").textContent = title;
  el("keypass-desc").textContent = desc;
  el("keypass-input").value = "";
  return new Promise((resolve) => {
    state.pendingKeyPass = resolve;
    M3X.openDialog("#keypass-dialog");
  });
}

async function stageKeyBytes(bytes, filename) {
  let info;
  try {
    info = await inspectKeyInput(bytes, filename);
  } catch (err) {
    M3X.toast({ message: err.message });
    return;
  }

  if (info.kind === "cert") {
    state.pendingCert = { name: info.name, b64: info.b64 };
    el("cert-status-badge").textContent = `Cert: ${info.name}`;
    el("cert-status-badge").hidden = false;
    M3X.toast({ message: `Certificate "${info.name}" attached` });
    return;
  }

  let passphrase = "";
  if (info.needsPassphrase) {
    passphrase = await askKeyPassphrase(
      `Unlock ${info.format}`,
      `Enter the passphrase for ${filename}. Converted in memory and never stored in browser storage.`
    );
    if (!passphrase) {
      M3X.toast({ message: "Key import cancelled" });
      return;
    }
    if (info.ppkText) {
      try {
        const converted = await convertPpkToOpenSsh(info.ppkText, passphrase);
        const enc = new TextEncoder().encode(converted.pem);
        let bin = "";
        for (let i = 0; i < enc.length; i++) bin += String.fromCharCode(enc[i]);
        info.b64 = btoa(bin);
        info.format = `PPK v2 → OpenSSH (${converted.algo})`;
        passphrase = "";
      } catch (err) {
        M3X.toast({ message: err.message });
        return;
      }
    }
  }

  state.pendingLocalKey = null;
  state.pendingPem = {
    name: info.name,
    b64: info.b64,
    hostConvert: info.hostConvert,
    passphrase,
    format: info.format,
  };
  el("pem-dropzone").classList.add("has-key");
  el("pem-drop-label").textContent = `${info.format}: ${info.name}`;
  el("pem-clear-btn").hidden = false;
  M3X.toast({ message: `Ready: ${info.format}` });
}

async function stagePemFile(file) {
  if (!file) return;
  const bytes = new Uint8Array(await file.arrayBuffer());
  await stageKeyBytes(bytes, file.name);
}

async function handleVaultUnlock(password) {
  const { key, saltB64, data } = await unlockVault(password);
  state.vaultKey = key;
  state.vaultSalt = saltB64;
  state.sessions = data.sessions || [];
  state.snippets = data.snippets || [];
  state.macros = data.macros || [];
  state.tunnels = data.tunnels || [];
  renderSessions();
  renderPinnedSessions();
  renderSnippets();
  renderMacros();
  renderTunnels();
  refreshVaultUI();
  resetVaultIdleTimer();
  M3X.toast({ message: "Vault unlocked" });
}

wireConnectForm("launchpad-form", "lp-endpoint", false);
wireConnectForm("connect-form", "dlg-endpoint", true);
selectInitialOsTab();
syncTestShellSelector(state.testShell);
renderSessions();
renderPinnedSessions();
renderSnippets();
renderMacros();
renderTunnels();
refreshVaultUI();
probeLocalBridge();

// Keep Console active on the rail whenever overlay sheets close so active state never drifts.
for (const sheetId of ["sessions-sheet", "files-sheet", "tunnels-sheet", "settings-sheet"]) {
  el(sheetId).addEventListener("m3x:sheet-close", () => {
    const rail = document.querySelector(".m3-navigation-rail");
    M3X.getInstance(rail, "navigation-rail")?.setActive(0);
  });
}

el("sessions-vault-btn").addEventListener("click", () => {
  M3X.closeSheet("#sessions-sheet");
  openSettingsTab(1);
});

el("inline-vault-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await handleVaultUnlock(el("inline-vault-pw").value);
    el("inline-vault-pw").value = "";
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

el("sessions-search").addEventListener("input", (ev) => {
  state.sessionFilter = ev.target.value;
  renderSessions();
});

el("quickrun-search").addEventListener("input", (ev) => {
  state.quickrunFilter = ev.target.value;
  renderSnippets();
  renderMacros();
});

el("quickrun-mode-group").addEventListener("m3:change", (ev) => {
  const mode = ev.detail?.value || ev.detail?.values?.[0] || "snippets";
  el("quickrun-snippets-panel").hidden = mode !== "snippets";
  el("quickrun-macros-panel").hidden = mode !== "macros";
});

el("views-menu").addEventListener("m3x:menu-select", (ev) => {
  const view = ev.detail?.item?.dataset?.view;
  if (view === "preview") M3X.openDialog("#preview-dialog");
  else if (view === "vnc") M3X.openDialog("#vnc-dialog");
  else if (view === "diagnostics") openSettingsTab(2);
  else if (view === "switch-host") M3X.openDialog("#connect-dialog");
});

el("popover-switch-host-btn").addEventListener("click", () => M3X.openDialog("#connect-dialog"));

el("syntax-switch").addEventListener("m3:change", (ev) => {
  state.syntaxEnabled = Boolean(ev.detail?.checked);
  M3X.toast({ message: state.syntaxEnabled ? "Syntax highlighting on" : "Syntax highlighting off" });
});

el("broadcast-switch").addEventListener("m3:change", (ev) => {
  state.broadcast = Boolean(ev.detail?.checked);
  for (const pane of state.panes.values()) {
    pane.multiWrap.hidden = !state.broadcast;
  }
  updateHostMeta();
  M3X.toast({ message: state.broadcast ? "MultiExec enabled — toggle Sync per pane" : "MultiExec disabled" });
});

el("diag-mode-group").addEventListener("m3:change", (ev) => {
  const mode = ev.detail?.value || ev.detail?.values?.[0] || "autotest";
  el("panel-autotest").hidden = mode !== "autotest";
  el("panel-nettools").hidden = mode !== "nettools";
});

el("session-proto-group").addEventListener("m3:change", (ev) => {
  const proto = ev.detail?.value || ev.detail?.values?.[0] || "ssh";
  setSessionProtocolUI(proto);
  el("sess-port").value = DEFAULT_PORTS[proto] || "22";
});

el("sess-host").addEventListener("input", () => {
  const raw = el("sess-host").value.trim();
  if (/^vnc:\/\//i.test(raw)) {
    setSessionProtocolUI("vnc");
    el("sess-host").value = raw.replace(/^vnc:\/\//i, "");
    el("sess-port").value = DEFAULT_PORTS.vnc;
    return;
  }
  if (/^rdp:\/\//i.test(raw)) {
    setSessionProtocolUI("rdp");
    el("sess-host").value = raw.replace(/^rdp:\/\//i, "");
    el("sess-port").value = DEFAULT_PORTS.rdp;
    return;
  }
  if (/^(?:COM\d+|\/dev\/tty\S+)$/i.test(raw)) {
    setSessionProtocolUI("serial");
    el("sess-port").value = DEFAULT_PORTS.serial;
    return;
  }
  const proto = el("session-form").querySelector('input[name="protocol"]').value;
  if (proto !== "ssh") return;
  const parsed = parseSshCommand(raw);
  if (!parsed) return;
  el("sess-host").value = parsed.host;
  if (parsed.user) el("sess-user").value = parsed.user;
  if (parsed.port) el("sess-port").value = String(parsed.port);
  if (parsed.jump) el("sess-jump").value = parsed.jump;
  if (!el("sess-name").value.trim()) el("sess-name").value = parsed.host.split(".")[0];
  if (parsed.keyHint && !state.pendingPem) resetPemPicker(parsed.keyHint);
  M3X.toast({ message: `Extracted ${parsed.user ? `${parsed.user}@` : ""}${parsed.host}` });
});

el("lp-endpoint").addEventListener("input", () => {
  const hint = el("lp-lan-hint");
  const lan = parseLanEndpoint(el("lp-endpoint").value);
  if (lan) {
    hint.textContent = `LAN VM detected (${lan.host}) — Connect will route through your local 127.0.0.1:7681 bridge via SSH.`;
    hint.hidden = false;
  } else {
    hint.hidden = true;
  }
});

el("find-vms-btn").addEventListener("click", discoverAndRenderVms);
el("sess-cancel-edit-btn").addEventListener("click", resetSessionForm);

for (const chip of el("aws-os-chips").querySelectorAll("[data-os-user]")) {
  chip.addEventListener("click", () => {
    el("sess-user").value = chip.dataset.osUser;
    if (chip.dataset.vmPreset) {
      el("sess-folder").value = "Local VMs";
      el("sess-advanced").open = true;
    }
    M3X.toast({ message: `Username set to ${chip.dataset.osUser}` });
  });
}

const pemDrop = el("pem-dropzone");
pemDrop.addEventListener("click", (ev) => {
  if (ev.target.closest("#pem-clear-btn")) return;
  el("pem-file-input").click();
});
pemDrop.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" || ev.key === " ") {
    ev.preventDefault();
    el("pem-file-input").click();
  }
});
pemDrop.addEventListener("dragover", (ev) => {
  ev.preventDefault();
  pemDrop.classList.add("term-drop-active");
});
pemDrop.addEventListener("dragleave", () => pemDrop.classList.remove("term-drop-active"));
pemDrop.addEventListener("drop", (ev) => {
  ev.preventDefault();
  pemDrop.classList.remove("term-drop-active");
  stagePemFile(ev.dataTransfer?.files?.[0]);
});
el("pem-file-input").addEventListener("change", (ev) => stagePemFile(ev.target.files?.[0]));
el("pem-clear-btn").addEventListener("click", () => resetPemPicker());

el("key-paste-toggle-btn").addEventListener("click", () => {
  const wrap = el("key-paste-wrap");
  wrap.hidden = !wrap.hidden;
  if (!wrap.hidden) el("key-paste-area").focus();
});

el("key-paste-apply-btn").addEventListener("click", async () => {
  const raw = el("key-paste-area").value.trim();
  if (!raw) return;
  const bytes = new TextEncoder().encode(raw);
  const name = raw.startsWith("PuTTY-User-Key-File") ? "pasted.ppk" : "pasted.pem";
  await stageKeyBytes(bytes, name);
  el("key-paste-wrap").hidden = true;
  el("key-paste-area").value = "";
});

el("key-local-scan-btn").addEventListener("click", async () => {
  if (!shadow.isConnected()) {
    M3X.toast({ message: "Connect to your local terminal bridge first" });
    return;
  }
  try {
    const keys = await shadow.listLocalKeys();
    const wrap = el("local-keys-wrap");
    const row = el("local-keys-chips");
    row.textContent = "";
    if (!keys.length) {
      wrap.hidden = true;
      M3X.toast({ message: "No existing private keys found in ~/.ssh" });
      return;
    }
    for (const k of keys) {
      const chip = M3X.el(
        "button",
        { type: "button", className: "m3-chip m3-chip--assist m3-state-layer", "data-m3-ripple": "" },
        [M3X.el("span", { className: "m3-chip__label" }, [k.name])]
      );
      chip.addEventListener("click", () => {
        state.pendingPem = null;
        state.pendingLocalKey = k;
        el("pem-dropzone").classList.add("has-key");
        el("pem-drop-label").textContent = `Local ~/.ssh key: ${k.name}`;
        el("pem-clear-btn").hidden = false;
        wrap.hidden = true;
        M3X.toast({ message: `Selected ~/.ssh/${k.name}` });
      });
      row.appendChild(chip);
    }
    wrap.hidden = false;
    M3X.init(row);
  } catch (err) {
    M3X.toast({ message: `Key scan failed: ${err.message}` });
  }
});

el("keypass-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const pw = el("keypass-input").value;
  el("keypass-input").value = "";
  const resolve = state.pendingKeyPass;
  state.pendingKeyPass = null;
  M3X.closeDialog("#keypass-dialog", "ok");
  if (resolve) resolve(pw);
});

el("keypass-dialog").addEventListener("m3x:dialog-close", () => {
  if (state.pendingKeyPass) {
    const resolve = state.pendingKeyPass;
    state.pendingKeyPass = null;
    resolve("");
  }
});

el("doctor-close-btn").addEventListener("click", () => {
  el("doctor-banner").hidden = true;
});

el("hostkey-trust-btn").addEventListener("click", async () => {
  const pending = state.pendingHostKey;
  if (!pending) return;
  state.pendingHostKey = null;
  M3X.closeDialog("#hostkey-dialog", "trust");
  try {
    await shadow.trustHostKey(pending.keyLine);
    M3X.toast({ message: "Server fingerprint trusted in known_hosts" });
    runAwsDoctor(pending.sess);
  } catch (err) {
    showDoctor("fail", err.message);
  }
});

el("session-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = ev.currentTarget;
  const data = new FormData(form);
  const editId = String(data.get("editId") || "");
  const existing = editId ? state.sessions.find((s) => s.id === editId) : null;
  const protocol = String(data.get("protocol") || "ssh");
  const rawHost = String(data.get("host") || "").trim();
  const parsed = protocol === "ssh" ? parseSshCommand(rawHost) : null;

  const sess = {
    id: existing?.id || `s-${Date.now()}`,
    protocol,
    folder: String(data.get("folder") || "Cloud & Servers").trim(),
    name: String(data.get("name") || "").trim(),
    host: parsed ? parsed.host : rawHost,
    port: parsed?.port || Number(data.get("port") || DEFAULT_PORTS[protocol] || 22),
    user: String(data.get("user") || parsed?.user || "").trim(),
    jump: String(data.get("jump") || parsed?.jump || "").trim(),
    alias: existing?.alias || "",
    keyName: existing?.keyName || "",
    keyManaged: existing?.keyManaged || false,
    certName: existing?.certName || "",
  };
  if (!sess.name) return;

  if (protocol === "ssh" && (state.pendingPem || state.pendingLocalKey || state.pendingCert)) {
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to your local terminal bridge first so WebTerm can configure your key on disk" });
      return;
    }
    const saveBtn = el("sess-save-btn");
    saveBtn.disabled = true;
    try {
      const alias = sess.alias || makeSshAlias(sess.name, sess.host);
      await shadow.installSshKeyAndConfig({
        alias,
        host: sess.host,
        user: sess.user,
        port: sess.port,
        jump: sess.jump,
        keyName: state.pendingPem?.name || "",
        keyBase64: state.pendingPem?.b64 || "",
        hostConvert: state.pendingPem?.hostConvert || "",
        passphrase: state.pendingPem?.passphrase || "",
        identityFile: state.pendingLocalKey?.path || "",
        certName: state.pendingCert?.name || "",
        certBase64: state.pendingCert?.b64 || "",
      });
      sess.alias = alias;
      if (state.pendingPem || state.pendingLocalKey) {
        sess.keyName = state.pendingPem?.name || state.pendingLocalKey?.name || "";
        sess.keyManaged = Boolean(state.pendingPem);
      }
      if (state.pendingCert) sess.certName = state.pendingCert.name;
      M3X.toast({ message: `Key configured & saved as SSH alias "${alias}"` });
    } catch (err) {
      M3X.toast({ message: err.message });
      saveBtn.disabled = false;
      return;
    }
    saveBtn.disabled = false;
  }

  if (existing) {
    Object.assign(existing, sess);
  } else {
    state.sessions.push(sess);
  }
  persistWorkspace(SESSIONS_KEY, state.sessions);
  renderSessions();
  renderPinnedSessions();
  resetSessionForm();

  if (protocol === "ssh" && shadow.isConnected() && sess.host) {
    runAwsDoctor(sess);
  } else {
    M3X.toast({ message: existing ? `Updated "${sess.name}"` : `Saved "${sess.name}"` });
  }
});

el("tunnel-type-group").addEventListener("m3:change", (ev) => {
  const type = ev.detail?.value || ev.detail?.values?.[0] || "L";
  el("tunnel-form").querySelector('input[name="type"]').value = type;
});

el("tunnel-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const data = new FormData(ev.currentTarget);
  const tun = {
    id: `t-${Date.now()}`,
    type: String(data.get("type") || "L"),
    name: String(data.get("name") || "").trim(),
    sshHost: String(data.get("sshHost") || "").trim(),
    sshUser: String(data.get("sshUser") || "").trim(),
    localPort: Number(data.get("localPort") || 0),
    remoteHost: String(data.get("remoteHost") || "127.0.0.1").trim(),
    remotePort: Number(data.get("remotePort") || 0),
  };
  if (!tun.name || !tun.sshHost) return;
  state.tunnels.push(tun);
  persistWorkspace(TUNNELS_KEY, state.tunnels);
  renderTunnels();
  ev.currentTarget.reset();
  M3X.toast({ message: `Added tunnel "${tun.name}"` });
});

el("files-mode-group").addEventListener("m3:change", (ev) => {
  const mode = ev.detail?.value || ev.detail?.values?.[0] || "local";
  state.fileMode = mode;
  el("sftp-target-box").hidden = mode !== "sftp";
  if (mode === "sftp" && !el("sftp-target").value.trim()) {
    const sshSess = state.sessions.find((s) => s.protocol === "ssh" && s.host);
    if (sshSess) {
      el("sftp-target").value = sshSess.alias || (sshSess.user ? `${sshSess.user}@${sshSess.host}` : sshSess.host);
      el("sftp-port").value = String(sshSess.port || 22);
    }
    el("cwd-input").value = "~";
  }
});

el("files-sheet").addEventListener("m3x:sheet-open", () => {
  if (state.fileMode === "local" || el("sftp-target").value.trim()) {
    refreshFileList(el("cwd-input").value || state.cwd);
  }
});
el("refresh-fs-btn").addEventListener("click", () => refreshFileList(el("cwd-input").value));
el("save-file-btn").addEventListener("click", async () => {
  if (!state.activeFile) return;
  try {
    if (state.fileMode === "sftp") {
      await shadow.writeRemoteFileText(el("sftp-target").value, Number(el("sftp-port").value) || 22, state.activeFile, el("editor-area").value);
    } else {
      await shadow.writeFileText(state.activeFile, el("editor-area").value);
    }
    M3X.toast({ message: `Saved ${state.activeFile.split(/[\\/]/).pop()}` });
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

const dropzone = el("files-dropzone");
dropzone.addEventListener("dragover", (ev) => {
  ev.preventDefault();
  dropzone.classList.add("term-drop-active");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("term-drop-active"));
dropzone.addEventListener("drop", async (ev) => {
  ev.preventDefault();
  dropzone.classList.remove("term-drop-active");
  const file = ev.dataTransfer?.files?.[0];
  if (!file || !state.cwd) return;
  const sep = state.cwd.includes("\\") ? "\\" : "/";
  const dest = `${state.cwd.replace(/[\\/]+$/, "")}${sep}${file.name}`;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    if (state.fileMode === "sftp") {
      await shadow.writeRemoteFileBase64(el("sftp-target").value, Number(el("sftp-port").value) || 22, dest, btoa(bin));
    } else {
      await shadow.writeFileBase64(dest, btoa(bin));
    }
    M3X.toast({ message: `Uploaded ${file.name}` });
    refreshFileList(state.cwd);
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

el("selftest-shell-group").addEventListener("m3:change", (ev) => {
  const kind = ev.detail?.value || ev.detail?.values?.[0];
  if (kind) syncTestShellSelector(kind);
});
el("settings-sheet").addEventListener("m3x:sheet-open", () => {
  const pane = state.panes.get(state.activePaneId);
  if (pane && !state.testAbort) syncTestShellSelector(pane.shellKind);
});

el("run-selftest-btn").addEventListener("click", startSelfTest);
el("rail-new-pane-btn").addEventListener("click", () => spawnPane());
el("disconnect-btn").addEventListener("click", () => disconnectAll(true));
el("record-macro-btn").addEventListener("click", toggleMacroRecording);

el("mon-toggle-btn").addEventListener("click", () => {
  state.monitorPaused = !state.monitorPaused;
  el("mon-toggle-label").textContent = state.monitorPaused ? "Resume" : "Pause";
});

el("snippet-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const data = new FormData(ev.currentTarget);
  const name = String(data.get("name") || "").trim();
  const cmd = String(data.get("cmd") || "").trim();
  if (!name || !cmd) return;
  state.snippets.unshift({ name, cmd });
  persistWorkspace(SNIPPETS_KEY, state.snippets);
  renderSnippets();
  ev.currentTarget.reset();
  M3X.toast({ message: `Saved "${name}"` });
});

el("preview-dialog").addEventListener("m3x:dialog-open", () => populatePreviewVmSelect());
el("preview-dialog").addEventListener("m3x:dialog-close", () => tunnelMgr.stop(PREVIEW_TUNNEL_ID));

el("preview-forward-btn").addEventListener("click", () => {
  const selectedId = el("preview-vm-input").value;
  const sess = state.sessions.find((s) => s.id === selectedId);
  const port = Number(el("preview-vm-port").value);
  if (!sess) {
    M3X.toast({ message: "Add a VM or SSH session first" });
    return;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    M3X.toast({ message: "Enter a valid port (1–65535)" });
    return;
  }
  try {
    tunnelMgr.start(
      {
        id: PREVIEW_TUNNEL_ID,
        type: "L",
        sshHost: sess.alias || sess.host,
        sshUser: sess.alias ? "" : (sess.user || ""),
        sshPort: sess.port || 22,
        localPort: port,
        remoteHost: "127.0.0.1",
        remotePort: port,
      },
      state.wsUrl,
      state.authToken
    );
    const localUrl = `[http://127.0.0.1](http://127.0.0.1):${port}/`;
    el("preview-url").value = localUrl;
    M3X.toast({ message: `Forwarding ${sess.name}:${port} → ${localUrl}` });
    setTimeout(() => {
      el("preview-frame").src = localUrl;
    }, PREVIEW_BOOT_DELAY_MS);
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

el("preview-go-btn").addEventListener("click", () => {
  const raw = el("preview-url").value.trim();
  if (raw) el("preview-frame").src = raw;
});
el("preview-tab-btn").addEventListener("click", () => {
  const raw = el("preview-url").value.trim();
  if (raw) window.open(raw, "_blank", "noopener,noreferrer");
});

for (const btn of document.querySelectorAll("[data-copy-target]")) {
  btn.addEventListener("click", async () => {
    const target = document.querySelector(btn.dataset.copyTarget);
    if (!target) return;
    try {
      await navigator.clipboard.writeText(target.textContent);
      M3X.toast({ message: "Command copied" });
    } catch {
      M3X.toast({ message: "Copy blocked by browser" });
    }
  });
}

el("nettool-group").addEventListener("m3:change", (ev) => {
  const tool = ev.detail?.value || ev.detail?.values?.[0] || "ping";
  el("nettool-form").querySelector('input[name="tool"]').value = tool;
  el("nettool-host-row").hidden = tool === "listen";
  el("nettool-port-wrap").hidden = tool !== "port";
});

el("nettool-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const data = new FormData(ev.currentTarget);
  const btn = el("run-nettool-btn");
  btn.disabled = true;
  el("nettool-output").textContent = "Running...";
  try {
    el("nettool-output").textContent = await shadow.runNetTool(
      String(data.get("tool") || "ping"),
      String(data.get("host") || ""),
      Number(data.get("port") || 443)
    );
  } catch (err) {
    el("nettool-output").textContent = `Error: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
});

el("vault-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const pw = el("vault-password").value;
  try {
    if (!hasVault() || state.vaultKey) {
      const { key, saltB64 } = await createVault(pw, currentVaultPayload());
      state.vaultKey = key;
      state.vaultSalt = saltB64;
      wipePlaintextKeys(PLAINTEXT_KEYS);
      refreshVaultUI();
      resetVaultIdleTimer();
      M3X.toast({ message: "Vault encrypted with AES-256-GCM" });
    } else {
      await handleVaultUnlock(pw);
    }
    el("vault-password").value = "";
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

el("vault-lock-btn").addEventListener("click", () => lockVaultSession(false));

el("vault-export-btn").addEventListener("click", () => {
  try {
    downloadTextFile("webterm-backup.vault.json", exportVaultJson());
    M3X.toast({ message: "Encrypted vault backup downloaded" });
  } catch (err) {
    M3X.toast({ message: err.message });
  }
});

el("vault-import-btn").addEventListener("click", () => el("vault-import-input").click());
el("vault-import-input").addEventListener("change", async (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  try {
    importVaultJson(await file.text());
    lockVaultSession(false);
    M3X.toast({ message: "Backup imported — enter master password to unlock" });
  } catch (err) {
    M3X.toast({ message: err.message });
  } finally {
    ev.target.value = "";
  }
});

el("vnc-connect-btn").addEventListener("click", () => {
  connectVnc(el("vnc-url").value.trim(), el("vnc-pass").value);
});
el("vnc-cad-btn").addEventListener("click", () => state.vncRfb?.sendCtrlAltDel());
el("vnc-dialog").addEventListener("m3x:dialog-close", disconnectVnc);

for (const evt of ["pointerdown", "keydown"]) {
  document.addEventListener(evt, resetVaultIdleTimer, { passive: true });
}

document.addEventListener("m3-theme-controller:change", () => {
  requestAnimationFrame(() => {
    for (const pane of state.panes.values()) {
      pane.adapter.applyTheme();
    }
  });
});
