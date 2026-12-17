import M3X from "https://m3x.umer.ai/cdn/v1/m3x.esm.min.js";
import { Terminal } from "https://cdn.jsdelivr.net/npm/@xterm/xterm@6.0.0/+esm";
import { FitAddon } from "https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.11.0/+esm";
import { WebglAddon } from "https://cdn.jsdelivr.net/npm/@xterm/addon-webgl@0.19.0/+esm";
import {
  CREDIT_STEP,
  LANE_CTRL,
  LANE_FS,
  LANE_PTY,
  LANE_STATS,
  LANE_TUNNEL,
  decodeFrame,
  decodeJsonPayload,
  encodeFrame,
  parseShellSignals,
} from "./protocol.js";
import { startE2EEHandshake } from "./crypto.js";

const DEFAULT_LOCAL_URL = "ws://127.0.0.1:7681/ws";
const DEFAULT_RELAY_URL = "wss://webterm-tower.workers.dev/relay";
const CONNECTION_GUARDED_IDS = [
  "rail-new-pane-btn",
  "rail-files-btn",
  "rail-preview-btn",
  "mob-files-btn",
  "mob-preview-btn",
  "new-pane-btn",
  "broadcast-btn",
  "kill-trigger-btn",
  "profile-trigger",
];

const el = (id) => document.getElementById(id);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

M3X.initTheme();
M3X.init(document);

const state = {
  ws: null,
  e2ee: null,
  panes: new Map(),
  broadcast: false,
  reqId: 1,
  cwd: "",
  activeFile: "",
};

function readTerminalTheme() {
  const styles = getComputedStyle(document.documentElement);
  return {
    background: styles.getPropertyValue("--md-sys-color-surface-container-lowest").trim(),
    foreground: styles.getPropertyValue("--md-sys-color-on-surface").trim(),
    cursor: styles.getPropertyValue("--md-sys-color-primary").trim(),
  };
}

// Swappable terminal adapter so xterm.js can be swapped for ghostty-web in one place.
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
    // Fallback to canvas renderer if WebGL is unavailable.
  }
  fit.fit();
  term.onData(onData);
  const ro = new ResizeObserver(() => {
    fit.fit();
    onResize(term.cols, term.rows);
  });
  ro.observe(hostEl);
  return {
    write: (bytes) => term.write(bytes),
    applyTheme: () => {
      term.options.theme = readTerminalTheme();
    },
    dispose: () => {
      ro.disconnect();
      term.dispose();
    },
  };
}

async function sendFrame(lane, sessionId, payload) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
  let bytes = encodeFrame(lane, sessionId, payload);
  if (state.e2ee) {
    bytes = await state.e2ee.seal(bytes);
  }
  state.ws.send(bytes);
}

function setConnectedUI(connected, label) {
  el("status-dot").classList.toggle("is-online", connected);
  const badge = el("host-badge");
  badge.textContent = label;
  badge.classList.toggle("m3-badge--primary", connected);
  badge.classList.toggle("m3-badge--tonal", !connected);
  for (const id of CONNECTION_GUARDED_IDS) {
    el(id).disabled = !connected;
  }
}

async function connect(mode, endpoint, secret) {
  if (state.ws) state.ws.close();
  state.e2ee = null;

  const url = new URL(endpoint);
  if (mode === "local") {
    url.searchParams.set("token", secret);
  } else {
    url.searchParams.set("role", "client");
    url.searchParams.set("code", secret.toUpperCase());
  }

  const ws = new WebSocket(url.toString());
  ws.binaryType = "arraybuffer";
  state.ws = ws;
  setConnectedUI(false, "Connecting...");

  ws.addEventListener("open", async () => {
    try {
      if (mode === "relay") {
        setConnectedUI(false, "E2EE Handshake...");
        state.e2ee = await startE2EEHandshake(ws, secret.toUpperCase());
      }
      const modeLabel = mode === "relay" ? "Teleport E2EE" : "Direct Localhost";
      setConnectedUI(true, modeLabel);
      M3X.toast({ message: `Connected (${modeLabel})` });
      await sendFrame(LANE_STATS, 0, {});
    } catch (err) {
      setConnectedUI(false, "Handshake failed");
      M3X.toast({ message: err.message });
      ws.close();
    }
  });

  ws.addEventListener("message", async (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    try {
      const raw = state.e2ee ? await state.e2ee.open(ev.data) : new Uint8Array(ev.data);
      handleIncomingFrame(decodeFrame(raw));
    } catch (err) {
      setConnectedUI(false, "Crypto error");
      M3X.toast({ message: `Crypto error: ${err.message}` });
      ws.close();
    }
  });

  ws.addEventListener("close", () => {
    setConnectedUI(false, "Disconnected");
  });
}

function populateProfiles(profiles) {
  const listbox = el("profile-listbox");
  listbox.textContent = "";
  profiles.forEach((profile, index) => {
    const opt = M3X.el(
      "li",
      {
        className: "m3-select__option",
        role: "option",
        "data-value": profile,
        "aria-selected": String(index === 0),
      },
      [M3X.el("span", { className: "m3-select__option-text" }, [profile])]
    );
    listbox.appendChild(opt);
  });
  const select = M3X.getInstance(el("profile-select"), "select");
  if (select) {
    select.refresh();
    if (profiles.length > 0) select.value = profiles[0];
  }
}

function handleIncomingFrame(frame) {
  if (frame.lane === LANE_PTY) {
    const pane = state.panes.get(frame.session);
    if (!pane) return;
    pane.adapter.write(frame.payload);
    pane.unacked += frame.payload.byteLength;
    if (pane.unacked >= CREDIT_STEP) {
      const grant = pane.unacked;
      pane.unacked = 0;
      sendFrame(LANE_CTRL, frame.session, { op: "credit", bytes: grant });
    }
    for (const sig of parseShellSignals(textDecoder.decode(frame.payload))) {
      if (sig.kind === "osc133" && sig.code === "D") {
        pane.statusEl.textContent = sig.exit === 0 ? "OK" : `ERR ${sig.exit}`;
      }
      if (sig.kind === "cwd") {
        state.cwd = sig.path;
        el("cwd-input").value = sig.path;
      }
    }
    return;
  }

  const msg = decodeJsonPayload(frame.payload);
  if (frame.lane === LANE_STATS) {
    el("host-badge").textContent = `${msg.hostname} (${msg.os}/${msg.arch})`;
    state.cwd = msg.home || "";
    el("cwd-input").value = state.cwd;
    populateProfiles(msg.profiles || []);
    if (state.panes.size === 0) spawnPane();
    return;
  }

  if (frame.lane === LANE_CTRL) {
    if (msg.op === "spawned") {
      mountPane(msg.id, msg.profile || "shell", msg.pid);
    } else if (msg.op === "exit") {
      removePane(msg.id);
    } else if (msg.op === "error") {
      M3X.toast({ message: msg.error });
    }
    return;
  }

  if (frame.lane === LANE_FS) {
    renderFSResponse(msg);
    return;
  }

  if (frame.lane === LANE_TUNNEL) {
    if (msg.error) {
      M3X.toast({ message: msg.error });
      return;
    }
    el("preview-frame").srcdoc = atob(msg.body || "");
  }
}

function spawnPane() {
  const select = M3X.getInstance(el("profile-select"), "select");
  sendFrame(LANE_CTRL, 0, {
    op: "spawn",
    profile: select ? select.value : "",
    cwd: state.cwd,
    cols: 100,
    rows: 28,
  });
}

function mountPane(id, profile, pid) {
  el("empty-state").hidden = true;

  const statusEl = M3X.el("span", { className: "m3-badge m3-badge--text m3-badge--tonal" }, ["READY"]);
  const closeBtn = M3X.el(
    "button",
    {
      type: "button",
      className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs",
      "aria-label": `Close pane ${id}`,
    },
    ["×"]
  );
  const titleEl = M3X.el("span", { className: "m3-label-large" }, [`#${id} · ${profile} (PID ${pid})`]);
  const bar = M3X.el("div", { className: "term-pane__bar" }, [
    M3X.el("div", { className: "term-pane__meta" }, [titleEl, statusEl]),
    closeBtn,
  ]);
  const body = M3X.el("div", { className: "term-pane__body" });
  const card = M3X.el("article", { className: "term-pane" }, [bar, body]);

  el("pane-grid").appendChild(card);
  M3X.init(card);

  const adapter = createTerminalAdapter(
    body,
    (data) => {
      const bytes = textEncoder.encode(data);
      if (state.broadcast) {
        for (const sid of state.panes.keys()) {
          sendFrame(LANE_PTY, sid, bytes);
        }
      } else {
        sendFrame(LANE_PTY, id, bytes);
      }
    },
    (cols, rows) => sendFrame(LANE_CTRL, id, { op: "resize", cols, rows })
  );

  closeBtn.addEventListener("click", () => {
    sendFrame(LANE_CTRL, id, { op: "close" });
    removePane(id);
  });

  state.panes.set(id, { card, adapter, statusEl, unacked: 0 });
}

function removePane(id) {
  const pane = state.panes.get(id);
  if (!pane) return;
  pane.adapter.dispose();
  pane.card.remove();
  state.panes.delete(id);
  if (state.panes.size === 0) el("empty-state").hidden = false;
}

function listDir(path) {
  sendFrame(LANE_FS, state.reqId++, { op: "list", path });
}

function createFileRow(label, supporting, onClick) {
  const btn = M3X.el(
    "button",
    { type: "button", className: "m3-list-item__action", "data-m3-ripple": "" },
    [
      M3X.el("span", { className: "m3-list-item__content" }, [
        M3X.el("span", { className: "m3-list-item__headline" }, [label]),
        ...(supporting ? [M3X.el("span", { className: "m3-list-item__supporting" }, [supporting])] : []),
      ]),
    ]
  );
  btn.addEventListener("click", onClick);
  return M3X.el(
    "li",
    { className: `m3-list-item ${supporting ? "m3-list-item--two-line" : "m3-list-item--one-line"}` },
    [btn]
  );
}

function renderFSResponse(msg) {
  if (msg.op === "error") {
    M3X.toast({ message: msg.error });
    return;
  }
  if (msg.op === "list") {
    state.cwd = msg.path;
    el("cwd-input").value = msg.path;
    const list = el("file-list");
    list.textContent = "";
    list.appendChild(createFileRow("..", "Parent directory", () => listDir(`${msg.path}/..`)));
    for (const entry of msg.entries || []) {
      const fullPath = `${msg.path}/${entry.name}`;
      const sub = entry.isDir ? "Folder" : `${entry.size} B`;
      list.appendChild(
        createFileRow(entry.name, sub, () => {
          if (entry.isDir) {
            listDir(fullPath);
          } else {
            sendFrame(LANE_FS, state.reqId++, { op: "read", path: fullPath });
          }
        })
      );
    }
    M3X.init(list);
  } else if (msg.op === "read") {
    state.activeFile = msg.path;
    el("editor-path").textContent = msg.path.split(/[\\/]/).pop();
    el("editor-area").value = atob(msg.content || "");
    el("editor-box").hidden = false;
  } else if (msg.op === "written") {
    M3X.toast({ message: `Saved ${msg.path.split(/[\\/]/).pop()}` });
  }
}

el("mode-select").addEventListener("m3:change", (ev) => {
  el("endpoint-input").value = ev.detail.value === "local" ? DEFAULT_LOCAL_URL : DEFAULT_RELAY_URL;
});

el("connect-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const data = new FormData(ev.currentTarget);
  M3X.closeDialog("#connect-dialog", "connect");
  connect(String(data.get("mode") || "local"), String(data.get("endpoint") || "").trim(), String(data.get("secret") || "").trim());
});

el("new-pane-btn").addEventListener("click", spawnPane);
el("rail-new-pane-btn").addEventListener("click", spawnPane);

el("broadcast-btn").addEventListener("m3-chip:change", (ev) => {
  state.broadcast = Boolean(ev.detail.selected);
  M3X.toast({ message: state.broadcast ? "Broadcast enabled for all panes" : "Broadcast disabled" });
});

el("files-sheet").addEventListener("m3x:sheet-open", () => {
  if (state.ws && state.ws.readyState === WebSocket.OPEN) {
    listDir(el("cwd-input").value);
  }
});
el("refresh-fs-btn").addEventListener("click", () => listDir(el("cwd-input").value));

el("save-file-btn").addEventListener("click", () => {
  if (!state.activeFile) return;
  sendFrame(LANE_FS, state.reqId++, {
    op: "write",
    path: state.activeFile,
    content: btoa(el("editor-area").value),
  });
});

el("preview-go-btn").addEventListener("click", () => {
  sendFrame(LANE_TUNNEL, state.reqId++, {
    port: Number(el("preview-port").value),
    method: "GET",
    path: el("preview-path").value || "/",
  });
});

el("confirm-kill-btn").addEventListener("click", () => {
  sendFrame(LANE_CTRL, 0, { op: "kill_agent" });
  M3X.toast({ message: "Kill signal sent to Spy agent" });
});

document.addEventListener("m3-theme-controller:change", () => {
  requestAnimationFrame(() => {
    for (const pane of state.panes.values()) {
      pane.adapter.applyTheme();
    }
  });
});
