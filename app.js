import M3X from "https://m3x.umer.ai/cdn/v1/m3x.esm.min.js";
import { Terminal } from "https://cdn.jsdelivr.net/npm/@xterm/xterm@6.0.0/+esm";
import { FitAddon } from "https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.11.0/+esm";
import { WebglAddon } from "https://cdn.jsdelivr.net/npm/@xterm/addon-webgl@0.19.0/+esm";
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
  parseShellExit,
} from "./protocol.js";
import { detectShellKind, getCheckDefinitions, runSelfTestSuite } from "./selftest.js";

const DEFAULT_LOCAL_URL = "ws://127.0.0.1:7681/ws";
const DEFAULT_TUNNEL_URL = "wss://your-tunnel.trycloudflare.com/ws";
const SNIPPET_STORE_KEY = "webterm.snippets.v1";
const CONNECTION_GUARDED_IDS = [
  "rail-new-pane-btn",
  "rail-selftest-btn",
  "rail-snippets-btn",
  "mob-selftest-btn",
  "mob-snippets-btn",
];
const DEFAULT_SNIPPETS = [
  { name: "Git status", cmd: "git status -sb" },
  { name: "Git branch graph", cmd: "git log --oneline --graph --decorate --color -n 10" },
  { name: "Git pull rebase", cmd: "git pull --rebase" },
  { name: "Listening ports (Win)", cmd: "netstat -ano | findstr LISTENING" },
  { name: "Listening ports (Unix)", cmd: "lsof -i -P -n | grep LISTEN" },
  { name: "Flush DNS (Win)", cmd: "Clear-DnsClientCache" },
  { name: "Expose port 3000", cmd: "cloudflared tunnel --url http://127.0.0.1:3000" },
];

const el = (id) => document.getElementById(id);

M3X.initTheme();
M3X.init(document);

const state = {
  wsUrl: "",
  authToken: "",
  hostLabel: "",
  nextPaneId: 1,
  activePaneId: null,
  panes: new Map(),
  broadcast: false,
  snippets: loadSnippets(),
  testShell: detectClientDefaultShell(),
  testAbort: null,
};

function detectClientDefaultShell() {
  const ua = navigator.userAgent.toLowerCase();
  return ua.includes("windows") ? "powershell" : "unix";
}

function selectInitialOsTab() {
  const ua = navigator.userAgent.toLowerCase();
  const idx = ua.includes("mac") ? 1 : ua.includes("linux") ? 2 : 0;
  M3X.getInstance(el("setup-tabs"), "tabs")?.select(idx);
}

function loadSnippets() {
  try {
    const saved = JSON.parse(localStorage.getItem(SNIPPET_STORE_KEY) || "null");
    if (Array.isArray(saved) && saved.length > 0) return saved;
  } catch {
    // Storage unavailable under strict tracking prevention.
  }
  return [...DEFAULT_SNIPPETS];
}

function saveSnippets(list) {
  try {
    localStorage.setItem(SNIPPET_STORE_KEY, JSON.stringify(list));
  } catch {
    // Ignore blocked storage; snippets stay active for this session.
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
    write: (bytes, cb) => term.write(bytes, cb),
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

function setConnectedUI(connected, label) {
  el("host-pill").classList.toggle("is-online", connected);
  el("host-badge").textContent = label;
  el("session-bar").hidden = !connected;
  el("header-connect-btn").hidden = !connected;
  el("disconnect-btn").hidden = !connected;
  el("launchpad").hidden = connected;
  el("pane-grid").hidden = !connected;

  for (const id of CONNECTION_GUARDED_IDS) {
    el(id).disabled = !connected;
  }
}

function focusPane(id) {
  state.activePaneId = id;
  for (const [paneId, pane] of state.panes.entries()) {
    pane.card.classList.toggle("is-focused", paneId === id);
  }
}

function sendInputToPane(pane, text) {
  if (pane.ws.readyState !== WebSocket.OPEN) return;
  pane.ws.send(encodeCommand(CMD_INPUT, text));
}

function dispatchInput(sourceId, text) {
  if (state.broadcast) {
    for (const pane of state.panes.values()) {
      sendInputToPane(pane, text);
    }
    return;
  }
  const target = state.panes.get(sourceId);
  if (target) sendInputToPane(target, text);
}

function openHost(rawEndpoint, credential) {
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
  spawnPane();
}

function spawnPane() {
  if (!state.wsUrl) return;
  const id = state.nextPaneId++;

  const titleEl = M3X.el("span", { className: "m3-label-large" }, [`#${id} · ${state.hostLabel}`]);
  const statusEl = M3X.el("span", { className: "m3-badge m3-badge--text m3-badge--tonal" }, ["CONNECTING"]);
  const closeBtn = M3X.el(
    "button",
    {
      type: "button",
      className: "m3-icon-button m3-icon-button--standard m3-icon-button--xs term-pane__close",
      "aria-label": `Close pane ${id}`,
    },
    ["×"]
  );
  const bar = M3X.el("div", { className: "term-pane__bar" }, [
    M3X.el("div", { className: "term-pane__meta" }, [titleEl, statusEl]),
    closeBtn,
  ]);
  const body = M3X.el("div", { className: "term-pane__body" });
  const card = M3X.el("article", { className: "term-pane" }, [bar, body]);

  setConnectedUI(true, state.hostLabel);
  el("pane-grid").appendChild(card);
  M3X.init(card);

  const ws = new WebSocket(state.wsUrl, [TTYD_SUBPROTOCOL]);
  ws.binaryType = "arraybuffer";

  const pane = {
    id,
    ws,
    card,
    titleEl,
    statusEl,
    adapter: null,
    pendingBytes: 0,
    paused: false,
    shellKind: state.testShell,
    listeners: new Set(),
  };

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

  ws.addEventListener("open", () => {
    statusEl.textContent = "LIVE";
    ws.send(encodeInitFrame(state.authToken, pane.adapter.cols(), pane.adapter.rows()));
    pane.adapter.focus();
    focusPane(id);
  });

  ws.addEventListener("message", (ev) => {
    if (!(ev.data instanceof ArrayBuffer)) return;
    const frame = decodeServerFrame(ev.data);
    if (!frame) return;

    if (frame.cmd === SRV_OUTPUT) {
      const len = frame.payload.byteLength;
      pane.pendingBytes += len;
      // Pause ttyd stdout reads if massive output outpaces browser paint frames.
      if (!pane.paused && pane.pendingBytes >= FLOW_HIGH_WATER && ws.readyState === WebSocket.OPEN) {
        pane.paused = true;
        ws.send(encodeCommand(CMD_PAUSE));
      }
      pane.adapter.write(frame.payload, () => {
        pane.pendingBytes = Math.max(0, pane.pendingBytes - len);
        if (pane.paused && pane.pendingBytes <= FLOW_LOW_WATER && ws.readyState === WebSocket.OPEN) {
          pane.paused = false;
          ws.send(encodeCommand(CMD_RESUME));
        }
      });

      const chunkText = decodeText(frame.payload);
      for (const listener of pane.listeners) {
        listener(chunkText);
      }
      const exitCode = parseShellExit(chunkText);
      if (exitCode !== null) {
        statusEl.textContent = exitCode === 0 ? "OK" : `ERR ${exitCode}`;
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
    if (state.testAbort) {
      state.testAbort.abort();
      state.testAbort = null;
    }
    state.activePaneId = null;
    setConnectedUI(false, "Offline");
  } else if (state.activePaneId === id) {
    focusPane(state.panes.keys().next().value);
  }
}

function disconnectAll(notify = true) {
  if (state.testAbort) {
    state.testAbort.abort();
    state.testAbort = null;
  }
  for (const id of [...state.panes.keys()]) {
    removePane(id);
  }
  setConnectedUI(false, "Offline");
  if (notify) M3X.toast({ message: "Disconnected" });
}

function syncTestShellSelector(kind) {
  state.testShell = kind;
  const group = el("selftest-shell-group");
  for (const btn of group.querySelectorAll(".m3-button-group__item")) {
    const active = btn.dataset.value === kind;
    btn.setAttribute("aria-checked", String(active));
    btn.classList.toggle("is-selected", active);
  }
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
  for (const snippet of state.snippets) {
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
      M3X.closeSheet("#snippets-sheet");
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
    if (closeDialog) M3X.closeDialog("#connect-dialog", "connect");
    openHost(String(data.get("endpoint") || ""), String(data.get("secret") || ""));
  });
}

wireConnectForm("launchpad-form", "lp-endpoint", false);
wireConnectForm("connect-form", "dlg-endpoint", true);
selectInitialOsTab();
syncTestShellSelector(state.testShell);
renderSnippets();

el("selftest-shell-group").addEventListener("m3:change", (ev) => {
  const kind = ev.detail?.value || ev.detail?.values?.[0];
  if (kind) syncTestShellSelector(kind);
});

el("selftest-sheet").addEventListener("m3x:sheet-open", () => {
  const pane = state.panes.get(state.activePaneId);
  if (pane && !state.testAbort) syncTestShellSelector(pane.shellKind);
});

el("run-selftest-btn").addEventListener("click", startSelfTest);
el("new-pane-btn").addEventListener("click", spawnPane);
el("rail-new-pane-btn").addEventListener("click", spawnPane);
el("disconnect-btn").addEventListener("click", () => disconnectAll(true));

el("broadcast-btn").addEventListener("m3-chip:change", (ev) => {
  state.broadcast = Boolean(ev.detail.selected);
  M3X.toast({ message: state.broadcast ? "Broadcast enabled across all panes" : "Broadcast disabled" });
});

el("snippet-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const data = new FormData(ev.currentTarget);
  const name = String(data.get("name") || "").trim();
  const cmd = String(data.get("cmd") || "").trim();
  if (!name || !cmd) return;
  state.snippets.unshift({ name, cmd });
  saveSnippets(state.snippets);
  renderSnippets();
  ev.currentTarget.reset();
  M3X.toast({ message: `Saved "${name}"` });
});

el("preview-go-btn").addEventListener("click", () => {
  const raw = el("preview-url").value.trim();
  if (!raw) return;
  el("preview-frame").src = raw;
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

document.addEventListener("m3-theme-controller:change", () => {
  requestAnimationFrame(() => {
    for (const pane of state.panes.values()) {
      pane.adapter.applyTheme();
    }
  });
});
