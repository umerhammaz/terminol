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
  createTextDecoder,
  decodeServerFrame,
  decodeText,
  encodeCommand,
  encodeInitFrame,
  encodeResize,
  parseCwdSignal,
  parseShellExit,
  prepareBridgeProtocols,
} from "./protocol.js";
import {
  buildSessionCommand,
  createSyntaxHighlighter,
  createTranscript,
  downloadTextFile,
  isSafeLocalPath,
} from "./moba.js";
import { detectShellKind } from "./selftest.js";

const SESSION_CMD_DELAY_MS = 380;
const MAX_MACRO_BYTES = 16 * 1024;
const BYTES_PER_KB = 1024;
const DEFAULT_FONT_SIZE = 13;
const DEFAULT_SCROLLBACK = 2000;
const TRANSCRIPT_MAX_CHARS = 500000;
const DEFAULT_SSH_PORT = 22;
const ON_PREFIX_LEN = 2;
const DEFAULT_FONT_FAMILY = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const SVG_NS = "http://www.w3.org/2000/svg";
const TEXT_ENCODER = new TextEncoder();

export function initConsole(ctx) {
  const {
    M3X, el, iconBtn, state, shadow,
    SESSIONS_KEY, SNIPPETS_KEY, MACROS_KEY,
    persistWorkspace, persistSettings, refreshNavBadges,
    navigate, openSheet, closeSheet, setFieldValue, setFieldError,
    syncButtonGroup, openHost, setBtnLabel, readGroupValue,
    setChipSelected, makeId,
  } = ctx;
  const bootTimers = new Map();
  let nextPaneId = 1;
  let suppressChips = false;
  const setChipGuard = (val) => {
    suppressChips = val;
  };

  function mk(tag, cls = "", attrs = null, ...kids) {
    const node = M3X.el(tag, {});
    if (cls) node.className = cls;
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(ON_PREFIX_LEN).toLowerCase(), v);
        } else {
          node.setAttribute(k, v === true ? "" : String(v));
        }
      }
    }
    for (const kid of kids) {
      if (kid !== null && kid !== undefined && kid !== false) node.append(kid);
    }
    return node;
  }

  function setPaneStatus(target, text, tone = "m3-badge--tonal") {
    target.className = `m3-badge m3-badge--text ${tone}`;
    target.textContent = text;
  }

  function createCheckIcon() {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "m3-checkbox__icon");
    svg.setAttribute("viewBox", "0 0 18 18");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("class", "m3-checkbox__checkmark");
    path.setAttribute("d", "M3.75 9.25L7.25 12.75L14.25 5.75");
    svg.append(path);
    return svg;
  }

  function listRow(headline, supporting, onRun, trailingBtns) {
    const content = mk(
      "span",
      "m3-list-item__content",
      null,
      mk("span", "m3-list-item__headline", { text: headline }),
      mk("span", "m3-list-item__supporting", { text: supporting }),
    );
    const main = mk("button", "term-row-main", { type: "button", onClick: onRun }, content);
    const trailing = mk("span", "m3-list-item__trailing term-row-actions", null, ...trailingBtns);
    return mk("li", "m3-list-item m3-list-item--two-line", null, mk("div", "m3-list-item__action", null, main, trailing));
  }

  function readTerminalTheme() {
    const css = getComputedStyle(document.documentElement);
    const token = (name) => css.getPropertyValue(`--md-sys-color-${name}`).trim();
    return {
      background: token("surface-container-lowest"),
      foreground: token("on-surface"),
      cursor: token("primary"),
      selectionBackground: token("secondary-container"),
      red: token("error"),
      green: token("tertiary"),
      yellow: token("secondary"),
      blue: token("primary"),
      magenta: token("tertiary"),
      cyan: token("secondary"),
      brightBlack: token("outline"),
      white: token("on-surface-variant"),
    };
  }

  function createTerminalAdapter(hostEl, onData, onResize) {
    const term = new Terminal({
      cursorBlink: Boolean(state.settings.cursorBlink),
      fontSize: Number(state.settings.fontSize) || DEFAULT_FONT_SIZE,
      fontFamily: DEFAULT_FONT_FAMILY,
      scrollback: Number(state.settings.scrollback) || DEFAULT_SCROLLBACK,
      theme: readTerminalTheme(),
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(hostEl);
    let webgl = null;
    try {
      webgl = new WebglAddon();
      // Dispose on GPU reset so xterm falls back instead of rendering blank.
      webgl.onContextLoss(() => {
        try {
          webgl?.dispose();
        } catch {}
        webgl = null;
      });
      term.loadAddon(webgl);
    } catch {
      webgl = null;
    }
    const dataSub = term.onData(onData);
    const fit = () => {
      if (!hostEl.clientWidth || !hostEl.clientHeight) return;
      try {
        fitAddon.fit();
        if (term.cols > 0 && term.rows > 0) onResize(term.cols, term.rows);
      } catch {}
    };
    const ro = new ResizeObserver(fit);
    ro.observe(hostEl);
    fit();
    return {
      write: (data, cb) => term.write(data, cb),
      focus: () => term.focus(),
      fit,
      get cols() {
        return term.cols;
      },
      get rows() {
        return term.rows;
      },
      applySettings() {
        term.options.cursorBlink = Boolean(state.settings.cursorBlink);
        term.options.fontSize = Number(state.settings.fontSize) || DEFAULT_FONT_SIZE;
        term.options.scrollback = Number(state.settings.scrollback) || DEFAULT_SCROLLBACK;
        term.options.theme = readTerminalTheme();
        fit();
      },
      dispose() {
        ro.disconnect();
        dataSub.dispose();
        try {
          webgl?.dispose();
        } catch {}
        term.dispose();
      },
    };
  }

  function refitAll() {
    requestAnimationFrame(() => {
      for (const pane of state.panes.values()) pane.adapter.fit();
    });
  }

  function syncEmptyState() {
    const hasPanes = state.panes.size > 0;
    const emptyEl = el("console-empty");
    const gridEl = el("pane-grid");
    const monEl = el("monitor-bar");
    if (emptyEl) emptyEl.hidden = hasPanes;
    if (gridEl) gridEl.hidden = !hasPanes;
    if (monEl) monEl.hidden = !hasPanes;
  }

  function sendToPane(target, data) {
    const pane = typeof target === "object" ? target : state.panes.get(target);
    if (!pane || pane.ws?.readyState !== WebSocket.OPEN) return false;
    pane.ws.send(encodeCommand(CMD_INPUT, data));
    return true;
  }

  function setRecordUi(active) {
    const btn = el("console-record-btn");
    const lbl = el("console-record-label");
    if (btn) {
      btn.setAttribute("aria-pressed", String(active));
      btn.classList.toggle("is-selected", active);
      M3X.getInstance(btn, "button")?.setPressed?.(active);
    }
    if (lbl) lbl.textContent = active ? "Stop" : "Record";
  }

  function stopRecording(hitLimit) {
    state.recording = false;
    setRecordUi(false);
    const keys = state.recordedKeys;
    state.recordedKeys = "";
    if (!keys) {
      M3X.toast({ message: "Recording stopped (no keystrokes)" });
      return;
    }
    const macro = {
      id: makeId("m"),
      name: `Macro ${state.macros.length + 1}`,
      keys,
      createdAt: Date.now(),
    };
    state.macros.push(macro);
    persistWorkspace(MACROS_KEY, state.macros);
    renderMacros();
    const kb = MAX_MACRO_BYTES / BYTES_PER_KB;
    M3X.toast({
      message: hitLimit
        ? `Macro cap (${kb} KB) reached — saved "${macro.name}"`
        : `Saved "${macro.name}"`,
    });
  }

  function setMultiExec(on) {
    state.multiExec = Boolean(on);
    setChipSelected(el("console-multi-chip"), state.multiExec, setChipGuard);
    for (const pane of state.panes.values()) pane.multiWrap.hidden = !state.multiExec;
  }

  function handlePaneInput(pane, data) {
    if (state.recording) {
      const next = state.recordedKeys + data;
      if (TEXT_ENCODER.encode(next).byteLength > MAX_MACRO_BYTES) {
        stopRecording(true);
      } else {
        state.recordedKeys = next;
      }
    }
    if (state.multiExec && pane.multiExec) {
      for (const peer of state.panes.values()) {
        if (peer.multiExec) sendToPane(peer, data);
      }
      return;
    }
    sendToPane(pane, data);
  }

  function handlePaneOutput(pane, payload) {
    const byteLen = payload.byteLength;
    pane.pendingBytes += byteLen;
    if (!pane.paused && pane.pendingBytes >= FLOW_HIGH_WATER && pane.ws?.readyState === WebSocket.OPEN) {
      pane.paused = true;
      pane.ws.send(encodeCommand(CMD_PAUSE));
    }
    const ack = () => {
      pane.pendingBytes = Math.max(0, pane.pendingBytes - byteLen);
      if (pane.paused && pane.pendingBytes <= FLOW_LOW_WATER && pane.ws?.readyState === WebSocket.OPEN) {
        pane.paused = false;
        pane.ws.send(encodeCommand(CMD_RESUME));
      }
    };
    const chunkText = pane.textDecoder.decode(payload, true);
    if (!chunkText) {
      ack();
      return;
    }
    pane.transcript.append(chunkText);
    for (const fn of pane.listeners) fn(chunkText);
    const cwd = parseCwdSignal(chunkText);
    // Ignore remote or unsafe OSC 7 paths so SSH hosts cannot trigger local UNC/SMB reads.
    if (cwd && pane.isLocal && isSafeLocalPath(cwd)) {
      ctx.workspaceApi?.onCwdSignal?.(cwd);
    }
    const exitCode = parseShellExit(chunkText);
    if (exitCode !== null && exitCode !== undefined) {
      setPaneStatus(pane.statusEl, `Exit ${exitCode}`, Number(exitCode) === 0 ? "m3-badge--tonal" : "term-badge--error");
    }
    const rendered = state.settings.syntaxEnabled
      ? pane.highlighter.transform(chunkText)
      : chunkText;
    pane.adapter.write(rendered, ack);
  }

  function spawnPane(session = null, overrideCmd = "", { isLocal = null, label = "" } = {}) {
    if (!state.wsUrl) {
      M3X.toast({ message: "Connect to a host first" });
      return null;
    }
    let bootCmd = overrideCmd;
    if (!bootCmd && session) {
      try {
        bootCmd = buildSessionCommand(session, shadow.getShellKind());
      } catch (err) {
        M3X.toast({ message: err.message || "Invalid session configuration" });
        return null;
      }
    }
    const id = `p${nextPaneId++}`;
    const paneIsLocal = isLocal !== null
      ? isLocal
      : (!session || session.protocol === "local") && !overrideCmd;
    const paneLabel = label || session?.name || session?.host || `Shell ${id}`;
    const isSsh = session?.protocol === "ssh";
    if (session) {
      session.lastUsedAt = Date.now();
      persistWorkspace(SESSIONS_KEY, state.sessions);
    }
    const titleEl = mk("span", "term-pane__title", { text: paneLabel, title: paneLabel });
    const statusEl = mk("span", "m3-badge m3-badge--text m3-badge--tonal", { text: "Connecting" });
    const multiInput = mk("input", "m3-checkbox__input", {
      type: "checkbox",
      id: `multi-${id}`,
      checked: true,
    });
    const multiWrap = mk(
      "div",
      "m3-checkbox term-multi-pick",
      { "data-m3-checkbox": true, hidden: !state.multiExec },
      mk(
        "span",
        "m3-checkbox__control",
        null,
        multiInput,
        mk("span", "m3-checkbox__box", { "aria-hidden": "true" }, createCheckIcon()),
      ),
      mk("label", "m3-checkbox__label", { for: `multi-${id}`, text: "Sync" }),
    );
    const body = mk("div", "term-pane__body");
    const logBtn = mk(
      "button",
      "m3-button m3-button--text m3-button--xs",
      {
        type: "button",
        onClick: (ev) => {
          ev.stopPropagation();
          const stem = pane.label.replace(/[^a-z0-9._-]+/gi, "_") || `pane-${id}`;
          downloadTextFile(`${stem}.log`, pane.transcript.read());
        },
      },
      mk("span", "m3-button__label", { text: "Log" }),
    );
    const closeBtn = iconBtn("close", "Close pane", (ev) => {
      ev.stopPropagation();
      removePane(id);
    });
    const card = mk(
      "section",
      "m3-card m3-card--outlined term-pane",
      { "data-pane-id": id, onPointerdown: () => focusPane(id) },
      mk(
        "header",
        "term-pane__bar",
        null,
        mk("div", "term-pane__meta", null, titleEl, statusEl),
        mk("div", "term-pane__actions", null, multiWrap, logBtn, closeBtn),
      ),
      body,
    );
    el("pane-grid")?.append(card);
    M3X.init(card);
    const paneWsUrl = state.wsUrl;
    const paneSecret = state.bridgeSecret;
    const paneAuthToken = state.authToken;
    const pane = {
      id,
      label: paneLabel,
      session: session || null,
      sessionId: session?.id || "",
      isLocal: paneIsLocal,
      sshTarget: isSsh ? (session.alias || (session.user ? `${session.user}@${session.host}` : session.host)) : "",
      sshPort: isSsh ? Number(session.port) || DEFAULT_SSH_PORT : 0,
      ws: null,
      closed: false,
      card,
      titleEl,
      statusEl,
      multiWrap,
      multiExec: true,
      adapter: null,
      highlighter: createSyntaxHighlighter(),
      transcript: createTranscript(TRANSCRIPT_MAX_CHARS),
      textDecoder: createTextDecoder(),
      pendingBytes: 0,
      paused: false,
      shellKind: paneIsLocal ? shadow.getShellKind() : "",
      listeners: new Set(),
    };
    multiInput.addEventListener("change", () => {
      pane.multiExec = multiInput.checked;
    });
    state.panes.set(id, pane);
    syncEmptyState();
    pane.adapter = createTerminalAdapter(
      body,
      (data) => handlePaneInput(pane, data),
      (cols, rows) => {
        if (pane.ws?.readyState === WebSocket.OPEN) pane.ws.send(encodeResize(cols, rows));
      },
    );
    (async () => {
      let protocols;
      try {
        protocols = await prepareBridgeProtocols(paneWsUrl, paneSecret);
      } catch (err) {
        if (!pane.closed && state.panes.has(id)) {
          setPaneStatus(statusEl, "Error", "term-badge--error");
          M3X.toast({ message: err?.message || "Failed to authenticate terminal pane" });
        }
        return;
      }
      if (pane.closed || !state.panes.has(id)) return;
      const ws = new WebSocket(paneWsUrl, protocols);
      ws.binaryType = "arraybuffer";
      pane.ws = ws;
      ws.onopen = () => {
        if (pane.closed || !state.panes.has(id)) {
          ws.close();
          return;
        }
        setPaneStatus(statusEl, "Live", "m3-badge--primary");
        ws.send(encodeInitFrame(paneAuthToken, pane.adapter.cols, pane.adapter.rows));
        if (bootCmd) {
          const line = /[\r\n]$/.test(bootCmd) ? bootCmd : `${bootCmd}\r`;
          bootTimers.set(id, setTimeout(() => {
            bootTimers.delete(id);
            if (!pane.closed && state.panes.has(id)) sendToPane(pane, line);
          }, SESSION_CMD_DELAY_MS));
        }
        ctx.dashboardApi?.render?.();
      };
      ws.onmessage = (ev) => {
        if (pane.closed || !state.panes.has(id)) return;
        const frame = decodeServerFrame(ev.data);
        if (!frame) return;
        if (frame.cmd === SRV_SET_TITLE) {
          const title = decodeText(frame.payload).trim();
          if (!title) return;
          const kind = detectShellKind(title);
          if (kind) {
            pane.shellKind = kind;
            if (state.activePaneId === id) ctx.workspaceApi?.syncShellSelector?.(kind);
          }
          if (pane.isLocal && !label && !session) {
            pane.label = title;
            titleEl.textContent = title;
            titleEl.title = title;
          }
        } else if (frame.cmd === SRV_OUTPUT) {
          handlePaneOutput(pane, frame.payload);
        }
      };
      ws.onerror = () => {
        if (!pane.closed && state.panes.has(id)) setPaneStatus(statusEl, "Error", "term-badge--error");
      };
      ws.onclose = () => {
        clearTimeout(bootTimers.get(id));
        bootTimers.delete(id);
        if (pane.closed || !state.panes.has(id)) return;
        const tail = pane.textDecoder.flush();
        if (tail) pane.adapter.write(tail);
        if (!statusEl.textContent.startsWith("Exit ")) setPaneStatus(statusEl, "Closed");
        ctx.dashboardApi?.render?.();
      };
    })();
    focusPane(id);
    refreshNavBadges();
    ctx.dashboardApi?.render?.();
    refitAll();
    return pane;
  }

  function runInNewPane(label, cmd) {
    if (!state.wsUrl) {
      M3X.toast({ message: "Connect to a host first" });
      return null;
    }
    navigate("console");
    return spawnPane(null, cmd, { isLocal: true, label });
  }

  function focusPane(id) {
    const active = state.panes.get(id);
    if (!active) return;
    state.activePaneId = id;
    for (const [pid, pane] of state.panes) {
      pane.card.classList.toggle("is-focused", pid === id);
    }
    active.adapter.focus();
    if (active.shellKind) ctx.workspaceApi?.syncShellSelector?.(active.shellKind);
  }

  function removePane(id) {
    const pane = state.panes.get(id);
    if (!pane) return;
    pane.closed = true;
    state.panes.delete(id);
    clearTimeout(bootTimers.get(id));
    bootTimers.delete(id);
    pane.listeners.clear();
    try {
      pane.ws?.close();
    } catch {}
    pane.adapter.dispose();
    M3X.destroy(pane.card);
    pane.card.remove();
    if (state.activePaneId === id) {
      const next = state.panes.keys().next().value || "";
      state.activePaneId = "";
      if (next) focusPane(next);
    }
    syncEmptyState();
    refreshNavBadges();
    ctx.dashboardApi?.render?.();
    refitAll();
  }

  function closeAllPanes() {
    for (const id of [...state.panes.keys()]) removePane(id);
  }

  function applySettings() {
    const grid = el("pane-grid");
    if (grid) grid.dataset.layout = state.settings.paneLayout || "auto";
    setChipSelected(el("console-syntax-chip"), Boolean(state.settings.syntaxEnabled), setChipGuard);
    for (const pane of state.panes.values()) pane.adapter.applySettings();
  }

  function getPaneCountForSession(sessionId) {
    let count = 0;
    for (const pane of state.panes.values()) {
      if (pane.sessionId === sessionId) count += 1;
    }
    return count;
  }

  function runKeys(text, appendCr) {
    const pane = state.panes.get(state.activePaneId);
    if (!pane || !sendToPane(pane, appendCr ? `${text}\r` : text)) {
      M3X.toast({ message: "Open a live console pane first" });
      return;
    }
    closeSheet("#macros-sheet");
    pane.adapter.focus();
  }

  function resetSnippetForm() {
    state.editSnippetIdx = null;
    setFieldValue("snippet-name", "");
    setFieldValue("snippet-cmd", "");
    setFieldError("snippet-name", false, "");
    setFieldError("snippet-cmd", false, "");
    const saveBtn = el("snippet-save-btn");
    const cancelBtn = el("snippet-cancel-btn");
    if (saveBtn) setBtnLabel(saveBtn, "Save Snippet");
    if (cancelBtn) cancelBtn.hidden = true;
  }

  function renderSnippets() {
    const list = el("snippet-list");
    if (!list) return;
    M3X.destroy(list);
    list.replaceChildren();
    if (!state.snippets.length) {
      list.append(mk(
        "li",
        "m3-list-item m3-list-item--two-line term-empty-row",
        null,
        mk("span", "m3-list-item__content", null, mk("span", "m3-list-item__supporting", { text: "No snippets yet" })),
      ));
      return;
    }
    state.snippets.forEach((snip, idx) => {
      list.append(listRow(
        snip.name,
        snip.cmd,
        () => runKeys(snip.cmd, true),
        [
          iconBtn("edit", "Edit snippet", () => {
            state.editSnippetIdx = idx;
            setFieldValue("snippet-name", snip.name);
            setFieldValue("snippet-cmd", snip.cmd);
            const saveBtn = el("snippet-save-btn");
            const cancelBtn = el("snippet-cancel-btn");
            if (saveBtn) setBtnLabel(saveBtn, "Update");
            if (cancelBtn) cancelBtn.hidden = false;
          }),
          iconBtn("delete", "Delete snippet", () => {
            const [removed] = state.snippets.splice(idx, 1);
            if (state.editSnippetIdx === idx) resetSnippetForm();
            else if (Number.isInteger(state.editSnippetIdx) && state.editSnippetIdx > idx) {
              state.editSnippetIdx -= 1;
            }
            persistWorkspace(SNIPPETS_KEY, state.snippets);
            renderSnippets();
            refreshNavBadges();
            let undone = false;
            M3X.toast({
              message: `Deleted "${removed.name}"`,
              actionLabel: "Undo",
              onAction: () => {
                if (undone || ctx.isVaultLocked()) return;
                undone = true;
                state.snippets.splice(Math.min(idx, state.snippets.length), 0, removed);
                persistWorkspace(SNIPPETS_KEY, state.snippets);
                renderSnippets();
                refreshNavBadges();
              },
            });
          }),
        ],
      ));
    });
    M3X.init(list);
  }

  function renderMacros() {
    const list = el("macro-list");
    if (!list) return;
    M3X.destroy(list);
    list.replaceChildren();
    if (!state.macros.length) {
      list.append(mk(
        "li",
        "m3-list-item m3-list-item--two-line term-empty-row",
        null,
        mk("span", "m3-list-item__content", null, mk("span", "m3-list-item__supporting", { text: "No macros recorded" })),
      ));
      return;
    }
    state.macros.forEach((macro, idx) => {
      const size = TEXT_ENCODER.encode(macro.keys || "").byteLength;
      list.append(listRow(
        macro.name,
        `${size} B`,
        () => runKeys(macro.keys || "", false),
        [
          iconBtn("delete", "Delete macro", () => {
            const [removed] = state.macros.splice(idx, 1);
            persistWorkspace(MACROS_KEY, state.macros);
            renderMacros();
            let undone = false;
            M3X.toast({
              message: `Deleted "${removed.name}"`,
              actionLabel: "Undo",
              onAction: () => {
                if (undone || ctx.isVaultLocked()) return;
                undone = true;
                state.macros.splice(Math.min(idx, state.macros.length), 0, removed);
                persistWorkspace(MACROS_KEY, state.macros);
                renderMacros();
              },
            });
          }),
        ],
      ));
    });
    M3X.init(list);
  }

  el("console-split-btn")?.addEventListener("click", () => spawnPane());
  el("console-macros-btn")?.addEventListener("click", () => {
    renderSnippets();
    renderMacros();
    openSheet("#macros-sheet");
    requestAnimationFrame(() => M3X.getInstance(el("macros-tabs"), "tabs")?.updateIndicator());
  });
  el("console-record-btn")?.addEventListener("click", () => {
    if (state.recording) {
      stopRecording(false);
      return;
    }
    state.recording = true;
    state.recordedKeys = "";
    setRecordUi(true);
    M3X.toast({ message: "Recording keystrokes — avoid typing passwords" });
  });
  el("console-syntax-chip")?.addEventListener("m3-chip:change", (ev) => {
    if (suppressChips) return;
    state.settings.syntaxEnabled = Boolean(
      ev.detail?.selected ?? ev.detail?.checked ?? ev.currentTarget.getAttribute("aria-pressed") === "true",
    );
    persistSettings();
  });
  el("console-multi-chip")?.addEventListener("m3-chip:change", (ev) => {
    if (suppressChips) return;
    setMultiExec(
      ev.detail?.selected ?? ev.detail?.checked ?? ev.currentTarget.getAttribute("aria-pressed") === "true",
    );
  });
  el("console-layout-group")?.addEventListener("m3:change", (ev) => {
    const val = readGroupValue(ev);
    if (!val || val === state.settings.paneLayout) return;
    state.settings.paneLayout = val;
    const grid = el("pane-grid");
    if (grid) grid.dataset.layout = val;
    persistSettings();
    refitAll();
  });
  el("console-empty-connect-btn")?.addEventListener("click", () => {
    openHost(el("qc-endpoint")?.value || state.settings.endpoint, el("qc-secret")?.value || "");
  });
  el("console-empty-dash-btn")?.addEventListener("click", () => navigate("dashboard"));
  el("snippet-cancel-btn")?.addEventListener("click", resetSnippetForm);
  el("snippet-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = (el("snippet-name")?.value || "").trim();
    const cmd = (el("snippet-cmd")?.value || "").trim();
    setFieldError("snippet-name", !name, name ? "" : "Name is required");
    setFieldError("snippet-cmd", !cmd, cmd ? "" : "Command is required");
    if (!name || !cmd) return;
    if (Number.isInteger(state.editSnippetIdx) && state.snippets[state.editSnippetIdx]) {
      state.snippets[state.editSnippetIdx] = { ...state.snippets[state.editSnippetIdx], name, cmd };
    } else {
      state.snippets.push({ id: makeId("s"), name, cmd });
    }
    persistWorkspace(SNIPPETS_KEY, state.snippets);
    resetSnippetForm();
    renderSnippets();
    refreshNavBadges();
  });

  const initialLayout = state.settings.paneLayout || "auto";
  const grid = el("pane-grid");
  if (grid) grid.dataset.layout = initialLayout;
  syncButtonGroup("console-layout-group", initialLayout);
  setChipSelected(el("console-syntax-chip"), Boolean(state.settings.syntaxEnabled), setChipGuard);
  syncEmptyState();
  renderSnippets();
  renderMacros();

  return {
    spawnPane,
    runInNewPane,
    removePane,
    focusPane,
    applySettings,
    getPaneCountForSession,
    sendToPane,
    closeAllPanes,
    renderSnippets,
    renderMacros,
    refitAll,
    setMultiExec,
    stopRecordingIfActive: () => {
      if (state.recording) stopRecording(false);
    },
  };
}