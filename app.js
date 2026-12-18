import { encodeAuthToken, normalizeTtydUrl, randomToken } from "./protocol.js";
import {
  DEFAULT_SESSIONS,
  DEFAULT_SETTINGS,
  DEFAULT_SNIPPETS,
  createTunnelManager,
  readStore,
  writeStore,
} from "./moba.js";
import { createShadowClient } from "./shadow.js";
import { hasVault, sanitizeVaultData, saveVault } from "./vault.js";
import { initConsole } from "./ui-console.js";
import { initWorkspace } from "./ui-workspace.js";
import { initKeys } from "./ui-keys.js";
import { initDashboard } from "./ui-dashboard.js";
import { initSettings } from "./ui-settings.js";

const SESSIONS_KEY = "webterm.sessions.v1";
const SNIPPETS_KEY = "webterm.snippets.v1";
const MACROS_KEY = "webterm.macros.v1";
const TUNNELS_KEY = "webterm.tunnels.v1";
const KEYS_KEY = "webterm.keys.v1";
const SETTINGS_KEY = "webterm.settings.v1";
const PLAINTEXT_KEYS = [SESSIONS_KEY, SNIPPETS_KEY, MACROS_KEY, TUNNELS_KEY, KEYS_KEY];

const ROUTES = ["dashboard", "console", "files", "network", "keys"];
const ROUTE_TITLES = {
  dashboard: "Dashboard",
  console: "Console",
  files: "Files",
  network: "Network",
  keys: "SSH Keys",
};

const SVG_NS = "http://www.w3.org/2000/svg";
const DEFAULT_SSH_PORT = 22;
const TOKEN_BYTES = 16;
const ID_BYTES = 6;
const MS_PER_MIN = 60000;
const MIN_IDLE_MIN = 1;
const MIN_POLL_MS = 1000;
const MAX_BADGE_COUNT = 99;
const VAULT_TAB_INDEX = 3;

const DIALOG_SELECTOR = "#session-dialog, #settings-dialog, #hostkey-dialog, #confirm-dialog, #setup-dialog, [data-m3-dialog], .m3-dialog, [role=dialog], [role=alertdialog]";
const SHEET_SELECTOR = "[data-m3-sheet], .m3-sheet, .m3-side-sheet, .m3-bottom-sheet";

const ICON_PATHS = {
  close: "M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z",
  more: "M12 8c1.1 0 2-.9 2-2s-.9-2-2-2-2 .9-2 2 .9 2 2 2zm0 2c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2zm0 6c-1.1 0-2 .9-2 2s.9 2 2 2 2-.9 2-2-.9-2-2-2z",
  edit: "M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a1 1 0 000-1.41l-2.34-2.34a1 1 0 00-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z",
  delete: "M6 19a2 2 0 002 2h8a2 2 0 002-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z",
  download: "M5 20h14v-2H5v2zM19 9h-4V3H9v6H5l7 7 7-7z",
  copy: "M16 1H4a2 2 0 00-2 2v14h2V3h12V1zm3 4H8a2 2 0 00-2 2v14a2 2 0 002 2h11a2 2 0 002-2V7a2 2 0 00-2-2zm0 16H8V7h11v14z",
  key: "M12.65 10A6 6 0 107 18a5.99 5.99 0 005.65-4H17v4h4v-4h2v-4H12.65zM7 14a2 2 0 110-4 2 2 0 010 4z",
  lock: "M18 8h-1V6a5 5 0 00-10 0v2H6a2 2 0 00-2 2v10a2 2 0 002 2h12a2 2 0 002-2V10a2 2 0 00-2-2zm-6 9a2 2 0 110-4 2 2 0 010 4zm3.1-9H8.9V6a3.1 3.1 0 016.2 0v2z",
  unlock: "M12 17a2 2 0 100-4 2 2 0 000 4zm6-9h-1V6a5 5 0 00-9.9-1h1.97A3.1 3.1 0 0115.1 6v2H6a2 2 0 00-2 2v10a2 2 0 002 2h12a2 2 0 002-2V10a2 2 0 00-2-2z",
  play: "M8 5v14l11-7z",
  stop: "M6 6h12v12H6z",
  plus: "M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z",
  check: "M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z",
  warning: "M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z",
};

function iconSvg(key, cls = "m3-icon") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "currentColor");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.setAttribute("class", cls);
  const d = ICON_PATHS[key];
  if (d) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  }
  return svg;
}

function boot(M3X) {
  M3X.initTheme();
  M3X.init(document);

  const el = (id) => document.getElementById(id);
  const qs = (sel, root = document) => root.querySelector(sel);
  const qsa = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const toast = (msg, opts = {}) => M3X.toast(typeof msg === "string" ? { message: msg, ...opts } : msg);
  const makeId = (prefix = "id") => `${prefix}_${randomToken(ID_BYTES)}`;

  const locked = hasVault();
  const initialData = locked
    ? { sessions: [], snippets: [], macros: [], tunnels: [], keys: [] }
    : sanitizeVaultData({
        sessions: readStore(SESSIONS_KEY, DEFAULT_SESSIONS),
        snippets: readStore(SNIPPETS_KEY, DEFAULT_SNIPPETS),
        macros: readStore(MACROS_KEY, []),
        tunnels: readStore(TUNNELS_KEY, []),
        keys: readStore(KEYS_KEY, []),
      });

  const state = {
    route: "dashboard",
    wsUrl: "",
    authToken: "",
    bridgeSecret: "",
    hostLabel: "",
    shellKind: "auto",
    cwd: "",
    settings: { ...DEFAULT_SETTINGS, ...readStore(SETTINGS_KEY, DEFAULT_SETTINGS) },
    sessions: initialData.sessions,
    snippets: initialData.snippets,
    macros: initialData.macros,
    tunnels: initialData.tunnels,
    keys: initialData.keys,
    vaultKey: null,
    vaultSaltB64: "",
    vaultIter: 0,
    pendingImportVault: "",
    panes: new Map(),
    activePaneId: "",
    fileMode: "local",
    activeFile: "",
    fileDirty: false,
    testShell: "unix",
    multiExec: false,
    recording: false,
    recordedKeys: "",
    editSnippetIdx: null,
    editTunnelId: null,
    stagedKey: null,
    stagedCert: null,
    vncRfb: null,
    sessionStatus: new Map(),
    agentFingerprints: new Set(),
    agentStatus: "Agent: Offline",
    monitorPaused: false,
    monitorTimer: null,
    idleTimer: null,
    testAbort: null,
    setupToken: "",
    discoveredVms: [],
  };

  const shadow = createShadowClient();
  const knownDialogs = new Set();
  const knownSheets = new Set();
  let vaultSaveChain = Promise.resolve();
  let connectSeq = 0;
  let monitorBusy = false;
  let pendingConfirm = null;
  let pendingHostKey = null;
  let themeRaf = 0;

  const isVaultLocked = () => hasVault() && !state.vaultKey;
  const isConnected = () => Boolean(state.wsUrl && shadow.isConnected());

  function setFieldValue(inputId, value) {
    const input = el(inputId);
    if (!input) return;
    input.value = value ?? "";
    const wrap = input.closest(".m3-text-field");
    if (wrap) M3X.getInstance(wrap, "text-field")?.refresh();
  }

  function setFieldLabel(inputId, label) {
    const wrap = el(inputId)?.closest(".m3-text-field");
    if (wrap) M3X.getInstance(wrap, "text-field")?.setLabel(label);
  }

  function setFieldError(inputId, hasErr, msg = "") {
    const wrap = el(inputId)?.closest(".m3-text-field");
    if (wrap) M3X.getInstance(wrap, "text-field")?.setError(Boolean(hasErr), msg);
  }

  function syncButtonGroup(groupId, value) {
    const group = el(groupId);
    if (!group) return;
    const item = qsa("[data-value]", group).find((n) => n.dataset.value === String(value));
    if (item) M3X.getInstance(group, "button-group")?.selectItem(item, { notify: false });
  }

  function getSelectValue(selectId) {
    return el(selectId)?.querySelector("input[type=hidden]")?.value ?? "";
  }

  function syncSelect(selectId, value, options = null) {
    const root = el(selectId);
    if (!root) return;
    const inst = M3X.getInstance(root, "select");
    const strVal = value == null ? "" : String(value);
    if (Array.isArray(options)) {
      const listbox = root.querySelector(".m3-select__listbox");
      const hidden = root.querySelector("input[type=hidden]");
      const display = root.querySelector(".m3-select__value");
      const chosen = options.find((o) => String(o.value) === strVal) ?? options[0];
      const chosenVal = chosen ? String(chosen.value) : strVal;
      if (listbox) {
        listbox.replaceChildren(
          ...options.map((opt) => {
            const optVal = String(opt.value);
            return M3X.el(
              "li",
              {
                class: "m3-select__option",
                role: "option",
                tabindex: "-1",
                "data-value": optVal,
                "aria-selected": String(optVal === chosenVal),
              },
              [M3X.el("span", { class: "m3-select__option-text" }, opt.label)],
            );
          }),
        );
      }
      if (hidden) hidden.value = chosenVal;
      if (display) display.textContent = chosen ? chosen.label : "";
      inst?.refresh();
      return;
    }
    if (inst) {
      inst.value = strVal;
      inst.refresh();
    }
  }

  function setChipSelected(chipEl, selected, onGuard = null) {
    if (!chipEl) return;
    const inst = M3X.getInstance(chipEl, "chip");
    if (onGuard) onGuard(true);
    try {
      if (inst) inst.setSelected(Boolean(selected));
    } finally {
      if (onGuard) onGuard(false);
    }
  }

  function setBtnLabel(btn, text) {
    if (btn) (btn.querySelector(".m3-button__label") || btn).textContent = text;
  }

  function iconBtn(key, label, onClick, extraCls = "") {
    const btn = M3X.el("button", {
      type: "button",
      class: `m3-icon-button m3-icon-button--standard m3-icon-button--xs${extraCls ? ` ${extraCls}` : ""}`,
      "aria-label": label,
      title: label,
    });
    if (onClick) btn.addEventListener("click", onClick);
    btn.append(iconSvg(key, "m3-icon"));
    return btn;
  }

  function readGroupValue(ev) {
    return ev.detail?.value ?? ev.detail?.values?.[0] ?? ev.target?.closest?.("[data-value]")?.dataset?.value ?? "";
  }

  function selectTab(tabsId, index) {
    const tabs = el(tabsId);
    if (!tabs) return;
    const inst = M3X.getInstance(tabs, "tabs");
    inst?.select(index);
    requestAnimationFrame(() => inst?.updateIndicator());
  }

  function setSwitchChecked(id, checked) {
    const node = el(id);
    if (!node) return;
    const cb = node.matches("input[type=checkbox]") ? node : node.querySelector("input[type=checkbox]");
    if (!cb) return;
    const val = Boolean(checked);
    const sw = cb.closest(".m3-switch");
    const inst = sw ? M3X.getInstance(sw, "switch") : null;
    if (inst && Boolean(inst.checked) !== val) {
      inst.setChecked?.(val);
    } else {
      cb.checked = val;
      cb.setAttribute("aria-checked", String(val));
    }
  }

  function closeMatching(selector, extraSet, type, exceptNode) {
    const combined = extraSet.size ? `${selector}, ${Array.from(extraSet).join(", ")}` : selector;
    for (const node of new Set(qsa(combined))) {
      if (node === exceptNode) continue;
      const inst = M3X.getInstance(node, type);
      if (inst?.isOpen()) inst.close();
    }
  }

  function closeAllOverlays(exceptSel = "") {
    const exceptNode = exceptSel ? qs(exceptSel) : null;
    closeMatching(DIALOG_SELECTOR, knownDialogs, "dialog", exceptNode);
    closeMatching(SHEET_SELECTOR, knownSheets, "sheet", exceptNode);
  }

  function openDialog(sel) {
    knownDialogs.add(sel);
    const node = qs(sel);
    if (!node) return;
    closeAllOverlays(sel);
    if (!M3X.getInstance(node, "dialog")?.isOpen()) M3X.openDialog(sel);
  }

  function openSheet(sel) {
    knownSheets.add(sel);
    const node = qs(sel);
    if (!node) return;
    closeAllOverlays(sel);
    if (!M3X.getInstance(node, "sheet")?.isOpen()) M3X.openSheet(sel);
  }

  function confirmAction({ title, message, confirmLabel = "Confirm" }) {
    if (pendingConfirm) pendingConfirm(false);
    const dlg = el("confirm-dialog");
    const okBtn = el("confirm-ok-btn");
    if (!dlg || !okBtn) return Promise.resolve(false);
    el("confirm-dialog-title").textContent = title;
    el("confirm-dialog-msg").textContent = message;
    setBtnLabel(okBtn, confirmLabel);
    return new Promise((resolve) => {
      let done = false;
      const finish = (result) => {
        if (done) return;
        done = true;
        pendingConfirm = null;
        dlg.removeEventListener("click", onClick, true);
        dlg.removeEventListener("m3x:dialog-close", onClose);
        resolve(result);
      };
      // Capture phase runs before M3X close handlers on the confirm button.
      const onClick = (ev) => {
        if (!ev.target.closest?.("#confirm-ok-btn")) return;
        finish(true);
        if (M3X.getInstance(dlg, "dialog")?.isOpen()) M3X.closeDialog("#confirm-dialog", "confirm");
      };
      const onClose = () => finish(false);
      pendingConfirm = finish;
      dlg.addEventListener("click", onClick, true);
      dlg.addEventListener("m3x:dialog-close", onClose);
      openDialog("#confirm-dialog");
    });
  }

  function showHostKeyDialog({ sess, fp, keyLine, changed, onTrusted }) {
    const port = Number(sess.port) || DEFAULT_SSH_PORT;
    pendingHostKey = { sess, keyLine, changed, onTrusted };
    el("hostkey-dialog-title").textContent = changed ? "Host key changed" : "Trust new host key?";
    el("hostkey-icon")?.replaceChildren(iconSvg(changed ? "warning" : "key", "m3-icon"));
    el("hostkey-desc").textContent = changed
      ? `WARNING: The SSH host key for ${sess.host}:${port} does not match known_hosts. Verify this was an expected reinstall before replacing it.`
      : `Verify the fingerprint for ${sess.host}:${port} before adding it to known_hosts.`;
    el("hostkey-fp").textContent = fp || keyLine || "";
    setBtnLabel(el("hostkey-trust-btn"), changed ? "Replace & Trust" : "Trust & Re-Test");
    openDialog("#hostkey-dialog");
  }

  async function copyText(text, label = "Text") {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast(`${label} copied.`);
    } catch {
      toast("Clipboard unavailable — copy manually.");
    }
  }

  function renderSetupCommands() {
    const token = state.setupToken;
    const isHttp = /^https?:\/\//i.test(location.origin);
    const origin = isHttp ? location.origin : "";
    const psScriptUrl = isHttp ? new URL("./scripts/install.ps1", location.href).href : "";
    const shScriptUrl = isHttp ? new URL("./scripts/install.sh", location.href).href : "";
    const psEnv = [];
    const shEnv = [];
    if (origin) {
      psEnv.push(`$env:WT_ORIGIN="${origin}"`);
      shEnv.push(`WT_ORIGIN="${origin}"`);
    }
    if (token) {
      psEnv.push(`$env:WT_CREDENTIAL="wt:${token}"`);
      shEnv.push(`WT_CREDENTIAL="wt:${token}"`);
    }
    const psPrefix = psEnv.length ? `${psEnv.join("; ")}; ` : "";
    const shPrefix = shEnv.length ? `${shEnv.join(" ")} ` : "";
    const psDl = psScriptUrl
      ? `Invoke-WebRequest "${psScriptUrl}" -OutFile "$HOME\\webterm-install.ps1"; Unblock-File "$HOME\\webterm-install.ps1"`
      : "Run from the repository root containing .\\scripts\\install.ps1";
    const psRun = psScriptUrl
      ? `powershell -NoProfile -ExecutionPolicy Bypass -File "$HOME\\webterm-install.ps1"`
      : ".\\scripts\\install.ps1";
    const shTarget = shScriptUrl ? `"$HOME/.webterm-install.sh"` : "./scripts/install.sh";
    const shDl = shScriptUrl
      ? `curl -fsSL "${shScriptUrl}" -o "$HOME/.webterm-install.sh"`
      : "Run from the repository root containing ./scripts/install.sh";
    const cmds = {
      "cmd-win-dl": psDl,
      "cmd-win-run": `${psPrefix}${psRun}`,
      "cmd-mac-dl": shDl,
      "cmd-mac-run": `${shPrefix}SHELL_CMD=zsh sh ${shTarget}`,
      "cmd-lin-dl": shScriptUrl ? `sudo apt-get update && sudo apt-get install -y curl python3 ttyd && ${shDl}` : shDl,
      "cmd-lin-run": `${shPrefix}SHELL_CMD=bash sh ${shTarget}`,
      "cmd-rem-dl": psDl,
      "cmd-rem-run": `${psPrefix}${psRun} -Tunnel`,
    };
    for (const [id, text] of Object.entries(cmds)) {
      const node = el(id);
      if (node) node.textContent = text;
    }
    for (const node of qsa("#dash-setup-card [data-setup-cmd]")) {
      const key = node.dataset.setupCmd;
      const text = cmds[key] ?? cmds[`cmd-${key}`];
      if (text !== undefined) node.textContent = text;
    }
  }

  function openSetupDialog() {
    renderSetupCommands();
    openDialog("#setup-dialog");
  }

  function showDoctorBanner(status, message, { copyCmd = "", showIpLink = false } = {}) {
    const banner = el("banner-doctor");
    if (!banner) return;
    if (!status || !message) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    banner.classList.toggle("m3-banner--error", status === "fail");
    banner.classList.toggle("m3-banner--tonal", status !== "fail");
    const msgEl = el("doctor-msg");
    if (msgEl) msgEl.textContent = message;
    const copyBtn = el("doctor-copy-btn");
    if (copyBtn) {
      copyBtn.hidden = !copyCmd;
      copyBtn.dataset.copyCmd = copyCmd;
    }
    const ipLink = el("doctor-ip-link");
    if (ipLink) ipLink.hidden = !showIpLink;
    if (state.route !== "dashboard") toast(message);
  }

  function syncNavControl(id, type, route) {
    const nav = el(id);
    const item = nav?.querySelector(`[data-value=${route}]`);
    if (item) M3X.getInstance(nav, type)?.setActive(item, { emit: false });
  }

  function navigate(route, { updateHash = true } = {}) {
    if (!ROUTES.includes(route)) return;
    const prevRoute = state.route;
    if (prevRoute && prevRoute !== route) ctx.workspaceApi?.onRouteLeave(prevRoute);
    state.route = route;
    for (const sec of qsa("section[data-route]")) sec.hidden = sec.dataset.route !== route;
    el("main-content")?.classList.toggle("term-main--console", route === "console");
    const titleEl = el("app-bar-title");
    if (titleEl) titleEl.textContent = route === "console" ? ROUTE_TITLES[route] : "WebTerm Studio";
    document.title = `${ROUTE_TITLES[route]} · WebTerm Studio`;
    syncNavControl("nav-rail", "navigation-rail", route);
    syncNavControl("mobile-nav", "navigation-bar", route);
    if (updateHash && location.hash !== `#${route}`) location.hash = `#${route}`;
    ctx.workspaceApi?.onRouteEnter(route);
    if (route === "console") {
      ctx.consoleApi?.refitAll();
      if (state.activePaneId) ctx.consoleApi?.focusPane(state.activePaneId);
    }
  }

  function stopMonitorLoop() {
    if (state.monitorTimer) {
      clearInterval(state.monitorTimer);
      state.monitorTimer = null;
    }
  }

  async function pollTelemetry() {
    if (monitorBusy || state.monitorPaused || !isConnected() || shadow.isBusy()) return;
    monitorBusy = true;
    try {
      const data = await shadow.probeTelemetry();
      if (data) ctx.dashboardApi?.updateTelemetry(data);
    } catch {
      // Ignore transient telemetry errors while keeping active sessions alive.
    } finally {
      monitorBusy = false;
    }
  }

  function restartMonitorLoop() {
    stopMonitorLoop();
    if (!isConnected()) return;
    const intervalMs = Math.max(MIN_POLL_MS, Number(state.settings.pollMs) || DEFAULT_SETTINGS.pollMs);
    pollTelemetry();
    state.monitorTimer = setInterval(pollTelemetry, intervalMs);
  }

  function toggleMonitorPaused() {
    state.monitorPaused = !state.monitorPaused;
    const label = el("mon-toggle-label");
    if (label) label.textContent = state.monitorPaused ? "Resume" : "Pause";
    el("mon-toggle-btn")?.setAttribute("aria-pressed", String(state.monitorPaused));
    if (!state.monitorPaused) pollTelemetry();
  }

  function setBadge(id, count) {
    const node = el(id);
    if (!node) return;
    node.hidden = count <= 0;
    node.textContent = count > MAX_BADGE_COUNT ? `${MAX_BADGE_COUNT}+` : String(count);
  }

  function refreshNavBadges() {
    setBadge("rail-badge-console", state.panes.size);
    setBadge("mob-badge-console", state.panes.size);
    setBadge("rail-badge-keys", state.keys.length);
    setBadge("mob-badge-keys", state.keys.length);
    const footTunnels = el("foot-tunnels");
    if (footTunnels) footTunnels.textContent = String(tunnelMgr.activeCount());
  }

  function refreshBridgeUI() {
    const connected = isConnected();
    const dot = el("hdr-connect-dot");
    if (dot) dot.classList.toggle("is-connected", connected);
    const hdrBtn = el("hdr-connect-btn");
    if (hdrBtn) {
      const text = connected ? `Connected to ${state.hostLabel}` : "Bridge offline";
      hdrBtn.setAttribute("aria-label", text);
      hdrBtn.title = text;
      hdrBtn.classList.toggle("m3-button--outlined", !connected);
      hdrBtn.classList.toggle("m3-button--tonal", connected);
    }
    const hdrLabel = el("hdr-connect-label");
    if (hdrLabel) hdrLabel.textContent = connected ? "Connected" : "Offline";
    const badge = el("dash-status-badge");
    if (badge) {
      badge.textContent = connected ? `Connected · ${state.hostLabel}` : "Offline";
      badge.classList.toggle("m3-badge--tonal", !connected);
      badge.classList.toggle("m3-badge--primary", connected);
    }
    for (const id of ["banner-offline", "files-offline-banner", "network-offline-banner", "keys-offline-banner"]) {
      const node = el(id);
      if (node) node.hidden = connected;
    }
    const discBtn = el("qc-disconnect-btn");
    if (discBtn) discBtn.hidden = !connected;
    setBtnLabel(el("qc-submit-btn"), connected ? "Reconnect" : "Connect");
    const findBtn = el("find-vms-btn");
    if (findBtn) findBtn.disabled = !connected;
    const monBtn = el("mon-toggle-btn");
    if (monBtn) monBtn.disabled = !connected;
    const offlineNote = el("sess-key-offline-note");
    if (offlineNote) offlineNote.hidden = connected;
  }

  function refreshVaultState() {
    const banner = el("banner-vault-locked");
    if (banner) banner.hidden = !isVaultLocked();
    ctx.settingsApi?.refreshVaultUI();
  }

  function refreshAll() {
    refreshBridgeUI();
    refreshNavBadges();
    refreshVaultState();
    ctx.dashboardApi?.render();
    ctx.consoleApi?.renderMacros();
    ctx.consoleApi?.renderSnippets();
    ctx.workspaceApi?.renderTunnels();
    ctx.keysApi?.render();
  }

  function getVaultPayload() {
    return {
      sessions: state.sessions,
      snippets: state.snippets,
      macros: state.macros,
      tunnels: state.tunnels,
      keys: state.keys,
    };
  }

  function persistWorkspace(key, value) {
    if (!hasVault()) {
      writeStore(key, value);
      return Promise.resolve();
    }
    if (!state.vaultKey) return Promise.resolve();
    const { vaultKey, vaultSaltB64, vaultIter } = state;
    const payload = getVaultPayload();
    vaultSaveChain = vaultSaveChain
      .catch(() => {})
      .then(() => saveVault(vaultKey, vaultSaltB64, payload, vaultIter))
      .catch((err) => toast(`Vault save failed: ${err.message}`));
    return vaultSaveChain;
  }

  function persistSettings() {
    writeStore(SETTINGS_KEY, state.settings);
  }

  function resetVaultIdleTimer() {
    if (state.idleTimer) {
      clearTimeout(state.idleTimer);
      state.idleTimer = null;
    }
    if (!state.vaultKey) return;
    const mins = Number(state.settings.idleLockMin);
    if (!Number.isFinite(mins) || mins <= 0) return;
    state.idleTimer = setTimeout(() => lockVault(true), Math.max(MIN_IDLE_MIN, mins) * MS_PER_MIN);
  }

  function lockVault(notify = true) {
    if (!hasVault() || !state.vaultKey) return;
    if (state.idleTimer) {
      clearTimeout(state.idleTimer);
      state.idleTimer = null;
    }
    state.vaultKey = null;
    state.vaultSaltB64 = "";
    state.vaultIter = 0;
    state.pendingImportVault = "";
    state.sessions = [];
    state.snippets = [];
    state.macros = [];
    state.tunnels = [];
    state.keys = [];
    refreshAll();
    if (notify) toast("Vault locked.");
  }

  function disconnectAll(notify = true) {
    const wasConnected = Boolean(state.wsUrl);
    connectSeq += 1;
    ctx.consoleApi?.stopRecordingIfActive?.();
    for (const id of Array.from(state.panes.keys())) ctx.consoleApi?.removePane(id);
    state.panes.clear();
    state.testAbort?.abort();
    state.testAbort = null;
    stopMonitorLoop();
    tunnelMgr.stopAll();
    shadow.disconnect();
    state.wsUrl = "";
    state.authToken = "";
    state.bridgeSecret = "";
    state.hostLabel = "";
    state.activePaneId = "";
    state.shellKind = "auto";
    state.cwd = "";
    state.agentFingerprints.clear();
    state.agentStatus = "Agent: Offline";
    ctx.dashboardApi?.updateTelemetry(null);
    refreshAll();
    if (notify && wasConnected) toast("Disconnected from bridge.");
  }

  async function openHost(rawEndpoint, credential, initialSession = null) {
    let wsUrl;
    try {
      wsUrl = normalizeTtydUrl(rawEndpoint);
    } catch (err) {
      toast(err?.message || "Invalid bridge URL.");
      return false;
    }
    disconnectAll(false);
    const seq = connectSeq;
    const rawSecret = (credential || "").trim();
    const authToken = encodeAuthToken(rawSecret);
    let hostLabel = wsUrl;
    try {
      hostLabel = new URL(wsUrl).host || wsUrl;
    } catch {
      hostLabel = wsUrl;
    }
    state.wsUrl = wsUrl;
    state.authToken = authToken;
    state.bridgeSecret = rawSecret;
    state.hostLabel = hostLabel;
    const initialKind = state.settings.defaultShell === "auto" ? "" : state.settings.defaultShell;
    try {
      await shadow.connect(wsUrl, rawSecret, initialKind || undefined);
    } catch (err) {
      if (seq !== connectSeq) return false;
      state.wsUrl = "";
      state.authToken = "";
      state.bridgeSecret = "";
      state.hostLabel = "";
      refreshBridgeUI();
      ctx.dashboardApi?.render();
      toast(`Connection failed: ${err?.message || "bridge unreachable"}`);
      return false;
    }
    if (seq !== connectSeq) return false;
    state.shellKind = shadow.getShellKind() || initialKind || "auto";
    ctx.workspaceApi?.syncShellSelector(state.shellKind);
    restartMonitorLoop();
    Promise.resolve(ctx.keysApi?.refreshAgent()).catch(() => {});
    refreshBridgeUI();
    ctx.dashboardApi?.render();
    if (!(credential || "").trim()) {
      toast("Connected without a bridge credential — generate a token in Setup for safety.");
    }
    if (initialSession) {
      ctx.consoleApi?.spawnPane(initialSession);
      navigate("console");
    }
    return true;
  }

  function applySettingsToDom() {
    const uiDensity = state.settings.uiDensity || DEFAULT_SETTINGS.uiDensity;
    const tableDensity = state.settings.tableDensity || DEFAULT_SETTINGS.tableDensity;
    document.documentElement.dataset.m3Density = uiDensity;
    const table = el("sessions-table");
    if (table) {
      table.classList.toggle("m3-table--compact", tableDensity === "compact");
      table.classList.toggle("m3-table--comfortable", tableDensity !== "compact");
      table.dataset.density = tableDensity;
    }
    syncButtonGroup("sessions-density-group", tableDensity);
    ctx.consoleApi?.applySettings();
  }

  const tunnelMgr = createTunnelManager(() => {
    ctx.workspaceApi?.renderTunnels();
    refreshNavBadges();
    ctx.dashboardApi?.render();
  });

  const ctx = {
    M3X,
    state,
    shadow,
    tunnelMgr,
    SESSIONS_KEY,
    SNIPPETS_KEY,
    MACROS_KEY,
    TUNNELS_KEY,
    KEYS_KEY,
    SETTINGS_KEY,
    PLAINTEXT_KEYS,
    el,
    qs,
    qsa,
    iconSvg,
    toast,
    makeId,
    copyText,
    setFieldValue,
    setFieldLabel,
    setFieldError,
    syncButtonGroup,
    syncSelect,
    getSelectValue,
    setChipSelected,
    setBtnLabel,
    iconBtn,
    readGroupValue,
    selectTab,
    setSwitchChecked,
    openDialog,
    closeDialog: (sel, val) => M3X.closeDialog(sel, val),
    openSheet,
    closeSheet: (sel) => M3X.closeSheet(sel),
    closeAllOverlays,
    openSetupDialog,
    confirmAction,
    showHostKeyDialog,
    showDoctorBanner,
    navigate,
    openHost,
    disconnectAll,
    isConnected,
    persistWorkspace,
    persistSettings,
    getVaultPayload,
    lockVault,
    resetVaultIdleTimer,
    isVaultLocked,
    applySettingsToDom,
    restartMonitorLoop,
    toggleMonitorPaused,
    refreshBridgeUI,
    refreshNavBadges,
    refreshVaultState,
    refreshAll,
    consoleApi: null,
    workspaceApi: null,
    keysApi: null,
    dashboardApi: null,
    settingsApi: null,
    commitInlineKeyForSession: (sess, keyChoice) => ctx.keysApi.commitInlineKeyForSession(sess, keyChoice),
  };

  ctx.consoleApi = initConsole(ctx);
  ctx.workspaceApi = initWorkspace(ctx);
  ctx.keysApi = initKeys(ctx);
  ctx.dashboardApi = initDashboard(ctx);
  ctx.settingsApi = initSettings(ctx);

  el("nav-rail")?.addEventListener("m3:navigation-rail-change", (ev) => {
    const { item, value } = ev.detail || {};
    if (item?.dataset?.overlayTrigger === "true") {
      syncNavControl("nav-rail", "navigation-rail", state.route);
      if (item.id === "rail-settings-btn") ctx.settingsApi.openTab(0);
      else if (item.id === "rail-setup-btn") openSetupDialog();
      return;
    }
    if (value) navigate(value);
  });

  el("mobile-nav")?.addEventListener("m3:navigation-bar-change", (ev) => {
    if (ev.detail?.value) navigate(ev.detail.value);
  });

  el("hdr-settings-btn")?.addEventListener("click", () => ctx.settingsApi.openTab(0));
  el("rail-new-session-btn")?.addEventListener("click", () => ctx.dashboardApi.openSessionDialog());
  el("hdr-vault-btn")?.addEventListener("click", () => ctx.settingsApi.openTab(VAULT_TAB_INDEX));
  el("hdr-connect-btn")?.addEventListener("click", () => {
    navigate("dashboard");
    el("qc-endpoint")?.focus();
  });
  el("doctor-dismiss-btn")?.addEventListener("click", () => showDoctorBanner("", ""));

  el("setup-gen-token-btn")?.addEventListener("click", () => {
    state.setupToken = randomToken(TOKEN_BYTES);
    const display = el("setup-token-display");
    if (display) display.textContent = `wt:${state.setupToken}`;
    const applyBtn = el("setup-apply-token-btn");
    if (applyBtn) applyBtn.disabled = false;
    renderSetupCommands();
  });

  el("setup-apply-token-btn")?.addEventListener("click", () => {
    if (!state.setupToken) return;
    setFieldValue("qc-secret", `wt:${state.setupToken}`);
    el("qc-secret")?.dispatchEvent(new Event("input"));
    toast("Token applied to Quick Connect (memory only).");
  });

  el("setup-dialog")?.addEventListener("m3x:dialog-open", () => {
    requestAnimationFrame(() => M3X.getInstance(el("setup-tabs"), "tabs")?.updateIndicator());
  });

  el("hostkey-trust-btn")?.addEventListener("click", async () => {
    if (!pendingHostKey) return;
    const { sess, keyLine, changed, onTrusted } = pendingHostKey;
    const btn = el("hostkey-trust-btn");
    btn.disabled = true;
    try {
      await shadow.trustHostKey(keyLine, changed ? sess.host : null, Number(sess.port) || DEFAULT_SSH_PORT);
      pendingHostKey = null;
      M3X.closeDialog("#hostkey-dialog", "trusted");
      await onTrusted?.();
    } catch (err) {
      toast(`Failed to trust host key: ${err?.message || "unknown error"}`);
    } finally {
      btn.disabled = false;
    }
  });

  el("hostkey-dialog")?.addEventListener("m3x:dialog-close", () => {
    pendingHostKey = null;
  });

  document.addEventListener("click", (ev) => {
    const setupTrigger = ev.target.closest?.("[data-open-setup]");
    if (setupTrigger) {
      openSetupDialog();
      return;
    }
    const copyBtn = ev.target.closest?.("[data-copy-target], [data-copy-cmd]");
    if (!copyBtn) return;
    const targetId = copyBtn.dataset.copyTarget?.replace(/^#/, "");
    const text = targetId
      ? el(targetId)?.textContent?.trim() || ""
      : copyBtn.dataset.copyCmd || "";
    copyText(text, "Command");
  });

  window.addEventListener("keydown", (ev) => {
    const ctrlShift = ev.ctrlKey && ev.shiftKey && !ev.altKey;
    const altShift = ev.altKey && ev.shiftKey && !ev.ctrlKey;
    if (!ctrlShift && !altShift) return;
    if (ctrlShift) {
      const upper = ev.key.toUpperCase();
      if (upper === "K") {
        ev.preventDefault();
        navigate("dashboard");
        ctx.dashboardApi.focusSearch();
      } else if (upper === "E" && state.route === "console" && isConnected()) {
        ev.preventDefault();
        const active = state.panes.get(state.activePaneId);
        ctx.consoleApi.spawnPane(active?.session ?? null);
      } else if (ev.code === "Comma" || ev.key === "," || ev.key === "<") {
        ev.preventDefault();
        ctx.settingsApi.openTab(0);
      }
      return;
    }
    const digit = /^Digit([1-5])$/.exec(ev.code)?.[1] ?? (/^[1-5]$/.test(ev.key) ? ev.key : "");
    if (digit) {
      ev.preventDefault();
      navigate(ROUTES[Number(digit) - 1]);
    }
  });

  new MutationObserver(() => {
    if (themeRaf) return;
    themeRaf = requestAnimationFrame(() => {
      themeRaf = 0;
      ctx.consoleApi.applySettings();
    });
  }).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-m3-theme", "data-m3-scheme", "data-m3-seed-color"],
  });

  window.addEventListener("pointerdown", resetVaultIdleTimer, { passive: true });
  window.addEventListener("keydown", resetVaultIdleTimer, { passive: true });
  window.addEventListener("beforeunload", () => tunnelMgr.stopAll());
  window.addEventListener("hashchange", () => {
    const raw = location.hash.replace(/^#\/?/, "") || "dashboard";
    const next = ROUTES.includes(raw) ? raw : "dashboard";
    if (next !== state.route) navigate(next, { updateHash: false });
  });

  renderSetupCommands();
  applySettingsToDom();
  const initialHash = location.hash.replace(/^#\/?/, "");
  navigate(ROUTES.includes(initialHash) ? initialHash : "dashboard", { updateHash: false });
  refreshAll();
  if (state.settings.autoConnect && state.settings.endpoint) {
    openHost(state.settings.endpoint, "");
  }
}

const M3X = window.M3X;
if (!M3X) {
  const banner = document.getElementById("cdn-error-banner");
  if (banner) banner.hidden = false;
} else {
  boot(M3X);
}