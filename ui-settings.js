import { DEFAULT_SETTINGS, downloadTextFile } from "./moba.js";
import {
  MAX_VAULT_BYTES,
  MIN_NEW_PASSWORD_LEN,
  commitImportedVault,
  createVault,
  exportVaultJson,
  hasVault,
  sanitizeVaultData,
  unlockVault,
  validateVaultEnvelope,
  wipePlaintextKeys,
} from "./vault.js";

const LOCAL_BRIDGE_URL = "ws://127.0.0.1:7681/ws";
const MIN_FONT_SIZE = 10;
const MAX_FONT_SIZE = 22;
const MIN_POLL_MS = 1000;
const MAX_POLL_MS = 60000;
const MIN_SCROLLBACK = 100;
const MAX_SCROLLBACK = 50000;
const MIN_IDLE_MIN = 0;
const MAX_IDLE_MIN = 240;
const ISO_DATE_LEN = 10;
const CHOICE_EVENTS = ["change", "m3:change"];
const SWITCH_EVENTS = ["change", "m3:change"];
const SLIDER_EVENTS = ["m3:input", "m3:change", "input", "change"];

function clampInt(raw, min, max, fallback) {
  const num = Number(raw);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

function onMulti(node, events, handler) {
  if (!node) return;
  for (const name of events) node.addEventListener(name, handler);
}

export function initSettings(ctx) {
  const { M3X, state, el } = ctx;

  function syncChoice(id, value) {
    const node = el(id);
    if (!node) return;
    if (node.querySelector("input[type=hidden]")) ctx.syncSelect(id, value);
    else if (node.querySelector("[data-value]")) ctx.syncButtonGroup(id, value);
    else node.value = value;
  }

  function readChoice(ev, id) {
    const detailVal = ev.detail?.value ?? ev.detail?.values?.[0];
    if (detailVal !== undefined) return String(detailVal);
    const node = el(id);
    const hidden = node?.querySelector("input[type=hidden]");
    if (hidden) return hidden.value;
    return ev.target?.closest?.("[data-value]")?.dataset?.value ?? node?.value ?? "";
  }

  function syncFontSize(size) {
    const node = el("set-font-size");
    const input = node?.matches("input") ? node : node?.querySelector("input");
    const slider = node?.closest(".m3-slider");
    const inst = slider ? M3X.getInstance(slider, "slider") : null;
    if (inst && Number(inst.value) !== size) inst.setValue?.(size);
    else if (input) input.value = String(size);
    const out = el("set-font-out");
    if (out) out.textContent = `${size}px`;
  }

  function syncAllControls() {
    const s = state.settings;
    ctx.syncButtonGroup("set-mode-group", s.mode || DEFAULT_SETTINGS.mode);
    ctx.setFieldValue("set-endpoint", s.endpoint ?? DEFAULT_SETTINGS.endpoint);
    ctx.setSwitchChecked("set-autoconnect", s.autoConnect);
    ctx.setSwitchChecked("set-lan-ssh", s.lanAutoSsh);
    syncChoice("set-table-density", s.tableDensity || DEFAULT_SETTINGS.tableDensity);
    syncChoice("set-ui-density", s.uiDensity || DEFAULT_SETTINGS.uiDensity);
    ctx.setFieldValue("set-default-user", s.defaultUser ?? DEFAULT_SETTINGS.defaultUser);
    syncFontSize(s.fontSize ?? DEFAULT_SETTINGS.fontSize);
    ctx.setSwitchChecked("set-cursor-blink", s.cursorBlink);
    ctx.setSwitchChecked("set-syntax-default", s.syntaxEnabled);
    ctx.setFieldValue("set-poll-ms", String(s.pollMs ?? DEFAULT_SETTINGS.pollMs));
    ctx.setFieldValue("set-scrollback", String(s.scrollback ?? DEFAULT_SETTINGS.scrollback));
    syncChoice("set-default-shell", s.defaultShell || DEFAULT_SETTINGS.defaultShell);
    ctx.setFieldValue("vault-idle-min", String(s.idleLockMin ?? DEFAULT_SETTINGS.idleLockMin));
  }

  function setVaultError(msg = "") {
    const hasErr = Boolean(msg);
    ctx.setFieldError("vault-password", hasErr, msg);
    const errEl = el("vault-pw-error");
    if (errEl) {
      errEl.textContent = msg;
      errEl.hidden = !hasErr;
    }
  }

  function clearPasswordInput() {
    const input = el("vault-password");
    if (input) input.type = "password";
    const toggle = el("vault-pw-toggle");
    if (toggle) {
      toggle.setAttribute("aria-label", "Show password");
      toggle.setAttribute("aria-pressed", "false");
    }
    ctx.setFieldValue("vault-password", "");
    setVaultError("");
  }

  function refreshVaultUI() {
    const exists = hasVault();
    const unlocked = Boolean(state.vaultKey);
    const pending = Boolean(state.pendingImportVault);
    const badge = el("vault-status-badge");
    if (badge) {
      badge.textContent = pending ? "Import pending" : !exists ? "Unencrypted" : unlocked ? "Unlocked" : "Locked";
      badge.classList.toggle("m3-badge--tonal", pending);
      badge.classList.toggle("term-badge--outlined", !pending && !exists);
      badge.classList.toggle("m3-badge--primary", !pending && unlocked);
      badge.classList.toggle("term-badge--error", !pending && exists && !unlocked);
    }
    const desc = el("vault-desc");
    if (desc) {
      desc.textContent = pending
        ? "Enter the backup password to verify and import. Your current vault stays untouched until unlocked."
        : !exists
          ? "Encrypt saved sessions, keys, snippets, macros, and tunnels in browser storage with AES-GCM."
          : unlocked
            ? "Vault is unlocked in memory. Enter a new password to re-encrypt, or lock when stepping away."
            : "Your vault is locked. Enter your password to decrypt saved sessions and keys.";
    }
    ctx.setBtnLabel(
      el("vault-submit-btn"),
      pending ? "Verify & Import" : !exists ? "Create Vault" : unlocked ? "Change Password" : "Unlock Vault",
    );
    const lockBtn = el("vault-lock-btn");
    if (lockBtn) {
      lockBtn.hidden = !unlocked;
      lockBtn.disabled = !unlocked;
    }
    const exportBtn = el("vault-export-btn");
    if (exportBtn) exportBtn.disabled = !exists;
    const note = el("vault-import-note");
    if (note) {
      note.hidden = !pending;
      note.textContent = pending
        ? "Enter backup password to verify and import — existing vault stays untouched until unlocked."
        : "";
    }
    const cancelBtn = el("vault-import-cancel-btn");
    if (cancelBtn) cancelBtn.hidden = !pending;
    const hdrBtn = el("hdr-vault-btn");
    if (hdrBtn) {
      const label = !exists ? "Vault: unencrypted" : unlocked ? "Vault: unlocked" : "Vault: locked";
      hdrBtn.hidden = !exists;
      hdrBtn.setAttribute("aria-label", label);
      hdrBtn.title = label;
      hdrBtn.dataset.vaultState = !exists ? "none" : unlocked ? "unlocked" : "locked";
      hdrBtn.classList.toggle("is-locked", exists && !unlocked);
      hdrBtn.classList.toggle("is-unlocked", exists && unlocked);
      hdrBtn.replaceChildren(ctx.iconSvg(unlocked ? "unlock" : "lock", "m3-icon"));
    }
  }

  function updateTabsIndicator() {
    requestAnimationFrame(() => M3X.getInstance(el("settings-tabs"), "tabs")?.updateIndicator());
  }

  function openTab(index = 0) {
    syncAllControls();
    refreshVaultUI();
    ctx.openDialog("#settings-dialog");
    requestAnimationFrame(() => ctx.selectTab("settings-tabs", index));
  }

  function bindSwitch(id, key, onAfter = null) {
    onMulti(el(id), SWITCH_EVENTS, (ev) => {
      const next = Boolean(ev.detail?.checked ?? ev.target?.checked);
      if (state.settings[key] === next) return;
      state.settings[key] = next;
      ctx.persistSettings();
      onAfter?.(next);
    });
  }

  function bindChoice(id, key, onAfter = null) {
    onMulti(el(id), CHOICE_EVENTS, (ev) => {
      const next = readChoice(ev, id);
      if (!next || state.settings[key] === next) return;
      state.settings[key] = next;
      ctx.persistSettings();
      onAfter?.(next);
    });
  }

  function bindNumber(id, key, min, max, onAfter = null) {
    el(id)?.addEventListener("change", (ev) => {
      const next = clampInt(ev.target.value, min, max, DEFAULT_SETTINGS[key]);
      ctx.setFieldValue(id, String(next));
      if (state.settings[key] === next) return;
      state.settings[key] = next;
      ctx.persistSettings();
      onAfter?.(next);
    });
  }

  bindChoice("set-mode-group", "mode", (mode) => {
    if (mode === "local") {
      state.settings.endpoint = LOCAL_BRIDGE_URL;
      ctx.setFieldValue("set-endpoint", LOCAL_BRIDGE_URL);
      ctx.persistSettings();
    }
  });
  el("set-endpoint")?.addEventListener("change", (ev) => {
    state.settings.endpoint = ev.target.value.trim() || LOCAL_BRIDGE_URL;
    ctx.persistSettings();
  });
  el("set-default-user")?.addEventListener("change", (ev) => {
    state.settings.defaultUser = ev.target.value.trim();
    ctx.persistSettings();
  });

  bindSwitch("set-autoconnect", "autoConnect");
  bindSwitch("set-lan-ssh", "lanAutoSsh");
  bindChoice("set-table-density", "tableDensity", () => {
    ctx.applySettingsToDom();
    ctx.dashboardApi?.render();
  });
  bindChoice("set-ui-density", "uiDensity", () => ctx.applySettingsToDom());

  onMulti(el("set-font-size"), SLIDER_EVENTS, (ev) => {
    const next = clampInt(ev.detail?.value ?? ev.target?.value, MIN_FONT_SIZE, MAX_FONT_SIZE, DEFAULT_SETTINGS.fontSize);
    syncFontSize(next);
    if (state.settings.fontSize === next) return;
    state.settings.fontSize = next;
    ctx.persistSettings();
    ctx.consoleApi?.applySettings();
  });
  bindSwitch("set-cursor-blink", "cursorBlink", () => ctx.consoleApi?.applySettings());
  bindSwitch("set-syntax-default", "syntaxEnabled", () => ctx.consoleApi?.applySettings());
  bindNumber("set-poll-ms", "pollMs", MIN_POLL_MS, MAX_POLL_MS, () => ctx.restartMonitorLoop());
  bindNumber("set-scrollback", "scrollback", MIN_SCROLLBACK, MAX_SCROLLBACK, () => ctx.consoleApi?.applySettings());
  bindChoice("set-default-shell", "defaultShell", (shell) => {
    if (shell !== "auto") {
      state.shellKind = shell;
      ctx.workspaceApi?.syncShellSelector(shell);
    }
  });
  bindNumber("vault-idle-min", "idleLockMin", MIN_IDLE_MIN, MAX_IDLE_MIN, () => ctx.resetVaultIdleTimer());

  el("vault-pw-toggle")?.addEventListener("click", () => {
    const input = el("vault-password");
    const btn = el("vault-pw-toggle");
    if (!input || !btn) return;
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    btn.setAttribute("aria-pressed", String(show));
  });

  el("vault-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    setVaultError("");
    const pw = el("vault-password")?.value || "";
    if (!pw) {
      setVaultError("Password is required.");
      el("vault-password")?.focus();
      return;
    }
    const wasPending = Boolean(state.pendingImportVault);
    const wasMissing = !hasVault();
    const wasLocked = !wasMissing && !state.vaultKey;
    const submitBtn = el("vault-submit-btn");
    if (submitBtn) submitBtn.disabled = true;
    try {
      let result;
      let rawData;
      if (wasPending) {
        result = await commitImportedVault(state.pendingImportVault, pw);
        wipePlaintextKeys(ctx.PLAINTEXT_KEYS);
        state.pendingImportVault = "";
        rawData = result.data;
      } else if (wasMissing || state.vaultKey) {
        if (pw.length < MIN_NEW_PASSWORD_LEN) {
          setVaultError(`Password must be at least ${MIN_NEW_PASSWORD_LEN} characters.`);
          return;
        }
        const payload = ctx.getVaultPayload();
        result = await createVault(pw, payload);
        wipePlaintextKeys(ctx.PLAINTEXT_KEYS);
        rawData = payload;
      } else {
        result = await unlockVault(pw);
        rawData = result.data;
      }
      state.vaultKey = result.key;
      state.vaultSaltB64 = result.saltB64;
      state.vaultIter = result.iter;
      const clean = sanitizeVaultData(rawData);
      state.sessions = clean.sessions;
      state.snippets = clean.snippets;
      state.macros = clean.macros;
      state.tunnels = clean.tunnels;
      state.keys = clean.keys;
      clearPasswordInput();
      ctx.refreshAll();
      ctx.resetVaultIdleTimer();
      const msg = wasPending
        ? "Vault backup imported and unlocked."
        : wasMissing
          ? "Vault created and encrypted."
          : wasLocked
            ? "Vault unlocked."
            : "Vault password updated.";
      ctx.toast(msg);
      if (wasPending || wasMissing || wasLocked) M3X.closeDialog("#settings-dialog", "unlocked");
    } catch (err) {
      setVaultError(err?.message || "Vault operation failed.");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  el("vault-lock-btn")?.addEventListener("click", () => ctx.lockVault(true));
  el("vault-export-btn")?.addEventListener("click", () => {
    try {
      const json = exportVaultJson();
      if (!json) {
        ctx.toast("No encrypted vault to export.");
        return;
      }
      const stamp = new Date().toISOString().slice(0, ISO_DATE_LEN);
      downloadTextFile(`webterm-vault-${stamp}.json`, json);
      ctx.toast("Encrypted vault exported.");
    } catch (err) {
      ctx.toast(err?.message || "Failed to export vault.");
    }
  });

  el("vault-import-btn")?.addEventListener("click", () => el("vault-import-input")?.click());
  el("vault-import-input")?.addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    setVaultError("");
    try {
      if (file.size > MAX_VAULT_BYTES) throw new Error("Vault backup exceeds 2 MB limit.");
      const raw = await file.text();
      if (validateVaultEnvelope(raw) === false) throw new Error("Invalid vault backup file.");
      state.pendingImportVault = raw;
      refreshVaultUI();
      el("vault-password")?.focus();
    } catch (err) {
      setVaultError(err?.message || "Invalid vault backup file.");
    }
  });

  el("vault-import-cancel-btn")?.addEventListener("click", () => {
    state.pendingImportVault = "";
    setVaultError("");
    refreshVaultUI();
  });

  el("settings-dialog")?.addEventListener("m3x:dialog-open", () => {
    syncAllControls();
    refreshVaultUI();
    updateTabsIndicator();
  });

  el("settings-dialog")?.addEventListener("m3x:dialog-close", () => {
    if (!M3X.getInstance(el("settings-dialog"), "dialog")?.isOpen()) clearPasswordInput();
  });

  syncAllControls();
  refreshVaultUI();

  return { openTab, refreshVaultUI };
}