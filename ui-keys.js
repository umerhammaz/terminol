import { bytesToBase64, toBase64Utf8 } from "./protocol.js";
import { SAFE_ALIAS_RE, makeSshAlias } from "./moba.js";
import {
  MAX_KEY_BYTES,
  convertKeyToOpenSsh,
  inspectCertInput,
  inspectKeyInput,
  makeKeyFilename,
} from "./keys.js";

const KEY_CHOICE_PREFIX = "key:";
const PASTE_DEBOUNCE_MS = 180;
const IMPORT_TAB_INDEX = 0;
const FP_PREVIEW_LEN = 22;
const DEFAULT_SSH_PORT = 22;
const BYTES_PER_KB = 1024;
const ON_PREFIX_LEN = 2;
const TEXT_ENCODER = new TextEncoder();

export function initKeys(ctx) {
  const {
    M3X, el, iconBtn, state, shadow, KEYS_KEY, SESSIONS_KEY,
    persistWorkspace, refreshNavBadges, openDialog, closeDialog,
    confirmAction, setFieldValue, setFieldError, syncButtonGroup,
    syncSelect, copyText, setSwitchChecked, readGroupValue,
    selectTab, getSelectValue, makeId,
  } = ctx;

  let genKeyType = "ed25519";
  let lastDiscovered = [];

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

  function getCheckbox(id) {
    const node = el(id);
    const input = node?.matches?.("input") ? node : node?.querySelector?.("input");
    return Boolean(input?.checked);
  }

  function getInputExt(filename, kind) {
    const match = /\.([a-z0-9]+)$/i.exec(filename || "");
    if (match) return `.${match[1].toLowerCase()}`;
    if (kind === "ppk2" || kind === "ppk3") return ".ppk";
    if (kind === "pkcs12") return ".p12";
    return ".key";
  }

  function wireKeyPicker({
    dropBtnId, labelId, clearBtnId, fileInputId, pasteId,
    metaId, passWrapId, passId, keepPassId, onStage,
  }) {
    const dropBtn = el(dropBtnId);
    const labelEl = el(labelId);
    const clearBtn = el(clearBtnId);
    const fileInput = el(fileInputId);
    const pasteEl = el(pasteId);
    const metaEl = el(metaId);
    const passWrap = el(passWrapId);
    const defaultLabel = labelEl?.textContent || "Drop or choose key file";
    let desc = null;
    let debounceTimer = null;

    function reset(clearPaste = true) {
      clearTimeout(debounceTimer);
      desc = null;
      if (clearPaste && pasteEl) setFieldValue(pasteId, "");
      if (el(passId)) setFieldValue(passId, "");
      setSwitchChecked(keepPassId, true);
      if (passWrap) passWrap.hidden = true;
      if (clearBtn) clearBtn.hidden = true;
      if (labelEl) labelEl.textContent = defaultLabel;
      if (metaEl) {
        metaEl.textContent = "";
        metaEl.hidden = true;
        metaEl.classList.remove("term-warn-text");
      }
      onStage(null);
    }

    function inspect(bytes, filename) {
      if (!bytes.byteLength) {
        reset(false);
        return;
      }
      const res = inspectKeyInput(bytes, filename);
      desc = res.ok ? res : null;
      if (metaEl) {
        metaEl.classList.toggle("term-warn-text", !res.ok || Boolean(res.warning));
        if (!res.ok) {
          metaEl.textContent = res.error || "Unsupported or invalid key";
        } else {
          const parts = [
            res.formatLabel || res.kind,
            res.algorithm,
            res.encrypted ? "Encrypted" : "Unencrypted",
          ].filter(Boolean);
          if (res.warning) parts.push(res.warning);
          metaEl.textContent = parts.join(" · ");
        }
        metaEl.hidden = false;
      }
      if (passWrap) passWrap.hidden = !(res.ok && res.needsPassphrase);
      if (clearBtn) clearBtn.hidden = false;
      if (labelEl) labelEl.textContent = filename || "Pasted key";
      onStage(desc);
    }

    async function loadFile(file) {
      if (!file) return;
      if (file.size > MAX_KEY_BYTES) {
        M3X.toast({ message: `${file.name} exceeds ${MAX_KEY_BYTES / BYTES_PER_KB} KB key limit` });
        return;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (pasteEl) setFieldValue(pasteId, "");
      inspect(bytes, file.name);
    }

    dropBtn?.addEventListener("click", () => fileInput?.click());
    dropBtn?.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropBtn.classList.add("term-drop-active");
    });
    dropBtn?.addEventListener("dragleave", () => dropBtn.classList.remove("term-drop-active"));
    dropBtn?.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropBtn.classList.remove("term-drop-active");
      loadFile(ev.dataTransfer?.files?.[0]);
    });
    fileInput?.addEventListener("change", async () => {
      await loadFile(fileInput.files?.[0]);
      fileInput.value = "";
    });
    pasteEl?.addEventListener("input", () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        const raw = pasteEl.value || "";
        if (!raw.trim()) reset(false);
        else inspect(TEXT_ENCODER.encode(raw), "pasted.key");
      }, PASTE_DEBOUNCE_MS);
    });
    clearBtn?.addEventListener("click", () => reset(true));

    return {
      reset,
      getDescriptor: () => desc,
      getPassphrase: () => el(passId)?.value || "",
      getKeepPassphrase: () => getCheckbox(keepPassId),
    };
  }

  const inlinePicker = wireKeyPicker({
    dropBtnId: "sess-key-drop-btn",
    labelId: "sess-key-drop-label",
    clearBtnId: "sess-key-clear-btn",
    fileInputId: "sess-key-file-input",
    pasteId: "sess-key-paste",
    metaId: "sess-key-meta",
    passWrapId: "sess-key-pass-wrap",
    passId: "sess-key-pass",
    keepPassId: "sess-key-keep-pass",
    onStage: (desc) => {
      state.stagedKey = desc;
    },
  });

  const dialogPicker = wireKeyPicker({
    dropBtnId: "key-dlg-drop-btn",
    labelId: "key-dlg-drop-label",
    clearBtnId: "key-dlg-clear-btn",
    fileInputId: "key-dlg-file-input",
    pasteId: "key-dlg-paste",
    metaId: "key-dlg-meta",
    passWrapId: "key-dlg-pass-wrap",
    passId: "key-dlg-pass",
    keepPassId: "key-dlg-keep-pass",
    onStage: (desc) => {
      if (desc?.filename && !(el("key-dlg-label")?.value || "").trim()) {
        setFieldValue("key-dlg-label", desc.filename.replace(/\.[^.]+$/, ""));
      }
    },
  });

  const certLabelEl = el("sess-cert-label");
  const certClearBtn = el("sess-cert-clear-btn");
  const certInput = el("sess-cert-input");
  const certDropBtn = el("sess-cert-drop-btn");
  const pasteToggleBtn = el("sess-key-paste-toggle");
  const defaultCertLabel = certLabelEl?.textContent || "Attach SSH certificate (optional)";

  function clearCert() {
    state.stagedCert = null;
    if (certLabelEl) certLabelEl.textContent = defaultCertLabel;
    if (certClearBtn) certClearBtn.hidden = true;
  }

  async function loadCertFile(file) {
    if (!file) return;
    if (file.size > MAX_KEY_BYTES) {
      M3X.toast({ message: `${file.name} exceeds ${MAX_KEY_BYTES / BYTES_PER_KB} KB certificate limit` });
      return;
    }
    const res = inspectCertInput(new Uint8Array(await file.arrayBuffer()), file.name);
    if (!res.ok) {
      clearCert();
      M3X.toast({ message: res.error || "Invalid SSH certificate" });
      return;
    }
    state.stagedCert = res;
    if (certLabelEl) certLabelEl.textContent = file.name;
    if (certClearBtn) certClearBtn.hidden = false;
  }

  function syncInlineBox(val) {
    const isUpload = val === "upload";
    const box = el("sess-inline-key-box");
    const note = el("sess-key-offline-note");
    if (box) box.hidden = !isUpload;
    if (note) note.hidden = !(isUpload && !shadow.isConnected());
  }

  function resetInlinePicker() {
    inlinePicker.reset(true);
    clearCert();
    const pasteEl = el("sess-key-paste");
    if (pasteEl) pasteEl.hidden = true;
    pasteToggleBtn?.setAttribute("aria-expanded", "false");
    syncInlineBox(getSelectValue("sess-key-select"));
  }

  function getInlineStaged() {
    return {
      key: state.stagedKey,
      cert: state.stagedCert,
      passphrase: inlinePicker.getPassphrase(),
      keepPassphrase: inlinePicker.getKeepPassphrase(),
    };
  }

  function populateSessionKeySelect(selectedValue = "agent") {
    const options = [
      { value: "agent", label: "SSH Agent / Default" },
      { value: "password", label: "Password" },
      { value: "upload", label: "Upload or Paste Key..." },
      ...state.keys.map((k) => ({ value: `${KEY_CHOICE_PREFIX}${k.id}`, label: `${k.label} (${k.algorithm || "SSH"})` })),
    ];
    syncSelect("sess-key-select", selectedValue, options);
    syncInlineBox(selectedValue);
  }

  function runKeyCommand(title, cmdPrefix, keyPath, unsafeMsg) {
    if (/[\r\n"]/.test(keyPath)) {
      M3X.toast({ message: unsafeMsg });
      return false;
    }
    ctx.consoleApi.runInNewPane(title, `${cmdPrefix} "${keyPath}"`);
    return true;
  }

  function ensureAlias(sess) {
    if (sess.alias) return sess.alias;
    const existing = state.sessions.map((s) => s.alias).filter(Boolean);
    return makeSshAlias(sess.name || sess.host, sess.host, existing);
  }

  async function clearManagedAlias(sess) {
    if (!sess.alias || !SAFE_ALIAS_RE.test(sess.alias)) return;
    if (shadow.isConnected()) {
      await shadow.removeSshKeyAndConfig({ alias: sess.alias, keyFilename: "", certFilename: "" }).catch(() => {});
    }
    sess.alias = "";
  }

  async function resolveStagedKey(desc, keyFilename, passphrase, keepPassphrase) {
    const runHostTool = async (tool, formatLabel, algorithm) => {
      const { keyPath } = await shadow.convertHostKey({
        tool,
        inputExt: getInputExt(desc.filename, desc.kind),
        inputBase64: bytesToBase64(desc.rawBytes),
        passphrase,
        targetKeyFilename: keyFilename,
      });
      return {
        keyPath,
        keyBase64: "",
        formatLabel,
        algorithm,
        encrypted: false,
        needsProtect: Boolean(keepPassphrase && passphrase),
      };
    };
    if (desc.needsHostTool) {
      return runHostTool(desc.needsHostTool, desc.formatLabel, desc.algorithm);
    }
    const res = await convertKeyToOpenSsh(desc, { passphrase, keepPassphrase });
    if (res.warning) M3X.toast({ message: res.warning });
    if (res.fallbackHost === "puttygen" || res.fallbackHost === "openssl") {
      return runHostTool(
        res.fallbackHost,
        res.formatLabel || desc.formatLabel,
        res.algorithm || desc.algorithm,
      );
    }
    return {
      keyPath: "",
      keyBase64: toBase64Utf8(res.text),
      formatLabel: res.formatLabel || desc.formatLabel,
      algorithm: res.algorithm || desc.algorithm,
      encrypted: Boolean(res.encrypted),
      needsProtect: res.fallbackHost === "ssh-keygen-p",
    };
  }

  async function recordManagedKey({ desc, label, keyFilename, keyPath, prepared }) {
    let info = {};
    try {
      info = await shadow.inspectSshKey(keyPath);
    } catch {}
    const entry = {
      id: makeId("k"),
      label,
      originalFilename: desc.filename || "",
      sourceFormat: desc.kind,
      formatLabel: prepared.formatLabel || desc.formatLabel || desc.kind,
      algorithm: info.algorithm || prepared.algorithm || desc.algorithm || "",
      fingerprint: info.fingerprint || "",
      encrypted: prepared.encrypted,
      hostPath: keyPath,
      keyFilename,
      managed: true,
      createdAt: Date.now(),
    };
    state.keys.push(entry);
    persistWorkspace(KEYS_KEY, state.keys);
    if (prepared.needsProtect) {
      // Prompt interactively instead of passing passphrases via CLI -N flags.
      if (runKeyCommand("Protect Key", "ssh-keygen -p -f", keyPath, `Run ssh-keygen -p on ${keyPath} to set a passphrase`)) {
        M3X.toast({ message: "Set a passphrase in the opened console pane" });
      }
    }
    return entry;
  }

  async function installStagedKey({ desc, label, passphrase, keepPassphrase }) {
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host before importing keys" });
      return null;
    }
    const keyFilename = makeKeyFilename(label, desc.filename);
    const prepared = await resolveStagedKey(desc, keyFilename, passphrase, keepPassphrase);
    const keyPath = prepared.keyPath || (await shadow.saveManagedKey({
      keyFilename,
      keyBase64: prepared.keyBase64,
    })).keyPath;
    const entry = await recordManagedKey({ desc, label, keyFilename, keyPath, prepared });
    await refreshAgent();
    render();
    refreshNavBadges();
    return entry;
  }

  async function commitInlineKeyForSession(sess, keyChoice) {
    const cert = state.stagedCert;
    const certBase64 = cert?.normalizedText ? toBase64Utf8(cert.normalizedText) : "";
    const certFilename = cert
      ? makeKeyFilename(`${sess.name || sess.host}-cert`, cert.filename).replace(/\.key$/, "-cert.pub")
      : "";
    const installConfig = async (opts) => {
      const alias = ensureAlias(sess);
      const installed = await shadow.installSshKeyAndConfig({
        alias,
        host: sess.host,
        user: sess.user || "",
        port: Number(sess.port) || DEFAULT_SSH_PORT,
        jump: sess.jump || "",
        certFilename,
        certBase64,
        forwardAgent: Boolean(sess.forwardAgent),
        legacyRsa: Boolean(sess.legacyRsa),
        ...opts,
      });
      sess.alias = installed.alias || alias;
      if (certFilename) sess.certFilename = certFilename;
      return installed;
    };
    try {
      if (keyChoice === "upload") {
        if (!shadow.isConnected()) {
          M3X.toast({ message: "Connect to a host to upload a key, or choose Agent / Password" });
          return { ok: false };
        }
        if (!state.stagedKey) {
          M3X.toast({ message: "Drop, choose, or paste a valid SSH key first" });
          return { ok: false };
        }
        const label = sess.name || sess.host || state.stagedKey.filename || "SSH Key";
        const keyFilename = makeKeyFilename(label, state.stagedKey.filename);
        const prepared = await resolveStagedKey(
          state.stagedKey,
          keyFilename,
          inlinePicker.getPassphrase(),
          inlinePicker.getKeepPassphrase(),
        );
        const installed = await installConfig({
          keyFilename: prepared.keyBase64 ? keyFilename : "",
          keyBase64: prepared.keyBase64,
          identityFile: prepared.keyPath || "",
        });
        const keyPath = prepared.keyPath || installed.keyPath;
        const entry = await recordManagedKey({ desc: state.stagedKey, label, keyFilename, keyPath, prepared });
        sess.keyId = entry.id;
        sess.keyName = entry.label;
        render();
        refreshNavBadges();
        resetInlinePicker();
        return { ok: true };
      }
      if (keyChoice?.startsWith(KEY_CHOICE_PREFIX)) {
        const key = state.keys.find((k) => k.id === keyChoice.slice(KEY_CHOICE_PREFIX.length));
        if (!key) {
          M3X.toast({ message: "Selected key was not found" });
          return { ok: false };
        }
        sess.keyId = key.id;
        sess.keyName = key.label;
        if (!shadow.isConnected()) return { ok: true, skippedKey: true };
        await installConfig({ keyFilename: "", keyBase64: "", identityFile: key.hostPath });
        resetInlinePicker();
        return { ok: true };
      }
      sess.keyId = "";
      sess.keyName = "";
      sess.certFilename = "";
      if (cert || sess.forwardAgent || sess.legacyRsa) {
        if (!shadow.isConnected()) return { ok: true, skippedKey: true };
        await installConfig({ keyFilename: "", keyBase64: "", identityFile: "" });
      } else {
        await clearManagedAlias(sess);
      }
      resetInlinePicker();
      return { ok: true };
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to save SSH key" });
      return { ok: false };
    }
  }

  function renderDiscovered() {
    const list = el("keys-discovered-list");
    if (!list) return;
    M3X.destroy(list);
    list.replaceChildren();
    if (!lastDiscovered.length) {
      list.append(mk(
        "li",
        "m3-list-item m3-list-item--two-line term-empty-row",
        null,
        mk("span", "m3-list-item__content", null, mk("span", "m3-list-item__supporting", { text: "No SSH keys found in ~/.ssh" })),
      ));
      return;
    }
    for (const item of lastDiscovered) {
      const exists = state.keys.some((k) => k.hostPath === item.path);
      const btn = mk(
        "button",
        "m3-button m3-button--text m3-button--xs",
        {
          type: "button",
          disabled: exists,
          onClick: () => {
            state.keys.push({
              id: makeId("k"),
              label: item.name,
              originalFilename: item.name,
              sourceFormat: "host",
              formatLabel: item.managed ? "Managed" : "Host",
              algorithm: item.algorithm || "",
              fingerprint: item.fingerprint || "",
              encrypted: false,
              hostPath: item.path,
              keyFilename: item.managed ? item.name : "",
              managed: Boolean(item.managed),
              createdAt: Date.now(),
            });
            persistWorkspace(KEYS_KEY, state.keys);
            renderDiscovered();
            render();
            refreshNavBadges();
          },
        },
        mk("span", "m3-button__label", { text: exists ? "Registered" : "+ Register" }),
      );
      list.append(mk(
        "li",
        "m3-list-item m3-list-item--two-line",
        null,
        mk(
          "div",
          "m3-list-item__action",
          null,
          mk(
            "div",
            "term-row-main",
            null,
            mk(
              "span",
              "m3-list-item__content",
              null,
              mk("span", "m3-list-item__headline", { text: item.name }),
              mk("span", "m3-list-item__supporting", {
                text: `${item.algorithm || "SSH"} · ${item.fingerprint || item.path}`,
              }),
            ),
          ),
          mk("span", "m3-list-item__trailing term-row-actions", null, btn),
        ),
      ));
    }
    M3X.init(list);
  }

  function render() {
    const badge = el("keys-agent-badge");
    if (badge) badge.textContent = state.agentStatus || "Agent: Offline";
    const tbody = el("keys-tbody");
    const emptyRow = el("keys-empty-row");
    if (!tbody) return;
    M3X.destroy(tbody);
    tbody.replaceChildren(...(emptyRow ? [emptyRow] : []));
    if (emptyRow) emptyRow.hidden = state.keys.length > 0;
    for (const key of state.keys) {
      const inAgent = Boolean(key.fingerprint && state.agentFingerprints?.has(key.fingerprint));
      const protection = inAgent ? "Agent" : key.encrypted ? "Encrypted" : "Plain";
      const refs = state.sessions.filter((s) => s.keyId === key.id);
      const fp = key.fingerprint || "";
      const fpShort = fp.length > FP_PREVIEW_LEN ? `${fp.slice(0, FP_PREVIEW_LEN)}…` : (fp || "—");
      const btns = [
        iconBtn("copy", "Copy public key", async () => {
          if (!shadow.isConnected()) {
            M3X.toast({ message: "Connect to a host first" });
            return;
          }
          try {
            const pub = await shadow.extractPublicKey(key.hostPath);
            copyText(pub, "Public key");
          } catch (err) {
            M3X.toast({ message: err.message || "Could not extract public key" });
          }
        }),
      ];
      if (key.encrypted && !inAgent) {
        btns.push(iconBtn("unlock", "Unlock key in ssh-agent", () => {
          runKeyCommand("Unlock Key", "ssh-add", key.hostPath, "Cannot unlock key path with quotes or newlines");
        }));
      }
      btns.push(iconBtn("delete", "Delete key", async () => {
        const refText = refs.length
          ? `Used by: ${refs.map((s) => s.name || s.host).join(", ")}. They will revert to SSH agent. `
          : "";
        const hostText = key.managed
          ? (shadow.isConnected()
            ? "Removes the managed key file from the host."
            : "Host is offline; only the saved entry will be removed.")
          : "Unregisters the key without deleting the host file.";
        const ok = await confirmAction({
          title: `Delete "${key.label}"?`,
          message: `${refText}${hostText}`,
          confirmLabel: "Delete",
        });
        if (!ok) return;
        if (key.managed && shadow.isConnected()) {
          try {
            await shadow.removeSshKeyAndConfig({ alias: "", keyFilename: key.keyFilename, certFilename: "" });
          } catch (err) {
            M3X.toast({ message: err.message || "Failed to remove key from host" });
            return;
          }
        }
        state.keys = state.keys.filter((k) => k.id !== key.id);
        persistWorkspace(KEYS_KEY, state.keys);
        if (refs.length) {
          for (const sess of refs) {
            await clearManagedAlias(sess);
            sess.keyId = "";
            sess.keyName = "";
          }
          persistWorkspace(SESSIONS_KEY, state.sessions);
        }
        render();
        renderDiscovered();
        refreshNavBadges();
        ctx.dashboardApi?.render?.();
      }));
      tbody.append(mk(
        "tr",
        "",
        null,
        mk("td", "", { text: key.label }),
        mk("td", "", null, mk("span", "m3-badge m3-badge--text m3-badge--tonal", { text: key.formatLabel || key.sourceFormat || "SSH" })),
        mk("td", "", { text: key.algorithm || "—" }),
        mk("td", "", null, mk("code", "term-fp", { text: fpShort, title: fp })),
        mk("td", "", null, mk("span", `m3-badge m3-badge--text ${inAgent ? "m3-badge--primary" : "m3-badge--tonal"}`, { text: protection })),
        mk("td", "", { text: String(refs.length) }),
        mk("td", "", null, mk("div", "term-row-actions", null, ...btns)),
      ));
    }
    M3X.init(tbody);
  }

  function openImportDialog(tabIndex = IMPORT_TAB_INDEX) {
    dialogPicker.reset(true);
    setFieldValue("key-dlg-label", "");
    setFieldValue("key-gen-label", "");
    setFieldValue("key-gen-comment", "");
    setFieldError("key-gen-label", false, "");
    genKeyType = "ed25519";
    syncButtonGroup("key-gen-type-group", genKeyType);
    openDialog("#key-import-dialog");
    requestAnimationFrame(() => selectTab("key-import-tabs", tabIndex));
  }

  async function refreshAgent() {
    if (!(state.agentFingerprints instanceof Set)) state.agentFingerprints = new Set();
    state.agentFingerprints.clear();
    if (!shadow.isConnected()) {
      state.agentStatus = "Agent: Offline";
      const badge = el("keys-agent-badge");
      if (badge) badge.textContent = state.agentStatus;
      return;
    }
    try {
      const res = await shadow.listAgentKeys();
      for (const fp of res.fingerprints || []) state.agentFingerprints.add(fp);
      state.agentStatus = res.available
        ? `Agent: ${state.agentFingerprints.size} key(s)`
        : `Agent: ${res.status || "Unavailable"}`;
    } catch {
      state.agentStatus = "Agent: Unavailable";
    }
    render();
  }

  const sessKeySelect = el("sess-key-select");
  const handleSessKeyChange = (ev) => syncInlineBox(ev.detail?.value ?? getSelectValue("sess-key-select"));
  sessKeySelect?.addEventListener("m3:change", handleSessKeyChange);
  if (sessKeySelect?.tagName === "SELECT") sessKeySelect.addEventListener("change", handleSessKeyChange);
  pasteToggleBtn?.addEventListener("click", () => {
    const pasteEl = el("sess-key-paste");
    if (!pasteEl) return;
    pasteEl.hidden = !pasteEl.hidden;
    pasteToggleBtn.setAttribute("aria-expanded", String(!pasteEl.hidden));
  });
  certDropBtn?.addEventListener("click", () => certInput?.click());
  certDropBtn?.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    certDropBtn.classList.add("term-drop-active");
  });
  certDropBtn?.addEventListener("dragleave", () => certDropBtn.classList.remove("term-drop-active"));
  certDropBtn?.addEventListener("drop", (ev) => {
    ev.preventDefault();
    certDropBtn.classList.remove("term-drop-active");
    loadCertFile(ev.dataTransfer?.files?.[0]);
  });
  certInput?.addEventListener("change", async () => {
    await loadCertFile(certInput.files?.[0]);
    certInput.value = "";
  });
  certClearBtn?.addEventListener("click", clearCert);

  el("keys-import-btn")?.addEventListener("click", () => openImportDialog(IMPORT_TAB_INDEX));
  el("keys-scan-btn")?.addEventListener("click", async () => {
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host first" });
      return;
    }
    try {
      lastDiscovered = await shadow.listHostSshKeys();
      const card = el("keys-discovered-card");
      if (card) card.hidden = false;
      renderDiscovered();
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to scan ~/.ssh" });
    }
  });
  el("key-dlg-save-btn")?.addEventListener("click", async () => {
    const desc = dialogPicker.getDescriptor();
    if (!desc) {
      M3X.toast({ message: "Choose or paste a valid key first" });
      return;
    }
    const label = (el("key-dlg-label")?.value || "").trim() || desc.filename || "Imported Key";
    const btn = el("key-dlg-save-btn");
    if (btn) btn.disabled = true;
    try {
      const entry = await installStagedKey({
        desc,
        label,
        passphrase: dialogPicker.getPassphrase(),
        keepPassphrase: dialogPicker.getKeepPassphrase(),
      });
      if (entry) {
        dialogPicker.reset(true);
        setFieldValue("key-dlg-label", "");
        closeDialog("#key-import-dialog");
        M3X.toast({ message: `Imported "${entry.label}"` });
      }
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to import key" });
    } finally {
      if (btn) btn.disabled = false;
    }
  });
  el("key-gen-type-group")?.addEventListener("m3:change", (ev) => {
    const val = readGroupValue(ev);
    if (val) genKeyType = val;
  });
  el("key-gen-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host before generating keys" });
      return;
    }
    const label = (el("key-gen-label")?.value || "").trim();
    setFieldError("key-gen-label", !label, label ? "" : "Name is required");
    if (!label) return;
    const comment = (el("key-gen-comment")?.value || "").trim();
    const filename = makeKeyFilename(label);
    const btn = el("key-gen-submit-btn");
    if (btn) btn.disabled = true;
    try {
      const res = await shadow.generateSshKey({ filename, type: genKeyType, comment });
      state.keys.push({
        id: makeId("k"),
        label,
        originalFilename: filename,
        sourceFormat: "generated",
        formatLabel: "OpenSSH",
        algorithm: genKeyType.toUpperCase(),
        fingerprint: res.fingerprint || "",
        encrypted: false,
        hostPath: res.keyPath,
        keyFilename: filename,
        managed: true,
        createdAt: Date.now(),
      });
      persistWorkspace(KEYS_KEY, state.keys);
      render();
      refreshNavBadges();
      closeDialog("#key-import-dialog");
      M3X.toast(res.pubKey
        ? {
          message: `Generated "${label}"`,
          actionLabel: "Copy .pub",
          onAction: () => copyText(res.pubKey, "Public key"),
        }
        : { message: `Generated "${label}"` });
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to generate key" });
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  render();

  return {
    render,
    openImportDialog,
    refreshAgent,
    resetInlinePicker,
    getInlineStaged,
    commitInlineKeyForSession,
    populateSessionKeySelect,
  };
}