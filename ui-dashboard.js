import {
  SAFE_DISTRO_RE,
  SAFE_JUMP_RE,
  assertSafeHost,
  assertSafePort,
  assertSafeUser,
  buildPairVmCommand,
  isPrivateLanHost,
  makeSshAlias,
  parseLanEndpoint,
  parseSshCommand,
} from "./moba.js";

const LOCAL_BRIDGE_URL = "ws://127.0.0.1:7681/ws";
const DEFAULT_SSH_PORT = 22;
const DEFAULT_VNC_PORT = 5900;
const DEFAULT_RDP_PORT = 3389;
const DEFAULT_TELNET_PORT = 23;
const DEFAULT_BAUD = "115200";
const UNDO_TOAST_MS = 6000;
const MAX_PCT = 100;
const VAULT_TAB_INDEX = 3;
const INITIAL_SORT_COL = 1;

const STATUS_RANK = { live: 1, ready: 2, error: 3, idle: 4 };
const STATUS_META = {
  ready: { label: "Ready", cls: "m3-badge--tonal" },
  error: { label: "Error", cls: "term-badge--error" },
  idle: { label: "Idle", cls: "term-badge--outlined" },
};
const PROTO_LABELS = {
  ssh: "SSH",
  wsl: "WSL",
  local: "Local",
  vnc: "VNC",
  rdp: "RDP",
  telnet: "Telnet",
  serial: "Serial",
};
const PROTO_FIELDS = {
  ssh: "sess-ssh-fields",
  wsl: "sess-wsl-fields",
  local: "sess-local-fields",
  vnc: "sess-net-fields",
  rdp: "sess-net-fields",
  telnet: "sess-net-fields",
  serial: "sess-serial-fields",
};
const NET_DEFAULT_PORTS = {
  vnc: DEFAULT_VNC_PORT,
  rdp: DEFAULT_RDP_PORT,
  telnet: DEFAULT_TELNET_PORT,
};
const SSH_ONLY_ACTIONS = new Set(["test", "pair", "files", "tunnel"]);
const SESSION_FIELD_IDS = [
  "sess-name",
  "sess-folder",
  "sess-host",
  "sess-user",
  "sess-port",
  "sess-jump",
  "sess-distro",
  "sess-net-host",
  "sess-net-port",
  "sess-serial-port",
];
const TELEMETRY_ROWS = [
  ["cpu", "mon-cpu-val", "mon-cpu-bar", "foot-cpu"],
  ["ram", "mon-ram-val", "mon-ram-bar", "foot-ram"],
  ["disk", "mon-disk-val", "mon-disk-bar", "foot-disk"],
];
const SELECT_EVENTS = ["change", "m3:change"];
const GROUP_EVENTS = ["change", "m3:change"];

function onMulti(node, events, handler) {
  if (!node) return;
  for (const name of events) node.addEventListener(name, handler);
}

function formatEndpoint(sess) {
  if (sess.protocol === "ssh") {
    const user = sess.user ? `${sess.user}@` : "";
    const port = sess.port && Number(sess.port) !== DEFAULT_SSH_PORT ? `:${sess.port}` : "";
    return `${user}${sess.host || ""}${port}` || "—";
  }
  if (sess.protocol === "wsl") return sess.distro || "default";
  if (sess.protocol === "serial") return `${sess.serialPort || sess.host || "—"} @ ${sess.baud || DEFAULT_BAUD}`;
  if (sess.protocol === "local") return sess.shell || "default";
  return `${sess.host || "—"}${sess.port ? `:${sess.port}` : ""}`;
}

export function initDashboard(ctx) {
  const { M3X, state, shadow, el, qsa, iconSvg } = ctx;
  const filter = { query: "", protocols: new Set(), flags: new Set() };
  const selectedIds = new Set();
  let sortState = { col: INITIAL_SORT_COL, dir: "ascending" };
  let menuSessionId = null;
  let editingSessionId = "";
  let suppressSort = false;
  let suppressChips = false;

  const setChipGuard = (flag) => {
    suppressChips = flag;
  };

  function promptUnlock(message) {
    M3X.toast({
      message,
      actionLabel: "Unlock",
      onAction: () => ctx.settingsApi?.openTab(VAULT_TAB_INDEX),
    });
  }

  function renderKpis() {
    const total = state.sessions.length;
    const sshCount = state.sessions.filter((s) => s.protocol === "ssh").length;
    el("kpi-sessions").textContent = String(total);
    el("kpi-sessions-sub").textContent = total ? `${sshCount} SSH · ${total - sshCount} other` : "No saved hosts";
    el("kpi-panes").textContent = String(state.panes.size);
    el("kpi-panes-sub").textContent = state.multiExec
      ? "Multi-exec on"
      : state.wsUrl
        ? state.hostLabel
        : "Bridge offline";
    el("kpi-keys").textContent = String(state.keys.length);
    el("kpi-keys-sub").textContent = `${state.agentFingerprints.size} in ssh-agent`;
    el("kpi-tunnels").textContent = String(ctx.tunnelMgr.activeCount());
    el("kpi-tunnels-sub").textContent = `${state.tunnels.length} configured`;
  }

  function syncSelectionUI(visibleCount) {
    const selCount = selectedIds.size;
    const allCb = el("sessions-select-all");
    if (allCb) {
      allCb.disabled = visibleCount === 0;
      allCb.checked = visibleCount > 0 && selCount === visibleCount;
      allCb.indeterminate = selCount > 0 && selCount < visibleCount;
    }
    const bar = el("sessions-bulk-bar");
    if (bar) bar.hidden = selCount === 0;
    const countEl = el("sessions-sel-count");
    if (countEl) countEl.textContent = `${selCount} selected`;
  }

  function buildAuthCell(sess, keyObj) {
    if (sess.protocol !== "ssh") return M3X.el("td", {}, "—");
    const label = keyObj?.label || keyObj?.name || sess.keyName;
    if (!label) return M3X.el("td", {}, "Agent / Default");
    const fmt = keyObj?.formatLabel || keyObj?.sourceFormat || keyObj?.format;
    const text = fmt ? `${label} (${fmt})` : label;
    return M3X.el("td", {}, [
      M3X.el("span", { class: "term-key-cell" }, [iconSvg(keyObj?.encrypted ? "lock" : "key", "m3-icon"), text]),
    ]);
  }

  function buildStatusCell(sess, paneCount) {
    if (paneCount > 0) {
      const label = paneCount > 1 ? `Live (${paneCount})` : "Live";
      return M3X.el("td", { "data-value": String(STATUS_RANK.live) }, [
        M3X.el("span", { class: "m3-badge m3-badge--text m3-badge--primary" }, label),
      ]);
    }
    const raw = state.sessionStatus.get(sess.id);
    const kind = raw === "ready" || raw === "error" ? raw : "idle";
    const meta = STATUS_META[kind];
    return M3X.el("td", { "data-value": String(STATUS_RANK[kind]) }, [
      M3X.el("span", { class: `m3-badge m3-badge--text ${meta.cls}` }, meta.label),
    ]);
  }

  function buildSessionRow(sess, keyMap) {
    const keyObj = sess.keyId ? keyMap.get(sess.keyId) : null;
    const paneCount = ctx.consoleApi?.getPaneCountForSession(sess.id) || 0;
    const cb = M3X.el("input", {
      type: "checkbox",
      class: "m3-table__checkbox",
      "data-m3-table-select-row": "",
      "aria-label": `Select ${sess.name}`,
    });
    cb.checked = selectedIds.has(sess.id);
    cb.dataset.sessionId = sess.id;

    const subText = [sess.alias, sess.folder].filter(Boolean).join(" · ");
    const nameChildren = [M3X.el("div", { class: "term-sess-name" }, sess.name)];
    if (subText) nameChildren.push(M3X.el("div", { class: "term-sess-sub" }, subText));

    return M3X.el("tr", { "data-session-id": sess.id }, [
      M3X.el("td", { class: "m3-table__cell--checkbox" }, [cb]),
      M3X.el("th", { scope: "row", "data-value": sess.name.toLowerCase() }, nameChildren),
      M3X.el("td", {}, [
        M3X.el("span", { class: "m3-badge m3-badge--text m3-badge--tonal" }, PROTO_LABELS[sess.protocol] || sess.protocol),
      ]),
      M3X.el("td", {}, formatEndpoint(sess)),
      buildAuthCell(sess, keyObj),
      M3X.el("td", { class: "term-col-folder" }, sess.folder || "—"),
      buildStatusCell(sess, paneCount),
      M3X.el("td", { class: "m3-table__cell--actions" }, [
        M3X.el("div", { class: "term-row-actions" }, [
          M3X.el(
            "button",
            { type: "button", class: "m3-button m3-button--tonal m3-button--xs", "data-row-connect": sess.id },
            [M3X.el("span", { class: "m3-button__label" }, "Connect")],
          ),
          M3X.el(
            "button",
            {
              type: "button",
              class: "m3-icon-button m3-icon-button--standard m3-icon-button--xs",
              "aria-label": `Actions for ${sess.name}`,
              "aria-haspopup": "menu",
              "aria-expanded": "false",
              "aria-controls": "session-row-menu",
              "data-row-menu": sess.id,
            },
            [iconSvg("more", "m3-icon")],
          ),
        ]),
      ]),
    ]);
  }

  function renderActivePanes() {
    const list = el("active-panes-list");
    if (!list) return;
    M3X.destroy(list);
    list.replaceChildren();
    if (state.panes.size === 0) {
      list.appendChild(
        M3X.el("li", { class: "m3-list-item term-empty-row" }, [
          M3X.el("span", { class: "m3-list-item__supporting" }, "No active panes."),
        ]),
      );
      return;
    }
    const frag = document.createDocumentFragment();
    for (const [id, pane] of state.panes) {
      const label = pane.label || pane.title || pane.session?.name || id;
      const proto = pane.session?.protocol || pane.protocol || "";
      const children = [
        M3X.el("span", { class: "m3-list-item__content" }, [
          M3X.el("span", { class: "m3-list-item__headline" }, label),
          M3X.el("span", { class: "m3-list-item__supporting" }, PROTO_LABELS[proto] || "Shell"),
        ]),
      ];
      if (id === state.activePaneId) {
        children.push(
          M3X.el("span", { class: "m3-list-item__trailing" }, [
            M3X.el("span", { class: "m3-badge m3-badge--text m3-badge--primary" }, "Active"),
          ]),
        );
      }
      frag.appendChild(
        M3X.el("li", { class: "m3-list-item m3-list-item--two-line" }, [
          M3X.el("button", { type: "button", class: "m3-list-item__action", "data-pane-id": id }, children),
        ]),
      );
    }
    list.appendChild(frag);
    M3X.init(list);
  }

  function render() {
    renderKpis();
    const keyMap = new Map(state.keys.map((k) => [k.id, k]));
    const query = filter.query.trim().toLowerCase();
    const filtered = state.sessions.filter((sess) => {
      if (filter.protocols.size && !filter.protocols.has(sess.protocol)) return false;
      if (filter.flags.has("key") && !sess.keyId && !sess.keyName) return false;
      if (filter.flags.has("active") && (ctx.consoleApi?.getPaneCountForSession(sess.id) || 0) <= 0) return false;
      if (!query) return true;
      const keyObj = sess.keyId ? keyMap.get(sess.keyId) : null;
      return [sess.name, sess.host, sess.user, sess.folder, sess.alias, sess.distro, sess.keyName, keyObj?.label, keyObj?.name]
        .some((field) => field && String(field).toLowerCase().includes(query));
    });

    const visibleIds = new Set(filtered.map((s) => s.id));
    for (const id of Array.from(selectedIds)) {
      if (!visibleIds.has(id)) selectedIds.delete(id);
    }

    const tbody = el("sessions-tbody");
    const emptyRow = el("sessions-empty-row");
    if (tbody) {
      M3X.destroy(tbody);
      for (const child of Array.from(tbody.children)) {
        if (child !== emptyRow) child.remove();
      }
      const frag = document.createDocumentFragment();
      for (const sess of filtered) frag.appendChild(buildSessionRow(sess, keyMap));
      tbody.appendChild(frag);
      M3X.init(tbody);
      if (filtered.length > 1) {
        suppressSort = true;
        try {
          M3X.getInstance(el("sessions-table"), "table")?.sort(sortState.col, sortState.dir);
        } finally {
          suppressSort = false;
        }
      }
      if (emptyRow) {
        emptyRow.hidden = filtered.length > 0;
        tbody.appendChild(emptyRow);
      }
    }

    const hasFilters = Boolean(query || filter.protocols.size || filter.flags.size);
    const emptyMsg = el("sessions-empty-msg");
    if (emptyMsg) {
      emptyMsg.textContent = ctx.isVaultLocked()
        ? "Vault is locked. Unlock it to view saved sessions."
        : hasFilters
          ? "No sessions match the current filters."
          : "No sessions yet. Click New Session to create one.";
    }
    const statusEl = el("sessions-table-status");
    if (statusEl) {
      const total = state.sessions.length;
      statusEl.textContent = hasFilters
        ? `Showing ${filtered.length} of ${total} sessions`
        : `${total} session${total === 1 ? "" : "s"}`;
    }
    const clearBtn = el("sessions-clear-filters-btn");
    if (clearBtn) clearBtn.hidden = !hasFilters;
    syncSelectionUI(filtered.length);
    renderActivePanes();
  }

  function updateTelemetry(data) {
    for (const [key, valId, barId, footId] of TELEMETRY_ROWS) {
      const raw = data?.[key];
      const pct = typeof raw === "number" && Number.isFinite(raw) ? Math.max(0, Math.min(MAX_PCT, Math.round(raw))) : null;
      const text = pct === null ? "—" : `${pct}%`;
      const valEl = el(valId);
      if (valEl) valEl.textContent = text;
      const footEl = el(footId);
      if (footEl) footEl.textContent = text;
      const bar = el(barId);
      if (bar) M3X.getInstance(bar, "progress-indicator")?.setValue(pct ?? 0);
    }
  }

  function renderDiscoveredVms(vms = []) {
    const card = el("discovered-vms-card");
    const list = el("discovered-vms-list");
    if (!card || !list) return;
    card.hidden = vms.length === 0;
    M3X.destroy(list);
    list.replaceChildren();
    const frag = document.createDocumentFragment();
    vms.forEach((vm, idx) => {
      const proto = vm.protocol || "ssh";
      const target = vm.host || vm.distro || "";
      const supporting = `${PROTO_LABELS[proto] || proto}${target ? ` · ${target}` : ""}${vm.source ? ` (${vm.source})` : ""}`;
      frag.appendChild(
        M3X.el("li", { class: "m3-list-item m3-list-item--two-line" }, [
          M3X.el("button", { type: "button", class: "m3-list-item__action", "data-vm-index": String(idx) }, [
            M3X.el("span", { class: "m3-list-item__content" }, [
              M3X.el("span", { class: "m3-list-item__headline" }, vm.name || target || "VM"),
              M3X.el("span", { class: "m3-list-item__supporting" }, supporting),
            ]),
            M3X.el("span", { class: "m3-list-item__trailing" }, [
              M3X.el("span", { class: "m3-badge m3-badge--text m3-badge--tonal" }, "+ Add"),
            ]),
          ]),
        ]),
      );
    });
    list.appendChild(frag);
    M3X.init(list);
  }

  function connectSession(sess) {
    if (sess.protocol === "vnc") {
      ctx.workspaceApi?.openVncSession(sess);
      return;
    }
    if (!ctx.isConnected()) {
      ctx.toast("Connect to your bridge first.");
      el("qc-endpoint")?.focus();
      return;
    }
    ctx.consoleApi?.spawnPane(sess);
    ctx.navigate("console");
  }

  async function deleteSingleSession(sess) {
    const idx = state.sessions.findIndex((s) => s.id === sess.id);
    if (idx < 0) return;
    state.sessions.splice(idx, 1);
    selectedIds.delete(sess.id);
    state.sessionStatus.delete(sess.id);
    await ctx.persistWorkspace(ctx.SESSIONS_KEY, state.sessions);
    render();
    let undone = false;
    M3X.toast({
      message: `Deleted "${sess.name}"${sess.alias ? ` (alias ${sess.alias} kept in SSH config)` : ""}`,
      actionLabel: "Undo",
      duration: UNDO_TOAST_MS,
      onAction: () => {
        if (undone || ctx.isVaultLocked() || state.sessions.some((s) => s.id === sess.id)) return;
        undone = true;
        state.sessions.splice(Math.min(idx, state.sessions.length), 0, sess);
        ctx.persistWorkspace(ctx.SESSIONS_KEY, state.sessions);
        render();
      },
    });
  }

  async function runDoctor(sess) {
    if (ctx.isVaultLocked()) {
      promptUnlock("Unlock the vault before testing SSH sessions.");
      return;
    }
    if (!ctx.isConnected()) {
      ctx.toast("Connect to your bridge first.");
      return;
    }
    state.testAbort?.abort();
    const abort = new AbortController();
    state.testAbort = abort;
    const port = Number(sess.port) || DEFAULT_SSH_PORT;
    const keyObj = sess.keyId ? state.keys.find((k) => k.id === sess.keyId) : null;
    ctx.showDoctorBanner("run", `Testing SSH connection to ${sess.name}...`);
    try {
      const res = await shadow.diagnoseSsh({
        alias: sess.alias,
        host: sess.host,
        user: sess.user,
        port,
        keyEncrypted: Boolean(keyObj?.encrypted),
        keyFingerprint: keyObj?.fingerprint || "",
      });
      if (abort.signal.aborted) return;
      const isLan = res.isLan ?? isPrivateLanHost(sess.host);
      if (res.code === "OK") {
        state.sessionStatus.set(sess.id, "ready");
        ctx.showDoctorBanner("pass", `${sess.name}: SSH connection ready.`);
      } else if (res.code === "HOST_KEY_UNKNOWN" || res.code === "HOST_KEY_CHANGED") {
        const changed = res.code === "HOST_KEY_CHANGED";
        state.sessionStatus.set(sess.id, changed ? "error" : "idle");
        ctx.showDoctorBanner(changed ? "fail" : "run", `${sess.name}: ${changed ? "Host key changed" : "Unknown host key"} — confirm to continue.`);
        ctx.showHostKeyDialog({ sess, fp: res.fp, keyLine: res.keyLine, changed, onTrusted: () => runDoctor(sess) });
      } else {
        state.sessionStatus.set(sess.id, "error");
        const messages = {
          PORT_REFUSED: [`${sess.name}: Port ${port} refused. Ensure sshd is running on ${sess.host}.`, { copyCmd: "sudo systemctl enable --now ssh" }],
          PORT_BLOCKED: [`${sess.name}: Port ${port} timed out or is blocked by a firewall.`, { showIpLink: !isLan }],
          AUTH_DENIED_ENCRYPTED: [`${sess.name}: Auth denied — unlock the encrypted key in ssh-agent from Keys.`],
          AUTH_DENIED: [`${sess.name}: Authentication denied for ${sess.user || "default user"}.`],
          NET_ERR: [`${sess.name}: Network unreachable (${res.detail || sess.host}).`],
        };
        const [msg, opts] = messages[res.code] ?? [`${sess.name}: ${res.detail || "SSH check failed."}`];
        ctx.showDoctorBanner("fail", msg, opts);
      }
    } catch (err) {
      if (abort.signal.aborted) return;
      state.sessionStatus.set(sess.id, "error");
      ctx.showDoctorBanner("fail", `${sess.name}: ${err?.message || "SSH check failed."}`);
    } finally {
      if (state.testAbort === abort) state.testAbort = null;
    }
    render();
  }

  async function pairVm(sess) {
    if (!ctx.isConnected()) {
      ctx.toast("Connect to your bridge first.");
      return;
    }
    if (sess.protocol !== "ssh") return;
    try {
      const { pubKey, keyPath } = await shadow.ensureLocalEd25519Key();
      const existingAliases = state.sessions.filter((s) => s.id !== sess.id && s.alias).map((s) => s.alias);
      const alias = sess.alias || makeSshAlias(sess.name, sess.host, existingAliases);
      const user = sess.user || state.settings.defaultUser || "";
      await shadow.installSshKeyAndConfig({
        alias,
        host: sess.host,
        user,
        port: Number(sess.port) || DEFAULT_SSH_PORT,
        jump: sess.jump || "",
        identityFile: keyPath,
        forwardAgent: Boolean(sess.forwardAgent),
        legacyRsa: Boolean(sess.legacyRsa),
      });
      sess.alias = alias;
      if (user) sess.user = user;
      await ctx.persistWorkspace(ctx.SESSIONS_KEY, state.sessions);
      render();
      const cmd = buildPairVmCommand(sess, pubKey);
      ctx.consoleApi?.runInNewPane(`Pair: ${sess.name}`, cmd);
      ctx.navigate("console");
    } catch (err) {
      ctx.toast(`Pair VM failed: ${err?.message || "unknown error"}`);
    }
  }

  function updateProtocolFields(proto = ctx.getSelectValue("sess-proto-select") || "ssh") {
    const activeId = PROTO_FIELDS[proto] || "sess-ssh-fields";
    for (const id of new Set(Object.values(PROTO_FIELDS))) {
      const node = el(id);
      if (node) node.hidden = id !== activeId;
    }
    if (NET_DEFAULT_PORTS[proto] && !editingSessionId) {
      const cur = Number(el("sess-net-port")?.value);
      if (!cur || Object.values(NET_DEFAULT_PORTS).includes(cur)) {
        ctx.setFieldValue("sess-net-port", String(NET_DEFAULT_PORTS[proto]));
      }
    }
  }

  function updateInlineKeyVisibility() {
    const box = el("sess-inline-key-box");
    if (box) box.hidden = (ctx.getSelectValue("sess-key-select") || "agent") !== "upload";
  }

  function clearSessionErrors() {
    for (const id of SESSION_FIELD_IDS) ctx.setFieldError(id, false);
  }

  function resetSessionForm() {
    editingSessionId = "";
    el("session-form")?.reset();
    clearSessionErrors();
    for (const id of SESSION_FIELD_IDS) ctx.setFieldValue(id, "");
    ctx.syncSelect("sess-proto-select", "ssh");
    ctx.syncSelect("sess-shell-select", "auto");
    ctx.syncSelect("sess-baud-select", DEFAULT_BAUD);
    ctx.keysApi?.resetInlinePicker();
    updateInlineKeyVisibility();
    updateProtocolFields("ssh");
  }

  function openSessionDialog(session = null, { duplicate = false, focusHost = false, openKeyUpload = false, preset = false } = {}) {
    if (ctx.isVaultLocked()) {
      promptUnlock("Unlock the vault to add or edit sessions.");
      return;
    }
    const isEdit = Boolean(session && !duplicate && !preset && session.id);
    const src = session || {};
    const proto = src.protocol || "ssh";
    editingSessionId = isEdit ? session.id : "";
    clearSessionErrors();
    el("session-dialog-title").textContent = isEdit ? "Edit session" : "New session";
    ctx.setBtnLabel(el("sess-save-btn"), isEdit ? "Save changes" : "Add session");

    ctx.setFieldValue("sess-name", duplicate && src.name ? `${src.name} (copy)` : src.name || "");
    ctx.setFieldValue("sess-folder", src.folder || "");
    ctx.setFieldValue("sess-host", src.host || "");
    ctx.setFieldValue("sess-user", src.user ?? (proto === "ssh" && !isEdit ? state.settings.defaultUser || "" : ""));
    ctx.setFieldValue("sess-port", String(src.port || DEFAULT_SSH_PORT));
    ctx.setFieldValue("sess-jump", src.jump || "");
    ctx.setFieldValue("sess-distro", src.distro || "");
    ctx.setFieldValue("sess-net-host", proto !== "ssh" && proto !== "serial" ? src.host || "" : "");
    ctx.setFieldValue("sess-net-port", String(src.port || NET_DEFAULT_PORTS[proto] || DEFAULT_VNC_PORT));
    ctx.setFieldValue("sess-serial-port", src.serialPort || (proto === "serial" ? src.host || "" : ""));

    ctx.setSwitchChecked("sess-forward-agent", Boolean(src.forwardAgent));
    ctx.setSwitchChecked("sess-legacy-rsa", Boolean(src.legacyRsa));

    ctx.syncSelect("sess-proto-select", proto);
    ctx.syncSelect("sess-shell-select", src.shell || "auto");
    ctx.syncSelect("sess-baud-select", String(src.baud || DEFAULT_BAUD));
    ctx.keysApi?.resetInlinePicker();
    ctx.keysApi?.populateSessionKeySelect(openKeyUpload ? "upload" : src.keyId ? `key:${src.keyId}` : "agent");
    updateInlineKeyVisibility();

    const folderList = el("sess-folder-list");
    if (folderList) {
      const folders = Array.from(new Set(state.sessions.map((s) => s.folder).filter(Boolean))).sort();
      folderList.replaceChildren(...folders.map((f) => M3X.el("option", { value: f })));
    }
    const offlineNote = el("sess-key-offline-note");
    if (offlineNote) offlineNote.hidden = ctx.isConnected();
    updateProtocolFields(proto);
    ctx.openDialog("#session-dialog");
    requestAnimationFrame(() => el(focusHost ? "sess-host" : "sess-name")?.focus());
  }

  async function commitKey(draft, keyChoice) {
    const btn = el("sess-save-btn");
    if (btn) btn.disabled = true;
    try {
      const res = await ctx.commitInlineKeyForSession(draft, keyChoice);
      return Boolean(res?.ok);
    } catch (err) {
      ctx.toast(err?.message || "Failed to apply SSH key.");
      return false;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function updateLanHint() {
    const hint = el("qc-lan-hint");
    if (!hint) return;
    const raw = el("qc-endpoint")?.value.trim() || "";
    const lan = state.settings.lanAutoSsh ? parseLanEndpoint(raw) : null;
    hint.hidden = !lan;
    if (lan) {
      const user = lan.user || state.settings.defaultUser || "ubuntu";
      const port = lan.port && lan.port !== DEFAULT_SSH_PORT ? `:${lan.port}` : "";
      hint.textContent = `LAN VM detected — will open local bridge and SSH to ${user}@${lan.host}${port}.`;
    }
  }

  function updateCredWarn() {
    const warn = el("qc-cred-warn");
    if (warn) warn.hidden = Boolean(el("qc-secret")?.value.trim());
  }

  function setQuery(next) {
    if (next === filter.query) return;
    filter.query = next;
    render();
  }

  el("sessions-search-bar")?.addEventListener("m3:search", (ev) => setQuery(ev.detail?.query ?? ""));
  el("sessions-search")?.addEventListener("input", (ev) => setQuery(ev.target.value));

  el("sessions-filter-chips")?.addEventListener("m3-chip:change", (ev) => {
    if (suppressChips) return;
    const chip = ev.detail?.chip ?? ev.target.closest?.("[data-filter-kind]");
    if (!chip) return;
    const bucket = chip.dataset.filterKind === "protocol" ? filter.protocols : filter.flags;
    const val = ev.detail?.value ?? chip.dataset.value;
    if (ev.detail?.selected) bucket.add(val);
    else bucket.delete(val);
    render();
  });

  el("sessions-clear-filters-btn")?.addEventListener("click", () => {
    filter.query = "";
    filter.protocols.clear();
    filter.flags.clear();
    ctx.setFieldValue("sessions-search", "");
    M3X.getInstance(el("sessions-search-bar"), "search-bar")?.clear?.();
    for (const chip of qsa("#sessions-filter-chips [data-filter-kind]")) {
      ctx.setChipSelected(chip, false, setChipGuard);
    }
    render();
  });

  el("sessions-select-all")?.addEventListener("change", (ev) => {
    const checked = Boolean(ev.target.checked);
    selectedIds.clear();
    const boxes = qsa("#sessions-tbody input[data-m3-table-select-row]");
    for (const cb of boxes) {
      cb.checked = checked;
      if (checked && cb.dataset.sessionId) selectedIds.add(cb.dataset.sessionId);
    }
    syncSelectionUI(boxes.length);
  });

  el("sessions-tbody")?.addEventListener("change", (ev) => {
    const cb = ev.target.closest?.("input[data-m3-table-select-row]");
    if (!cb?.dataset.sessionId) return;
    if (cb.checked) selectedIds.add(cb.dataset.sessionId);
    else selectedIds.delete(cb.dataset.sessionId);
    syncSelectionUI(qsa("#sessions-tbody input[data-m3-table-select-row]").length);
  });

  el("sessions-tbody")?.addEventListener("click", (ev) => {
    const connectBtn = ev.target.closest?.("[data-row-connect]");
    if (connectBtn) {
      const sess = state.sessions.find((s) => s.id === connectBtn.dataset.rowConnect);
      if (sess) connectSession(sess);
      return;
    }
    const menuBtn = ev.target.closest?.("[data-row-menu]");
    if (!menuBtn) return;
    const sess = state.sessions.find((s) => s.id === menuBtn.dataset.rowMenu);
    if (!sess) return;
    menuSessionId = sess.id;
    const isSsh = sess.protocol === "ssh";
    for (const item of qsa("#session-row-menu [data-action]")) {
      item.hidden = SSH_ONLY_ACTIONS.has(item.dataset.action) && !isSsh;
    }
    M3X.getInstance(el("session-row-menu"), "menu")?.open(menuBtn, { placement: "bottom-end" });
  });

  el("sessions-table")?.addEventListener("m3-table:sort", (ev) => {
    if (suppressSort) return;
    const { index, direction } = ev.detail || {};
    if (typeof index === "number" && direction) sortState = { col: index, dir: direction };
  });

  el("session-row-menu")?.addEventListener("m3x:menu-select", (ev) => {
    const action = ev.detail?.item?.dataset?.action;
    const sess = state.sessions.find((s) => s.id === menuSessionId);
    if (!action || !sess) return;
    if (action === "test") runDoctor(sess);
    else if (action === "pair") pairVm(sess);
    else if (action === "files") ctx.workspaceApi?.openSessionFiles(sess);
    else if (action === "tunnel") ctx.workspaceApi?.openSessionTunnel(sess);
    else if (action === "edit") openSessionDialog(sess);
    else if (action === "duplicate") openSessionDialog(sess, { duplicate: true });
    else if (action === "delete") deleteSingleSession(sess);
  });

  el("sessions-bulk-launch-btn")?.addEventListener("click", () => {
    const chosen = state.sessions.filter((s) => selectedIds.has(s.id));
    if (!chosen.length) return;
    const needsBridge = chosen.some((s) => s.protocol !== "vnc");
    if (needsBridge && !ctx.isConnected()) {
      ctx.toast("Connect to your bridge first.");
      return;
    }
    if (chosen.length > 1) ctx.consoleApi?.setMultiExec(true);
    for (const sess of chosen) {
      if (sess.protocol === "vnc") ctx.workspaceApi?.openVncSession(sess);
      else ctx.consoleApi?.spawnPane(sess);
    }
    if (needsBridge) ctx.navigate("console");
  });

  el("sessions-bulk-delete-btn")?.addEventListener("click", async () => {
    const count = selectedIds.size;
    if (!count) return;
    const ok = await ctx.confirmAction({
      title: "Delete sessions?",
      message: `Remove ${count} selected session${count === 1 ? "" : "s"}? This cannot be undone.`,
      confirmLabel: "Delete",
    });
    if (!ok || ctx.isVaultLocked()) return;
    state.sessions = state.sessions.filter((s) => !selectedIds.has(s.id));
    for (const id of selectedIds) state.sessionStatus.delete(id);
    selectedIds.clear();
    await ctx.persistWorkspace(ctx.SESSIONS_KEY, state.sessions);
    render();
    ctx.toast(`Deleted ${count} session${count === 1 ? "" : "s"}.`);
  });

  onMulti(el("sessions-density-group"), GROUP_EVENTS, (ev) => {
    const val = ctx.readGroupValue(ev);
    if (!val || val === state.settings.tableDensity) return;
    state.settings.tableDensity = val;
    ctx.persistSettings();
    ctx.applySettingsToDom();
  });

  el("dash-add-split")?.addEventListener("m3:action", () => openSessionDialog());
  el("dash-add-split")?.addEventListener("m3:select", (ev) => {
    const act = ev.detail?.value ?? ev.detail?.item?.dataset?.action ?? ev.detail?.item?.dataset?.value ?? "";
    if (act === "paste") openSessionDialog(null, { focusHost: true });
    else if (act === "import-key" || act === "key") ctx.keysApi?.openImportDialog(0);
    else if (act === "quick-connect") el("qc-endpoint")?.focus();
    else if (PROTO_FIELDS[act]) openSessionDialog({ protocol: act }, { preset: true });
    else if (act === "ssh-key" || act === "upload-key") openSessionDialog(null, { openKeyUpload: true });
    else openSessionDialog();
  });

  el("banner-unlock-btn")?.addEventListener("click", () => ctx.settingsApi?.openTab(VAULT_TAB_INDEX));
  el("banner-setup-btn")?.addEventListener("click", () => ctx.openSetupDialog());
  el("banner-connect-btn")?.addEventListener("click", () => {
    ctx.openHost(el("qc-endpoint")?.value || state.settings.endpoint, el("qc-secret")?.value || "");
  });

  onMulti(el("qc-mode-group"), GROUP_EVENTS, (ev) => {
    const mode = ctx.readGroupValue(ev);
    if (mode === "local") ctx.setFieldValue("qc-endpoint", LOCAL_BRIDGE_URL);
    else if (mode === "tunnel") {
      if (el("qc-endpoint")?.value.trim() === LOCAL_BRIDGE_URL) ctx.setFieldValue("qc-endpoint", "");
      el("qc-endpoint")?.focus();
    }
    updateLanHint();
  });

  el("qc-endpoint")?.addEventListener("input", updateLanHint);
  el("qc-secret")?.addEventListener("input", updateCredWarn);
  el("qc-disconnect-btn")?.addEventListener("click", () => ctx.disconnectAll(true));
  el("mon-toggle-btn")?.addEventListener("click", () => ctx.toggleMonitorPaused());

  el("quick-connect-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const raw = el("qc-endpoint")?.value.trim() || "";
    const secret = el("qc-secret")?.value || "";
    const lan = state.settings.lanAutoSsh ? parseLanEndpoint(raw) : null;
    if (lan) {
      const sess = {
        id: ctx.makeId("qc"),
        name: lan.host,
        protocol: "ssh",
        host: lan.host,
        user: lan.user || state.settings.defaultUser || "ubuntu",
        port: lan.port || DEFAULT_SSH_PORT,
      };
      if (ctx.isConnected()) {
        ctx.consoleApi?.spawnPane(sess);
        ctx.navigate("console");
      } else {
        await ctx.openHost(LOCAL_BRIDGE_URL, secret, sess);
      }
      return;
    }
    await ctx.openHost(raw || LOCAL_BRIDGE_URL, secret);
  });

  el("find-vms-btn")?.addEventListener("click", async () => {
    if (!ctx.isConnected()) {
      ctx.toast("Connect to your bridge first.");
      return;
    }
    const btn = el("find-vms-btn");
    btn.disabled = true;
    try {
      const vms = await shadow.discoverLocalVms();
      state.discoveredVms = Array.isArray(vms) ? vms : [];
      renderDiscoveredVms(state.discoveredVms);
      if (!state.discoveredVms.length) ctx.toast("No local VMs or WSL distros found.");
    } catch (err) {
      ctx.toast(`Discovery failed: ${err?.message || "unknown error"}`);
    } finally {
      btn.disabled = !ctx.isConnected();
    }
  });

  el("discovered-vms-list")?.addEventListener("click", (ev) => {
    const item = ev.target.closest?.("[data-vm-index]");
    if (!item) return;
    const vm = state.discoveredVms[Number(item.dataset.vmIndex)];
    if (!vm) return;
    openSessionDialog(
      {
        name: vm.name || vm.distro || vm.host || "",
        protocol: vm.protocol || "ssh",
        host: vm.host || "",
        distro: vm.distro || "",
        user: state.settings.defaultUser || "ubuntu",
      },
      { preset: true },
    );
  });

  el("active-panes-list")?.addEventListener("click", (ev) => {
    const item = ev.target.closest?.("[data-pane-id]");
    if (!item) return;
    ctx.navigate("console");
    ctx.consoleApi?.focusPane(item.dataset.paneId);
  });

  onMulti(el("sess-proto-select"), SELECT_EVENTS, () => updateProtocolFields());
  onMulti(el("sess-key-select"), SELECT_EVENTS, updateInlineKeyVisibility);

  el("aws-os-chips")?.addEventListener("click", (ev) => {
    const chip = ev.target.closest?.("[data-user], [data-value]");
    const user = chip?.dataset?.user || chip?.dataset?.value;
    if (user) ctx.setFieldValue("sess-user", user);
  });

  el("sess-host")?.addEventListener("paste", (ev) => {
    const parsed = parseSshCommand(ev.clipboardData?.getData("text") || "");
    if (!parsed?.host) return;
    ev.preventDefault();
    ctx.setFieldValue("sess-host", parsed.host);
    if (parsed.user) ctx.setFieldValue("sess-user", parsed.user);
    if (parsed.port) ctx.setFieldValue("sess-port", String(parsed.port));
    if (parsed.jump) ctx.setFieldValue("sess-jump", parsed.jump);
    if (!el("sess-name")?.value.trim()) ctx.setFieldValue("sess-name", parsed.host);
    ctx.toast(parsed.keyHint ? `Parsed SSH command (select key: ${parsed.keyHint}).` : "Parsed SSH command.");
  });

  el("session-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearSessionErrors();
    const proto = ctx.getSelectValue("sess-proto-select") || "ssh";
    const name = el("sess-name")?.value.trim() || "";
    if (!name) {
      ctx.setFieldError("sess-name", true, "Name is required.");
      el("sess-name")?.focus();
      return;
    }
    const existingIdx = editingSessionId ? state.sessions.findIndex((s) => s.id === editingSessionId) : -1;
    const existing = existingIdx >= 0 ? state.sessions[existingIdx] : null;
    const draft = {
      id: existing ? existing.id : ctx.makeId("sess"),
      name,
      protocol: proto,
      folder: el("sess-folder")?.value.trim() || "",
    };

    let fieldId = "sess-host";
    try {
      if (proto === "ssh") {
        draft.host = assertSafeHost(el("sess-host")?.value.trim() || "", "Host");
        fieldId = "sess-user";
        const userRaw = el("sess-user")?.value.trim() || "";
        draft.user = userRaw ? assertSafeUser(userRaw) : "";
        fieldId = "sess-port";
        draft.port = assertSafePort(el("sess-port")?.value.trim(), DEFAULT_SSH_PORT);
        fieldId = "sess-jump";
        const jump = el("sess-jump")?.value.trim() || "";
        if (jump && !SAFE_JUMP_RE.test(jump)) throw new Error("Invalid jump host.");
        draft.jump = jump;
        draft.forwardAgent = Boolean(el("sess-forward-agent")?.checked);
        draft.legacyRsa = Boolean(el("sess-legacy-rsa")?.checked);
        if (existing?.alias) draft.alias = existing.alias;
        if (existing?.keyId) draft.keyId = existing.keyId;
        if (existing?.keyName) draft.keyName = existing.keyName;
        if (existing?.certFilename) draft.certFilename = existing.certFilename;
      } else if (proto === "wsl") {
        fieldId = "sess-distro";
        const distro = el("sess-distro")?.value.trim() || "";
        if (distro && !SAFE_DISTRO_RE.test(distro)) throw new Error("Invalid WSL distro name.");
        draft.distro = distro;
      } else if (proto === "local") {
        draft.shell = ctx.getSelectValue("sess-shell-select") || "auto";
      } else if (proto === "serial") {
        fieldId = "sess-serial-port";
        const serialPort = el("sess-serial-port")?.value.trim() || "";
        if (!serialPort) throw new Error("Serial port is required.");
        draft.serialPort = serialPort;
        draft.baud = ctx.getSelectValue("sess-baud-select") || DEFAULT_BAUD;
      } else {
        fieldId = "sess-net-host";
        draft.host = assertSafeHost(el("sess-net-host")?.value.trim() || "", "Host");
        fieldId = "sess-net-port";
        draft.port = assertSafePort(el("sess-net-port")?.value.trim(), NET_DEFAULT_PORTS[proto] || DEFAULT_VNC_PORT);
      }
    } catch (err) {
      ctx.setFieldError(fieldId, true, err?.message || "Invalid value.");
      el(fieldId)?.focus();
      return;
    }

    if (proto === "ssh") {
      const keyChoice = ctx.getSelectValue("sess-key-select") || "agent";
      if (keyChoice === "upload") {
        if (!ctx.keysApi?.getInlineStaged()?.key) {
          ctx.toast("Choose a key file first, or select Agent / Default.");
          return;
        }
        if (!ctx.isConnected()) {
          ctx.toast("Connect to the bridge to upload a new key.");
          return;
        }
      }
      if (!(await commitKey(draft, keyChoice))) return;
    }

    if (existingIdx >= 0) state.sessions[existingIdx] = draft;
    else state.sessions.push(draft);
    await ctx.persistWorkspace(ctx.SESSIONS_KEY, state.sessions);
    M3X.closeDialog("#session-dialog", "saved");
    render();
  });

  el("session-dialog")?.addEventListener("m3x:dialog-close", () => {
    if (!M3X.getInstance(el("session-dialog"), "dialog")?.isOpen()) resetSessionForm();
  });

  ctx.setFieldValue("qc-endpoint", state.settings.endpoint || LOCAL_BRIDGE_URL);
  ctx.syncButtonGroup("qc-mode-group", state.settings.mode || "local");
  updateLanHint();
  updateCredWarn();

  return {
    render,
    openSessionDialog,
    runDoctor,
    pairVm,
    updateTelemetry,
    renderDiscoveredVms,
    focusSearch: () => el("sessions-search")?.focus(),
  };
}