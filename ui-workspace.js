import { base64ToBytes, bytesToBase64 } from "./protocol.js";
import {
  SAFE_ALIAS_RE,
  assertSafeHost,
  assertSafeUser,
  downloadBytesFile,
  normalizeVncUrl,
  sanitizeHttpUrl,
  sanitizeWsUrl,
} from "./moba.js";
import { MAX_INLINE_FILE_BYTES } from "./shadow.js";
import { getCheckDefinitions, runSelfTestSuite } from "./selftest.js";

const PREVIEW_TUNNEL_ID = "__preview__";
const PREVIEW_POLL_MS = 500;
const PREVIEW_POLL_MAX = 12;
const DEFAULT_SSH_PORT = 22;
const MIN_PORT = 1;
const MAX_PORT = 65535;
const BYTES_PER_KB = 1024;
const TUNNELS_TAB_INDEX = 0;
const ON_PREFIX_LEN = 2;
const SIZE_UNITS = ["B", "KB", "MB", "GB"];
const NOVNC_RFB_CDN = "https://cdn.jsdelivr.net/npm/@novnc/novnc@1.5.0/lib/rfb.js";
const PREVIEW_IFRAME_HINT = "If blank, the app blocks iframes — click Open Tab.";

export function initWorkspace(ctx) {
  const {
    M3X, el, iconBtn, state, shadow, tunnelMgr, TUNNELS_KEY,
    persistWorkspace, refreshNavBadges, navigate, openDialog,
    confirmAction, setFieldValue, setFieldError, syncButtonGroup, syncSelect,
    setBtnLabel, readGroupValue, selectTab, getSelectValue, makeId,
  } = ctx;

  let tunnelType = "L";
  let netTool = "ping";
  let localCwd = "";
  let fileReqToken = 0;
  let previewPollToken = 0;
  let previewPollTimer = null;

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

  function onSelectChange(id, fn) {
    const node = el(id);
    if (!node) return;
    const handler = (ev) => fn(ev.detail?.value ?? getSelectValue(id));
    node.addEventListener("m3:change", handler);
    if (node.tagName === "SELECT") node.addEventListener("change", handler);
  }

  function isValidPort(port) {
    return Number.isInteger(port) && port >= MIN_PORT && port <= MAX_PORT;
  }

  function formatBytes(bytes) {
    let val = Number(bytes) || 0;
    let unit = 0;
    while (val >= BYTES_PER_KB && unit < SIZE_UNITS.length - 1) {
      val /= BYTES_PER_KB;
      unit += 1;
    }
    return unit === 0 ? `${val} ${SIZE_UNITS[unit]}` : `${val.toFixed(1)} ${SIZE_UNITS[unit]}`;
  }

  function sshSessions() {
    return state.sessions.filter((s) => s.protocol === "ssh");
  }

  function formatSshTarget(sess) {
    return sess.alias || (sess.user ? `${sess.user}@${sess.host}` : sess.host);
  }

  function syncSshSelect(id, emptyLabel) {
    const opts = [
      { value: "", label: emptyLabel },
      ...sshSessions().map((s) => ({ value: s.id, label: s.name || formatSshTarget(s) })),
    ];
    const current = getSelectValue(id);
    const keep = opts.some((o) => o.value === current) ? current : "";
    syncSelect(id, keep, opts);
  }

  function populateFilesSessionSelect() {
    syncSshSelect("files-session-select", "Select SSH session...");
  }

  function populateTunnelSessionSelect() {
    syncSshSelect("tun-session-select", "Custom");
  }

  function populatePreviewVmSelect() {
    syncSshSelect("preview-vm-select", "Select SSH session...");
  }

  function getRemoteCtx() {
    return {
      isRemote: state.fileMode === "sftp",
      target: (el("files-sftp-target")?.value || "").trim(),
      port: Number(el("files-sftp-port")?.value) || DEFAULT_SSH_PORT,
    };
  }

  function joinPath(dir, name, isRemote) {
    if (!dir || dir === ".") return name;
    const sep = !isRemote && dir.includes("\\") ? "\\" : "/";
    return dir.endsWith("/") || dir.endsWith("\\") ? `${dir}${name}` : `${dir}${sep}${name}`;
  }

  function renderBreadcrumbs(dirPath) {
    const nav = el("files-breadcrumbs");
    if (!nav) return;
    nav.replaceChildren();
    if (!dirPath) return;
    const isWin = state.fileMode === "local" && /^[a-zA-Z]:/.test(dirPath);
    const sep = isWin ? "\\" : "/";
    const isAbsPosix = !isWin && dirPath.startsWith("/");
    const parts = dirPath.split(/[\\/]+/).filter(Boolean);
    const crumbs = isAbsPosix ? [{ label: "/", path: "/" }] : [];
    parts.forEach((part, idx) => {
      const path = isWin
        ? (idx === 0 ? `${part}\\` : parts.slice(0, idx + 1).join(sep))
        : (isAbsPosix ? `/${parts.slice(0, idx + 1).join("/")}` : parts.slice(0, idx + 1).join("/"));
      crumbs.push({ label: part, path });
    });
    const itemTag = nav.tagName === "OL" || nav.tagName === "UL" ? "li" : "span";
    for (const crumb of crumbs) {
      nav.append(mk(
        itemTag,
        "m3-breadcrumbs__item",
        null,
        mk("button", "m3-breadcrumbs__link", {
          type: "button",
          text: crumb.label,
          onClick: () => refreshFileList(crumb.path),
        }),
      ));
    }
  }

  async function refreshFileList(dirPath) {
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host first" });
      return;
    }
    const { isRemote, target, port } = getRemoteCtx();
    if (isRemote && !target) {
      M3X.toast({ message: "Enter an SFTP host or choose an SSH session" });
      return;
    }
    const req = ++fileReqToken;
    const loading = el("files-loading");
    const empty = el("files-empty");
    const list = el("file-list");
    if (loading) loading.hidden = false;
    if (empty) empty.hidden = true;
    try {
      const fallback = isRemote ? "~" : ".";
      const res = isRemote
        ? await shadow.listRemoteDir(target, port, dirPath || fallback)
        : await shadow.listDir(dirPath || fallback);
      if (req !== fileReqToken) return;
      state.cwd = res.path || dirPath || fallback;
      if (!isRemote && state.fileMode === "local") localCwd = state.cwd;
      setFieldValue("cwd-input", state.cwd);
      renderBreadcrumbs(state.cwd);
      const entries = [...(res.entries || [])].sort(
        (a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name),
      );
      if (!list) return;
      M3X.destroy(list);
      list.replaceChildren();
      if (empty) empty.hidden = entries.length > 0;
      for (const entry of entries) {
        const full = joinPath(state.cwd, entry.name, isRemote);
        const main = mk(
          "button",
          "term-row-main",
          {
            type: "button",
            onClick: () => (entry.isDir ? refreshFileList(full) : openFile(full)),
          },
          mk(
            "span",
            "m3-list-item__content",
            null,
            mk("span", "m3-list-item__headline", { text: entry.isDir ? `${entry.name}/` : entry.name }),
            mk("span", "m3-list-item__supporting", { text: entry.isDir ? "Folder" : formatBytes(entry.size) }),
          ),
        );
        const trailing = entry.isDir
          ? null
          : mk(
            "span",
            "m3-list-item__trailing term-row-actions",
            null,
            iconBtn("download", "Download file", () => downloadFile(full, entry.name)),
          );
        list.append(mk("li", "m3-list-item m3-list-item--two-line", null, mk("div", "m3-list-item__action", null, main, trailing)));
      }
      M3X.init(list);
    } catch (err) {
      if (req === fileReqToken) M3X.toast({ message: err.message || "Failed to list directory" });
    } finally {
      if (req === fileReqToken && loading) loading.hidden = true;
    }
  }

  async function confirmDiscardFile() {
    if (!state.fileDirty) return true;
    return confirmAction({
      title: "Discard unsaved edits?",
      message: `Changes in ${state.activeFile} have not been saved.`,
      confirmLabel: "Discard",
    });
  }

  async function openFile(fullPath) {
    if (!(await confirmDiscardFile())) return;
    const { isRemote, target, port } = getRemoteCtx();
    try {
      const res = isRemote
        ? await shadow.readRemoteFile(target, port, fullPath, false)
        : await shadow.readFile(fullPath, false);
      if (res.isBinary) {
        M3X.toast({ message: "Binary file — use Download instead" });
        return;
      }
      state.activeFile = fullPath;
      state.fileDirty = false;
      const pathEl = el("editor-path");
      const badge = el("editor-dirty-badge");
      const pane = el("editor-pane");
      if (pathEl) pathEl.textContent = fullPath;
      setFieldValue("editor-area", res.text ?? "");
      if (badge) badge.hidden = true;
      if (pane) pane.hidden = false;
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to open file" });
    }
  }

  async function downloadFile(fullPath, filename) {
    const { isRemote, target, port } = getRemoteCtx();
    try {
      const res = isRemote
        ? await shadow.readRemoteFile(target, port, fullPath, true)
        : await shadow.readFile(fullPath, true);
      downloadBytesFile(filename, base64ToBytes(res.base64), "application/octet-stream");
    } catch (err) {
      M3X.toast({ message: err.message || "Download failed" });
    }
  }

  async function saveActiveFile() {
    if (!state.activeFile || !shadow.isConnected()) return;
    const { isRemote, target, port } = getRemoteCtx();
    const text = el("editor-area")?.value ?? "";
    try {
      if (isRemote) await shadow.writeRemoteFileText(target, port, state.activeFile, text);
      else await shadow.writeFileText(state.activeFile, text);
      state.fileDirty = false;
      const badge = el("editor-dirty-badge");
      if (badge) badge.hidden = true;
      M3X.toast({ message: "File saved" });
    } catch (err) {
      M3X.toast({ message: err.message || "Save failed" });
    }
  }

  async function uploadFiles(files) {
    if (!files?.length) return;
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host first" });
      return;
    }
    const { isRemote, target, port } = getRemoteCtx();
    if (isRemote && !target) {
      M3X.toast({ message: "Enter an SFTP host or choose an SSH session" });
      return;
    }
    const dir = state.cwd || (isRemote ? "~" : ".");
    try {
      let uploaded = 0;
      for (const file of files) {
        if (file.size > MAX_INLINE_FILE_BYTES) {
          M3X.toast({ message: `${file.name} exceeds ${MAX_INLINE_FILE_BYTES / BYTES_PER_KB} KB upload limit` });
          continue;
        }
        const b64 = bytesToBase64(new Uint8Array(await file.arrayBuffer()));
        const dest = joinPath(dir, file.name, isRemote);
        if (isRemote) await shadow.writeRemoteFileBase64(target, port, dest, b64);
        else await shadow.writeFileBase64(dest, b64);
        uploaded += 1;
      }
      if (uploaded) {
        M3X.toast({ message: `Uploaded ${uploaded} file(s)` });
        refreshFileList(dir);
      }
    } catch (err) {
      M3X.toast({ message: err.message || "Upload failed" });
    }
  }

  function fillFilesFromSession(sess) {
    setFieldValue("files-sftp-target", formatSshTarget(sess));
    setFieldValue("files-sftp-port", String(sess.port || DEFAULT_SSH_PORT));
    setFieldValue("cwd-input", "~");
    state.cwd = "~";
  }

  function openSessionFiles(sess) {
    state.fileMode = "sftp";
    syncButtonGroup("files-mode-group", "sftp");
    const wrap = el("files-sftp-wrap");
    if (wrap) wrap.hidden = false;
    populateFilesSessionSelect();
    syncSelect("files-session-select", sess.id);
    fillFilesFromSession(sess);
    navigate("files");
    if (shadow.isConnected()) refreshFileList("~");
  }

  function onCwdSignal(cwd) {
    if (state.fileMode !== "local" || !cwd || cwd === state.cwd) return;
    state.cwd = cwd;
    localCwd = cwd;
    setFieldValue("cwd-input", cwd);
    if (state.route === "files" && shadow.isConnected()) refreshFileList(cwd);
  }

  function setTunnelType(val) {
    tunnelType = val || "L";
    syncButtonGroup("tun-type-group", tunnelType);
    const remoteRow = el("tun-remote-row");
    if (remoteRow) remoteRow.hidden = tunnelType === "D";
  }

  function fillTunnelFromSession(sess) {
    setFieldValue("tun-ssh-host", sess.alias || sess.host);
    setFieldValue("tun-ssh-user", sess.alias ? "" : (sess.user || ""));
    setFieldValue("tun-ssh-port", String(sess.port || DEFAULT_SSH_PORT));
    if (!(el("tun-name")?.value || "").trim()) {
      setFieldValue("tun-name", `${sess.name || sess.host} tunnel`);
    }
  }

  function resetTunnelForm() {
    state.editTunnelId = null;
    setFieldValue("tun-name", "");
    setFieldValue("tun-ssh-host", "");
    setFieldValue("tun-ssh-user", "");
    setFieldValue("tun-ssh-port", String(DEFAULT_SSH_PORT));
    setFieldValue("tun-lport", "");
    setFieldValue("tun-rhost", "127.0.0.1");
    setFieldValue("tun-rport", "");
    for (const id of ["tun-ssh-host", "tun-ssh-user", "tun-ssh-port", "tun-lport", "tun-rhost", "tun-rport"]) {
      setFieldError(id, false, "");
    }
    setTunnelType("L");
    syncSelect("tun-session-select", "");
    const submitBtn = el("tun-submit-btn");
    const cancelBtn = el("tun-cancel-edit-btn");
    if (submitBtn) setBtnLabel(submitBtn, "Add Tunnel");
    if (cancelBtn) cancelBtn.hidden = true;
  }

  function renderTunnels() {
    const tbody = el("tunnels-tbody");
    const emptyRow = el("tunnels-empty-row");
    if (tbody) {
      M3X.destroy(tbody);
      tbody.replaceChildren(...(emptyRow ? [emptyRow] : []));
      if (emptyRow) emptyRow.hidden = state.tunnels.length > 0;
      state.tunnels.forEach((tun, idx) => {
        const st = tunnelMgr.getState(tun.id) || { status: "stopped" };
        const active = st.status === "running" || st.status === "starting" || st.status === "active";
        const mapping = tun.type === "D"
          ? `SOCKS :${tun.localPort}`
          : `-${tun.type} :${tun.localPort} -> ${tun.remoteHost}:${tun.remotePort}`;
        const portNum = Number(tun.sshPort) || DEFAULT_SSH_PORT;
        const hostLabel = portNum !== DEFAULT_SSH_PORT ? `${tun.sshHost}:${portNum}` : tun.sshHost;
        const detail = st.lastLog || "";
        const statusTone = active ? "m3-badge--primary" : st.status === "error" ? "term-badge--error" : "m3-badge--tonal";
        const statusCell = mk(
          "td",
          "",
          { title: detail },
          mk("span", `m3-badge m3-badge--text ${statusTone}`, { text: st.status }),
          detail ? mk("span", "term-muted", { text: ` ${detail}` }) : null,
        );
        const actions = mk(
          "div",
          "term-row-actions",
          null,
          iconBtn(active ? "stop" : "play", active ? "Stop tunnel" : "Start tunnel", () => {
            if (active) {
              tunnelMgr.stop(tun.id);
            } else {
              if (!state.wsUrl) {
                M3X.toast({ message: "Connect to a host first" });
                return;
              }
              try {
                tunnelMgr.start(tun, state.wsUrl, state.bridgeSecret);
              } catch (err) {
                M3X.toast({ message: err.message || "Failed to start tunnel" });
                return;
              }
            }
            renderTunnels();
            refreshNavBadges();
          }),
          iconBtn("edit", "Edit tunnel", () => {
            state.editTunnelId = tun.id;
            setFieldValue("tun-name", tun.name);
            setFieldValue("tun-ssh-host", tun.sshHost);
            setFieldValue("tun-ssh-user", tun.sshUser || "");
            setFieldValue("tun-ssh-port", String(portNum));
            setFieldValue("tun-lport", String(tun.localPort));
            setFieldValue("tun-rhost", tun.remoteHost || "127.0.0.1");
            setFieldValue("tun-rport", tun.remotePort ? String(tun.remotePort) : "");
            setTunnelType(tun.type);
            const submitBtn = el("tun-submit-btn");
            const cancelBtn = el("tun-cancel-edit-btn");
            if (submitBtn) setBtnLabel(submitBtn, "Update");
            if (cancelBtn) cancelBtn.hidden = false;
          }),
          iconBtn("delete", "Delete tunnel", () => {
            tunnelMgr.stop(tun.id);
            const [removed] = state.tunnels.splice(idx, 1);
            if (state.editTunnelId === tun.id) resetTunnelForm();
            persistWorkspace(TUNNELS_KEY, state.tunnels);
            renderTunnels();
            refreshNavBadges();
            let undone = false;
            M3X.toast({
              message: `Deleted "${removed.name}"`,
              actionLabel: "Undo",
              onAction: () => {
                if (undone || ctx.isVaultLocked()) return;
                undone = true;
                state.tunnels.splice(Math.min(idx, state.tunnels.length), 0, removed);
                persistWorkspace(TUNNELS_KEY, state.tunnels);
                renderTunnels();
                refreshNavBadges();
              },
            });
          }),
        );
        tbody.append(mk(
          "tr",
          "",
          null,
          mk("td", "", { text: tun.name }),
          mk("td", "", null, mk("span", "m3-badge m3-badge--text m3-badge--tonal", { text: `-${tun.type}` })),
          mk("td", "", null, mk("code", "", { text: mapping })),
          mk("td", "", { text: hostLabel }),
          statusCell,
          mk("td", "", null, actions),
        ));
      });
      M3X.init(tbody);
    }
    const foot = el("foot-tunnels");
    if (foot) foot.textContent = String(tunnelMgr.activeCount());
  }

  function openSessionTunnel(sess) {
    resetTunnelForm();
    populateTunnelSessionSelect();
    syncSelect("tun-session-select", sess.id);
    fillTunnelFromSession(sess);
    navigate("network");
    selectTab("network-tabs", TUNNELS_TAB_INDEX);
  }

  function stopPreview(stopTunnel = true) {
    previewPollToken += 1;
    clearTimeout(previewPollTimer);
    previewPollTimer = null;
    const stopBtn = el("preview-stop-btn");
    if (stopBtn) stopBtn.hidden = true;
    if (stopTunnel) {
      tunnelMgr.stop(PREVIEW_TUNNEL_ID);
      renderTunnels();
      refreshNavBadges();
    }
  }

  function renderSelfTestChecks(results = null) {
    const list = el("selftest-list");
    if (!list) return;
    M3X.destroy(list);
    list.replaceChildren();
    for (const def of getCheckDefinitions(state.testShell || "unix")) {
      const res = results?.get(def.id);
      const status = res?.status || (res?.ok === true ? "pass" : res?.ok === false ? "fail" : "idle");
      const tone = status === "pass" ? "term-check-badge--pass" : status === "fail" ? "term-check-badge--fail" : "m3-badge--tonal";
      const detail = res?.detail || res?.message || "";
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
              mk("span", "m3-list-item__headline", { text: def.label || def.name || def.id }),
              detail ? mk("span", "m3-list-item__supporting", { text: detail }) : null,
            ),
          ),
          mk("span", `m3-list-item__trailing m3-badge m3-badge--text ${tone}`, { text: status }),
        ),
      ));
    }
    M3X.init(list);
  }

  function syncShellSelector(kind) {
    if (!kind) return;
    state.testShell = kind;
    syncButtonGroup("selftest-shell-group", kind);
    if (!state.testAbort) renderSelfTestChecks();
  }

  function syncNetTool(val) {
    netTool = val || "ping";
    const hostRow = el("nettool-host-row");
    const portWrap = el("nettool-port-wrap");
    if (hostRow) hostRow.hidden = netTool === "listen";
    if (portWrap) portWrap.hidden = netTool !== "port";
  }

  function disconnectVnc() {
    if (state.vncRfb) {
      try {
        state.vncRfb.disconnect();
      } catch {}
      state.vncRfb = null;
    }
    el("vnc-screen")?.replaceChildren();
  }

  function openVncSession(sess) {
    try {
      setFieldValue("vnc-url", normalizeVncUrl(sess.host, sess.port));
      setFieldValue("vnc-pass", "");
      setFieldError("vnc-url", false, "");
      openDialog("#vnc-dialog");
    } catch (err) {
      M3X.toast({ message: err.message || "Invalid VNC address" });
    }
  }

  function onRouteEnter(route) {
    if (route === "files") {
      populateFilesSessionSelect();
      if (state.fileMode === "local" && shadow.isConnected() && (!state.cwd || !el("file-list")?.children.length)) {
        refreshFileList(localCwd || state.cwd || ".");
      }
    } else if (route === "network") {
      populateTunnelSessionSelect();
      populatePreviewVmSelect();
      renderTunnels();
      requestAnimationFrame(() => M3X.getInstance(el("network-tabs"), "tabs")?.updateIndicator());
    }
  }

  function onRouteLeave(prevRoute) {
    if (prevRoute === "network") stopPreview(true);
  }

  onSelectChange("files-session-select", (val) => {
    const sess = sshSessions().find((s) => s.id === val);
    if (!sess) return;
    fillFilesFromSession(sess);
    if (shadow.isConnected()) refreshFileList("~");
  });
  el("files-mode-group")?.addEventListener("m3:change", (ev) => {
    const raw = readGroupValue(ev);
    if (!raw) return;
    const mode = raw === "sftp" ? "sftp" : "local";
    if (mode === state.fileMode) return;
    state.fileMode = mode;
    const wrap = el("files-sftp-wrap");
    if (wrap) wrap.hidden = mode !== "sftp";
    if (mode === "sftp") {
      populateFilesSessionSelect();
      if (!(el("files-sftp-target")?.value || "").trim()) {
        const active = state.panes.get(state.activePaneId);
        const sess = sshSessions().find((s) => s.id === active?.sessionId) || sshSessions()[0];
        if (sess) {
          syncSelect("files-session-select", sess.id);
          fillFilesFromSession(sess);
        }
      }
      if ((el("files-sftp-target")?.value || "").trim() && shadow.isConnected()) {
        refreshFileList((el("cwd-input")?.value || "").trim() || "~");
      }
    } else if (shadow.isConnected()) {
      refreshFileList(localCwd || ".");
    }
  });
  el("files-path-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    refreshFileList((el("cwd-input")?.value || "").trim());
  });
  el("files-upload-btn")?.addEventListener("click", () => el("files-upload-input")?.click());
  el("files-upload-input")?.addEventListener("change", async (ev) => {
    const input = ev.currentTarget;
    try {
      await uploadFiles(input.files);
    } finally {
      input.value = "";
    }
  });
  const dropzone = el("files-dropzone");
  dropzone?.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    dropzone.classList.add("term-drop-active");
  });
  dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("term-drop-active"));
  dropzone?.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dropzone.classList.remove("term-drop-active");
    uploadFiles(ev.dataTransfer?.files);
  });
  el("editor-area")?.addEventListener("input", () => {
    state.fileDirty = true;
    const badge = el("editor-dirty-badge");
    if (badge) badge.hidden = false;
  });
  el("editor-area")?.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") {
      ev.preventDefault();
      saveActiveFile();
    }
  });
  el("editor-save-btn")?.addEventListener("click", saveActiveFile);
  el("editor-close-btn")?.addEventListener("click", async () => {
    if (!(await confirmDiscardFile())) return;
    state.activeFile = "";
    state.fileDirty = false;
    const badge = el("editor-dirty-badge");
    const pane = el("editor-pane");
    if (badge) badge.hidden = true;
    if (pane) pane.hidden = true;
  });

  onSelectChange("tun-session-select", (val) => {
    const sess = sshSessions().find((s) => s.id === val);
    if (sess) fillTunnelFromSession(sess);
  });
  el("tun-type-group")?.addEventListener("m3:change", (ev) => {
    const val = readGroupValue(ev);
    if (val && val !== tunnelType) setTunnelType(val);
  });
  el("tun-cancel-edit-btn")?.addEventListener("click", resetTunnelForm);
  el("tunnel-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const name = (el("tun-name")?.value || "").trim();
    const sshHost = (el("tun-ssh-host")?.value || "").trim();
    const sshUser = (el("tun-ssh-user")?.value || "").trim();
    const sshPort = Number(el("tun-ssh-port")?.value || DEFAULT_SSH_PORT);
    const localPort = Number(el("tun-lport")?.value);
    const isDynamic = tunnelType === "D";
    const remoteHost = isDynamic ? "" : (el("tun-rhost")?.value || "").trim();
    const remotePort = isDynamic ? 0 : Number(el("tun-rport")?.value);
    const isAlias = SAFE_ALIAS_RE.test(sshHost);
    let hostErr = sshHost ? "" : "SSH host is required";
    if (!hostErr && !isAlias) {
      try {
        assertSafeHost(sshHost);
      } catch (err) {
        hostErr = err.message || "Invalid SSH host";
      }
    }
    let userErr = "";
    if (sshUser) {
      try {
        assertSafeUser(sshUser);
      } catch (err) {
        userErr = err.message || "Invalid SSH user";
      }
    }
    let remoteHostErr = !isDynamic && !remoteHost ? "Required" : "";
    if (!isDynamic && remoteHost) {
      try {
        assertSafeHost(remoteHost);
      } catch (err) {
        remoteHostErr = err.message || "Invalid remote host";
      }
    }
    setFieldError("tun-ssh-host", Boolean(hostErr), hostErr);
    setFieldError("tun-ssh-user", Boolean(userErr), userErr);
    setFieldError("tun-ssh-port", !isValidPort(sshPort), isValidPort(sshPort) ? "" : "Invalid port");
    setFieldError("tun-lport", !isValidPort(localPort), isValidPort(localPort) ? "" : "Invalid port");
    setFieldError("tun-rhost", Boolean(remoteHostErr), remoteHostErr);
    setFieldError("tun-rport", !isDynamic && !isValidPort(remotePort), !isDynamic && !isValidPort(remotePort) ? "Invalid port" : "");
    if (hostErr || userErr || !isValidPort(sshPort) || !isValidPort(localPort) || (!isDynamic && (remoteHostErr || !isValidPort(remotePort)))) {
      return;
    }
    const record = {
      id: state.editTunnelId || makeId("t"),
      name: name || `${tunnelType}:${localPort}`,
      type: tunnelType,
      sshHost,
      sshUser: isAlias ? "" : sshUser,
      sshPort,
      localPort,
      remoteHost,
      remotePort,
    };
    const idx = state.editTunnelId ? state.tunnels.findIndex((t) => t.id === state.editTunnelId) : -1;
    if (idx >= 0) state.tunnels[idx] = record;
    else state.tunnels.push(record);
    persistWorkspace(TUNNELS_KEY, state.tunnels);
    resetTunnelForm();
    renderTunnels();
    refreshNavBadges();
  });

  el("preview-url-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const url = sanitizeHttpUrl((el("preview-url")?.value || "").trim());
    setFieldError("preview-url", !url, url ? "" : "Enter a valid http:// or https:// URL");
    if (!url) return;
    const frame = el("preview-frame");
    const status = el("preview-status");
    if (frame) frame.src = url;
    if (status) status.textContent = `Loaded ${url}. ${PREVIEW_IFRAME_HINT}`;
  });
  el("preview-tab-btn")?.addEventListener("click", () => {
    const url = sanitizeHttpUrl((el("preview-url")?.value || "").trim());
    if (!url) {
      M3X.toast({ message: "Enter a valid http:// or https:// URL first" });
      return;
    }
    window.open(url, "_blank", "noopener,noreferrer");
  });
  el("preview-forward-btn")?.addEventListener("click", () => {
    if (!state.wsUrl || !shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host first" });
      return;
    }
    const sess = sshSessions().find((s) => s.id === getSelectValue("preview-vm-select"));
    if (!sess) {
      M3X.toast({ message: "Select an SSH session first" });
      return;
    }
    const port = Number(el("preview-vm-port")?.value);
    if (!isValidPort(port)) {
      M3X.toast({ message: "Enter a valid port (1–65535)" });
      return;
    }
    stopPreview(true);
    try {
      tunnelMgr.start({
        id: PREVIEW_TUNNEL_ID,
        name: "Preview",
        type: "L",
        sshHost: sess.alias || sess.host,
        sshUser: sess.alias ? "" : (sess.user || ""),
        sshPort: Number(sess.port) || DEFAULT_SSH_PORT,
        localPort: port,
        remoteHost: "127.0.0.1",
        remotePort: port,
      }, state.wsUrl, state.bridgeSecret);
    } catch (err) {
      M3X.toast({ message: err.message || "Failed to start preview tunnel" });
      return;
    }
    const stopBtn = el("preview-stop-btn");
    const status = el("preview-status");
    if (stopBtn) stopBtn.hidden = false;
    if (status) status.textContent = `Forwarding port ${port} via ${sess.name || sess.host}...`;
    renderTunnels();
    refreshNavBadges();
    const token = ++previewPollToken;
    let attempts = 0;
    const poll = async () => {
      if (token !== previewPollToken) return;
      const st = tunnelMgr.getState(PREVIEW_TUNNEL_ID);
      if (st && (st.status === "error" || st.status === "stopped")) {
        if (status) status.textContent = `Tunnel stopped: ${st.lastLog || st.status}.`;
        stopPreview(false);
        return;
      }
      attempts += 1;
      try {
        const out = await shadow.runNetTool("port", "127.0.0.1", port);
        if (token !== previewPollToken) return;
        if (/\bOPEN\b/.test(out)) {
          const url = `http://127.0.0.1:${port}/`;
          setFieldValue("preview-url", url);
          const frame = el("preview-frame");
          if (frame) frame.src = url;
          if (status) status.textContent = `Ready on ${url}. ${PREVIEW_IFRAME_HINT}`;
          return;
        }
      } catch {}
      if (token !== previewPollToken) return;
      if (attempts >= PREVIEW_POLL_MAX) {
        if (status) status.textContent = `Timed out waiting for port ${port}. ${PREVIEW_IFRAME_HINT}`;
        return;
      }
      previewPollTimer = setTimeout(poll, PREVIEW_POLL_MS);
    };
    previewPollTimer = setTimeout(poll, PREVIEW_POLL_MS);
  });
  el("preview-stop-btn")?.addEventListener("click", () => {
    stopPreview(true);
    const status = el("preview-status");
    if (status) status.textContent = "Preview tunnel stopped.";
  });

  el("selftest-shell-group")?.addEventListener("m3:change", (ev) => {
    const val = readGroupValue(ev);
    if (val && val !== state.testShell) syncShellSelector(val);
  });
  el("run-selftest-btn")?.addEventListener("click", async () => {
    if (state.testAbort) {
      state.testAbort.abort();
      return;
    }
    const active = state.panes.get(state.activePaneId);
    const pane = active?.ws?.readyState === WebSocket.OPEN
      ? active
      : [...state.panes.values()].find((p) => p.ws?.readyState === WebSocket.OPEN);
    if (!pane) {
      M3X.toast({ message: "Open a live console pane first" });
      return;
    }
    const ac = new AbortController();
    state.testAbort = ac;
    const btn = el("run-selftest-btn");
    const prog = el("selftest-progress");
    const summary = el("selftest-summary");
    if (btn) setBtnLabel(btn, "Stop");
    if (prog) prog.hidden = false;
    if (summary) summary.textContent = "Running...";
    const results = new Map();
    try {
      const { passed, total } = await runSelfTestSuite({
        kind: state.testShell || pane.shellKind || "unix",
        send: (data) => ctx.consoleApi.sendToPane(pane, data),
        subscribe: (fn) => {
          pane.listeners.add(fn);
          return () => pane.listeners.delete(fn);
        },
        onUpdate: (item) => {
          results.set(item.id, item);
          renderSelfTestChecks(results);
        },
        signal: ac.signal,
      });
      if (summary) summary.textContent = `${passed} / ${total} passed`;
    } catch (err) {
      if (summary) summary.textContent = err.name === "AbortError" ? "Cancelled" : (err.message || "Self-test failed");
    } finally {
      state.testAbort = null;
      if (btn) setBtnLabel(btn, "Run Auto-Test");
      if (prog) prog.hidden = true;
    }
  });

  el("nettool-group")?.addEventListener("m3:change", (ev) => {
    const val = readGroupValue(ev);
    if (val && val !== netTool) syncNetTool(val);
  });
  el("nettool-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!shadow.isConnected()) {
      M3X.toast({ message: "Connect to a host first" });
      return;
    }
    const host = (el("nettool-host")?.value || "").trim();
    const port = Number(el("nettool-port")?.value) || 0;
    const missingHost = netTool !== "listen" && !host;
    const badPort = netTool === "port" && !isValidPort(port);
    setFieldError("nettool-host", missingHost, missingHost ? "Host is required" : "");
    setFieldError("nettool-port", badPort, badPort ? "Invalid port" : "");
    if (missingHost || badPort) return;
    const btn = el("run-nettool-btn");
    const output = el("nettool-output");
    if (btn) btn.disabled = true;
    if (output) output.textContent = "Running...";
    try {
      const out = await shadow.runNetTool(netTool, host, port);
      if (output) output.textContent = out;
    } catch (err) {
      if (output) output.textContent = err.message || "Command failed";
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  el("vnc-connect-btn")?.addEventListener("click", async () => {
    const url = sanitizeWsUrl((el("vnc-url")?.value || "").trim());
    setFieldError("vnc-url", !url, url ? "" : "Enter a valid ws:// or wss:// URL");
    if (!url) return;
    disconnectVnc();
    const password = el("vnc-pass")?.value || "";
    try {
      const { default: RFB } = await import(NOVNC_RFB_CDN);
      const rfb = new RFB(el("vnc-screen"), url, password ? { credentials: { password } } : {});
      rfb.scaleViewport = true;
      rfb.addEventListener("disconnect", () => {
        if (state.vncRfb === rfb) state.vncRfb = null;
      });
      state.vncRfb = rfb;
    } catch (err) {
      M3X.toast({ message: err.message || "VNC connection failed" });
    }
  });
  el("vnc-cad-btn")?.addEventListener("click", () => state.vncRfb?.sendCtrlAltDel());
  el("vnc-dialog")?.addEventListener("m3x:dialog-close", disconnectVnc);

  setTunnelType("L");
  syncNetTool(netTool);
  renderSelfTestChecks();
  renderTunnels();

  return {
    openSessionFiles,
    openSessionTunnel,
    openVncSession,
    renderTunnels,
    onRouteEnter,
    onRouteLeave,
    onCwdSignal,
    syncShellSelector,
  };
}