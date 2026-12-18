import {
  CMD_INPUT,
  SRV_OUTPUT,
  decodeServerFrame,
  decodeText,
  encodeAuthToken,
  encodeCommand,
  encodeInitFrame,
  prepareBridgeProtocols,
} from "./protocol.js";
import { stripAnsi } from "./selftest.js";

export const SAFE_HOST_RE = /^(?:\[[0-9A-Fa-f:]+\]|:[0-9A-Fa-f:]+|[A-Za-z0-9][A-Za-z0-9._:-]{0,252})$/;
export const SAFE_USER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const SAFE_ALIAS_RE = /^wt-[a-z0-9][a-z0-9-]{0,40}$/;
export const SAFE_JUMP_RE = /^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}@)?(?:\[[0-9A-Fa-f:]+\]|:[0-9A-Fa-f:]+|[A-Za-z0-9][A-Za-z0-9._:-]{0,252})$/;
export const SAFE_DISTRO_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SAFE_COM_RE = /^(?:COM\d+|\/dev\/[A-Za-z0-9._-]+)$/i;
const SAFE_DEV_RE = /^\/dev\/[A-Za-z0-9._-]+$/;
const WINDOWS_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const LOCALHOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])$/i;
const HTTP_PROTOCOLS = new Set(["http:", "https:"]);
const WS_PROTOCOLS = new Set(["ws:", "wss:"]);
const ALT_ENTER_RE = /\x1b\[\?(?:1049|1047|47)h/;
const ALT_EXIT_RE = /\x1b\[\?(?:1049|1047|47)l/;
const EXISTING_COLOR_RE = /\x1b\[[0-9;]*m/;

const ANSI_RED = "\x1b[1;31m";
const ANSI_AMBER = "\x1b[1;33m";
const ANSI_GREEN = "\x1b[1;32m";
const ANSI_CYAN = "\x1b[36m";
const ANSI_RESET = "\x1b[0m";

const TRANSCRIPT_MAX_CHARS = 512 * 1024;
const TUNNEL_BOOT_DELAY_MS = 450;
const DEFAULT_SSH_PORT = 22;
const DEFAULT_RDP_PORT = 3389;
const DEFAULT_VNC_PORT = 6080;
const DEFAULT_TTYD_PORT = 7681;
const MIN_PORT = 1;
const MAX_PORT = 65535;
const DEFAULT_BAUD = 115200;
const MIN_BAUD = 300;
const MAX_BAUD = 4000000;
const ALIAS_PREFIX = "wt-";
const ALIAS_MAX_SUFFIX_LEN = 40;
const ALIAS_FIRST_COLLISION = 2;
const BLOB_REVOKE_DELAY_MS = 1000;

export const DEFAULT_SETTINGS = {
  mode: "local",
  endpoint: "ws://127.0.0.1:7681/ws",
  autoConnect: false,
  lanAutoSsh: true,
  tableDensity: "comfortable",
  uiDensity: "comfortable",
  defaultUser: "ubuntu",
  fontSize: 13,
  cursorBlink: true,
  syntaxEnabled: true,
  pollMs: 3500,
  scrollback: 2000,
  defaultShell: "auto",
  idleLockMin: 15,
  paneLayout: "auto",
};

export function assertSafeHost(raw, label = "host") {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value || !SAFE_HOST_RE.test(value)) throw new Error(`Invalid ${label}`);
  return value;
}

export function assertSafeUser(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") throw new Error("Invalid username");
  const value = raw.trim();
  if (!value) return "";
  if (!SAFE_USER_RE.test(value)) throw new Error("Invalid username");
  return value;
}

export function assertSafePort(raw, fallback = DEFAULT_SSH_PORT) {
  const isEmpty = raw === undefined || raw === null || (typeof raw === "string" && !raw.trim());
  const port = isEmpty ? fallback : Number(raw);
  if (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT) {
    throw new Error("Invalid port");
  }
  return port;
}

export function assertSafeAlias(raw) {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (!value || !SAFE_ALIAS_RE.test(value)) throw new Error("Invalid SSH alias");
  return value;
}

export function isSafeLocalPath(rawPath) {
  if (typeof rawPath !== "string") return false;
  const trimmed = rawPath.trim();
  if (!trimmed || rawPath.includes("\0")) return false;
  if (/^(?:\\\\|\/\/)/.test(trimmed)) return false;
  const basename = trimmed.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || "";
  return !WINDOWS_DEVICE_RE.test(basename);
}

function sanitizeUrl(raw, protocols) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const url = new URL(trimmed);
    return protocols.has(url.protocol) ? url.toString() : null;
  } catch {
    return null;
  }
}

export function sanitizeHttpUrl(raw) {
  return sanitizeUrl(raw, HTTP_PROTOCOLS);
}

export function sanitizeWsUrl(raw) {
  return sanitizeUrl(raw, WS_PROTOCOLS);
}

export const DEFAULT_SESSIONS = [
  { id: "loc-ps", folder: "Local", name: "PowerShell", protocol: "local", shell: "powershell" },
  { id: "loc-cmd", folder: "Local", name: "Windows CMD", protocol: "local", shell: "cmd" },
  { id: "loc-wsl", folder: "Local", name: "WSL Linux", protocol: "wsl", distro: "" },
  { id: "ssh-demo", folder: "Servers", name: "Production VPS", protocol: "ssh", user: "root", host: "198.51.100.10", port: 22, jump: "" },
];

export const DEFAULT_SNIPPETS = [
  { name: "Git status", cmd: "git status -sb" },
  { name: "Git branch graph", cmd: "git log --oneline --graph --decorate --color -n 10" },
  { name: "Git pull rebase", cmd: "git pull --rebase" },
  { name: "Listening ports (Win)", cmd: "netstat -ano | findstr LISTENING" },
  { name: "Listening ports (Unix)", cmd: "lsof -i -P -n | grep LISTEN" },
  { name: "Flush DNS (Win)", cmd: "Clear-DnsClientCache" },
  { name: "Expose port 3000", cmd: "cloudflared tunnel --url http://127.0.0.1:3000" },
];

export function readStore(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return structuredClone(fallback);
    return JSON.parse(raw);
  } catch {
    return structuredClone(fallback);
  }
}

export function writeStore(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage blocked under strict tracking prevention; keep in-memory state.
  }
}

export function buildSessionCommand(session, shellKind = "powershell") {
  if (!session || session.protocol === "local") {
    const shell = session?.shell;
    if (shell === "cmd") return "cmd.exe";
    if (shell === "bash") return "bash -l";
    if (shell === "zsh") return "zsh -l";
    if (shell === "powershell" && shellKind === "cmd") return "powershell.exe";
    return "";
  }
  if (session.protocol === "wsl") {
    const distro = (session.distro || "").trim();
    if (distro && !SAFE_DISTRO_RE.test(distro)) throw new Error("Invalid WSL distro name");
    return distro ? `wsl.exe -d ${distro}` : "wsl.exe";
  }
  if (session.protocol === "serial") {
    const port = (session.serialPort || session.host || "COM3").trim();
    const baud = Math.max(MIN_BAUD, Math.min(MAX_BAUD, Math.floor(Number(session.baud || session.port) || DEFAULT_BAUD)));
    if (!SAFE_COM_RE.test(port)) throw new Error("Invalid serial port name");
    if (shellKind === "unix") {
      if (!SAFE_DEV_RE.test(port)) throw new Error("Invalid Unix serial device path");
      return `screen ${port} ${baud}`;
    }
    return `powershell -NoP -C "$p=New-Object IO.Ports.SerialPort '${port}',${baud};$p.Open();while($true){if($p.BytesToRead){Write-Host -NoNewline $p.ReadExisting()};Start-Sleep -Milliseconds 30}"`;
  }
  if (session.protocol === "ssh") {
    const alias = (session.alias || "").trim();
    if (alias) {
      if (!SAFE_ALIAS_RE.test(alias) && !SAFE_USER_RE.test(alias)) {
        throw new Error("Invalid SSH alias");
      }
      return `ssh -o ServerAliveInterval=30 -- ${alias}`;
    }
    const host = assertSafeHost(session.host, "SSH hostname");
    const user = assertSafeUser(session.user);
    const port = assertSafePort(session.port, DEFAULT_SSH_PORT);
    const jump = (session.jump || "").trim();
    const target = user ? `${user}@${host}` : host;
    const parts = ["ssh", "-o", "ServerAliveInterval=30"];
    if (port !== DEFAULT_SSH_PORT) parts.push("-p", String(port));
    if (jump) {
      if (!SAFE_JUMP_RE.test(jump)) throw new Error("Invalid Jump Host format");
      parts.push("-J", jump);
    }
    parts.push("--", target);
    return parts.join(" ");
  }
  if (session.protocol === "rdp") {
    const host = assertSafeHost(session.host, "RDP hostname");
    const port = assertSafePort(session.port, DEFAULT_RDP_PORT);
    return `mstsc.exe /v:${host}:${port}`;
  }
  return "";
}

export function normalizeVncUrl(rawHost, rawPort) {
  const trimmed = typeof rawHost === "string" ? rawHost.trim() : "";
  if (!trimmed) throw new Error("VNC WebSocket URL or host is required");
  if (/^wss?:\/\//i.test(trimmed)) {
    const safe = sanitizeWsUrl(trimmed);
    if (!safe) throw new Error("Invalid VNC WebSocket URL");
    return safe;
  }
  const host = assertSafeHost(trimmed, "VNC host");
  const port = assertSafePort(rawPort, DEFAULT_VNC_PORT);
  const proto = LOCALHOST_RE.test(host) ? "ws" : "wss";
  const safe = sanitizeWsUrl(`${proto}://${host}:${port}/websockify`);
  if (!safe) throw new Error("Invalid VNC WebSocket URL");
  return safe;
}

// Extracts host, user, port, jump host, and .pem hint from pasted AWS "ssh -i ..." strings.
export function parseSshCommand(raw) {
  const value = (raw || "").trim();
  if (!value) return null;
  const isCmd = /^ssh\s+/i.test(value);
  if (!isCmd && !value.includes("@")) return null;

  const tokens = value.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [];
  const clean = (s) => s.replace(/^["']|["']$/g, "");
  let keyHint = "";
  let port = null;
  let jump = "";
  let flagUser = "";
  let target = "";

  for (let i = isCmd ? 1 : 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === "-i" && tokens[i + 1]) {
      keyHint = clean(tokens[++i]).split(/[\\/]/).pop();
    } else if (t === "-l" && tokens[i + 1]) {
      flagUser = clean(tokens[++i]);
    } else if (t === "-p" && tokens[i + 1]) {
      port = Number(clean(tokens[++i])) || null;
    } else if (t === "-J" && tokens[i + 1]) {
      jump = clean(tokens[++i]);
    } else if (t === "-o" && tokens[i + 1]) {
      i++;
    } else if (!t.startsWith("-") && !target) {
      target = clean(t);
    }
  }

  if (!target) return null;
  const atIdx = target.lastIndexOf("@");
  const rawUser = atIdx > 0 ? target.slice(0, atIdx) : flagUser;
  const user = rawUser && SAFE_USER_RE.test(rawUser) ? rawUser : "";
  const host = atIdx > 0 ? target.slice(atIdx + 1) : target;
  if (!SAFE_HOST_RE.test(host)) return null;
  return { host, user, port, jump, keyHint };
}

export function makeSshAlias(name, host, existingAliases = []) {
  const slug = (name || host || "server")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, ALIAS_MAX_SUFFIX_LEN)
    .replace(/-+$/, "");
  const base = slug || "server";
  const taken = new Set(existingAliases);
  let candidate = `${ALIAS_PREFIX}${base}`;
  let suffixNum = ALIAS_FIRST_COLLISION;
  while (taken.has(candidate)) {
    const suffix = `-${suffixNum}`;
    const headLen = Math.max(1, ALIAS_MAX_SUFFIX_LEN - suffix.length);
    const head = base.slice(0, headLen).replace(/-+$/, "") || "s";
    candidate = `${ALIAS_PREFIX}${head}${suffix}`;
    suffixNum++;
  }
  return candidate;
}

export function isPrivateLanHost(rawHost) {
  const host = (rawHost || "").trim().toLowerCase();
  if (!host) return false;
  if (host.endsWith(".local")) return true;
  if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(host)) return true;
  return false;
}

// Detects LAN/VM IPs typed into the bridge URL box so WebTerm routes them via localhost SSH.
export function parseLanEndpoint(rawInput) {
  const value = (rawInput || "").trim();
  if (!value) return null;
  if (/^(?:wss?|https?):\/\//i.test(value) || /\/ws(?:$|[?#])/i.test(value)) return null;
  if (/^ssh\s+/i.test(value)) {
    const cmdParsed = parseSshCommand(value);
    if (cmdParsed && isPrivateLanHost(cmdParsed.host)) {
      return { host: cmdParsed.host, user: cmdParsed.user || "", port: cmdParsed.port || DEFAULT_SSH_PORT };
    }
    return null;
  }
  const isSshScheme = /^ssh:\/\//i.test(value);
  const stripped = value
    .replace(/^ssh:\/\//i, "")
    .replace(/\/.*$/, "");
  const atIdx = stripped.lastIndexOf("@");
  const user = atIdx > 0 ? stripped.slice(0, atIdx) : "";
  const hostPort = atIdx > 0 ? stripped.slice(atIdx + 1) : stripped;
  const [host, rawPort, ...extra] = hostPort.split(":");
  if (extra.length > 0) return null;
  if (!isPrivateLanHost(host)) return null;
  if (user && !SAFE_USER_RE.test(user)) return null;
  if (rawPort === undefined) return { host, user, port: DEFAULT_SSH_PORT };
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < MIN_PORT || port > MAX_PORT) return null;
  if (!isSshScheme && port === DEFAULT_TTYD_PORT) return null;
  return { host, user, port };
}

export function buildPairVmCommand(session, rawPubKey) {
  const keyMatch = (rawPubKey || "").trim().match(/^(ssh-ed25519\s+[A-Za-z0-9+/=]+)/);
  if (!keyMatch) throw new Error("Invalid Ed25519 public key");
  const cleanKey = keyMatch[1];
  const host = assertSafeHost(session.host, "VM hostname or IP");
  const user = assertSafeUser(session.user);
  const port = assertSafePort(session.port, DEFAULT_SSH_PORT);
  const target = user ? `${user}@${host}` : host;
  const portArg = port !== DEFAULT_SSH_PORT ? ` -p ${port}` : "";
  const remote = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && (grep -qxF '${cleanKey}' ~/.ssh/authorized_keys 2>/dev/null || echo '${cleanKey}' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys && echo WT_PAIRED_OK`;
  return `ssh -o StrictHostKeyChecking=accept-new${portArg} -- ${target} "${remote}"`;
}

export function buildTunnelCommand(tunnel) {
  const host = typeof tunnel.sshHost === "string" ? tunnel.sshHost.trim() : "";
  const isAlias = SAFE_ALIAS_RE.test(host);
  if (!isAlias) assertSafeHost(host, "SSH server host");
  const user = isAlias ? "" : assertSafeUser(tunnel.sshUser);
  const sshPort = assertSafePort(tunnel.sshPort, DEFAULT_SSH_PORT);
  const localPort = assertSafePort(tunnel.localPort, null);
  const remoteHost = (tunnel.remoteHost || "127.0.0.1").trim();

  const target = user ? `${user}@${host}` : host;
  const parts = ["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30"];
  if (sshPort !== DEFAULT_SSH_PORT) parts.push("-p", String(sshPort));

  if (tunnel.type === "D") {
    parts.push("-D", `127.0.0.1:${localPort}`);
  } else {
    const safeRemoteHost = assertSafeHost(remoteHost, "remote target host");
    const remotePort = assertSafePort(tunnel.remotePort, null);
    const flag = tunnel.type === "R" ? "-R" : "-L";
    parts.push(flag, `${localPort}:${safeRemoteHost}:${remotePort}`);
  }
  parts.push("--", target);
  return parts.join(" ");
}

// Highlights errors/warnings/OK/IPs/URLs while pausing automatically inside full-screen TUIs.
export function createSyntaxHighlighter() {
  let inAltScreen = false;

  return {
    transform(chunk) {
      if (ALT_ENTER_RE.test(chunk)) inAltScreen = true;
      if (ALT_EXIT_RE.test(chunk)) inAltScreen = false;
      if (inAltScreen || EXISTING_COLOR_RE.test(chunk)) return chunk;

      return chunk
        .replace(/\b(https?:\/\/[^\s"'<>]+)\b/g, `${ANSI_CYAN}$1${ANSI_RESET}`)
        .replace(/\b(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\b/g, `${ANSI_CYAN}$1${ANSI_RESET}`)
        .replace(/\b(ERROR|FATAL|FAIL(?:ED)?|CRITICAL|EXCEPTION|DENIED)\b/gi, `${ANSI_RED}$1${ANSI_RESET}`)
        .replace(/\b(WARN(?:ING)?|DEPRECATED|TIMEOUT|RETRY)\b/gi, `${ANSI_AMBER}$1${ANSI_RESET}`)
        .replace(/\b(SUCCESS|PASSED|CONNECTED|LISTENING|ACTIVE|OK)\b/g, `${ANSI_GREEN}$1${ANSI_RESET}`);
    },
  };
}

export function createTranscript(maxChars = TRANSCRIPT_MAX_CHARS) {
  let buf = "";
  return {
    append(text) {
      const clean = stripAnsi(text);
      if (!clean) return;
      buf += clean;
      if (buf.length > maxChars) {
        buf = buf.slice(buf.length - maxChars);
      }
    },
    read() {
      return buf;
    },
  };
}

export function downloadBytesFile(filename, bytes, mime = "application/octet-stream") {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), BLOB_REVOKE_DELAY_MS);
}

export function downloadTextFile(filename, content) {
  downloadBytesFile(filename, content, "text/plain;charset=utf-8");
}

// Spawns one isolated background ttyd socket per SSH tunnel; closing kills ssh cleanly via SIGHUP.
export function createTunnelManager(onChange) {
  const active = new Map();

  function stop(id) {
    const entry = active.get(id);
    if (!entry) return;
    entry.stopped = true;
    active.delete(id);
    if (entry.ws && (entry.ws.readyState === WebSocket.OPEN || entry.ws.readyState === WebSocket.CONNECTING)) {
      entry.ws.close(1000, "tunnel stopped");
    }
    onChange();
  }

  function start(tunnel, wsUrl, credential = "") {
    if (!wsUrl) throw new Error("Connect to local terminal bridge first");
    stop(tunnel.id);
    const cmd = buildTunnelCommand(tunnel);
    const initToken = encodeAuthToken(credential);

    const entry = { ws: null, stopped: false, status: "starting", lastLog: "" };
    active.set(tunnel.id, entry);
    onChange();

    (async () => {
      let protocols;
      try {
        protocols = await prepareBridgeProtocols(wsUrl, credential);
      } catch (err) {
        if (active.get(tunnel.id) === entry && !entry.stopped) {
          entry.status = "error";
          entry.lastLog = (err?.message || "Bridge authentication failed").slice(-120);
          onChange();
        }
        return;
      }
      if (entry.stopped || active.get(tunnel.id) !== entry) return;

      const ws = new WebSocket(wsUrl, protocols);
      ws.binaryType = "arraybuffer";
      entry.ws = ws;

      ws.addEventListener("open", () => {
        if (entry.stopped || active.get(tunnel.id) !== entry) {
          ws.close(1000, "tunnel stopped");
          return;
        }
        ws.send(encodeInitFrame(initToken, 100, 24));
        setTimeout(() => {
          if (entry.stopped || ws.readyState !== WebSocket.OPEN) return;
          ws.send(encodeCommand(CMD_INPUT, `${cmd}\r`));
          entry.status = "active";
          onChange();
        }, TUNNEL_BOOT_DELAY_MS);
      });

      ws.addEventListener("message", (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const frame = decodeServerFrame(ev.data);
        if (frame?.cmd !== SRV_OUTPUT) return;
        const line = stripAnsi(decodeText(frame.payload)).trim();
        if (line) {
          entry.lastLog = line.slice(-120);
          if (/failed|denied|refused|could not|error/i.test(line)) {
            entry.status = "error";
          }
          onChange();
        }
      });

      ws.addEventListener("close", () => {
        if (active.get(tunnel.id) === entry) {
          active.delete(tunnel.id);
          onChange();
        }
      });
    })();
  }

  function stopAll() {
    for (const id of [...active.keys()]) stop(id);
  }

  return {
    start,
    stop,
    stopAll,
    getState: (id) => active.get(id) || null,
    activeCount: () => active.size,
  };
}