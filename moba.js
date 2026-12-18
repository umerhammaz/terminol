import {
  CMD_INPUT,
  SRV_OUTPUT,
  TTYD_SUBPROTOCOL,
  decodeServerFrame,
  decodeText,
  encodeCommand,
  encodeInitFrame,
} from "./protocol.js";
import { stripAnsi } from "./selftest.js";

export const SAFE_HOST_RE = /^[A-Za-z0-9._:-]+$/;
export const SAFE_USER_RE = /^[A-Za-z0-9._-]+$/;
const SAFE_COM_RE = /^(?:COM\d+|\/dev\/[A-Za-z0-9._-]+)$/i;
const ALT_ENTER_RE = /\x1b\[\?(?:1049|1047|47)h/;
const ALT_EXIT_RE = /\x1b\[\?(?:1049|1047|47)l/;
const EXISTING_COLOR_RE = /\x1b\[[0-9;]*m/;

const ANSI_RED = "\x1b[1;31m";
const ANSI_AMBER = "\x1b[1;33m";
const ANSI_GREEN = "\x1b[1;32m";
const ANSI_CYAN = "\x1b[36m";
const ANSI_RESET = "\x1b[0m";

const TRANSCRIPT_MAX_CHARS = 512 * 1024;
const TUNNEL_READY_SETTLE_MS = 120;
const TUNNEL_BOOT_FALLBACK_MS = 900;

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

export function buildSessionCommand(session) {
  if (!session || session.protocol === "local") {
    if (session?.shell === "cmd") return "cmd.exe";
    return "";
  }
  if (session.protocol === "wsl") {
    const distro = (session.distro || "").trim();
    if (distro && !SAFE_USER_RE.test(distro)) throw new Error("Invalid WSL distro name");
    return distro ? `wsl.exe -d ${distro}` : "wsl.exe";
  }
  if (session.protocol === "serial") {
    const port = (session.host || "COM3").trim();
    const baud = Math.max(300, Math.min(4000000, Number(session.port) || 115200));
    if (!SAFE_COM_RE.test(port)) throw new Error("Invalid serial port name");
    return `powershell -NoP -C "$p=New-Object IO.Ports.SerialPort '${port}',${baud};$p.Open();while($true){if($p.BytesToRead){Write-Host -NoNewline $p.ReadExisting()};Start-Sleep -Milliseconds 30}"`;
  }
  if (session.protocol === "ssh") {
    const alias = (session.alias || "").trim();
    if (alias && SAFE_USER_RE.test(alias)) {
      return `ssh -o ServerAliveInterval=30 ${alias}`;
    }
    const host = (session.host || "").trim();
    const user = (session.user || "").trim();
    const port = Number(session.port) || 22;
    const jump = (session.jump || "").trim();
    if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid SSH hostname");
    if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid SSH username");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid SSH port");
    const target = user ? `${user}@${host}` : host;
    const parts = ["ssh", "-o", "ServerAliveInterval=30"];
    if (port !== 22) parts.push("-p", String(port));
    if (jump) {
      if (!/^[A-Za-z0-9._@:-]+$/.test(jump)) throw new Error("Invalid Jump Host format");
      parts.push("-J", jump);
    }
    parts.push(target);
    return parts.join(" ");
  }
  if (session.protocol === "rdp") {
    const host = (session.host || "").trim();
    const port = Number(session.port) || 3389;
    if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid RDP hostname");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid RDP port");
    return `mstsc.exe /v:${host}:${port}`;
  }
  return "";
}

export function normalizeVncUrl(rawHost, rawPort) {
  const trimmed = (rawHost || "").trim();
  if (!trimmed) throw new Error("VNC WebSocket URL or host is required");
  if (/^wss?:\/\//i.test(trimmed)) return new URL(trimmed).toString();
  if (!SAFE_HOST_RE.test(trimmed)) throw new Error("Invalid VNC host");
  const port = Number(rawPort) || 6080;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid VNC port");
  const proto = /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(trimmed) ? "ws" : "wss";
  return `${proto}://${trimmed}:${port}/websockify`;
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
  let target = "";

  for (let i = isCmd ? 1 : 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === "-i" && tokens[i + 1]) {
      keyHint = clean(tokens[++i]).split(/[\\/]/).pop();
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
  const user = atIdx > 0 ? target.slice(0, atIdx) : "";
  const host = atIdx > 0 ? target.slice(atIdx + 1) : target;
  if (!SAFE_HOST_RE.test(host)) return null;
  return { host, user, port, jump, keyHint };
}

export function makeSshAlias(name, host) {
  const seed = `${name || ""}|${host || ""}`;
  let hash = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const suffix = (hash >>> 0).toString(36).slice(0, 4).padStart(4, "0");
  const slug = (name || host || "server")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 20);
  return `wt-${slug || "server"}-${suffix}`;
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
  const cmdParsed = parseSshCommand(value);
  if (cmdParsed && isPrivateLanHost(cmdParsed.host)) {
    return { host: cmdParsed.host, user: cmdParsed.user || "", port: cmdParsed.port || 22 };
  }
  const stripped = value
    .replace(/^(?:wss?|https?|ssh):\/\//i, "")
    .replace(/\/.*$/, "");
  const atIdx = stripped.lastIndexOf("@");
  const user = atIdx > 0 ? stripped.slice(0, atIdx) : "";
  const hostPort = atIdx > 0 ? stripped.slice(atIdx + 1) : stripped;
  const [host, rawPort] = hostPort.split(":");
  if (!isPrivateLanHost(host)) return null;
  if (user && !SAFE_USER_RE.test(user)) return null;
  const port = rawPort && Number(rawPort) !== 7681 ? Number(rawPort) || 22 : 22;
  return { host, user, port };
}

export function buildPairVmCommand(session, rawPubKey) {
  const keyMatch = (rawPubKey || "").trim().match(/^(ssh-ed25519\s+[A-Za-z0-9+/=]+)/);
  if (!keyMatch) throw new Error("Invalid Ed25519 public key");
  const cleanKey = keyMatch[1];
  const host = (session.host || "").trim();
  const user = (session.user || "").trim();
  const port = Number(session.port) || 22;
  if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid VM hostname or IP");
  if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid VM username");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid SSH port");
  const target = user ? `${user}@${host}` : host;
  const portArg = port !== 22 ? ` -p ${port}` : "";
  const remote = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && (grep -qxF '${cleanKey}' ~/.ssh/authorized_keys 2>/dev/null || echo '${cleanKey}' >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys && echo WT_PAIRED_OK`;
  return `ssh -o StrictHostKeyChecking=accept-new${portArg} ${target} "${remote}"`;
}

export function buildTunnelCommand(tunnel) {
  const host = (tunnel.sshHost || "").trim();
  const user = (tunnel.sshUser || "").trim();
  const sshPort = Number(tunnel.sshPort) || 22;
  const localPort = Number(tunnel.localPort);
  const remoteHost = (tunnel.remoteHost || "127.0.0.1").trim();
  const remotePort = Number(tunnel.remotePort);

  if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid SSH server host");
  if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid SSH username");
  if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) throw new Error("Invalid local port");

  const target = user ? `${user}@${host}` : host;
  const parts = ["ssh", "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30"];
  if (sshPort !== 22) parts.push("-p", String(sshPort));

  if (tunnel.type === "D") {
    parts.push("-D", `127.0.0.1:${localPort}`);
  } else {
    if (!SAFE_HOST_RE.test(remoteHost)) throw new Error("Invalid remote target host");
    if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) throw new Error("Invalid remote port");
    const flag = tunnel.type === "R" ? "-R" : "-L";
    parts.push(flag, `${localPort}:${remoteHost}:${remotePort}`);
  }
  parts.push(target);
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

export function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Spawns one isolated background ttyd socket per SSH tunnel; closing kills ssh cleanly via SIGHUP.
export function createTunnelManager(onChange) {
  const active = new Map();

  function stop(id) {
    const entry = active.get(id);
    if (!entry) return;
    active.delete(id);
    if (entry.ws.readyState === WebSocket.OPEN || entry.ws.readyState === WebSocket.CONNECTING) {
      entry.ws.close(1000, "tunnel stopped");
    }
    onChange();
  }

  function start(tunnel, wsUrl, authToken) {
    if (!wsUrl) throw new Error("Connect to local terminal bridge first");
    stop(tunnel.id);
    const cmd = buildTunnelCommand(tunnel);

    const ws = new WebSocket(wsUrl, [TTYD_SUBPROTOCOL]);
    ws.binaryType = "arraybuffer";
    const entry = { ws, status: "starting", lastLog: "" };
    active.set(tunnel.id, entry);
    onChange();

    let launched = false;
    let bootTimer = null;
    const launchTunnel = () => {
      if (launched || ws.readyState !== WebSocket.OPEN) return;
      launched = true;
      if (bootTimer) clearTimeout(bootTimer);
      ws.send(encodeCommand(CMD_INPUT, `${cmd}\r`));
      entry.status = "active";
      onChange();
    };

    ws.addEventListener("open", () => {
      ws.send(encodeInitFrame(authToken, 100, 24));
      bootTimer = setTimeout(launchTunnel, TUNNEL_BOOT_FALLBACK_MS);
    });

    ws.addEventListener("message", (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      const frame = decodeServerFrame(ev.data);
      if (frame?.cmd !== SRV_OUTPUT) return;
      if (!launched) {
        if (bootTimer) clearTimeout(bootTimer);
        bootTimer = setTimeout(launchTunnel, TUNNEL_READY_SETTLE_MS);
      }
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
