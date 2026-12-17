import {
  CMD_INPUT,
  SRV_OUTPUT,
  SRV_SET_TITLE,
  TTYD_SUBPROTOCOL,
  decodeServerFrame,
  decodeText,
  encodeCommand,
  encodeInitFrame,
} from "./protocol.js";
import { detectShellKind, stripAnsi } from "./selftest.js";
import { SAFE_HOST_RE, SAFE_USER_RE } from "./moba.js";

const RPC_TIMEOUT_MS = 10000;
const MAX_INLINE_FILE_BYTES = 512 * 1024;
const UPLOAD_CHUNK_B64 = 6000;
const BOOT_SETTLE_MS = 450;

function toBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64Utf8(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

// Encodes path as base64 so special characters or semicolons can never inject shell commands.
function psDecodeExpr(str) {
  return `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${toBase64Utf8(str)}'))`;
}

function buildSshPrefix(rawTarget, rawPort) {
  const trimmed = (rawTarget || "").trim();
  if (!trimmed) throw new Error("SSH target (user@host) is required");
  const parts = trimmed.split("@");
  if (parts.length > 2) throw new Error("Invalid SSH target");
  const user = parts.length === 2 ? parts[0] : "";
  const host = parts.length === 2 ? parts[1] : parts[0];
  if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid SSH host");
  if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid SSH username");
  const port = Number(rawPort) || 22;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid SSH port");
  const target = user ? `${user}@${host}` : host;
  return `ssh -o BatchMode=yes -o ConnectTimeout=8 -p ${port} ${target}`;
}

// Single-quoted base64 pipe avoids all Windows PowerShell vs POSIX SSH quote-escaping bugs.
function buildRemotePyCmd(sshPrefix, pyCode) {
  const b64 = toBase64Utf8(pyCode);
  return `${sshPrefix} 'echo ${b64} | base64 -d | python3 -'`;
}

export function createShadowClient() {
  let ws = null;
  let shellKind = "powershell";
  let queue = Promise.resolve();
  let onChunk = null;
  let readyPromise = null;

  function disconnect() {
    if (ws) {
      const prev = ws;
      ws = null;
      if (prev.readyState === WebSocket.OPEN || prev.readyState === WebSocket.CONNECTING) {
        prev.close(1000, "shadow closed");
      }
    }
    onChunk = null;
    readyPromise = null;
  }

  function connect(wsUrl, authToken, initialKind) {
    disconnect();
    shellKind = initialKind || "powershell";
    const sock = new WebSocket(wsUrl, [TTYD_SUBPROTOCOL]);
    sock.binaryType = "arraybuffer";
    ws = sock;

    readyPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Shadow socket timeout")), RPC_TIMEOUT_MS);
      sock.addEventListener("open", () => {
        sock.send(encodeInitFrame(authToken, 160, 24));
        setTimeout(() => {
          clearTimeout(timer);
          resolve();
        }, BOOT_SETTLE_MS);
      });
      sock.addEventListener("error", () => {
        clearTimeout(timer);
        reject(new Error("Shadow socket failed"));
      });
    });

    sock.addEventListener("message", (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      const frame = decodeServerFrame(ev.data);
      if (!frame) return;
      if (frame.cmd === SRV_SET_TITLE) {
        const title = decodeText(frame.payload).trim();
        if (title) shellKind = detectShellKind(title);
        return;
      }
      if (frame.cmd === SRV_OUTPUT && onChunk) {
        onChunk(stripAnsi(decodeText(frame.payload)));
      }
    });

    sock.addEventListener("close", () => {
      if (ws === sock) ws = null;
    });

    return readyPromise;
  }

  function runPayload(buildCmd, timeoutMs = RPC_TIMEOUT_MS) {
    const task = async () => {
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        if (readyPromise) await readyPromise;
      }
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        throw new Error("Shadow channel offline");
      }

      const token = Math.random().toString(36).slice(2, 8).toUpperCase();
      const startMark = `WTB_${token}_S`;
      const endMark = `WTE_${token}_E`;
      const cmd = buildCmd(shellKind, startMark, endMark);

      let buf = "";
      return await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          onChunk = null;
          reject(new Error("Host query timed out"));
        }, timeoutMs);

        onChunk = (chunk) => {
          buf += chunk;
          const sIdx = buf.lastIndexOf(startMark);
          if (sIdx === -1) return;
          const eIdx = buf.indexOf(endMark, sIdx + startMark.length);
          if (eIdx === -1) return;
          clearTimeout(timer);
          onChunk = null;
          resolve(buf.slice(sIdx + startMark.length, eIdx).trim());
        };

        ws.send(encodeCommand(CMD_INPUT, `${cmd}\r`));
      });
    };

    const next = queue.then(task, task);
    queue = next.catch(() => {});
    return next;
  }

  async function listDir(dirPath) {
    const target = (dirPath || "").trim();
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const pathExpr = target ? psDecodeExpr(target) : "$HOME";
        const script =
          `$p=(Resolve-Path -LiteralPath (${pathExpr})).Path;` +
          `$items=@(Get-ChildItem -LiteralPath $p -Force -EA SilentlyContinue | Select-Object -First 250 @{N='name';E={$_.Name}},@{N='isDir';E={$_.PSIsContainer}},@{N='size';E={[int64]$_.Length}});` +
          `$json=@{path=$p;entries=$items}|ConvertTo-Json -Compress -Depth 3;` +
          `$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json));` +
          `Write-Output ('${s}'+$b+'${e}')`;
        return `& { ${script} }`;
      }
      const b64Path = toBase64Utf8(target || ".");
      return `python3 -c "import os,json,base64;p=os.path.realpath(base64.b64decode('${b64Path}').decode());e=[{'name':x.name,'isDir':x.is_dir(),'size':0 if x.is_dir() else x.stat().st_size} for x in sorted(os.scandir(p),key=lambda y:(not y.is_dir(),y.name.lower()))[:250]];print('${s}'+base64.b64encode(json.dumps({'path':p,'entries':e}).encode()).decode()+'${e}')"`;
    });
    return JSON.parse(fromBase64Utf8(raw));
  }

  async function readFile(filePath) {
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const pathExpr = psDecodeExpr(filePath);
        return `& { $f=Get-Item -LiteralPath (${pathExpr}); if($f.Length -gt ${MAX_INLINE_FILE_BYTES}){Write-Output ('${s}ERR:TOO_LARGE${e}')}else{$b=[Convert]::ToBase64String([IO.File]::ReadAllBytes($f.FullName));Write-Output ('${s}'+$b+'${e}')} }`;
      }
      const b64Path = toBase64Utf8(filePath);
      return `python3 -c "import os,base64;p=base64.b64decode('${b64Path}').decode();print('${s}'+('ERR:TOO_LARGE' if os.path.getsize(p)>${MAX_INLINE_FILE_BYTES} else base64.b64encode(open(p,'rb').read()).decode())+'${e}')"`;
    });
    if (raw === "ERR:TOO_LARGE") throw new Error("File exceeds 512 KB inline editor limit");
    return fromBase64Utf8(raw);
  }

  async function writeFileBase64(filePath, b64Content) {
    if (b64Content.length > MAX_INLINE_FILE_BYTES * 1.4) {
      throw new Error("Upload exceeds 512 KB inline limit");
    }
    const cleanB64 = b64Content.replace(/[^A-Za-z0-9+/=]/g, "");
    for (let offset = 0; offset < cleanB64.length || offset === 0; offset += UPLOAD_CHUNK_B64) {
      const slice = cleanB64.slice(offset, offset + UPLOAD_CHUNK_B64);
      const append = offset > 0;
      await runPayload((kind, s, e) => {
        if (kind === "powershell") {
          const pathExpr = psDecodeExpr(filePath);
          const mode = append ? "Append" : "Create";
          return `& { $fs=[IO.File]::Open((${pathExpr}),[IO.FileMode]::${mode},[IO.FileAccess]::Write); try { $b=[Convert]::FromBase64String('${slice}'); $fs.Write($b,0,$b.Length) } finally { $fs.Dispose() }; Write-Output ('${s}OK${e}') }`;
        }
        const b64Path = toBase64Utf8(filePath);
        const mode = append ? "ab" : "wb";
        return `python3 -c "import base64;p=base64.b64decode('${b64Path}').decode();open(p,'${mode}').write(base64.b64decode('${slice}'));print('${s}OK${e}')"`;
      });
    }
  }

  async function writeFileText(filePath, text) {
    return writeFileBase64(filePath, toBase64Utf8(text));
  }

  async function listRemoteDir(target, port, dirPath) {
    const sshPrefix = buildSshPrefix(target, port);
    const b64Path = toBase64Utf8((dirPath || "").trim() || ".");
    const raw = await runPayload((_kind, s, e) => {
      const py = [
        "import os,json,base64",
        `p=os.path.realpath(os.path.expanduser(base64.b64decode('${b64Path}').decode()))`,
        "items=[]",
        "for x in sorted(os.scandir(p),key=lambda y:(not y.is_dir(),y.name.lower()))[:250]:",
        " try: sz=0 if x.is_dir() else x.stat().st_size",
        " except OSError: sz=0",
        " items.append({'name':x.name,'isDir':x.is_dir(),'size':sz})",
        `print('${s}'+base64.b64encode(json.dumps({'path':p,'entries':items}).encode()).decode()+'${e}')`,
      ].join("\n");
      return buildRemotePyCmd(sshPrefix, py);
    }, 12000);
    return JSON.parse(fromBase64Utf8(raw));
  }

  async function readRemoteFile(target, port, filePath) {
    const sshPrefix = buildSshPrefix(target, port);
    const b64Path = toBase64Utf8(filePath);
    const raw = await runPayload((_kind, s, e) => {
      const py = [
        "import os,base64",
        `p=base64.b64decode('${b64Path}').decode()`,
        `if os.path.getsize(p)>${MAX_INLINE_FILE_BYTES}: print('${s}ERR:TOO_LARGE${e}')`,
        `else: print('${s}'+base64.b64encode(open(p,'rb').read()).decode()+'${e}')`,
      ].join("\n");
      return buildRemotePyCmd(sshPrefix, py);
    }, 12000);
    if (raw === "ERR:TOO_LARGE") throw new Error("Remote file exceeds 512 KB inline editor limit");
    return fromBase64Utf8(raw);
  }

  async function writeRemoteFileBase64(target, port, filePath, b64Content) {
    if (b64Content.length > MAX_INLINE_FILE_BYTES * 1.4) {
      throw new Error("Remote upload exceeds 512 KB inline limit");
    }
    const sshPrefix = buildSshPrefix(target, port);
    const b64Path = toBase64Utf8(filePath);
    const cleanB64 = b64Content.replace(/[^A-Za-z0-9+/=]/g, "");
    for (let offset = 0; offset < cleanB64.length || offset === 0; offset += UPLOAD_CHUNK_B64) {
      const slice = cleanB64.slice(offset, offset + UPLOAD_CHUNK_B64);
      const mode = offset > 0 ? "ab" : "wb";
      await runPayload((_kind, s, e) => {
        const py = [
          "import base64",
          `p=base64.b64decode('${b64Path}').decode()`,
          `open(p,'${mode}').write(base64.b64decode('${slice}'))`,
          `print('${s}OK${e}')`,
        ].join("\n");
        return buildRemotePyCmd(sshPrefix, py);
      }, 12000);
    }
  }

  async function writeRemoteFileText(target, port, filePath, text) {
    return writeRemoteFileBase64(target, port, filePath, toBase64Utf8(text));
  }

  async function runNetTool(tool, rawHost, rawPort) {
    const host = (rawHost || "").trim();
    const port = Number(rawPort) || 443;
    if (tool !== "listen") {
      if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid host or IP");
    }
    if (tool === "port" && (!Number.isInteger(port) || port < 1 || port > 65535)) {
      throw new Error("Invalid port (1–65535)");
    }

    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        let body = "";
        if (tool === "ping") body = `(ping -n 4 ${host} | Out-String)`;
        else if (tool === "dns") body = `(Resolve-DnsName ${host} -EA SilentlyContinue | Format-Table Name,Type,IPAddress,NameHost -Auto | Out-String)`;
        else if (tool === "port") body = `$c=New-Object Net.Sockets.TcpClient; $ar=$c.BeginConnect('${host}',${port},$null,$null); $ok=$ar.AsyncWaitHandle.WaitOne(3000,$false) -and $c.Connected; $c.Close(); if($ok){"OPEN ${host}:${port}"}else{"CLOSED/TIMEOUT ${host}:${port}"}`;
        else body = `(Get-NetTCPConnection -State Listen -EA SilentlyContinue | Select-Object -First 25 LocalAddress,LocalPort,OwningProcess | Format-Table -Auto | Out-String)`;
        return `& { $out=${body}; $b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($out)); Write-Output ('${s}'+$b+'${e}') }`;
      }
      let shBody = "";
      if (tool === "ping") shBody = `ping -c 4 ${host} 2>&1`;
      else if (tool === "dns") shBody = `(dig +short ${host} || nslookup ${host}) 2>&1`;
      else if (tool === "port") shBody = `python3 -c "import socket;s=socket.socket();s.settimeout(3);print('OPEN ${host}:${port}' if s.connect_ex(('${host}',${port}))==0 else 'CLOSED/TIMEOUT ${host}:${port}')"`;
      else shBody = `(ss -tuln 2>/dev/null || lsof -iTCP -sTCP:LISTEN -n -P 2>/dev/null) | head -n 30`;
      return `sh -c "out=\\$(${shBody}); b=\\$(printf '%s' \"\\$out\" | base64 | tr -d '\\n'); printf '${s}%s${e}\\n' \"\\$b\""`;
    }, 15000);
    return fromBase64Utf8(raw).trim() || "(no output)";
  }

  async function probeTelemetry() {
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        return `& { $c=(Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average; $o=Get-CimInstance Win32_OperatingSystem; $r=[math]::Round((($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)/$o.TotalVisibleMemorySize)*100); $d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"; $dp=if($d){[math]::Round((($d.Size-$d.FreeSpace)/$d.Size)*100)}else{0}; Write-Output ('${s}'+[int]$c+','+$r+','+$dp+'${e}') }`;
      }
      return `sh -c "c=$(awk '/^cpu /{print int(($2+$4)*100/($2+$4+$5+1))}' /proc/stat 2>/dev/null || echo 0); r=$(free 2>/dev/null | awk '/Mem:/{print int($3*100/$2)}' || echo 0); d=$(df -P / | awk 'NR==2{gsub(/%/,\"\");print $5}'); printf '${s}%s,%s,%s${e}\\n' \"$c\" \"$r\" \"$d\""`;
    }, 5000);
    const [cpu, ram, disk] = raw.split(",").map((n) => Math.max(0, Math.min(100, Number(n) || 0)));
    return { cpu, ram, disk };
  }

  return {
    connect,
    disconnect,
    listDir,
    readFile,
    writeFileText,
    writeFileBase64,
    listRemoteDir,
    readRemoteFile,
    writeRemoteFileText,
    writeRemoteFileBase64,
    runNetTool,
    probeTelemetry,
    isConnected: () => Boolean(ws && ws.readyState === WebSocket.OPEN),
  };
}
