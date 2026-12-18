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
import { SAFE_HOST_RE, SAFE_USER_RE, isPrivateLanHost } from "./moba.js";

const RPC_TIMEOUT_MS = 10000;
const MAX_INLINE_FILE_BYTES = 512 * 1024;
const MAX_PEM_BYTES = 64 * 1024;
const UPLOAD_CHUNK_B64 = 6000;
const READY_SETTLE_MS = 120;
const READY_FALLBACK_MS = 1200;
const RECONNECT_DELAY_MS = 1500;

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
  const portFlag = port !== 22 ? ` -p ${port}` : "";
  return `ssh -o BatchMode=yes -o ConnectTimeout=8${portFlag} ${target}`;
}

function runScript(kind, psScript, pyScript, envAssign = "") {
  if (kind === "powershell") {
    const b64 = toBase64Utf8(psScript);
    const prefix = envAssign ? `${envAssign}; ` : "";
    return `${prefix}& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}'))))`;
  }
  if (kind === "cmd") {
    const body = envAssign ? `${envAssign}\n${psScript}` : psScript;
    const b64 = toBase64Utf8(body);
    return `powershell -NoP -C "& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}'))))"`;
  }
  const b64 = toBase64Utf8(pyScript);
  const prefix = envAssign ? `${envAssign} ` : "";
  return `${prefix}python3 -c "import base64;exec(base64.b64decode('${b64}').decode())"`;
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
  let lastConn = null;
  let reconnectTimer = null;
  let pendingInteractive = 0;

  function suppressHistory(sock) {
    if (sock.readyState !== WebSocket.OPEN) return;
    if (shellKind === "powershell") {
      sock.send(encodeCommand(CMD_INPUT, "Set-PSReadLineOption -HistorySaveStyle SaveNothing -EA SilentlyContinue\r"));
    } else if (shellKind === "unix") {
      sock.send(encodeCommand(CMD_INPUT, "unset HISTFILE; set +o history 2>/dev/null\r"));
    }
  }

  function disconnect() {
    lastConn = null;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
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
    lastConn = { wsUrl, authToken, initialKind };
    shellKind = initialKind || "powershell";
    const sock = new WebSocket(wsUrl, [TTYD_SUBPROTOCOL]);
    sock.binaryType = "arraybuffer";
    ws = sock;

    let settled = false;
    let settleTimer = null;
    let finishReady = null;

    readyPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Shadow socket timeout")), RPC_TIMEOUT_MS);
      finishReady = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (settleTimer) clearTimeout(settleTimer);
        suppressHistory(sock);
        setTimeout(resolve, READY_SETTLE_MS);
      };
      sock.addEventListener("open", () => {
        sock.send(encodeInitFrame(authToken, 160, 24));
        settleTimer = setTimeout(finishReady, READY_FALLBACK_MS);
      });
      sock.addEventListener("error", () => {
        clearTimeout(timer);
        if (settleTimer) clearTimeout(settleTimer);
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
      if (frame.cmd === SRV_OUTPUT) {
        if (!settled && finishReady) {
          if (settleTimer) clearTimeout(settleTimer);
          settleTimer = setTimeout(finishReady, READY_SETTLE_MS);
        }
        if (onChunk) onChunk(stripAnsi(decodeText(frame.payload)));
      }
    });

    sock.addEventListener("close", (ev) => {
      if (ws === sock) {
        ws = null;
        if (lastConn && ev.code !== 1000) {
          const saved = lastConn;
          reconnectTimer = setTimeout(() => {
            if (lastConn === saved && !ws) {
              connect(saved.wsUrl, saved.authToken, saved.initialKind).catch(() => {});
            }
          }, RECONNECT_DELAY_MS);
        }
      }
    });

    return readyPromise;
  }

  function runPayload(buildCmd, timeoutMs = RPC_TIMEOUT_MS, { background = false } = {}) {
    if (!background) pendingInteractive++;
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

    const next = queue.then(task, task).finally(() => {
      if (!background) pendingInteractive = Math.max(0, pendingInteractive - 1);
    });
    queue = next.catch(() => {});
    return next;
  }

  async function listDir(dirPath) {
    const target = (dirPath || "").trim();
    const raw = await runPayload((kind, s, e) => {
      const ps =
        `$p=(Resolve-Path -LiteralPath (${target ? psDecodeExpr(target) : "$HOME"})).Path;` +
        `$items=@(Get-ChildItem -LiteralPath $p -Force -EA SilentlyContinue | Select-Object -First 250 @{N='name';E={$_.Name}},@{N='isDir';E={$_.PSIsContainer}},@{N='size';E={[int64]$_.Length}});` +
        `$json=@{path=$p;entries=$items}|ConvertTo-Json -Compress -Depth 3;` +
        `$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json));` +
        `Write-Output ('${s}'+$b+'${e}')`;
      const b64Path = toBase64Utf8(target || ".");
      const py = `import os,json,base64\np=os.path.realpath(base64.b64decode('${b64Path}').decode())\ne=[{'name':x.name,'isDir':x.is_dir(),'size':0 if x.is_dir() else x.stat().st_size} for x in sorted(os.scandir(p),key=lambda y:(not y.is_dir(),y.name.lower()))[:250]]\nprint('${s}'+base64.b64encode(json.dumps({'path':p,'entries':e}).encode()).decode()+'${e}')`;
      return runScript(kind, ps, py);
    });
    return JSON.parse(fromBase64Utf8(raw));
  }

  async function readFileBase64(filePath) {
    const raw = await runPayload((kind, s, e) => {
      const ps = `$f=Get-Item -LiteralPath (${psDecodeExpr(filePath)}); if($f.Length -gt ${MAX_INLINE_FILE_BYTES}){Write-Output ('${s}ERR:TOO_LARGE${e}')}else{$b=[Convert]::ToBase64String([IO.File]::ReadAllBytes($f.FullName));Write-Output ('${s}'+$b+'${e}')}`;
      const b64Path = toBase64Utf8(filePath);
      const py = `import os,base64\np=base64.b64decode('${b64Path}').decode()\nprint('${s}'+('ERR:TOO_LARGE' if os.path.getsize(p)>${MAX_INLINE_FILE_BYTES} else base64.b64encode(open(p,'rb').read()).decode())+'${e}')`;
      return runScript(kind, ps, py);
    });
    if (raw === "ERR:TOO_LARGE") throw new Error("File exceeds 512 KB inline editor limit");
    return raw;
  }

  async function readFile(filePath) {
    return fromBase64Utf8(await readFileBase64(filePath));
  }

  async function deleteFile(filePath) {
    await runPayload((kind, s, e) => {
      const ps = `Remove-Item -LiteralPath (${psDecodeExpr(filePath)}) -Force; Write-Output ('${s}OK${e}')`;
      const b64Path = toBase64Utf8(filePath);
      const py = `import os,base64\nos.unlink(base64.b64decode('${b64Path}').decode())\nprint('${s}OK${e}')`;
      return runScript(kind, ps, py);
    });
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
        const psMode = append ? "Append" : "Create";
        const ps = `$fs=[IO.File]::Open((${psDecodeExpr(filePath)}),[IO.FileMode]::${psMode},[IO.FileAccess]::Write); try { $b=[Convert]::FromBase64String('${slice}'); $fs.Write($b,0,$b.Length) } finally { $fs.Dispose() }; Write-Output ('${s}OK${e}')`;
        const b64Path = toBase64Utf8(filePath);
        const pyMode = append ? "ab" : "wb";
        const py = `import base64\np=base64.b64decode('${b64Path}').decode()\nopen(p,'${pyMode}').write(base64.b64decode('${slice}'))\nprint('${s}OK${e}')`;
        return runScript(kind, ps, py);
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
      const sh = [
        `P=$(printf '%s' '${b64Path}' | base64 -d)`,
        `[ "$P" = "~" ] && P="$HOME"`,
        `if command -v python3 >/dev/null 2>&1; then`,
        `  python3 -c "import os,json,base64,sys;p=os.path.realpath(os.path.expanduser(sys.argv[1]));items=[{'name':x.name,'isDir':x.is_dir(),'size':0 if x.is_dir() else (x.stat().st_size if x.exists() else 0)} for x in sorted(os.scandir(p),key=lambda y:(not y.is_dir(),y.name.lower()))[:250]];print('${s}JSON:'+base64.b64encode(json.dumps({'path':p,'entries':items}).encode()).decode()+'${e}')" "$P"`,
        `else`,
        `  cd "$P" 2>/dev/null || cd "$HOME"`,
        `  OUT=$(pwd; for f in .* *; do [ "$f" = "." ] || [ "$f" = ".." ] || [ ! -e "$f" ] && continue; if [ -d "$f" ]; then printf 'D\\t0\\t%s\\n' "$f"; else sz=$(wc -c < "$f" 2>/dev/null | tr -d ' '); printf 'F\\t%s\\t%s\\n' "\${sz:-0}" "$f"; fi; done | head -n 250)`,
        `  B=$(printf '%s' "$OUT" | base64 | tr -d '\\n')`,
        `  printf '${s}SH:%s${e}\\n' "$B"`,
        `fi`,
      ].join("\n");
      return `${sshPrefix} 'echo ${toBase64Utf8(sh)} | base64 -d | sh'`;
    }, 12000);
    if (raw.startsWith("JSON:")) return JSON.parse(fromBase64Utf8(raw.slice(5)));
    if (raw.startsWith("SH:")) {
      const lines = fromBase64Utf8(raw.slice(3)).split("\n");
      const path = lines.shift() || "/";
      const entries = lines
        .filter(Boolean)
        .map((line) => {
          const [kindChar, sz, ...rest] = line.split("\t");
          return { name: rest.join("\t"), isDir: kindChar === "D", size: Number(sz) || 0 };
        })
        .sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.name.localeCompare(b.name));
      return { path, entries };
    }
    return JSON.parse(fromBase64Utf8(raw));
  }

  async function readRemoteFileBase64(target, port, filePath) {
    const sshPrefix = buildSshPrefix(target, port);
    const b64Path = toBase64Utf8(filePath);
    const raw = await runPayload((_kind, s, e) => {
      const sh = [
        `P=$(printf '%s' '${b64Path}' | base64 -d)`,
        `SZ=$(wc -c < "$P" 2>/dev/null | tr -d ' ')`,
        `if [ "\${SZ:-0}" -gt ${MAX_INLINE_FILE_BYTES} ]; then printf '${s}ERR:TOO_LARGE${e}\\n'; else B=$(base64 < "$P" | tr -d '\\n'); printf '${s}%s${e}\\n' "$B"; fi`,
      ].join("\n");
      return `${sshPrefix} 'echo ${toBase64Utf8(sh)} | base64 -d | sh'`;
    }, 12000);
    if (raw === "ERR:TOO_LARGE") throw new Error("Remote file exceeds 512 KB inline editor limit");
    return raw;
  }

  async function readRemoteFile(target, port, filePath) {
    return fromBase64Utf8(await readRemoteFileBase64(target, port, filePath));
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
      const redir = offset > 0 ? ">>" : ">";
      await runPayload((_kind, s, e) => {
        const sh = [
          `P=$(printf '%s' '${b64Path}' | base64 -d)`,
          `printf '%s' '${slice}' | base64 -d ${redir} "$P"`,
          `printf '${s}OK${e}\\n'`,
        ].join("\n");
        return `${sshPrefix} 'echo ${toBase64Utf8(sh)} | base64 -d | sh'`;
      }, 12000);
    }
  }

  async function deleteRemoteFile(target, port, filePath) {
    const sshPrefix = buildSshPrefix(target, port);
    const b64Path = toBase64Utf8(filePath);
    await runPayload((_kind, s, e) => {
      const sh = `P=$(printf '%s' '${b64Path}' | base64 -d); rm -f -- "$P"; printf '${s}OK${e}\\n'`;
      return `${sshPrefix} 'echo ${toBase64Utf8(sh)} | base64 -d | sh'`;
    }, 12000);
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

  // Saves private key + optional cert to ~/.ssh/webterm-keys/, runs Tier-2 conversion if needed, locks ACLs, and updates ~/.ssh/config.
  async function installSshKeyAndConfig({
    alias,
    host,
    user,
    port,
    jump,
    keyName,
    keyBase64,
    identityFile,
    certName,
    certBase64,
    hostConvert,
    passphrase,
  }) {
    if (!alias || !SAFE_USER_RE.test(alias)) throw new Error("Invalid SSH alias");
    if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid SSH host");
    if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid SSH username");
    const numPort = Number(port) || 22;
    if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) throw new Error("Invalid SSH port");
    if (jump && !/^[A-Za-z0-9._@:-]+$/.test(jump)) throw new Error("Invalid Jump Host");

    const cleanName = (raw, fallback) =>
      (raw || "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "") || fallback;
    const safeKeyName = keyName ? cleanName(keyName, `${alias}.pem`) : "";
    const safeCertName = certName ? cleanName(certName, `${alias}-cert.pub`) : "";
    const cleanKeyB64 = (keyBase64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
    const cleanCertB64 = (certBase64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
    const cleanPassB64 = passphrase ? toBase64Utf8(passphrase) : "";
    if (cleanKeyB64.length > MAX_PEM_BYTES * 1.4) throw new Error("Key file exceeds 64 KB limit");
    if (cleanCertB64.length > MAX_PEM_BYTES * 1.4) throw new Error("Certificate exceeds 64 KB limit");
    const idFileB64 = identityFile ? toBase64Utf8(String(identityFile).replace(/[\r\n"]/g, "")) : "";
    const convMode = hostConvert || "";

    const cfgLines = [`Host ${alias}`, `  HostName ${host}`];
    if (user) cfgLines.push(`  User ${user}`);
    if (numPort !== 22) cfgLines.push(`  Port ${numPort}`);
    if (jump) cfgLines.push(`  ProxyJump ${jump}`);
    cfgLines.push("  ServerAliveInterval 30");

    const startTag = `# >>> webterm:${alias}`;
    const endTag = `# <<< webterm:${alias}`;
    const cfgLinesJson = JSON.stringify(cfgLines);

    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell" || kind === "cmd") {
        const ps = [
          `try {`,
          `  $sshDir = Join-Path $HOME '.ssh'`,
          `  $keyDir = Join-Path $sshDir 'webterm-keys'`,
          `  New-Item -ItemType Directory -Force -Path $keyDir | Out-Null`,
          `  $lines = [Collections.Generic.List[string]]::new([string[]]@(${cfgLines.map((l) => `'${l}'`).join(",")}))`,
          `  if ($env:WT_KEY -and '${safeKeyName}') {`,
          `    $kp = Join-Path $keyDir '${safeKeyName}'`,
          `    if (Test-Path $kp) { icacls $kp /grant "$($env:USERNAME):(F)" | Out-Null; Remove-Item -Force $kp }`,
          `    $rawBytes = [Convert]::FromBase64String($env:WT_KEY)`,
          `    $pass = if ($env:WT_PASS) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:WT_PASS)) } else { '' }`,
          `    $mode = '${convMode}'`,
          `    if ($mode -eq 'ssh2') {`,
          `      $tmp = "$kp.src"`,
          `      [IO.File]::WriteAllBytes($tmp, $rawBytes)`,
          `      try { $pem = (& ssh-keygen -i -f $tmp 2>&1 | Out-String); if ($LASTEXITCODE -ne 0) { throw "ssh-keygen RFC4716 convert failed: $pem" }; [IO.File]::WriteAllText($kp, $pem, (New-Object Text.UTF8Encoding $false)) } finally { Remove-Item -Force $tmp -EA SilentlyContinue }`,
          `    } elseif ($mode -eq 'pkcs12') {`,
          `      $tmp = "$kp.p12"`,
          `      [IO.File]::WriteAllBytes($tmp, $rawBytes)`,
          `      try {`,
          `        $ossl = (Get-Command openssl -EA SilentlyContinue).Source`,
          `        if (-not $ossl) { $g = Join-Path $env:ProgramFiles 'Git\\usr\\bin\\openssl.exe'; if (Test-Path $g) { $ossl = $g } }`,
          `        if ($ossl) {`,
          `          $env:WT_P12 = $pass`,
          `          & $ossl pkcs12 -in $tmp -nocerts -nodes -passin env:WT_P12 -out $kp 2>$null`,
          `          $env:WT_P12 = ''`,
          `          if ($LASTEXITCODE -ne 0 -or -not (Test-Path $kp)) { throw 'Incorrect .p12/.pfx passphrase or unsupported legacy cipher' }`,
          `        } else { throw 'OpenSSL not found — install Git for Windows or OpenSSL to convert .p12/.pfx bundles' }`,
          `      } finally { Remove-Item -Force $tmp -EA SilentlyContinue }`,
          `    } elseif ($mode -eq 'ppk-v3-enc') {`,
          `      $tmp = "$kp.ppk"`,
          `      [IO.File]::WriteAllBytes($tmp, $rawBytes)`,
          `      try {`,
          `        $pg = (Get-Command puttygen -EA SilentlyContinue).Source`,
          `        if ($pg) {`,
          `          $pf = "$kp.pw"; [IO.File]::WriteAllText($pf, $pass, (New-Object Text.UTF8Encoding $false))`,
          `          try { & $pg $tmp -O private-openssh -o $kp --old-passphrase $pf 2>$null } finally { Remove-Item -Force $pf -EA SilentlyContinue }`,
          `          if ($LASTEXITCODE -ne 0 -or -not (Test-Path $kp)) { throw 'puttygen rejected the .ppk v3 passphrase' }`,
          `        } else { throw 'Encrypted .ppk v3 (Argon2id) needs puttygen on host — install PuTTY CLI or export OpenSSH key in PuTTYgen' }`,
          `      } finally { Remove-Item -Force $tmp -EA SilentlyContinue }`,
          `    } else {`,
          `      [IO.File]::WriteAllBytes($kp, $rawBytes)`,
          `    }`,
          `    icacls $kp /inheritance:r /grant:r "$($env:USERNAME):(R)" | Out-Null`,
          `    $lines.Add('  IdentityFile "' + $kp + '"')`,
          `  } elseif ('${idFileB64}') {`,
          `    $idp = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${idFileB64}'))`,
          `    $lines.Add('  IdentityFile "' + $idp + '"')`,
          `  }`,
          `  if ($env:WT_CERT -and '${safeCertName}') {`,
          `    $cp = Join-Path $keyDir '${safeCertName}'`,
          `    [IO.File]::WriteAllBytes($cp, [Convert]::FromBase64String($env:WT_CERT))`,
          `    $lines.Add('  CertificateFile "' + $cp + '"')`,
          `  }`,
          `  $cfg = Join-Path $sshDir 'config'`,
          `  $existing = if (Test-Path $cfg) { [IO.File]::ReadAllText($cfg) } else { '' }`,
          `  $pat = '(?ms)\\r?\\n?${startTag}.*?${endTag}\\r?\\n?'`,
          `  $cleaned = [Regex]::Replace($existing, $pat, '').TrimEnd()`,
          `  $block = "${startTag}\`n" + ($lines -join "\`n") + "\`n${endTag}\`n"`,
          `  $out = if ($cleaned) { $cleaned + "\`n\`n" + $block } else { $block }`,
          `  [IO.File]::WriteAllText($cfg, $out, (New-Object Text.UTF8Encoding $false))`,
          `  Write-Output ('${s}OK${e}')`,
          `} catch {`,
          `  $em = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Exception.Message))`,
          `  Write-Output ('${s}ERR:' + $em + '${e}')`,
          `} finally { $env:WT_KEY = ''; $env:WT_CERT = ''; $env:WT_PASS = '' }`,
        ].join("\n");
        const env = `$env:WT_KEY='${cleanKeyB64}'; $env:WT_CERT='${cleanCertB64}'; $env:WT_PASS='${cleanPassB64}'`;
        return runScript(kind, ps, "", env);
      }

      const py = [
        "import os, re, json, base64, shutil, subprocess, tempfile",
        "try:",
        "  ssh_dir = os.path.expanduser('~/.ssh')",
        "  key_dir = os.path.join(ssh_dir, 'webterm-keys')",
        "  os.makedirs(key_dir, mode=0o700, exist_ok=True)",
        `  lines = json.loads(${JSON.stringify(cfgLinesJson)})`,
        "  k = os.environ.get('WT_KEY', '')",
        "  c = os.environ.get('WT_CERT', '')",
        "  pw_b64 = os.environ.get('WT_PASS', '')",
        "  pw = base64.b64decode(pw_b64).decode() if pw_b64 else ''",
        `  kname = ${JSON.stringify(safeKeyName)}`,
        `  cname = ${JSON.stringify(safeCertName)}`,
        `  id_b64 = ${JSON.stringify(idFileB64)}`,
        `  mode = ${JSON.stringify(convMode)}`,
        "  if k and kname:",
        "    kp = os.path.join(key_dir, kname)",
        "    if os.path.exists(kp): os.chmod(kp, 0o600); os.unlink(kp)",
        "    raw_bytes = base64.b64decode(k)",
        "    if mode == 'ssh2':",
        "      with tempfile.NamedTemporaryFile(delete=False) as tf: tf.write(raw_bytes); tmp = tf.name",
        "      try:",
        "        r = subprocess.run(['ssh-keygen', '-i', '-f', tmp], capture_output=True, text=True)",
        "        if r.returncode != 0: raise RuntimeError(r.stderr.strip() or 'ssh-keygen convert failed')",
        "        with open(kp, 'w', encoding='utf-8') as f: f.write(r.stdout)",
        "      finally: os.unlink(tmp)",
        "    elif mode == 'pkcs12':",
        "      ossl = shutil.which('openssl')",
        "      if not ossl: raise RuntimeError('OpenSSL not installed on host to convert .p12/.pfx')",
        "      with tempfile.NamedTemporaryFile(delete=False) as tf: tf.write(raw_bytes); tmp = tf.name",
        "      try:",
        "        env = dict(os.environ, WT_P12=pw)",
        "        r = subprocess.run([ossl, 'pkcs12', '-in', tmp, '-nocerts', '-nodes', '-passin', 'env:WT_P12', '-out', kp], capture_output=True, text=True, env=env)",
        "        if r.returncode != 0: raise RuntimeError('Incorrect .p12/.pfx passphrase or legacy cipher')",
        "      finally: os.unlink(tmp)",
        "    elif mode == 'ppk-v3-enc':",
        "      pg = shutil.which('puttygen')",
        "      if not pg: raise RuntimeError('Encrypted .ppk v3 (Argon2id) requires puttygen (install putty-tools / brew install putty)')",
        "      with tempfile.NamedTemporaryFile(delete=False) as tf: tf.write(raw_bytes); tmp = tf.name",
        "      with tempfile.NamedTemporaryFile(mode='w', delete=False) as pf: pf.write(pw); pfn = pf.name",
        "      try:",
        "        r = subprocess.run([pg, tmp, '-O', 'private-openssh', '-o', kp, '--old-passphrase', pfn], capture_output=True, text=True)",
        "        if r.returncode != 0: raise RuntimeError('puttygen rejected .ppk v3 passphrase')",
        "      finally: os.unlink(tmp); os.unlink(pfn)",
        "    else:",
        "      with open(kp, 'wb') as f: f.write(raw_bytes)",
        "    os.chmod(kp, 0o400)",
        "    lines.append('  IdentityFile \"' + kp + '\"')",
        "  elif id_b64:",
        "    lines.append('  IdentityFile \"' + base64.b64decode(id_b64).decode() + '\"')",
        "  if c and cname:",
        "    cp = os.path.join(key_dir, cname)",
        "    with open(cp, 'wb') as f: f.write(base64.b64decode(c))",
        "    os.chmod(cp, 0o644)",
        "    lines.append('  CertificateFile \"' + cp + '\"')",
        "  cfg = os.path.join(ssh_dir, 'config')",
        "  existing = open(cfg, 'r', encoding='utf-8').read() if os.path.exists(cfg) else ''",
        `  pat = re.compile(r'\\r?\\n?${startTag}.*?${endTag}\\r?\\n?', re.S)`,
        "  cleaned = pat.sub('', existing).rstrip()",
        `  block = '${startTag}\\n' + '\\n'.join(lines) + '\\n${endTag}\\n'`,
        "  out = (cleaned + '\\n\\n' + block) if cleaned else block",
        "  with open(cfg, 'w', encoding='utf-8') as f: f.write(out)",
        "  os.chmod(cfg, 0o600)",
        `  print('${s}OK${e}')`,
        "except Exception as ex:",
        `  print('${s}ERR:' + base64.b64encode(str(ex).encode()).decode() + '${e}')`,
      ].join("\n");
      return runScript(kind, "", py, `WT_KEY='${cleanKeyB64}' WT_CERT='${cleanCertB64}' WT_PASS='${cleanPassB64}'`);
    }, 15000);

    if (raw.startsWith("ERR:")) throw new Error(fromBase64Utf8(raw.slice(4)));
    if (raw !== "OK") throw new Error("Failed to configure SSH key on host");
    return { alias };
  }

  async function removeSshKeyAndConfig(alias, keyName = "", certName = "") {
    if (!alias || !SAFE_USER_RE.test(alias)) return;
    const startTag = `# >>> webterm:${alias}`;
    const endTag = `# <<< webterm:${alias}`;
    const safeKey = (keyName || "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
    const safeCert = (certName || "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
    await runPayload((kind, s, e) => {
      const ps = [
        `$sshDir = Join-Path $HOME '.ssh'`,
        `$keyDir = Join-Path $sshDir 'webterm-keys'`,
        `$cfg = Join-Path $sshDir 'config'`,
        `if (Test-Path $cfg) {`,
        `  $existing = [IO.File]::ReadAllText($cfg)`,
        `  $pat = '(?ms)\\r?\\n?${startTag}.*?${endTag}\\r?\\n?'`,
        `  $cleaned = [Regex]::Replace($existing, $pat, '').Trim()`,
        `  [IO.File]::WriteAllText($cfg, $(if ($cleaned) { $cleaned + "\`n" } else { '' }), (New-Object Text.UTF8Encoding $false))`,
        `}`,
        `foreach ($fn in @('${safeKey}','${safeCert}')) {`,
        `  if ($fn) { $p = Join-Path $keyDir $fn; if (Test-Path $p) { icacls $p /grant "$($env:USERNAME):(F)" | Out-Null; Remove-Item -Force $p -EA SilentlyContinue } }`,
        `}`,
        `Write-Output ('${s}OK${e}')`,
      ].join("\n");
      const py = [
        "import os, re",
        "ssh_dir = os.path.expanduser('~/.ssh')",
        "key_dir = os.path.join(ssh_dir, 'webterm-keys')",
        "cfg = os.path.join(ssh_dir, 'config')",
        "if os.path.exists(cfg):",
        "  existing = open(cfg, 'r', encoding='utf-8').read()",
        `  cleaned = re.sub(r'\\r?\\n?${startTag}.*?${endTag}\\r?\\n?', '', existing, flags=re.S).strip()`,
        "  with open(cfg, 'w', encoding='utf-8') as f: f.write((cleaned + '\\n') if cleaned else '')",
        `for fn in (${JSON.stringify(safeKey)}, ${JSON.stringify(safeCert)}):`,
        "  if fn:",
        "    p = os.path.join(key_dir, fn)",
        "    if os.path.exists(p): os.chmod(p, 0o600); os.unlink(p)",
        `print('${s}OK${e}')`,
      ].join("\n");
      return runScript(kind, ps, py);
    });
  }

  // Scans ~/.ssh filenames only so existing local keys can be referenced without reading private bytes.
  async function listLocalKeys() {
    const raw = await runPayload((kind, s, e) => {
      const ps = [
        `$d = Join-Path $HOME '.ssh'`,
        `$skip = @('config','known_hosts','known_hosts.old','authorized_keys','authorized_keys2','environment')`,
        `$out = [Collections.Generic.List[object]]::new()`,
        `if (Test-Path $d) {`,
        `  foreach ($f in Get-ChildItem -LiteralPath $d -File -EA SilentlyContinue) {`,
        `    if ($f.Name.EndsWith('.pub') -or $skip -contains $f.Name.ToLower()) { continue }`,
        `    $out.Add(@{ name = $f.Name; path = $f.FullName })`,
        `  }`,
        `}`,
        `$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($out) -Compress)))`,
        `Write-Output ('${s}' + $b + '${e}')`,
      ].join("\n");
      const py = [
        "import os, json, base64",
        "d = os.path.expanduser('~/.ssh')",
        "skip = {'config','known_hosts','known_hosts.old','authorized_keys','authorized_keys2','environment'}",
        "out = []",
        "if os.path.isdir(d):",
        "  for nm in sorted(os.listdir(d)):",
        "    fp = os.path.join(d, nm)",
        "    if os.path.isfile(fp) and not nm.endswith('.pub') and nm.lower() not in skip:",
        "      out.append({'name': nm, 'path': fp})",
        `print('${s}' + base64.b64encode(json.dumps(out).encode()).decode() + '${e}')`,
      ].join("\n");
      return runScript(kind, ps, py);
    });
    return JSON.parse(fromBase64Utf8(raw));
  }

  // Ensures a local Ed25519 keypair exists on the host OS without exposing the private key to the browser.
  async function ensureLocalEd25519Key() {
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const ps = [
          `$d = Join-Path $HOME '.ssh'; New-Item -ItemType Directory -Force -Path $d | Out-Null`,
          `$k = Join-Path $d 'id_ed25519'`,
          `if (-not (Test-Path "$k.pub")) {`,
          `  Start-Process -FilePath 'ssh-keygen' -ArgumentList @('-t','ed25519','-N','""','-f',('"' + $k + '"'),'-q') -NoNewWindow -Wait`,
          `}`,
          `$pub = ([IO.File]::ReadAllText("$k.pub")).Trim()`,
          `$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{ pubKey = $pub; keyPath = $k } | ConvertTo-Json -Compress)))`,
          `Write-Output ('${s}' + $b + '${e}')`,
        ].join("\n");
        return runScript(kind, ps, "");
      }
      const py = [
        "import os, subprocess, json, base64",
        "d = os.path.expanduser('~/.ssh'); os.makedirs(d, mode=0o700, exist_ok=True)",
        "k = os.path.join(d, 'id_ed25519')",
        "if not os.path.exists(k + '.pub'): subprocess.run(['ssh-keygen', '-t', 'ed25519', '-N', '', '-f', k, '-q'], check=True)",
        "pub = open(k + '.pub', 'r', encoding='utf-8').read().strip()",
        `print('${s}' + base64.b64encode(json.dumps({'pubKey': pub, 'keyPath': k}).encode()).decode() + '${e}')`,
      ].join("\n");
      return runScript(kind, "", py);
    }, 10000);
    return JSON.parse(fromBase64Utf8(raw));
  }

  // Passively discovers running VirtualBox VMs and WSL distros without active network scanning.
  async function discoverLocalVms() {
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const ps = [
          `$found = [Collections.Generic.List[object]]::new()`,
          `$vb = (Get-Command VBoxManage -EA SilentlyContinue).Source`,
          `if (-not $vb) { $p = Join-Path $env:ProgramFiles 'Oracle\\VirtualBox\\VBoxManage.exe'; if (Test-Path $p) { $vb = $p } }`,
          `if ($vb) {`,
          `  foreach ($line in (& $vb list runningvms 2>$null)) {`,
          `    if ($line -match '^"(.+?)"\\s+\\{([^}]+)\\}') {`,
          `      $nm = $Matches[1]; $uid = $Matches[2]; $ip = ''`,
          `      $gp = (& $vb guestproperty get $uid '/VirtualBox/GuestInfo/Net/0/V4/IP' 2>$null | Out-String)`,
          `      if ($gp -match 'Value:\\s*([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)') { $ip = $Matches[1] }`,
          `      $found.Add(@{ name = $nm; protocol = 'ssh'; host = $ip; distro = ''; source = 'VirtualBox' })`,
          `    }`,
          `  }`,
          `}`,
          `if (Get-Command wsl.exe -EA SilentlyContinue) {`,
          `  foreach ($w in (& wsl.exe -l -q 2>$null)) {`,
          `    $d = ($w -replace '\\x00','').Trim()`,
          `    if ($d) { $found.Add(@{ name = "WSL $d"; protocol = 'wsl'; host = ''; distro = $d; source = 'WSL' }) }`,
          `  }`,
          `}`,
          `$json = ConvertTo-Json -InputObject @($found) -Compress -Depth 3`,
          `$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))`,
          `Write-Output ('${s}' + $b + '${e}')`,
        ].join("\n");
        return runScript(kind, ps, "");
      }
      const py = [
        "import shutil, subprocess, re, json, base64",
        "found = []",
        "vb = shutil.which('VBoxManage')",
        "if vb:",
        "  out = subprocess.run([vb, 'list', 'runningvms'], capture_output=True, text=True).stdout",
        "  for line in out.splitlines():",
        "    m = re.match(r'^\"(.+?)\"\\s+\\{([^}]+)\\}', line)",
        "    if m:",
        "      nm, uid = m.group(1), m.group(2); ip = ''",
        "      gp = subprocess.run([vb, 'guestproperty', 'get', uid, '/VirtualBox/GuestInfo/Net/0/V4/IP'], capture_output=True, text=True).stdout",
        "      mi = re.search(r'Value:\\s*(\\d+\\.\\d+\\.\\d+\\.\\d+)', gp)",
        "      if mi: ip = mi.group(1)",
        "      found.append({'name': nm, 'protocol': 'ssh', 'host': ip, 'distro': '', 'source': 'VirtualBox'})",
        `print('${s}' + base64.b64encode(json.dumps(found).encode()).decode() + '${e}')`,
      ].join("\n");
      return runScript(kind, "", py);
    }, 10000);
    return JSON.parse(fromBase64Utf8(raw));
  }

  // Runs a 3-second pre-flight TCP (RST vs Timeout) + SSH handshake check for both AWS and LAN VMs.
  async function diagnoseSsh({ alias, host, user, port }) {
    const target = alias && SAFE_USER_RE.test(alias)
      ? alias
      : (user ? `${user}@${host}` : host);
    if (!target) throw new Error("Server host or alias is required");
    const numPort = Number(port) || 22;
    const checkHost = host && SAFE_HOST_RE.test(host) ? host : "";
    const isLan = isPrivateLanHost(checkHost);
    const portArg = !alias && numPort !== 22 ? ` -p ${numPort}` : "";

    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell" || kind === "cmd") {
        const ps = [
          `$res = @{ ok = $false; code = 'UNKNOWN'; detail = ''; ip = ''; fp = ''; keyLine = ''; keyPath = ''; isLan = ${isLan ? "$true" : "$false"} }`,
          `if ('${checkHost}') {`,
          `  $c = New-Object Net.Sockets.TcpClient`,
          `  $ar = $c.BeginConnect('${checkHost}', ${numPort}, $null, $null)`,
          `  $wait = $ar.AsyncWaitHandle.WaitOne(3000, $false)`,
          `  $open = $false; $refused = $false`,
          `  if ($wait) {`,
          `    try { $c.EndConnect($ar); $open = $true } catch {`,
          `      $ec = if ($_.Exception.InnerException) { $_.Exception.InnerException.ErrorCode } else { $_.Exception.ErrorCode }`,
          `      if ($ec -eq 10061) { $refused = $true }`,
          `    }`,
          `  }`,
          `  $c.Close()`,
          `  if (-not $open) {`,
          `    $res.code = if ($refused) { 'PORT_REFUSED' } else { 'PORT_BLOCKED' }`,
          `    if (-not $refused -and -not $res.isLan) { try { $res.ip = (Invoke-RestMethod 'https://checkip.amazonaws.com' -TimeoutSec 2).Trim() } catch {} }`,
          `    $b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($res | ConvertTo-Json -Compress)))`,
          `    Write-Output ('${s}' + $b + '${e}'); return`,
          `  }`,
          `}`,
          `$out = (& ssh -o BatchMode=yes -o ConnectTimeout=6 -o StrictHostKeyChecking=yes${portArg} ${target} 'echo WT_OK' 2>&1 | Out-String)`,
          `if ($out -match 'WT_OK') { $res.ok = $true; $res.code = 'OK' }`,
          `elseif ($out -match 'Host key verification failed|No .* host key') {`,
          `  $res.code = 'HOST_KEY'`,
          `  if ('${checkHost}') {`,
          `    $kl = (& ssh-keyscan -T 4 -p ${numPort} ${checkHost} 2>$null | Select-Object -First 1)`,
          `    if ($kl) {`,
          `      $res.keyLine = $kl`,
          `      $res.fp = ($kl | & ssh-keygen -lf - 2>$null | Out-String).Trim()`,
          `    }`,
          `  }`,
          `} elseif ($out -match 'Permission denied') {`,
          `  $res.code = 'AUTH_DENIED'`,
          `  $gLines = (& ssh -G${portArg} ${target} 2>$null) | Where-Object { $_ -like 'identityfile *' }`,
          `  foreach ($gl in $gLines) {`,
          `    $ipth = ($gl -replace '^identityfile\\s+','').Trim().Replace('~', $HOME)`,
          `    if (Test-Path $ipth) {`,
          `      $txt = [IO.File]::ReadAllText($ipth)`,
          `      $isEnc = ($txt -match 'ENCRYPTED')`,
          `      if (-not $isEnc -and $txt -match 'BEGIN OPENSSH PRIVATE KEY') {`,
          `        $b64 = ($txt -split '\\r?\\n' | Where-Object { $_ -and $_ -notmatch '^---' }) -join ''`,
          `        try { $rawk = [Convert]::FromBase64String($b64); $clen = ([int]$rawk[15] -shl 24) -bor ([int]$rawk[16] -shl 16) -bor ([int]$rawk[17] -shl 8) -bor [int]$rawk[18]; $ciph = [Text.Encoding]::ASCII.GetString($rawk, 19, $clen); if ($ciph -ne 'none') { $isEnc = $true } } catch {}`,
          `      }`,
          `      if ($isEnc) { $res.code = 'KEY_LOCKED'; $res.keyPath = $ipth; break }`,
          `    }`,
          `  }`,
          `}`,
          `elseif ($out -match 'timed out|refused|resolve') { $res.code = 'NET_ERR' }`,
          `$res.detail = ($out -replace '[\\r\\n]+', ' ').Trim()`,
          `$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($res | ConvertTo-Json -Compress)))`,
          `Write-Output ('${s}' + $b + '${e}')`,
        ].join("\n");
        return runScript(kind, ps, "");
      }

      const py = [
        "import os, socket, subprocess, json, base64, urllib.request",
        `is_lan = ${isLan ? "True" : "False"}`,
        "res = {'ok': False, 'code': 'UNKNOWN', 'detail': '', 'ip': '', 'fp': '', 'keyLine': '', 'keyPath': '', 'isLan': is_lan}",
        `ch = ${JSON.stringify(checkHost)}`,
        `port = ${numPort}`,
        "if ch:",
        "  try:",
        "    s_tcp = socket.create_connection((ch, port), timeout=3); s_tcp.close()",
        "  except ConnectionRefusedError:",
        "    res['code'] = 'PORT_REFUSED'",
        `    print('${s}' + base64.b64encode(json.dumps(res).encode()).decode() + '${e}'); raise SystemExit(0)`,
        "  except Exception:",
        "    res['code'] = 'PORT_BLOCKED'",
        "    if not is_lan:",
        "      try: res['ip'] = urllib.request.urlopen('https://checkip.amazonaws.com', timeout=2).read().decode().strip()",
        "      except Exception: pass",
        `    print('${s}' + base64.b64encode(json.dumps(res).encode()).decode() + '${e}'); raise SystemExit(0)`,
        `cmd = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6', '-o', 'StrictHostKeyChecking=yes']`,
        !alias && numPort !== 22 ? `cmd += ['-p', '${numPort}']` : "pass",
        `cmd += [${JSON.stringify(target)}, 'echo WT_OK']`,
        "p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)",
        "out = (p.stdout + '\\n' + p.stderr).strip()",
        "if 'WT_OK' in out: res['ok'] = True; res['code'] = 'OK'",
        "elif 'Host key verification failed' in out:",
        "  res['code'] = 'HOST_KEY'",
        "  if ch:",
        "    ks = subprocess.run(['ssh-keyscan', '-T', '4', '-p', str(port), ch], capture_output=True, text=True)",
        "    kl = next((l for l in ks.stdout.splitlines() if l and not l.startswith('#')), '')",
        "    if kl:",
        "      res['keyLine'] = kl",
        "      kg = subprocess.run(['ssh-keygen', '-lf', '-'], input=kl, capture_output=True, text=True)",
        "      res['fp'] = kg.stdout.strip()",
        "elif 'Permission denied' in out:",
        "  res['code'] = 'AUTH_DENIED'",
        "  gl = subprocess.run(['ssh', '-G'] + (['-p', str(port)] if " + (!alias && numPort !== 22 ? "True" : "False") + " else []) + [" + JSON.stringify(target) + "], capture_output=True, text=True).stdout",
        "  for line in gl.splitlines():",
        "    if line.startswith('identityfile '):",
        "      ipth = os.path.expanduser(line.split(' ', 1)[1].strip())",
        "      if os.path.isfile(ipth):",
        "        txt = open(ipth, 'r', encoding='utf-8', errors='ignore').read()",
        "        is_enc = 'ENCRYPTED' in txt",
        "        if not is_enc and 'BEGIN OPENSSH PRIVATE KEY' in txt:",
        "          try:",
        "            body = ''.join(l for l in txt.splitlines() if l and not l.startswith('---'))",
        "            rk = base64.b64decode(body); cl = int.from_bytes(rk[15:19], 'big')",
        "            if rk[19:19+cl] != b'none': is_enc = True",
        "          except Exception: pass",
        "        if is_enc: res['code'] = 'KEY_LOCKED'; res['keyPath'] = ipth; break",
        "elif any(w in out.lower() for w in ('timed out', 'refused', 'resolve')): res['code'] = 'NET_ERR'",
        "res['detail'] = ' '.join(out.split())[:220]",
        `print('${s}' + base64.b64encode(json.dumps(res).encode()).decode() + '${e}')`,
      ].join("\n");
      return runScript(kind, "", py);
    }, 15000);

    return JSON.parse(fromBase64Utf8(raw));
  }

  async function trustHostKey(keyLine) {
    const clean = (keyLine || "").trim();
    if (!clean || /[\r\n]/.test(clean) || !/\b(?:ssh-|ecdsa-|sk-)/.test(clean)) {
      throw new Error("Invalid SSH host key line");
    }
    const lineB64 = toBase64Utf8(`${clean}\n`);
    await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const ps = [
          `$d = Join-Path $HOME '.ssh'; New-Item -ItemType Directory -Force -Path $d | Out-Null`,
          `$kh = Join-Path $d 'known_hosts'`,
          `$line = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${lineB64}'))`,
          `[IO.File]::AppendAllText($kh, $line, (New-Object Text.UTF8Encoding $false))`,
          `Write-Output ('${s}OK${e}')`,
        ].join("\n");
        return runScript(kind, ps, "");
      }
      const py = [
        "import os, base64",
        "d = os.path.expanduser('~/.ssh'); os.makedirs(d, mode=0o700, exist_ok=True)",
        `line = base64.b64decode('${lineB64}').decode()`,
        "with open(os.path.join(d, 'known_hosts'), 'a', encoding='utf-8') as f: f.write(line)",
        `print('${s}OK${e}')`,
      ].join("\n");
      return runScript(kind, "", py);
    });
  }

  async function probeTelemetry() {
    if (pendingInteractive > 0) return null;
    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell" || kind === "cmd") {
        const ps =
          `$c=[int]((Get-CimInstance Win32_Processor -Property LoadPercentage | Measure-Object LoadPercentage -Average).Average);` +
          `$o=Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize,FreePhysicalMemory;` +
          `$r=[math]::Round((($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)/$o.TotalVisibleMemorySize)*100);` +
          `$d=[IO.DriveInfo]::new('C');` +
          `$dp=[math]::Round((($d.TotalSize-$d.AvailableFreeSpace)/$d.TotalSize)*100);` +
          `Write-Output ('${s}'+$c+','+$r+','+$dp+'${e}')`;
        return runScript(kind, ps, "");
      }
      return `sh -c "if [ -r /proc/stat ]; then c=$(awk '/^cpu /{print int(($2+$4)*100/($2+$4+$5+1))}' /proc/stat); r=$(free 2>/dev/null | awk '/Mem:/{print int($3*100/$2)}' || echo 0); else c=$(ps -A -o %cpu | awk '{s+=$1} END {print int(s)}'); r=$(vm_stat 2>/dev/null | awk '/Pages active|Pages wired/{gsub(/\\./,\"\",$NF);u+=$NF} /Pages free/{gsub(/\\./,\"\",$NF);f+=$NF} END {t=u+f; print t>0 ? int(u*100/t) : 0}'); fi; d=$(df -P / | awk 'NR==2{gsub(/%/,\"\");print $5}'); printf '${s}%s,%s,%s${e}\\n' \"\${c:-0}\" \"\${r:-0}\" \"\${d:-0}\""`;
    }, 5000, { background: true });
    const [cpu, ram, disk] = raw.split(",").map((n) => Math.max(0, Math.min(100, Number(n) || 0)));
    return { cpu, ram, disk };
  }

  return {
    connect,
    disconnect,
    listDir,
    readFile,
    readFileBase64,
    writeFileText,
    writeFileBase64,
    deleteFile,
    listRemoteDir,
    readRemoteFile,
    readRemoteFileBase64,
    writeRemoteFileText,
    writeRemoteFileBase64,
    deleteRemoteFile,
    installSshKeyAndConfig,
    removeSshKeyAndConfig,
    listLocalKeys,
    ensureLocalEd25519Key,
    discoverLocalVms,
    diagnoseSsh,
    trustHostKey,
    runNetTool,
    probeTelemetry,
    isConnected: () => Boolean(ws && ws.readyState === WebSocket.OPEN),
  };
}
