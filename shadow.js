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
const MAX_PEM_BYTES = 32 * 1024;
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
  const portFlag = port !== 22 ? ` -p ${port}` : "";
  return `ssh -o BatchMode=yes -o ConnectTimeout=8${portFlag} ${target}`;
}

function runScript(kind, psScript, pyScript, envAssign = "") {
  if (kind === "powershell") {
    const b64 = toBase64Utf8(psScript);
    const prefix = envAssign ? `${envAssign}; ` : "";
    return `${prefix}& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}'))))`;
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

  // Saves .pem to ~/.ssh/webterm-keys/, locks OS permissions, and updates a managed ~/.ssh/config block.
  async function installSshKeyAndConfig({ alias, host, user, port, jump, keyName, keyBase64, identityFile }) {
    if (!alias || !SAFE_USER_RE.test(alias)) throw new Error("Invalid SSH alias");
    if (!host || !SAFE_HOST_RE.test(host)) throw new Error("Invalid SSH host");
    if (user && !SAFE_USER_RE.test(user)) throw new Error("Invalid SSH username");
    const numPort = Number(port) || 22;
    if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) throw new Error("Invalid SSH port");
    if (jump && !/^[A-Za-z0-9._@:-]+$/.test(jump)) throw new Error("Invalid Jump Host");

    const safeKeyName = keyName
      ? keyName.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "") || `${alias}.pem`
      : "";
    const cleanKeyB64 = (keyBase64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
    if (cleanKeyB64.length > MAX_PEM_BYTES * 1.4) throw new Error("Key file exceeds 32 KB limit");
    const idFileB64 = identityFile ? toBase64Utf8(String(identityFile).replace(/[\r\n"]/g, "")) : "";

    const cfgLines = [`Host ${alias}`, `  HostName ${host}`];
    if (user) cfgLines.push(`  User ${user}`);
    if (numPort !== 22) cfgLines.push(`  Port ${numPort}`);
    if (jump) cfgLines.push(`  ProxyJump ${jump}`);
    cfgLines.push("  ServerAliveInterval 30");

    const startTag = `# >>> webterm:${alias}`;
    const endTag = `# <<< webterm:${alias}`;
    const cfgLinesJson = JSON.stringify(cfgLines);

    const raw = await runPayload((kind, s, e) => {
      if (kind === "powershell") {
        const ps = [
          `$sshDir = Join-Path $HOME '.ssh'`,
          `$keyDir = Join-Path $sshDir 'webterm-keys'`,
          `New-Item -ItemType Directory -Force -Path $keyDir | Out-Null`,
          `$lines = [Collections.Generic.List[string]]::new([string[]]@(${cfgLines.map((l) => `'${l}'`).join(",")}))`,
          `if ($env:WT_KEY -and '${safeKeyName}') {`,
          `  $kp = Join-Path $keyDir '${safeKeyName}'`,
          `  if (Test-Path $kp) { icacls $kp /grant "$($env:USERNAME):(F)" | Out-Null; Remove-Item -Force $kp }`,
          `  [IO.File]::WriteAllBytes($kp, [Convert]::FromBase64String($env:WT_KEY))`,
          `  icacls $kp /inheritance:r /grant:r "$($env:USERNAME):(R)" | Out-Null`,
          `  $lines.Add('  IdentityFile "' + $kp + '"')`,
          `} elseif ('${idFileB64}') {`,
          `  $idp = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${idFileB64}'))`,
          `  $lines.Add('  IdentityFile "' + $idp + '"')`,
          `}`,
          `$cfg = Join-Path $sshDir 'config'`,
          `$existing = if (Test-Path $cfg) { [IO.File]::ReadAllText($cfg) } else { '' }`,
          `$pat = '(?ms)\\r?\\n?${startTag}.*?${endTag}\\r?\\n?'`,
          `$cleaned = [Regex]::Replace($existing, $pat, '').TrimEnd()`,
          `$block = "${startTag}\`n" + ($lines -join "\`n") + "\`n${endTag}\`n"`,
          `$out = if ($cleaned) { $cleaned + "\`n\`n" + $block } else { $block }`,
          `[IO.File]::WriteAllText($cfg, $out, (New-Object Text.UTF8Encoding $false))`,
          `$env:WT_KEY = ''`,
          `Write-Output ('${s}OK${e}')`,
        ].join("\n");
        return runScript(kind, ps, "", `$env:WT_KEY='${cleanKeyB64}'`);
      }

      const py = [
        "import os, re, json, base64",
        "ssh_dir = os.path.expanduser('~/.ssh')",
        "key_dir = os.path.join(ssh_dir, 'webterm-keys')",
        "os.makedirs(key_dir, mode=0o700, exist_ok=True)",
        `lines = json.loads(${JSON.stringify(cfgLinesJson)})`,
        "k = os.environ.get('WT_KEY', '')",
        `kname = ${JSON.stringify(safeKeyName)}`,
        `id_b64 = ${JSON.stringify(idFileB64)}`,
        "if k and kname:",
        "  kp = os.path.join(key_dir, kname)",
        "  if os.path.exists(kp): os.chmod(kp, 0o600); os.unlink(kp)",
        "  with open(kp, 'wb') as f: f.write(base64.b64decode(k))",
        "  os.chmod(kp, 0o400)",
        "  lines.append('  IdentityFile \"' + kp + '\"')",
        "elif id_b64:",
        "  lines.append('  IdentityFile \"' + base64.b64decode(id_b64).decode() + '\"')",
        "cfg = os.path.join(ssh_dir, 'config')",
        "existing = open(cfg, 'r', encoding='utf-8').read() if os.path.exists(cfg) else ''",
        `pat = re.compile(r'\\r?\\n?${startTag}.*?${endTag}\\r?\\n?', re.S)`,
        "cleaned = pat.sub('', existing).rstrip()",
        `block = '${startTag}\\n' + '\\n'.join(lines) + '\\n${endTag}\\n'`,
        "out = (cleaned + '\\n\\n' + block) if cleaned else block",
        "with open(cfg, 'w', encoding='utf-8') as f: f.write(out)",
        "os.chmod(cfg, 0o600)",
        `print('${s}OK${e}')`,
      ].join("\n");
      return runScript(kind, "", py, `WT_KEY='${cleanKeyB64}'`);
    }, 12000);

    if (raw !== "OK") throw new Error("Failed to configure SSH key on host");
    return { alias };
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
      if (kind === "powershell") {
        const ps = [
          `$res = @{ ok = $false; code = 'UNKNOWN'; detail = ''; ip = ''; fp = ''; keyLine = ''; isLan = ${isLan ? "$true" : "$false"} }`,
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
          `} elseif ($out -match 'Permission denied') { $res.code = 'AUTH_DENIED' }`,
          `elseif ($out -match 'timed out|refused|resolve') { $res.code = 'NET_ERR' }`,
          `$res.detail = ($out -replace '[\\r\\n]+', ' ').Trim()`,
          `$b = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($res | ConvertTo-Json -Compress)))`,
          `Write-Output ('${s}' + $b + '${e}')`,
        ].join("\n");
        return runScript(kind, ps, "");
      }

      const py = [
        "import socket, subprocess, json, base64, urllib.request",
        `is_lan = ${isLan ? "True" : "False"}`,
        "res = {'ok': False, 'code': 'UNKNOWN', 'detail': '', 'ip': '', 'fp': '', 'keyLine': '', 'isLan': is_lan}",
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
        "elif 'Permission denied' in out: res['code'] = 'AUTH_DENIED'",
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
    installSshKeyAndConfig,
    ensureLocalEd25519Key,
    discoverLocalVms,
    diagnoseSsh,
    trustHostKey,
    runNetTool,
    probeTelemetry,
    isConnected: () => Boolean(ws && ws.readyState === WebSocket.OPEN),
  };
}
