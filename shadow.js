import {
  CMD_INPUT, SRV_OUTPUT, SRV_SET_TITLE, base64ToBytes,
  decodeServerFrame, decodeText, encodeAuthToken, encodeCommand, encodeInitFrame,
  fromBase64Utf8, prepareBridgeProtocols, randomHex, toBase64Utf8,
} from "./protocol.js";
import { detectShellKind, stripAnsi } from "./selftest.js";
import {
  SAFE_ALIAS_RE, SAFE_JUMP_RE, assertSafeAlias, assertSafeHost,
  assertSafePort, assertSafeUser, isPrivateLanHost, isSafeLocalPath,
} from "./moba.js";
import { MAX_KEY_BYTES } from "./keys.js";

const RPC_TIMEOUT_MS = 10000;
const SLOW_RPC_TIMEOUT_MS = 15000;
const EXTRACT_PUB_TIMEOUT_MS = 6000;
const KEY_PROBE_TIMEOUT_MS = 3000;
const PROC_TIMEOUT_MARGIN_MS = 1000;
export const MAX_INLINE_FILE_BYTES = 512 * 1024;
const MAX_RPC_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_ANSI_TAIL = 256;
const UPLOAD_CHUNK_B64 = 6000;
// cmd.exe caps command lines at 8191 chars (UTF-16LE base64 expands 8/3x).
const CMD_UPLOAD_CHUNK_B64 = 1000;
const CMD_REMOTE_CHUNK_B64 = 160;
const BOOT_SETTLE_MS = 450;
const RECONNECT_DELAY_MS = 500;
const SHADOW_COLS = 200;
const SHADOW_ROWS = 40;
const CTRL_C = "\x03";
const MAX_CONSEC_TIMEOUTS = 2;
const TOKEN_BYTES = 16;
const MARK_SPLIT = 6;
const B64_OVERHEAD = 1.4;
const B64_QUANTUM = 4;
const BYTE_MASK = 0xff;
const BYTE_SHIFT = 8;
const HEX_RADIX = 16;
const UNICODE_HEX_LEN = 4;
const JSON_DEPTH = 10;
const LF_BYTE = 10;
const CR_BYTE = 13;
const DEFAULT_SSH_PORT = 22;
const SSH_CONNECT_TIMEOUT_S = 8;
const DIAG_TCP_TIMEOUT_MS = 3000;
const DIAG_SSH_TIMEOUT_S = 6;
const KEYSCAN_TIMEOUT_S = 4;
const SERVER_ALIVE_INTERVAL_S = 30;
const PING_COUNT = 4;
const MAX_COMMENT_LEN = 60;
const KEY_LF_ARG_IDX = 1;
const KEY_ARG_IDX = 2;
const AGENT_EMPTY_EXIT = 1;
const PUB_EXT = ".pub";
const WIN_DIR_FULL = "(OI)(CI)(F)";
const WIN_FILE_RO = "(R)";
const WIN_FILE_FULL = "(F)";
const PS_NO_HISTORY = "if (Get-Module PSReadLine) { Set-PSReadLineOption -HistorySaveStyle SaveNothing }";
const UNIX_NO_HISTORY = " unset HISTFILE; export HISTCONTROL=ignorespace";
const PUTTYGEN_MISSING_ERR = "CLI puttygen not found. Install putty-tools (Linux/WSL) or brew install putty (macOS).";
const PASSPHRASE_KEY_ERR = "Passphrase-protected key: copy .pub file or run ssh-keygen -y -f in Console.";
const WIN_OPENSSL_BINS = ["openssl.exe", "C:\\Program Files\\Git\\usr\\bin\\openssl.exe", "C:\\Program Files (x86)\\Git\\usr\\bin\\openssl.exe"];
const WIN_VBOX_BIN = "C:\\Program Files\\Oracle\\VirtualBox\\VBoxManage.exe";
const SHELL_KINDS = new Set(["powershell", "cmd", "unix"]);
const CONVERT_EXTS = new Set(["ppk", "p12", "pfx", "key", "ssh2", "prv"]);
const NET_TOOLS = new Set(["ping", "dns", "port", "listen"]);
const SKIP_SSH_FILES = new Set(["config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc"]);
const SKIP_KEY_EXTS = [".old", ".bak", ".tmp", ".log", ".txt", ".ppk", ".p12", ".pfx"];
const UNIX_ASKPASS_ENV = { SSH_ASKPASS_REQUIRE: "force", SSH_ASKPASS: "/bin/false", DISPLAY: "none" };
const WIN_ASKPASS_ENV = { SSH_ASKPASS_REQUIRE: "force", SSH_ASKPASS: "cmd.exe /c exit 1" };
const HOST_KEY_RE = /^(?:\[[^\s]+\](?::\d+)?|[A-Za-z0-9._:,-]+)\s+(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]+(?:\s+[^\r\n]{0,120})?$/;
const SAFE_BASENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$/;
const NON_B64_RE = /[^A-Za-z0-9+/=]/g;
const NON_ASCII_RE = /[^\x20-\x7e]/g;
const DIGITS_RE = /^\d+$/;
const UNSAFE_COMMENT_RE = /[^A-Za-z0-9._@ -]/g;
const INCOMPLETE_ANSI_RE = /\x1b(?:\[[0-?]*[ -/]*|\][^\x07\x1b]*(?:\x1b)?)?$/;
const KEYGEN_LINE_RE = /^\d+\s+(\S+)\s*(.*?)\s*\(([^)]+)\)\s*$/;
const VBOX_LINE_RE = /^"(.+?)"\s+\{([^}]+)\}/;
const VBOX_IP_RE = /Value:\s*(\d+\.\d+\.\d+\.\d+)/;
const HOST_KEY_CHANGED_RE = /REMOTE HOST IDENTIFICATION HAS CHANGED|Offending .* key/i;
const HOST_KEY_UNKNOWN_RE = /Host key verification failed|No .* host key/i;
const AUTH_DENIED_RE = /Permission denied|Too many authentication failures|No supported authentication methods/i;
const NET_ERR_RE = /could not resolve|name or service not known|no route to host|network is unreachable|connection reset/i;
const MISSING_FILE_RE = /no such file|cannot stat|cannot find/i;
const KEY_TYPES = { ed25519: ["-t", "ed25519"], rsa: ["-t", "rsa", "-b", "4096"], ecdsa: ["-t", "ecdsa", "-b", "256"] };

const PS_EXPAND = [
  "function Exp-P([string]$p){if(-not $p -or $p -eq '~'){$p=$HOME}elseif($p -match '^~[/\\\\]'){$p=Join-Path $HOME $p.Substring(2)}",
  "$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p)}",
].join("\n");
// ProcessStartInfo keeps empty args (e.g. -N "") intact on PS 5.1 and prevents stdin hangs.
const PS_RUN = [
  "function Run-Proc([string]$x,$av,$ev,$sin,[int]$ms){",
  "$s=New-Object Diagnostics.ProcessStartInfo $x;$s.UseShellExecute=$false;$s.CreateNoWindow=$true",
  "$s.RedirectStandardInput=$true;$s.RedirectStandardOutput=$true;$s.RedirectStandardError=$true",
  "$s.Arguments=(@(foreach($v in $av){if($null -eq $v -or $v -eq ''){'\"\"'}elseif($v -match '[\\s\"]'){'\"'+(($v -replace '(\\\\*)\\\"','$1$1\\\\\"') -replace '(\\\\+)$','$1$1')+'\"'}else{$v}})) -join ' '",
  "if($ev){foreach($k in $ev.Keys){$c=$s.EnvironmentVariables[$k];$s.EnvironmentVariables[$k]=if($k -eq 'WSLENV' -and $c){$c+':'+$ev[$k]}else{[string]$ev[$k]}}}",
  "$p=New-Object Diagnostics.Process;$p.StartInfo=$s",
  "try{[void]$p.Start();if($null -ne $sin){$p.StandardInput.Write($sin)};$p.StandardInput.Close();$ot=$p.StandardOutput.ReadToEndAsync();$et=$p.StandardError.ReadToEndAsync()",
  "if(-not $p.WaitForExit($ms)){try{$p.Kill()}catch{};throw ($x+' timed out')}",
  "@{c=$p.ExitCode;o=$ot.GetAwaiter().GetResult();e=$et.GetAwaiter().GetResult()}}finally{$p.Dispose()}}",
].join("\n");
const PS_ACL = [
  "function Lock-Win([string]$p,[string]$perm){$sid='*'+((whoami /user /fo csv|ConvertFrom-Csv).SID)",
  "if(-not $sid -or $sid -eq '*'){throw 'Cannot resolve user SID'}",
  `$r=Run-Proc 'icacls.exe' @($p,'/inheritance:r','/grant:r',"\${sid}:\${perm}") $null $null ${RPC_TIMEOUT_MS}`,
  "if($r.c -ne 0){throw ('icacls failed: '+$r.e+' '+$r.o)}}",
].join("\n");
const PY_RUN = [
  "import shutil,subprocess",
  "def run_proc(exe,argv,envs,sin,ms,priv=False):",
  "  e=dict(os.environ,**{k:str(v) for k,v in (envs or {}).items()})",
  "  kw={'text':True,'capture_output':True,'timeout':ms/1000.0,'env':e,'errors':'replace'}",
  "  kw['input' if sin is not None else 'stdin']=sin if sin is not None else subprocess.DEVNULL",
  "  if e.get('SSH_ASKPASS_REQUIRE')=='force': kw['start_new_session']=True",
  "  old=os.umask(0o177) if priv else None",
  "  try: r=subprocess.run([exe]+list(argv or []),**kw)",
  "  except subprocess.TimeoutExpired: raise RuntimeError(exe+' timed out')",
  "  finally:",
  "    if old is not None: os.umask(old)",
  "  return {'c':r.returncode,'o':r.stdout or '','e':r.stderr or ''}",
].join("\n");
const PS_LIST = `${PS_EXPAND}\n$p=Exp-P $a.p;$it=[Collections.ArrayList]@()\nforeach($f in Get-ChildItem -LiteralPath $p -Force){$d=[bool]$f.PSIsContainer;[void]$it.Add(@{name=$f.Name;isDir=$d;size=if($d -or $null -eq $f.Length){0}else{[int64]$f.Length}})}\n$result=@{path=$p;entries=[object[]]$it.ToArray()}`;
const PY_LIST = "p=os.path.abspath(os.path.expanduser(a['p'] or '~'));it=[]\nwith os.scandir(p) as sc:\n  for e in sc:\n    try: st=e.stat(follow_symlinks=True);d=os.path.isdir(e.path);sz=0 if d else st.st_size\n    except OSError: d,sz=e.is_dir(follow_symlinks=False),0\n    it.append({'name':e.name,'isDir':d,'size':sz})\nresult={'path':p,'entries':it}";
const PS_READ = `${PS_EXPAND}\n$p=Exp-P $a.p\nif(-not (Test-Path -LiteralPath $p -PathType Leaf)){throw ('File not found: '+$p)}\nif((Get-Item -LiteralPath $p -Force).Length -gt $a.max){throw 'File exceeds maximum inline size'}\n$result=[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))`;
const PY_READ = "p=os.path.abspath(os.path.expanduser(a['p']))\nif not os.path.isfile(p): raise FileNotFoundError('File not found: '+p)\nif os.path.getsize(p)>a['max']: raise ValueError('File exceeds maximum inline size')\nwith open(p,'rb') as f: result=base64.b64encode(f.read()).decode('ascii')";
const PS_WRITE = `${PS_EXPAND}\n$p=Exp-P $a.p;$b=if($a.c){[Convert]::FromBase64String($a.c)}else{[byte[]]@()}\n$fs=New-Object IO.FileStream($p,$(if($a.first){[IO.FileMode]::Create}else{[IO.FileMode]::Append}),[IO.FileAccess]::Write)\ntry{if($b.Length -gt 0){$fs.Write($b,0,$b.Length)}}finally{$fs.Dispose()}`;
const PY_WRITE = "p=os.path.abspath(os.path.expanduser(a['p']));d=base64.b64decode(a['c']) if a['c'] else b''\nif a['first']:\n  if a['lock'] and os.path.lexists(p): os.unlink(p)\n  fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|(getattr(os,'O_NOFOLLOW',0) if a['lock'] else 0),0o600)\nelse: fd=os.open(p,os.O_WRONLY|os.O_APPEND)\nwith os.fdopen(fd,'wb') as f: f.write(d)\nif a['last'] and a['lock']: os.chmod(p,0o400)";
const PS_TCP = [
  "$t=New-Object Net.Sockets.TcpClient",
  "try{$ar=$t.BeginConnect($a.h,[int]$a.p,$null,$null)",
  "if($ar.AsyncWaitHandle.WaitOne([int]$a.ms,$false)){$t.EndConnect($ar);$result=@{ok=$true;err='';msg=''}}else{$result=@{ok=$false;err='TIMEOUT';msg='Connection timed out'}}}",
  "catch{$se=$_.Exception;while($se.InnerException){$se=$se.InnerException};$sc=if($se -is [Net.Sockets.SocketException]){[string]$se.SocketErrorCode}else{'NET'}",
  "$result=@{ok=$false;err=if($sc -eq 'ConnectionRefused'){'REFUSED'}elseif($sc -eq 'TimedOut'){'TIMEOUT'}else{'NET'};msg=$se.Message}}finally{$t.Close()}",
].join("\n");
const PY_TCP = "import errno,socket\ntry:\n  with socket.create_connection((a['h'],int(a['p'])),timeout=a['ms']/1000.0): result={'ok':True,'err':'','msg':''}\nexcept socket.timeout: result={'ok':False,'err':'TIMEOUT','msg':'Connection timed out'}\nexcept OSError as e: result={'ok':False,'err':'REFUSED' if e.errno==errno.ECONNREFUSED else ('TIMEOUT' if e.errno==errno.ETIMEDOUT else 'NET'),'msg':str(e)}";
const PS_TELEM = [
  "$cpu=$null;$ram=$null;$disk=$null",
  "try{$c=(Get-CimInstance Win32_Processor|Measure-Object LoadPercentage -Average).Average;if($null -ne $c){$cpu=[math]::Round($c)}}catch{}",
  "try{$os=Get-CimInstance Win32_OperatingSystem;if($os.TotalVisibleMemorySize -gt 0){$ram=[math]::Round((($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize)*100)}}catch{}",
  "try{$sd=if($env:SystemDrive){$env:SystemDrive}else{'C:'};$d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$sd'\";if($d.Size -gt 0){$disk=[math]::Round((($d.Size-$d.FreeSpace)/$d.Size)*100)}}catch{}",
  "$result=@{cpu=$cpu;ram=$ram;disk=$disk}",
].join("\n");
const PY_TELEM = [
  "import platform,re,subprocess,time\ncpu=ram=disk=None;sn=platform.system()",
  "ro=lambda c:subprocess.check_output(c,text=True,stderr=subprocess.DEVNULL,timeout=4)",
  "def rd():\n  with open('/proc/stat') as f: v=[int(x) for x in f.readline().split()[1:]]\n  return sum(v),v[3]+(v[4] if len(v)>4 else 0)",
  "try:\n  if sn=='Linux':\n    t1,i1=rd();time.sleep(0.2);t2,i2=rd()\n    if t2>t1: cpu=round((t2-t1-(i2-i1))*100/(t2-t1))",
  "  elif sn=='Darwin':\n    m=re.search(r'(\\d+(?:\\.\\d+)?)%\\s+idle',ro(['top','-l','1','-n','0']))\n    if m: cpu=round(100.0-float(m.group(1)))\nexcept Exception: pass",
  "try:\n  if sn=='Linux':\n    ln=next((l for l in ro(['free']).splitlines() if l.startswith('Mem:')),'')\n    if ln:\n      p=ln.split();tot=int(p[1]);used=(tot-int(p[6])) if len(p)>=7 else int(p[2])\n      if tot>0: ram=round(used*100/tot)",
  "  elif sn=='Darwin':\n    tot=int(ro(['sysctl','-n','hw.memsize']).strip());vs=ro(['vm_stat'])\n    pm=re.search(r'page size of (\\d+) bytes',vs);ps=int(pm.group(1)) if pm else 4096\n    g=lambda k:re.search(k+r':\\s+(\\d+)',vs)\n    pa,pw,pc=g('Pages active'),g('Pages wired down'),g('Pages occupied by compressor')\n    if tot>0 and pa and pw: ram=round((int(pa.group(1))+int(pw.group(1))+(int(pc.group(1)) if pc else 0))*ps*100/tot)\nexcept Exception: pass",
  "try:\n  pct=[l for l in ro(['df','-P','/']).splitlines() if l.strip()][-1].split()[4].rstrip('%')\n  if pct.isdigit(): disk=int(pct)\nexcept Exception: pass\nresult={'cpu':cpu,'ram':ram,'disk':disk}",
].join("\n");

const isWin = (kind) => kind === "powershell" || kind === "cmd";
const cleanStr = (v) => (v === undefined || v === null ? "" : String(v).trim());
const hasValue = (v) => cleanStr(v) !== "";
const escapeRegex = (str) => str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const formatProcOut = (r) => [r.o, r.e].map(cleanStr).filter(Boolean).join("\n");
const sortDir = (res) => ({
  path: res.path,
  entries: [...res.entries].sort((x, y) => Number(y.isDir) - Number(x.isDir) || x.name.localeCompare(y.name)),
});

function toBase64Utf16Le(text) {
  let bin = "";
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    bin += String.fromCharCode(code & BYTE_MASK, code >> BYTE_SHIFT);
  }
  return btoa(bin);
}

function toAsciiJson(value) {
  return JSON.stringify(value).replace(
    NON_ASCII_RE,
    (ch) => `\\u${ch.charCodeAt(0).toString(HEX_RADIX).padStart(UNICODE_HEX_LEN, "0")}`
  );
}

function assertBasename(name) {
  if (typeof name !== "string" || name === "." || name === ".." || !SAFE_BASENAME_RE.test(name)) {
    throw new Error("Invalid filename");
  }
  return name;
}

function assertSafePath(filePath, optional = false) {
  if (optional && (filePath === undefined || filePath === null)) return "";
  if (typeof filePath !== "string") throw new Error("Invalid local path");
  const clean = filePath.trim();
  if (optional && !clean) return "";
  if (!clean || !isSafeLocalPath(clean)) throw new Error("Invalid local path");
  return clean;
}

function parsePort(rawPort) {
  const text = cleanStr(rawPort);
  if (text && !DIGITS_RE.test(text)) throw new Error("Invalid port");
  const port = text ? Number(text) : DEFAULT_SSH_PORT;
  assertSafePort(port);
  return port;
}

function normalizeBase64(b64Content, maxBytes) {
  const clean = String(b64Content ?? "").replace(NON_B64_RE, "");
  if (clean.length > maxBytes * B64_OVERHEAD) throw new Error("Payload exceeds maximum allowed size");
  const rem = clean.length % B64_QUANTUM;
  if (rem === 1) throw new Error("Invalid base64 payload");
  return rem ? clean + "=".repeat(B64_QUANTUM - rem) : clean;
}

function decodeFilePayload(raw, rawBase64) {
  const base64 = String(raw ?? "").replace(NON_B64_RE, "");
  const bytes = base64ToBytes(base64);
  if (bytes.length > MAX_INLINE_FILE_BYTES) throw new Error("File exceeds maximum inline size");
  const isBinary = bytes.includes(0);
  return { text: rawBase64 || isBinary ? "" : fromBase64Utf8(base64), base64, isBinary };
}

function parseKeygenLine(line) {
  const first = cleanStr(line).split(/\r?\n/)[0] || "";
  const m = first.match(KEYGEN_LINE_RE);
  return m ? { fingerprint: m[1], comment: m[2].trim(), algorithm: m[3] } : { fingerprint: first, algorithm: "", comment: "" };
}

function parseEnvelope(raw, fallbackErr) {
  const parsed = JSON.parse(fromBase64Utf8(raw.replace(NON_B64_RE, "")));
  if (!parsed || typeof parsed !== "object") throw new Error("Invalid host response");
  if (!parsed.ok) throw new Error(parsed.error || fallbackErr);
  return parsed.data;
}

function buildPsEnvelope(body, args, sMark, eMark) {
  const aB64 = toBase64Utf8(JSON.stringify(args));
  const [sA, sB, eA, eB] = [sMark.slice(0, MARK_SPLIT), sMark.slice(MARK_SPLIT), eMark.slice(0, MARK_SPLIT), eMark.slice(MARK_SPLIT)];
  return [
    "$ErrorActionPreference='Stop'",
    `$sm='${sA}'+'${sB}';$em='${eA}'+'${eB}'`,
    `function Emit($o){$b=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $o -Depth ${JSON_DEPTH} -Compress)));$n=[string][char]${LF_BYTE};[Console]::WriteLine($n+$sm+$n+$b+$n+$em)}`,
    `$a=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${aB64}'))|ConvertFrom-Json`,
    "try{$result=$null",
    body,
    "Emit @{ok=$true;data=$result}}catch{Emit @{ok=$false;error=[string]$_.Exception.Message}}",
  ].join("\n");
}

function buildPyEnvelope(body, args, sMark, eMark, fromStdin = false) {
  const [sA, sB, eA, eB] = [sMark.slice(0, MARK_SPLIT), sMark.slice(MARK_SPLIT), eMark.slice(0, MARK_SPLIT), eMark.slice(MARK_SPLIT)];
  const load = fromStdin ? "a=json.loads(sys.stdin.read())" : `a=json.loads(base64.b64decode('${toBase64Utf8(JSON.stringify(args))}').decode('utf-8'))`;
  const indented = body.split("\n").map((ln) => `  ${ln}`).join("\n");
  return [
    `import base64,json,os,sys\nsm,em='${sA}'+'${sB}','${eA}'+'${eB}'\n${load}`,
    "def emit(o):\n  b=base64.b64encode(json.dumps(o,separators=(',',':')).encode('utf-8')).decode('ascii')\n  print('\\n'+sm+'\\n'+b+'\\n'+em,flush=True)",
    `try:\n  result=None\n${indented}\n  emit({'ok':True,'data':result})\nexcept Exception as ex:\n  emit({'ok':False,'error':str(ex)})`,
  ].join("\n");
}

function runScript(kind, psScript, pyScript) {
  if (kind === "powershell") {
    return `& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${toBase64Utf8(psScript)}'))))`;
  }
  if (kind === "cmd") return `powershell -NoP -NoL -NonI -EncodedCommand ${toBase64Utf16Le(psScript)}`;
  return ` python3 -c "import base64;exec(base64.b64decode('${toBase64Utf8(pyScript)}').decode())"`;
}

function buildSshPrefix(rawTarget, rawPort) {
  const target = cleanStr(rawTarget);
  if (!target) throw new Error("Missing SSH target");
  if (target.includes("@")) {
    const at = target.indexOf("@");
    assertSafeUser(target.slice(0, at));
    assertSafeHost(target.slice(at + 1));
  } else if (!SAFE_ALIAS_RE.test(target)) {
    assertSafeHost(target);
  }
  const port = hasValue(rawPort) ? parsePort(rawPort) : null;
  const args = ["-o", "BatchMode=yes", "-o", `ConnectTimeout=${SSH_CONNECT_TIMEOUT_S}`];
  if (port !== null) args.push("-p", String(port));
  args.push("--", target);
  const portFlag = port !== null ? ` -p ${port}` : "";
  return { prefix: `ssh -o BatchMode=yes -o ConnectTimeout=${SSH_CONNECT_TIMEOUT_S}${portFlag} -- ${target}`, args };
}

function buildRemotePyCmd(target, port, pyBody) {
  const ssh = buildSshPrefix(target, port);
  const token = randomHex(TOKEN_BYTES);
  const startMark = `WTR_${token}_S`;
  const endMark = `WTR_${token}_E`;
  const b64 = toBase64Utf8(buildPyEnvelope(pyBody, null, startMark, endMark, true));
  const remoteCmd = `python3 -c "import base64;exec(base64.b64decode('${b64}').decode())"`;
  return { args: [...ssh.args, remoteCmd], prefix: ssh.prefix, startMark, endMark };
}

export function createShadowClient() {
  let ws = null;
  let shellKind = "unix";
  let inFlightCount = 0;
  let consecutiveTimeouts = 0;
  let lastConn = null;
  let active = null;
  let rejectConnect = null;
  let resolveConnect = null;
  let bootTimer = null;
  let reconnectTimer = null;
  let explicitKind = false;
  let manualDisconnect = false;
  let connectSeq = 0;
  let queue = Promise.resolve();

  const isConnected = () => Boolean(ws && ws.readyState === WebSocket.OPEN);
  const isBusy = () => inFlightCount > 0;
  const getShellKind = () => shellKind;
  const askpassEnv = () => (isWin(shellKind) ? WIN_ASKPASS_ENV : UNIX_ASKPASS_ENV);

  function updateShellKind(sample) {
    if (explicitKind) return;
    const detected = detectShellKind(sample);
    if (SHELL_KINDS.has(detected)) {
      shellKind = detected;
      if (lastConn) lastConn.shellKind = detected;
    }
  }

  function closeSocket() {
    if (!ws) return;
    const prev = ws;
    ws = null;
    try {
      prev.close();
    } catch {
      // Ignore errors from already-closing sockets.
    }
  }

  function rejectPendingConnect(err) {
    clearTimeout(bootTimer);
    bootTimer = null;
    resolveConnect = null;
    if (!rejectConnect) return;
    const fn = rejectConnect;
    rejectConnect = null;
    fn(err);
  }

  function rejectActive(err) {
    if (!active) return;
    clearTimeout(active.timer);
    const fn = active.reject;
    active = null;
    fn(err);
  }

  function disconnect() {
    connectSeq += 1;
    manualDisconnect = true;
    clearTimeout(bootTimer);
    clearTimeout(reconnectTimer);
    bootTimer = null;
    reconnectTimer = null;
    rejectPendingConnect(new Error("Shadow shell disconnected"));
    rejectActive(new Error("Shadow shell disconnected"));
    closeSocket();
  }

  function scheduleReconnect() {
    if (manualDisconnect || !lastConn || reconnectTimer) return;
    const conn = { ...lastConn, shellKind };
    closeSocket();
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!manualDisconnect) connect(conn.wsUrl, conn.credential, conn.shellKind || conn.initialKind).catch(() => {});
    }, RECONNECT_DELAY_MS);
  }

  function sendHistoryOff(socket) {
    if (ws !== socket || socket.readyState !== WebSocket.OPEN || active) return;
    const cmd = shellKind === "powershell" ? PS_NO_HISTORY : shellKind === "unix" ? UNIX_NO_HISTORY : "";
    if (cmd) socket.send(encodeCommand(CMD_INPUT, `${cmd}\r`));
  }

  function feedOutput(text) {
    const combined = active.pendingAnsi + text;
    const tail = combined.match(INCOMPLETE_ANSI_RE);
    const prevLen = active.buf.length;
    if (tail && tail[0].length <= MAX_ANSI_TAIL) {
      active.pendingAnsi = tail[0];
      active.buf += stripAnsi(combined.slice(0, tail.index));
    } else {
      active.pendingAnsi = "";
      active.buf += stripAnsi(combined);
    }
    if (active.buf.indexOf(active.endMark, Math.max(0, prevLen - active.endMark.length)) !== -1) {
      const match = active.markerRe.exec(active.buf);
      if (match) {
        clearTimeout(active.timer);
        const fn = active.resolve;
        active = null;
        consecutiveTimeouts = 0;
        fn(match[1]);
        return;
      }
    }
    if (active.buf.length > MAX_RPC_BUFFER_BYTES) {
      if (isConnected()) ws.send(encodeCommand(CMD_INPUT, CTRL_C));
      rejectActive(new Error("Host response exceeded size limit"));
    }
  }

  function finishConnect(socket) {
    if (ws !== socket) return;
    clearTimeout(bootTimer);
    bootTimer = null;
    const fn = resolveConnect;
    resolveConnect = null;
    rejectConnect = null;
    if (active) queue = queue.then(() => sendHistoryOff(socket), () => sendHistoryOff(socket));
    else sendHistoryOff(socket);
    if (fn) fn();
  }

  async function connect(wsUrl, credential, initialKind) {
    disconnect();
    const seq = connectSeq;
    manualDisconnect = false;
    consecutiveTimeouts = 0;
    explicitKind = SHELL_KINDS.has(initialKind);
    shellKind = explicitKind ? initialKind : "unix";
    lastConn = { wsUrl, credential: credential || "", initialKind, shellKind };
    const protocols = await prepareBridgeProtocols(wsUrl, credential || "");
    if (seq !== connectSeq || manualDisconnect) {
      throw new Error("Shadow shell disconnected");
    }
    const initToken = encodeAuthToken(credential || "");
    return new Promise((resolve, reject) => {
      const socket = new WebSocket(wsUrl, protocols);
      socket.binaryType = "arraybuffer";
      ws = socket;
      resolveConnect = resolve;
      rejectConnect = reject;
      socket.onopen = () => {
        if (ws !== socket) {
          socket.close();
          return;
        }
        socket.send(encodeInitFrame(initToken, SHADOW_COLS, SHADOW_ROWS));
        bootTimer = setTimeout(() => finishConnect(socket), BOOT_SETTLE_MS);
        if (explicitKind) {
          resolveConnect = null;
          rejectConnect = null;
          resolve();
        }
      };
      socket.onmessage = (ev) => {
        if (ws !== socket || typeof ev.data === "string") return;
        const frame = decodeServerFrame(ev.data);
        if (!frame) return;
        if (frame.cmd === SRV_SET_TITLE) {
          if (!active && !inFlightCount) updateShellKind(decodeText(frame.payload));
          if (!explicitKind && resolveConnect) finishConnect(socket);
        } else if (frame.cmd === SRV_OUTPUT) {
          if (active) feedOutput(decodeText(frame.payload));
        }
      };
      socket.onerror = () => {
        if (ws === socket) {
          rejectPendingConnect(new Error("Shadow shell connection rejected — check bridge secret and origin"));
        }
      };
      socket.onclose = () => {
        if (ws !== socket) return;
        clearTimeout(bootTimer);
        bootTimer = null;
        ws = null;
        rejectPendingConnect(new Error("Shadow shell connection closed"));
        rejectActive(new Error("Shadow shell disconnected"));
      };
    });
  }

  async function runPayload(buildCmd, timeoutMs = RPC_TIMEOUT_MS) {
    const exec = () => new Promise((resolve, reject) => {
      if (!isConnected()) {
        reject(new Error("Shadow shell is not connected"));
        return;
      }
      const token = randomHex(TOKEN_BYTES);
      const startMark = `WTB_${token}_S`;
      const endMark = `WTE_${token}_E`;
      const markerRe = new RegExp(`(?:^|[\\r\\n])${startMark}([\\s\\S]*?)${endMark}(?=[\\r\\n]|$)`);
      const cmd = buildCmd(startMark, endMark);
      const timer = setTimeout(() => {
        if (!active || active.endMark !== endMark) return;
        active = null;
        consecutiveTimeouts += 1;
        if (isConnected()) ws.send(encodeCommand(CMD_INPUT, CTRL_C));
        if (consecutiveTimeouts >= MAX_CONSEC_TIMEOUTS) scheduleReconnect();
        reject(new Error("Host query timed out"));
      }, timeoutMs);
      active = { buf: "", pendingAnsi: "", endMark, markerRe, timer, resolve, reject };
      try {
        ws.send(encodeCommand(CMD_INPUT, `${cmd}\r`));
      } catch (err) {
        rejectActive(err);
      }
    });
    const task = queue.then(exec, exec);
    queue = task.then(() => {}, () => {});
    try {
      inFlightCount += 1;
      return await task;
    } finally {
      inFlightCount -= 1;
    }
  }

  async function runJsonRpc(psBody, pyBody, args = {}, timeoutMs = RPC_TIMEOUT_MS) {
    const raw = await runPayload((sMark, eMark) => runScript(
      shellKind,
      isWin(shellKind) ? buildPsEnvelope(psBody, args, sMark, eMark) : "",
      isWin(shellKind) ? "" : buildPyEnvelope(pyBody, args, sMark, eMark)
    ), timeoutMs);
    return parseEnvelope(raw, "Host command failed");
  }

  function runProc(exe, argv = [], opts = {}) {
    const { env = {}, stdin = null, timeoutMs = RPC_TIMEOUT_MS, allowMissing = false, privateMode = false, expandIdx = [] } = opts;
    const args = { exe, argv, ms: Math.max(PROC_TIMEOUT_MARGIN_MS, timeoutMs - PROC_TIMEOUT_MARGIN_MS) };
    const hasEnv = Object.keys(env).length > 0;
    if (hasEnv) args.env = env;
    if (stdin !== null) args.sin = stdin;
    if (allowMissing) args.opt = true;
    if (privateMode) args.priv = true;
    if (expandIdx.length) args.exp = expandIdx;
    const psParts = [PS_RUN];
    if (expandIdx.length) psParts.push(PS_EXPAND);
    psParts.push("$av=@(if($a.argv.Count -gt 0){foreach($v in $a.argv){[string]$v}})");
    if (expandIdx.length) psParts.push("foreach($i in $a.exp){$av[[int]$i]=Exp-P $av[[int]$i]}");
    if (hasEnv) psParts.push("$ht=@{};foreach($pr in $a.env.PSObject.Properties){$ht[$pr.Name]=$pr.Value}");
    const call = `Run-Proc $a.exe $av ${hasEnv ? "$ht" : "$null"} $a.sin $a.ms`;
    psParts.push(allowMissing ? `if(-not (Get-Command $a.exe -CommandType Application -EA SilentlyContinue)){$result=$null}else{$result=${call}}` : `$result=${call}`);
    const py = `${PY_RUN}\nav=list(a['argv'])\nfor i in (a.get('exp') or []): av[i]=os.path.expanduser(av[i])\nresult=None if a.get('opt') and not shutil.which(a['exe']) else run_proc(a['exe'],av,a.get('env'),a.get('sin'),a.get('ms'),a.get('priv'))`;
    return runJsonRpc(psParts.join("\n"), py, args, timeoutMs);
  }

  async function firstProc(specs, timeoutMs = SLOW_RPC_TIMEOUT_MS) {
    for (const [exe, argv] of specs) {
      const res = await runProc(exe, argv, { allowMissing: true, timeoutMs });
      if (res) return res;
    }
    return null;
  }

  async function runRemoteJson(target, port, pyBody, args = {}, timeoutMs = SLOW_RPC_TIMEOUT_MS) {
    const remote = buildRemotePyCmd(target, port, pyBody);
    const res = await runProc("ssh", remote.args, { stdin: toAsciiJson(args), timeoutMs });
    const match = new RegExp(`(?:^|[\\r\\n])${remote.startMark}([\\s\\S]*?)${remote.endMark}(?=[\\r\\n]|$)`).exec(res.o);
    if (!match) throw new Error(formatProcOut(res) || "Remote command failed");
    return parseEnvelope(match[1], "Remote host error");
  }

  const tcpCheck = (host, port) => runJsonRpc(PS_TCP, PY_TCP, { h: host, p: port, ms: DIAG_TCP_TIMEOUT_MS });

  async function lockKeyFile(filePath, unixMode = "0400") {
    if (isWin(shellKind)) {
      await runJsonRpc(`${PS_EXPAND}\n${PS_RUN}\n${PS_ACL}\nLock-Win (Exp-P $a.p) '${WIN_FILE_RO}'`, "", { p: filePath });
    } else {
      const res = await runProc("chmod", [unixMode, filePath]);
      if (res.c !== 0) throw new Error(formatProcOut(res) || "chmod failed");
    }
  }

  async function chunkWrite(b64Content, maxBytes, step, writeChunk) {
    const padded = normalizeBase64(b64Content, maxBytes);
    for (let off = 0; off < padded.length || off === 0; off += step) {
      await writeChunk(padded.slice(off, off + step), off === 0, off + step >= padded.length);
    }
  }

  async function chunkedWriteLocal(filePath, b64Content, maxBytes, lockAsKey = false) {
    const clean = assertSafePath(filePath);
    if (lockAsKey && isWin(shellKind)) {
      await runJsonRpc(`${PS_EXPAND}\n${PS_RUN}\n${PS_ACL}\n$p=Exp-P $a.p\nif(Test-Path -LiteralPath $p){Lock-Win $p '${WIN_FILE_FULL}';Remove-Item -LiteralPath $p -Force}`, "", { p: clean });
    }
    const step = shellKind === "cmd" ? CMD_UPLOAD_CHUNK_B64 : UPLOAD_CHUNK_B64;
    await chunkWrite(b64Content, maxBytes, step, (c, first, last) =>
      runJsonRpc(PS_WRITE, PY_WRITE, { p: clean, c, first, last, lock: lockAsKey }, SLOW_RPC_TIMEOUT_MS)
    );
    if (lockAsKey && isWin(shellKind)) await lockKeyFile(clean);
  }

  async function chunkedWriteRemote(target, port, filePath, b64Content) {
    const clean = assertSafePath(filePath);
    const step = shellKind === "cmd" ? CMD_REMOTE_CHUNK_B64 : UPLOAD_CHUNK_B64;
    await chunkWrite(b64Content, MAX_INLINE_FILE_BYTES, step, (c, first, last) =>
      runRemoteJson(target, port, PY_WRITE, { p: clean, c, first, last, lock: false }, SLOW_RPC_TIMEOUT_MS)
    );
  }

  function ensureSshDirs(withKeyDir) {
    const ps = [
      ...(withKeyDir ? [PS_RUN, PS_ACL] : []),
      "$s=Join-Path $HOME '.ssh';$k=Join-Path $s 'webterm-keys'",
      "if(-not (Test-Path -LiteralPath $s)){[void][IO.Directory]::CreateDirectory($s)}",
      ...(withKeyDir ? [`if(-not (Test-Path -LiteralPath $k)){[void][IO.Directory]::CreateDirectory($k)};Lock-Win $k '${WIN_DIR_FULL}'`] : []),
      "$result=@{sshDir=$s;keyDir=$k;sep='\\'}",
    ].join("\n");
    const py = "s=os.path.expanduser('~/.ssh');k=os.path.join(s,'webterm-keys')\nos.makedirs(s,mode=0o700,exist_ok=True);os.chmod(s,0o700)\nif a['mk']: os.makedirs(k,mode=0o700,exist_ok=True);os.chmod(k,0o700)\nresult={'sshDir':s,'keyDir':k,'sep':'/'}";
    return runJsonRpc(ps, py, { mk: withKeyDir });
  }

  async function deleteManagedFiles(names) {
    if (!names.length) return;
    const ps = `${PS_RUN}\n${PS_ACL}\n$d=Join-Path $HOME '.ssh\\webterm-keys'\nforeach($n in $a.names){$p=Join-Path $d $n;if(Test-Path -LiteralPath $p){Lock-Win $p '${WIN_FILE_FULL}';Remove-Item -LiteralPath $p -Force}}`;
    const py = "d=os.path.expanduser('~/.ssh/webterm-keys')\nfor n in a['names']:\n  p=os.path.join(d,n)\n  if os.path.lexists(p): os.unlink(p)";
    await runJsonRpc(ps, py, { names });
  }

  function updateSshConfigBlock(alias, block) {
    const tag = escapeRegex(alias);
    const pat = `(?m)(?:^|\\r?\\n)# >>> webterm:${tag}\\r?\\n(?:[\\s\\S]*?\\r?\\n)?# <<< webterm:${tag}(?=\\r?\\n|$)`;
    const ps = `$cfg=Join-Path (Join-Path $HOME '.ssh') 'config';$ex=Test-Path -LiteralPath $cfg -PathType Leaf\nif($ex -or $a.blk){$txt=if($ex){[IO.File]::ReadAllText($cfg)}else{''};$cl=[regex]::Replace($txt,$a.pat,'').Trim([char]${CR_BYTE},[char]${LF_BYTE});$nl=[string][char]${LF_BYTE};$nxt=if($a.blk){$(if($cl){$cl+$nl+$nl}else{''})+$a.blk+$nl}elseif($cl){$cl+$nl}else{''};[IO.File]::WriteAllText($cfg,$nxt,(New-Object Text.UTF8Encoding $false))}`;
    const py = "import re\ncfg=os.path.expanduser('~/.ssh/config')\nif os.path.isfile(cfg) or a['blk']:\n  txt=''\n  if os.path.isfile(cfg):\n    with open(cfg,'r',encoding='utf-8',errors='replace') as f: txt=f.read()\n  cl=re.sub(a['pat'],'',txt).strip('\\r\\n')\n  nxt=((cl+'\\n\\n' if cl else '')+a['blk']+'\\n') if a['blk'] else ((cl+'\\n') if cl else '')\n  fd=os.open(cfg,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)\n  with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(nxt)\n  os.chmod(cfg,0o600)";
    return runJsonRpc(ps, py, { pat, blk: block });
  }

  const listDir = async (dirPath) => sortDir(await runJsonRpc(PS_LIST, PY_LIST, { p: assertSafePath(dirPath, true) }));
  const readFile = async (filePath, rawBase64 = false) => decodeFilePayload(await runJsonRpc(PS_READ, PY_READ, { p: assertSafePath(filePath), max: MAX_INLINE_FILE_BYTES }, SLOW_RPC_TIMEOUT_MS), rawBase64);
  const writeFileBase64 = (filePath, b64Content) => chunkedWriteLocal(filePath, b64Content, MAX_INLINE_FILE_BYTES, false);
  const writeFileText = (filePath, text) => chunkedWriteLocal(filePath, toBase64Utf8(String(text ?? "")), MAX_INLINE_FILE_BYTES, false);
  const listRemoteDir = async (target, port, dirPath) => sortDir(await runRemoteJson(target, port, PY_LIST, { p: assertSafePath(dirPath, true) }));
  const readRemoteFile = async (target, port, filePath, rawBase64 = false) => decodeFilePayload(await runRemoteJson(target, port, PY_READ, { p: assertSafePath(filePath), max: MAX_INLINE_FILE_BYTES }), rawBase64);
  const writeRemoteFileBase64 = (target, port, filePath, b64Content) => chunkedWriteRemote(target, port, filePath, b64Content);
  const writeRemoteFileText = (target, port, filePath, text) => chunkedWriteRemote(target, port, filePath, toBase64Utf8(String(text ?? "")));

  async function saveManagedKey({ keyFilename, keyBase64 } = {}) {
    const name = assertBasename(keyFilename);
    if (!hasValue(keyBase64)) throw new Error("Missing key data");
    const { keyDir, sep } = await ensureSshDirs(true);
    if (keyDir.includes("\"") || /[\r\n]/.test(keyDir)) throw new Error("Unsupported home directory path");
    const keyPath = `${keyDir}${sep}${name}`;
    await chunkedWriteLocal(keyPath, keyBase64, MAX_KEY_BYTES, true);
    return { keyPath };
  }

  async function installSshKeyAndConfig({ alias, host, user, port, jump, keyFilename, keyBase64, identityFile, certFilename, certBase64, forwardAgent, legacyRsa } = {}) {
    const cleanAlias = cleanStr(alias);
    const cleanHost = cleanStr(host);
    const cleanUser = cleanStr(user);
    const cleanJump = cleanStr(jump);
    assertSafeAlias(cleanAlias);
    assertSafeHost(cleanHost);
    if (cleanUser) assertSafeUser(cleanUser);
    const cleanPort = hasValue(port) ? parsePort(port) : null;
    if (cleanJump && !SAFE_JUMP_RE.test(cleanJump)) throw new Error("Invalid ProxyJump");
    const keyName = hasValue(keyBase64) && hasValue(keyFilename) ? assertBasename(keyFilename) : "";
    const certName = hasValue(certBase64) && hasValue(certFilename) ? assertBasename(certFilename) : "";
    const idPath = !keyName && hasValue(identityFile) ? assertSafePath(identityFile) : "";
    if (/["\r\n]/.test(idPath)) throw new Error("Invalid identity file path");
    if (!keyName && !certName) await ensureSshDirs(true);
    const keyPath = keyName ? (await saveManagedKey({ keyFilename: keyName, keyBase64 })).keyPath : idPath || null;
    const certPath = certName ? (await saveManagedKey({ keyFilename: certName, keyBase64: certBase64 })).keyPath : null;
    if ((keyPath && /["\r\n]/.test(keyPath)) || (certPath && /["\r\n]/.test(certPath))) {
      throw new Error("Unsupported path character in SSH config");
    }
    const lines = [`# >>> webterm:${cleanAlias}`, `Host ${cleanAlias}`, `  HostName ${cleanHost}`];
    if (cleanUser) lines.push(`  User ${cleanUser}`);
    if (cleanPort !== null) lines.push(`  Port ${cleanPort}`);
    if (cleanJump) lines.push(`  ProxyJump ${cleanJump}`);
    if (keyPath) lines.push(`  IdentityFile "${keyPath}"`, "  IdentitiesOnly yes");
    if (certPath) lines.push(`  CertificateFile "${certPath}"`);
    if (forwardAgent) lines.push("  ForwardAgent yes");
    if (legacyRsa) lines.push("  PubkeyAcceptedAlgorithms +ssh-rsa", "  HostkeyAlgorithms +ssh-rsa");
    lines.push(`  ServerAliveInterval ${SERVER_ALIVE_INTERVAL_S}`, `# <<< webterm:${cleanAlias}`);
    await updateSshConfigBlock(cleanAlias, lines.join("\n"));
    return { alias: cleanAlias, keyPath, certPath };
  }

  async function removeSshKeyAndConfig({ alias, keyFilename, certFilename } = {}) {
    const cleanAlias = cleanStr(alias);
    if (cleanAlias) assertSafeAlias(cleanAlias);
    const files = [];
    if (hasValue(keyFilename)) files.push(assertBasename(keyFilename));
    if (hasValue(certFilename)) files.push(assertBasename(certFilename));
    if (cleanAlias) await updateSshConfigBlock(cleanAlias, null);
    await deleteManagedFiles(files);
  }

  async function toWslPath(winPath) {
    const res = await runProc("wsl.exe", ["wslpath", "-a", winPath], { env: { WSL_UTF8: "1" }, allowMissing: true });
    if (!res || res.c !== 0 || !res.o.trim()) throw new Error("Failed to translate path for WSL");
    return res.o.trim();
  }

  async function convertHostKey({ tool, inputExt, inputBase64, passphrase = "", targetKeyFilename } = {}) {
    if (tool !== "openssl" && tool !== "puttygen") throw new Error("Unsupported conversion tool");
    const ext = cleanStr(inputExt).toLowerCase().replace(/^\./, "");
    if (!CONVERT_EXTS.has(ext)) throw new Error("Unsupported input key extension");
    const outName = assertBasename(targetKeyFilename);
    const pass = String(passphrase ?? "");
    const { keyDir, sep } = await ensureSshDirs(true);
    const id = randomHex(TOKEN_BYTES);
    const tmpName = `wt-tmp-${id}.${ext}`;
    const tmpIn = `${keyDir}${sep}${tmpName}`;
    const outPath = `${keyDir}${sep}${outName}`;
    const tmpFiles = [tmpName];
    const win = isWin(shellKind);
    try {
      await chunkedWriteLocal(tmpIn, inputBase64, MAX_KEY_BYTES, true);
      await deleteManagedFiles([outName]);
      let res = null;
      if (tool === "openssl") {
        const trySsl = async (bin, pre, inP, outP, env) => {
          const base = [...pre, "pkcs12", "-in", inP, "-nocerts", "-nodes", "-passin", "env:WT_P12_PASS", "-out", outP];
          const first = await runProc(bin, base, { env, timeoutMs: SLOW_RPC_TIMEOUT_MS, allowMissing: true, privateMode: true });
          return !first || first.c === 0 ? first : runProc(bin, [...base, "-legacy"], { env, timeoutMs: SLOW_RPC_TIMEOUT_MS, privateMode: true });
        };
        for (const bin of win ? WIN_OPENSSL_BINS : ["openssl"]) {
          res = await trySsl(bin, [], tmpIn, outPath, { WT_P12_PASS: pass });
          if (res) break;
        }
        if (!res && win) {
          const wsl = await runProc("wsl.exe", ["which", "openssl"], { allowMissing: true });
          if (wsl && wsl.c === 0) {
            res = await trySsl("wsl.exe", ["openssl"], await toWslPath(tmpIn), await toWslPath(outPath), { WT_P12_PASS: pass, WSLENV: "WT_P12_PASS" });
          }
        }
        if (!res) throw new Error("OpenSSL not found. Install OpenSSL, Git for Windows, or WSL openssl.");
      } else {
        let passPath = "";
        if (pass) {
          const passName = `wt-pass-${id}.txt`;
          passPath = `${keyDir}${sep}${passName}`;
          tmpFiles.push(passName);
          await chunkedWriteLocal(passPath, toBase64Utf8(`${pass}\n`), MAX_KEY_BYTES, true);
        }
        if (win) {
          // Never invoke Windows GUI puttygen.exe; require CLI puttygen inside WSL.
          const wsl = await runProc("wsl.exe", ["which", "puttygen"], { allowMissing: true });
          if (!wsl || wsl.c !== 0) throw new Error(PUTTYGEN_MISSING_ERR);
          const argv = ["puttygen", await toWslPath(tmpIn), "-O", "private-openssh", "-o", await toWslPath(outPath)];
          if (passPath) argv.push("--old-passphrase", await toWslPath(passPath));
          res = await runProc("wsl.exe", argv, { timeoutMs: SLOW_RPC_TIMEOUT_MS });
        } else {
          const argv = [tmpIn, "-O", "private-openssh", "-o", outPath, ...(passPath ? ["--old-passphrase", passPath] : [])];
          res = await runProc("puttygen", argv, { timeoutMs: SLOW_RPC_TIMEOUT_MS, allowMissing: true, privateMode: true });
          if (!res) throw new Error(PUTTYGEN_MISSING_ERR);
        }
      }
      if (res.c !== 0) {
        await deleteManagedFiles([outName]).catch(() => {});
        throw new Error(formatProcOut(res) || "Key conversion failed");
      }
      await lockKeyFile(outPath);
      return { keyPath: outPath };
    } finally {
      await deleteManagedFiles(tmpFiles).catch(() => {});
    }
  }

  async function inspectSshKey(keyPath) {
    const res = await runProc("ssh-keygen", ["-lf", assertSafePath(keyPath)], { expandIdx: [KEY_LF_ARG_IDX], env: askpassEnv() });
    if (res.c !== 0) throw new Error(formatProcOut(res) || "Failed to inspect SSH key");
    return parseKeygenLine(res.o);
  }

  async function extractPublicKey(keyPath) {
    const clean = assertSafePath(keyPath);
    try {
      const pub = await readFile(`${clean}${PUB_EXT}`);
      if (!pub.isBinary && pub.text.trim()) return pub.text.trim();
    } catch {
      // Fall back to ssh-keygen -y when no .pub sibling exists.
    }
    let res;
    try {
      res = await runProc("ssh-keygen", ["-y", "-f", clean], { expandIdx: [KEY_ARG_IDX], env: askpassEnv(), timeoutMs: EXTRACT_PUB_TIMEOUT_MS });
    } catch (err) {
      throw /timed out/i.test(err.message) ? new Error(PASSPHRASE_KEY_ERR) : err;
    }
    if (res.c === 0 && res.o.trim()) return res.o.trim();
    if (MISSING_FILE_RE.test(res.e)) throw new Error(res.e.trim());
    throw new Error(PASSPHRASE_KEY_ERR);
  }

  async function inspectCertificate(certPath) {
    const res = await runProc("ssh-keygen", ["-L", "-f", assertSafePath(certPath)], { expandIdx: [KEY_ARG_IDX] });
    if (res.c !== 0) throw new Error(formatProcOut(res) || "Failed to inspect certificate");
    return res.o.trim();
  }

  async function generateSshKey({ filename, type = "ed25519", comment = "webterm" } = {}) {
    if (!Object.prototype.hasOwnProperty.call(KEY_TYPES, type)) throw new Error("Unsupported key type");
    const name = assertBasename(filename);
    const safeComment = String(comment ?? "webterm").replace(UNSAFE_COMMENT_RE, "").trim().slice(0, MAX_COMMENT_LEN);
    const { keyDir, sep } = await ensureSshDirs(true);
    const { entries } = await listDir(keyDir);
    if (entries.some((e) => e.name === name)) throw new Error("Key file already exists");
    await deleteManagedFiles(entries.some((e) => e.name === `${name}${PUB_EXT}`) ? [`${name}${PUB_EXT}`] : []);
    const keyPath = `${keyDir}${sep}${name}`;
    const res = await runProc("ssh-keygen", [...KEY_TYPES[type], "-N", "", "-C", safeComment, "-f", keyPath], { timeoutMs: SLOW_RPC_TIMEOUT_MS, privateMode: true });
    if (res.c !== 0) throw new Error(formatProcOut(res) || "Failed to generate SSH key");
    await lockKeyFile(keyPath);
    const pubPath = `${keyPath}${PUB_EXT}`;
    return { keyPath, pubKey: (await readFile(pubPath)).text.trim(), fingerprint: (await inspectSshKey(pubPath)).fingerprint };
  }

  async function ensureLocalEd25519Key() {
    const { sshDir, sep } = await ensureSshDirs(false);
    const keyPath = `${sshDir}${sep}id_ed25519`;
    const pubPath = `${keyPath}${PUB_EXT}`;
    try {
      const pub = await readFile(pubPath);
      if (!pub.isBinary && pub.text.trim()) return { pubKey: pub.text.trim(), keyPath };
    } catch {
      // Extract or generate below.
    }
    const { entries } = await listDir(sshDir);
    if (entries.some((e) => e.name === "id_ed25519")) return { pubKey: await extractPublicKey(keyPath), keyPath };
    const res = await runProc("ssh-keygen", [...KEY_TYPES.ed25519, "-N", "", "-C", "webterm", "-f", keyPath], { timeoutMs: SLOW_RPC_TIMEOUT_MS, privateMode: true });
    if (res.c !== 0) throw new Error(formatProcOut(res) || "Failed to generate ed25519 key");
    if (!isWin(shellKind)) await lockKeyFile(keyPath, "0600");
    return { pubKey: (await readFile(pubPath)).text.trim(), keyPath };
  }

  async function listHostSshKeys() {
    const sep = isWin(shellKind) ? "\\" : "/";
    const candidates = [];
    for (const [dir, managed] of [["~/.ssh", false], ["~/.ssh/webterm-keys", true]]) {
      const listing = await listDir(dir).catch(() => null);
      if (!listing) continue;
      const files = listing.entries.filter((e) => !e.isDir).map((e) => e.name);
      const fset = new Set(files);
      const seen = new Map();
      for (const n of files) {
        if (!n.endsWith(PUB_EXT) || n === PUB_EXT) continue;
        const base = n.slice(0, -PUB_EXT.length);
        seen.set(fset.has(base) ? base : n, { hasPub: true, probe: `${listing.path}${sep}${n}` });
      }
      for (const n of files) {
        const lower = n.toLowerCase();
        if (seen.has(n) || n.endsWith(PUB_EXT) || n.startsWith(".") || SKIP_SSH_FILES.has(n) || SKIP_KEY_EXTS.some((ext) => lower.endsWith(ext))) continue;
        if (managed && (n.startsWith("wt-tmp-") || n.startsWith("wt-pass-"))) continue;
        if (!managed && !n.startsWith("id_") && n !== "identity" && !lower.endsWith(".pem") && !lower.endsWith(".key")) continue;
        seen.set(n, { hasPub: false, probe: `${listing.path}${sep}${n}` });
      }
      for (const [name, info] of seen) {
        candidates.push({ name, path: `${listing.path}${sep}${name}`, probe: info.probe, hasPub: info.hasPub, managed });
      }
    }
    if (!candidates.length) return [];
    const ps = `${PS_RUN}\n$out=[Collections.ArrayList]@();$ht=@{};foreach($pr in $a.env.PSObject.Properties){$ht[$pr.Name]=$pr.Value}\nforeach($p in $a.probes){try{$r=Run-Proc 'ssh-keygen' @('-lf',$p) $ht $null ([int]$a.ms);[void]$out.Add(@{c=$r.c;o=$r.o})}catch{[void]$out.Add(@{c=1;o=''})}}\n$result=[object[]]$out.ToArray()`;
    const py = `${PY_RUN}\nout=[]\nfor p in a['probes']:\n  try: r=run_proc('ssh-keygen',['-lf',p],a['env'],None,a['ms'])\n  except Exception: r={'c':1,'o':''}\n  out.append({'c':r['c'],'o':r['o']})\nresult=out`;
    const probes = await runJsonRpc(ps, py, { probes: candidates.map((c) => c.probe), env: askpassEnv(), ms: KEY_PROBE_TIMEOUT_MS }, SLOW_RPC_TIMEOUT_MS);
    return candidates.flatMap((c, idx) => {
      const r = probes[idx] || { c: 1, o: "" };
      if (r.c !== 0 && !c.managed) return [];
      const info = r.c === 0 ? parseKeygenLine(r.o) : { fingerprint: "", algorithm: "" };
      return [{ name: c.name, path: c.path, fingerprint: info.fingerprint, algorithm: info.algorithm, hasPub: c.hasPub, managed: c.managed }];
    });
  }

  async function listAgentKeys() {
    const win = isWin(shellKind);
    const svcStatus = win ? await runJsonRpc("$s=Get-Service ssh-agent -EA SilentlyContinue;$result=if($s){[string]$s.Status}else{'NotInstalled'}", "") : "";
    const res = await runProc("ssh-add", ["-l"], { allowMissing: true });
    if (!res || (res.c !== 0 && res.c !== AGENT_EMPTY_EXIT)) {
      return { available: false, status: win ? svcStatus : "unavailable", fingerprints: [] };
    }
    const fingerprints = res.c === 0
      ? res.o.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((l) => parseKeygenLine(l).fingerprint)
      : [];
    return { available: true, status: win ? svcStatus : "running", fingerprints };
  }

  async function discoverLocalVms() {
    const win = isWin(shellKind);
    const vms = [];
    const vbox = await firstProc(win ? [["VBoxManage", ["list", "runningvms"]], [WIN_VBOX_BIN, ["list", "runningvms"]]] : [["VBoxManage", ["list", "runningvms"]]], RPC_TIMEOUT_MS);
    if (vbox && vbox.c === 0) {
      const vboxBins = win ? ["VBoxManage", WIN_VBOX_BIN] : ["VBoxManage"];
      for (const ln of vbox.o.split(/\r?\n/)) {
        const m = ln.trim().match(VBOX_LINE_RE);
        if (!m) continue;
        const uid = m[2].trim();
        let host = "";
        if (uid && !uid.startsWith("-")) {
          const propArgs = ["guestproperty", "get", uid, "/VirtualBox/GuestInfo/Net/0/V4/IP"];
          const prop = await firstProc(vboxBins.map((bin) => [bin, propArgs]), RPC_TIMEOUT_MS);
          const ipMatch = prop && prop.c === 0 ? prop.o.match(VBOX_IP_RE) : null;
          if (ipMatch) host = ipMatch[1];
        }
        vms.push({ name: m[1], protocol: "ssh", host, distro: "", source: "virtualbox" });
      }
    }
    if (win) {
      const wsl = await runProc("wsl.exe", ["-l", "-q"], { env: { WSL_UTF8: "1" }, allowMissing: true });
      if (wsl && wsl.c === 0) {
        for (const ln of wsl.o.replace(/\0/g, "").split(/\r?\n/)) {
          const distro = ln.trim();
          if (distro) vms.push({ name: distro, protocol: "wsl", host: "localhost", distro, source: "wsl" });
        }
      }
    }
    return vms;
  }

  async function diagnoseSsh({ alias, host, user, port, keyEncrypted = false, keyFingerprint = "" } = {}) {
    const cleanAlias = cleanStr(alias);
    const cleanHost = cleanStr(host);
    const cleanUser = cleanStr(user);
    if (cleanAlias && !SAFE_ALIAS_RE.test(cleanAlias)) throw new Error("Invalid SSH alias");
    if (cleanHost) assertSafeHost(cleanHost);
    if (cleanUser) assertSafeUser(cleanUser);
    if (!cleanAlias && !cleanHost) throw new Error("Missing SSH host or alias");
    const hasPort = hasValue(port);
    let checkHost = cleanHost;
    let checkPort = hasPort ? parsePort(port) : DEFAULT_SSH_PORT;
    if (cleanAlias && !checkHost) {
      const cfg = await runProc("ssh", ["-G", "--", cleanAlias], { allowMissing: true });
      if (cfg && cfg.c === 0) {
        const hm = cfg.o.match(/^hostname\s+(\S+)/m);
        const pm = cfg.o.match(/^port\s+(\d+)/m);
        if (hm) {
          try {
            assertSafeHost(hm[1]);
            checkHost = hm[1];
          } catch {
            // Skip unvalidated resolved hostname.
          }
        }
        if (pm && !hasPort) {
          try {
            checkPort = parsePort(pm[1]);
          } catch {
            // Keep default port.
          }
        }
      }
    }
    const isLan = Boolean(checkHost && isPrivateLanHost(checkHost));
    const reply = (ok, code, detail, fp = "", keyLine = "") => ({ ok, code, detail, fp, keyLine, isLan });
    if (checkHost) {
      const tcp = await tcpCheck(checkHost, checkPort);
      if (!tcp.ok) {
        return reply(false, tcp.err === "REFUSED" ? "PORT_REFUSED" : tcp.err === "TIMEOUT" ? "PORT_BLOCKED" : "NET_ERR", tcp.msg);
      }
    }
    const target = cleanAlias || (cleanUser ? `${cleanUser}@${cleanHost}` : cleanHost);
    const sshArgs = ["-o", "BatchMode=yes", "-o", `ConnectTimeout=${DIAG_SSH_TIMEOUT_S}`, "-o", "StrictHostKeyChecking=yes", "-T"];
    if (hasPort || !cleanAlias) sshArgs.push("-p", String(checkPort));
    sshArgs.push("--", target, "exit");
    const res = await runProc("ssh", sshArgs, { env: askpassEnv(), timeoutMs: SLOW_RPC_TIMEOUT_MS });
    if (res.c === 0) return reply(true, "OK", "SSH connection succeeded");
    const detail = formatProcOut(res) || "SSH connection failed";
    if (HOST_KEY_CHANGED_RE.test(detail) || HOST_KEY_UNKNOWN_RE.test(detail)) {
      const code = HOST_KEY_CHANGED_RE.test(detail) ? "HOST_KEY_CHANGED" : "HOST_KEY_UNKNOWN";
      let keyLine = "";
      let fp = "";
      if (checkHost) {
        const scan = await runProc("ssh-keyscan", ["-T", String(KEYSCAN_TIMEOUT_S), "-p", String(checkPort), checkHost], { allowMissing: true, timeoutMs: SLOW_RPC_TIMEOUT_MS });
        if (scan) keyLine = scan.o.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith("#") && HOST_KEY_RE.test(l)) || "";
        if (keyLine) {
          const fpr = await runProc("ssh-keygen", ["-lf", "-"], { stdin: `${keyLine}\n`, allowMissing: true });
          if (fpr && fpr.c === 0) fp = parseKeygenLine(fpr.o).fingerprint;
        }
      }
      return reply(false, code, detail, fp, keyLine);
    }
    if (AUTH_DENIED_RE.test(detail)) {
      if (keyEncrypted) {
        const agent = await listAgentKeys();
        const loaded = agent.available && (keyFingerprint
          ? agent.fingerprints.some((f) => f === keyFingerprint || f.includes(keyFingerprint))
          : agent.fingerprints.length > 0);
        if (!loaded) return reply(false, "AUTH_DENIED_ENCRYPTED", detail);
      }
      return reply(false, "AUTH_DENIED", detail);
    }
    if (/connection refused/i.test(detail)) return reply(false, "PORT_REFUSED", detail);
    if (/timed out/i.test(detail)) return reply(false, "PORT_BLOCKED", detail);
    return reply(false, NET_ERR_RE.test(detail) ? "NET_ERR" : "UNKNOWN", detail);
  }

  async function trustHostKey(keyLine, replaceHost = null, replacePort = DEFAULT_SSH_PORT) {
    const raw = String(keyLine ?? "");
    const clean = raw.trim();
    if (!clean || raw.includes("\0") || /[\r\n]/.test(clean) || !HOST_KEY_RE.test(clean)) {
      throw new Error("Invalid host key line");
    }
    let replaceTarget = "";
    if (hasValue(replaceHost)) {
      const h = cleanStr(replaceHost);
      assertSafeHost(h);
      const p = parsePort(replacePort);
      replaceTarget = p !== DEFAULT_SSH_PORT ? `[${h}]:${p}` : h;
    }
    await ensureSshDirs(false);
    if (replaceTarget) await runProc("ssh-keygen", ["-R", replaceTarget], { allowMissing: true });
    const ps = `$kh=Join-Path (Join-Path $HOME '.ssh') 'known_hosts';$nl=[string][char]${LF_BYTE};$pre=''\nif(Test-Path -LiteralPath $kh -PathType Leaf){$b=[IO.File]::ReadAllBytes($kh);if($b.Length -gt 0 -and $b[$b.Length-1] -ne ${LF_BYTE}){$pre=$nl}}\n[IO.File]::AppendAllText($kh,$pre+$a.line+$nl,(New-Object Text.UTF8Encoding $false))`;
    const py = "kh=os.path.expanduser('~/.ssh/known_hosts');nl=False\nif os.path.isfile(kh) and os.path.getsize(kh)>0:\n  with open(kh,'rb') as f: f.seek(-1,os.SEEK_END);nl=f.read(1)!=b'\\n'\nfd=os.open(kh,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)\nwith os.fdopen(fd,'wb') as f: f.write((('\\n' if nl else '')+a['line']+'\\n').encode('utf-8'))";
    await runJsonRpc(ps, py, { line: clean });
  }

  async function runNetTool(tool, rawHost, rawPort) {
    if (!NET_TOOLS.has(tool)) throw new Error("Unsupported network tool");
    const host = cleanStr(rawHost);
    if (tool !== "listen" || host) assertSafeHost(host);
    const port = hasValue(rawPort) || tool === "port" ? parsePort(rawPort) : DEFAULT_SSH_PORT;
    const win = isWin(shellKind);
    if (tool === "port") {
      const r = await tcpCheck(host, port);
      if (r.ok) return `OPEN ${host}:${port}`;
      return r.err === "REFUSED" ? `REFUSED: ${host}:${port}` : r.err === "TIMEOUT" ? `BLOCKED: ${host}:${port}` : `ERROR: ${r.msg}`;
    }
    if (tool === "ping") {
      const argv = win ? ["-n", String(PING_COUNT), host] : ["-c", String(PING_COUNT), host];
      return formatProcOut(await runProc(win ? "ping.exe" : "ping", argv, { timeoutMs: SLOW_RPC_TIMEOUT_MS }));
    }
    if (tool === "dns") {
      if (win) return formatProcOut(await runProc("nslookup.exe", [host], { timeoutMs: SLOW_RPC_TIMEOUT_MS }));
      const r = await firstProc([["dig", ["+short", "--", host]], ["nslookup", [host]]]);
      return r ? formatProcOut(r) : runJsonRpc("", "import socket\nresult='\\n'.join(sorted({x[4][0] for x in socket.getaddrinfo(a['h'],None)}))", { h: host });
    }
    if (win) {
      const r = await runProc("netstat.exe", ["-ano", "-p", "TCP"], { timeoutMs: SLOW_RPC_TIMEOUT_MS });
      return r.o.split(/\r?\n/).filter((ln) => /LISTENING|Proto/i.test(ln)).join("\n").trim() || formatProcOut(r);
    }
    const r = await firstProc([["ss", ["-tln"]], ["netstat", ["-tln"]], ["lsof", ["-iTCP", "-sTCP:LISTEN", "-n", "-P"]]]);
    if (!r) throw new Error("No listening-socket tool found (ss, netstat, lsof)");
    return formatProcOut(r);
  }

  async function probeTelemetry() {
    if (!isConnected() || isBusy()) return null;
    try {
      return await runJsonRpc(PS_TELEM, PY_TELEM);
    } catch {
      return null;
    }
  }

  return {
    connect, disconnect, isConnected, isBusy, getShellKind,
    listDir, readFile, writeFileBase64, writeFileText,
    listRemoteDir, readRemoteFile, writeRemoteFileBase64, writeRemoteFileText,
    saveManagedKey, installSshKeyAndConfig, removeSshKeyAndConfig, convertHostKey,
    inspectSshKey, extractPublicKey, inspectCertificate,
    generateSshKey, ensureLocalEd25519Key, listHostSshKeys, listAgentKeys,
    discoverLocalVms, diagnoseSsh, trustHostKey, runNetTool, probeTelemetry,
  };
}