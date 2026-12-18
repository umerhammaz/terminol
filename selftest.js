import { randomHex } from "./protocol.js";

const ANSI_RE = /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~])/g;
const CTRL_C = "\x03";
const DEFAULT_TIMEOUT_MS = 6000;
const INTERRUPT_MAX_MS = 4200;
const TAG_BYTES = 4;

export function detectShellKind(title) {
  const lower = (title || "").toLowerCase();
  if (lower.includes("powershell") || lower.includes("pwsh")) return "powershell";
  if (lower.includes("cmd.exe") || /\bcmd\b/.test(lower)) return "cmd";
  return "unix";
}

export function stripAnsi(text) {
  return text.replace(ANSI_RE, "");
}

function buildSuite(kind, tag) {
  if (kind === "powershell") {
    return [
      {
        id: "ping",
        name: "PTY Round-Trip",
        cmd: `Write-Output ("WT_" + "PING_${tag}:OK")`,
        marker: `WT_PING_${tag}:`,
      },
      {
        id: "identity",
        name: "OS & User Identity",
        cmd: `Write-Output ("WT_" + "ID_${tag}:" + (whoami) + "@" + $env:COMPUTERNAME)`,
        marker: `WT_ID_${tag}:`,
      },
      {
        id: "ansi",
        name: "ANSI Color Bytes",
        cmd: `$e=[char]27; Write-Output ("$e[32mWT_" + "ANSI_${tag}:OK$e[0m")`,
        marker: `WT_ANSI_${tag}:`,
        requireRaw: "\x1b[32m",
      },
      {
        id: "flood",
        name: "300-Line Backpressure",
        cmd: `1..300 | ForEach-Object { "L$_" }; Write-Output ("WT_" + "FLOOD_${tag}:300")`,
        marker: `WT_FLOOD_${tag}:`,
        timeoutMs: 9000,
      },
      {
        id: "ports",
        name: "Listening Ports Radar",
        cmd: `$p=(Get-NetTCPConnection -State Listen -EA SilentlyContinue | Measure-Object).Count; Write-Output ("WT_" + "PORTS_${tag}:$p")`,
        marker: `WT_PORTS_${tag}:`,
      },
      {
        id: "git",
        name: "Git Toolchain",
        cmd: `$g=if(Get-Command git -EA SilentlyContinue){(git --version)}else{"missing"}; Write-Output ("WT_" + "GIT_${tag}:$g")`,
        marker: `WT_GIT_${tag}:`,
        validate: (val) => val.toLowerCase().startsWith("git version"),
      },
      {
        id: "ctrlc",
        name: "Ctrl+C Interrupt Signal",
        sleepCmd: "Start-Sleep -Seconds 6",
        cmd: `Write-Output ("WT_" + "INT_${tag}:OK")`,
        marker: `WT_INT_${tag}:`,
        maxElapsedMs: INTERRUPT_MAX_MS,
      },
    ];
  }

  if (kind === "cmd") {
    return [
      {
        id: "ping",
        name: "PTY Round-Trip",
        cmd: `echo WT_^PING_${tag}:OK`,
        marker: `WT_PING_${tag}:`,
      },
      {
        id: "identity",
        name: "OS & User Identity",
        cmd: `for /f "delims=" %i in ('whoami') do @echo WT_^ID_${tag}:%i`,
        marker: `WT_ID_${tag}:`,
      },
      {
        id: "ansi",
        name: "ANSI Color Bytes",
        cmd: `powershell -NoP -C "$e=[char]27; Write-Host ($e+'[32mWT_'+'ANSI_${tag}:OK'+$e+'[0m')"`,
        marker: `WT_ANSI_${tag}:`,
        requireRaw: "\x1b[32m",
        timeoutMs: 8000,
      },
      {
        id: "flood",
        name: "300-Line Backpressure",
        cmd: `(for /L %i in (1,1,300) do @echo L%i) && echo WT_^FLOOD_${tag}:300`,
        marker: `WT_FLOOD_${tag}:`,
        timeoutMs: 9000,
      },
      {
        id: "ports",
        name: "Listening Ports Radar",
        cmd: `for /f %i in ('netstat -ano ^| find /c "LISTENING"') do @echo WT_^PORTS_${tag}:%i`,
        marker: `WT_PORTS_${tag}:`,
      },
      {
        id: "git",
        name: "Git Toolchain",
        cmd: `for /f "delims=" %i in ('git --version 2^>nul ^|^| echo missing') do @echo WT_^GIT_${tag}:%i`,
        marker: `WT_GIT_${tag}:`,
        validate: (val) => val.toLowerCase().startsWith("git version"),
      },
      {
        id: "ctrlc",
        name: "Ctrl+C Interrupt Signal",
        sleepCmd: "ping -n 7 127.0.0.1 >nul",
        cmd: `echo WT_^INT_${tag}:OK`,
        marker: `WT_INT_${tag}:`,
        maxElapsedMs: INTERRUPT_MAX_MS,
      },
    ];
  }

  return [
    {
      id: "ping",
      name: "PTY Round-Trip",
      cmd: `printf 'WT_%s:OK\\n' 'PING_${tag}'`,
      marker: `WT_PING_${tag}:`,
    },
    {
      id: "identity",
      name: "OS & User Identity",
      cmd: `printf 'WT_%s:%s@%s\\n' 'ID_${tag}' "$(whoami)" "$(hostname)"`,
      marker: `WT_ID_${tag}:`,
    },
    {
      id: "ansi",
      name: "ANSI Color Bytes",
      cmd: `printf '\\033[32mWT_%s:OK\\033[0m\\n' 'ANSI_${tag}'`,
      marker: `WT_ANSI_${tag}:`,
      requireRaw: "\x1b[32m",
    },
    {
      id: "flood",
      name: "300-Line Backpressure",
      cmd: `i=1; while [ $i -le 300 ]; do echo "L$i"; i=$((i+1)); done; printf 'WT_%s:300\\n' 'FLOOD_${tag}'`,
      marker: `WT_FLOOD_${tag}:`,
      timeoutMs: 9000,
    },
    {
      id: "ports",
      name: "Listening Ports Radar",
      cmd: `p=$( (ss -lnt 2>/dev/null || lsof -iTCP -sTCP:LISTEN 2>/dev/null) | wc -l | tr -d ' '); printf 'WT_%s:%s\\n' 'PORTS_${tag}' "$p"`,
      marker: `WT_PORTS_${tag}:`,
    },
    {
      id: "git",
      name: "Git Toolchain",
      cmd: `g=$(git --version 2>/dev/null || echo missing); printf 'WT_%s:%s\\n' 'GIT_${tag}' "$g"`,
      marker: `WT_GIT_${tag}:`,
      validate: (val) => val.toLowerCase().startsWith("git version"),
    },
    {
      id: "ctrlc",
      name: "Ctrl+C Interrupt Signal",
      sleepCmd: "sleep 6",
      cmd: `printf 'WT_%s:OK\\n' 'INT_${tag}'`,
      marker: `WT_INT_${tag}:`,
      maxElapsedMs: INTERRUPT_MAX_MS,
    },
  ];
}

export function getCheckDefinitions(kind) {
  return buildSuite(kind, "PREVIEW").map(({ id, name }) => ({ id, name }));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runSelfTestSuite({ kind, send, subscribe, onUpdate, signal }) {
  const tag = randomHex(TAG_BYTES);
  const checks = buildSuite(kind, tag);
  let passed = 0;

  for (let i = 0; i < checks.length; i++) {
    if (signal?.aborted) break;
    const check = checks[i];
    onUpdate({ index: i, total: checks.length, id: check.id, name: check.name, status: "running", detail: "Running..." });

    const result = await executeCheck(check, send, subscribe, signal);
    if (result.ok) passed++;

    onUpdate({
      index: i + 1,
      total: checks.length,
      id: check.id,
      name: check.name,
      status: result.ok ? "pass" : "fail",
      detail: result.detail,
    });
  }

  return { passed, total: checks.length };
}

async function executeCheck(check, send, subscribe, signal) {
  let rawBuf = "";
  let cleanBuf = "";
  const startedAt = performance.now();

  let resolveMatch;
  const matched = new Promise((resolve) => {
    resolveMatch = resolve;
  });

  const unsubscribe = subscribe((chunk) => {
    rawBuf += chunk;
    cleanBuf += stripAnsi(chunk);
    const idx = cleanBuf.indexOf(check.marker);
    if (idx === -1) return;
    const after = cleanBuf.slice(idx + check.marker.length);
    const nl = after.search(/[\r\n]/);
    if (nl !== -1) {
      resolveMatch(after.slice(0, nl).trim());
    }
  });

  try {
    if (check.sleepCmd) {
      send(`${check.sleepCmd}\r`);
      await sleep(450);
      if (signal?.aborted) return { ok: false, detail: "Aborted" };
      send(CTRL_C);
      await sleep(300);
    }

    send(`${check.cmd}\r`);

    const timeoutMs = check.timeoutMs || DEFAULT_TIMEOUT_MS;
    const value = await Promise.race([
      matched,
      sleep(timeoutMs).then(() => null),
      new Promise((resolve) => {
        if (signal?.aborted) resolve(null);
        signal?.addEventListener("abort", () => resolve(null), { once: true });
      }),
    ]);

    const elapsed = Math.round(performance.now() - startedAt);
    if (value === null) {
      return { ok: false, detail: signal?.aborted ? "Cancelled" : `Timed out after ${timeoutMs} ms` };
    }
    if (check.requireRaw && !rawBuf.includes(check.requireRaw)) {
      return { ok: false, detail: "ANSI escape sequence stripped" };
    }
    if (check.maxElapsedMs && elapsed > check.maxElapsedMs) {
      return { ok: false, detail: `Slow interrupt (${elapsed} ms)` };
    }
    if (check.validate && !check.validate(value)) {
      return { ok: false, detail: `${value || "Unexpected output"} (${elapsed} ms)` };
    }
    return { ok: true, detail: `${value || "OK"} · ${elapsed} ms` };
  } finally {
    unsubscribe();
  }
}
