export const TTYD_SUBPROTOCOL = "tty";
export const AUTH_SUBPROTOCOL_PREFIX = "wt1";
export const NONCE_PATH = "/wt-nonce";

export const CMD_INPUT = 0x30;
export const CMD_RESIZE = 0x31;
export const CMD_PAUSE = 0x32;
export const CMD_RESUME = 0x33;

export const SRV_OUTPUT = 0x30;
export const SRV_SET_TITLE = 0x31;
export const SRV_SET_PREFS = 0x32;

export const FLOW_HIGH_WATER = 64 * 1024;
export const FLOW_LOW_WATER = 16 * 1024;
export const MIN_COLS = 20;
export const MIN_ROWS = 5;

export function clampDims(columns, rows) {
  return {
    columns: Math.max(MIN_COLS, Math.floor(Number(columns) || MIN_COLS)),
    rows: Math.max(MIN_ROWS, Math.floor(Number(rows) || MIN_ROWS)),
  };
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const DEFAULT_RANDOM_BYTES = 16;
const HEX_RADIX = 16;
const HEX_BYTE_WIDTH = 2;
const HTTP_OK = 200;
const HTTP_UNAUTHORIZED = 401;
const HTTP_FORBIDDEN = 403;
const HTTP_NOT_FOUND = 404;
const HTTP_TOO_MANY = 429;
const LOOPBACK_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\]|::1)$/i;

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < view.length; i++) {
    binary += String.fromCharCode(view[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toBase64Utf8(str) {
  return bytesToBase64(encoder.encode(str));
}

export function fromBase64Utf8(b64) {
  return decoder.decode(base64ToBytes(b64));
}

export function randomHex(byteLength = DEFAULT_RANDOM_BYTES) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(HEX_RADIX).padStart(HEX_BYTE_WIDTH, "0");
  }
  return hex.toUpperCase();
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function randomToken(byteLength = DEFAULT_RANDOM_BYTES) {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

export function isLoopbackHost(hostname) {
  return LOOPBACK_HOST_RE.test((hostname || "").trim());
}

export function normalizeTtydUrl(rawInput) {
  let value = rawInput.trim();
  if (!value) throw new Error("Endpoint URL is required");
  if (!/^[a-z]+:\/\//i.test(value)) {
    const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(value);
    value = `${isLocal ? "ws" : "wss"}://${value}`;
  }
  const url = new URL(value);
  if (url.protocol === "http:") url.protocol = "ws:";
  if (url.protocol === "https:") url.protocol = "wss:";
  if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    throw new Error("URL must use ws://, wss://, http://, or https://");
  }
  if (url.protocol === "ws:" && !isLoopbackHost(url.hostname)) {
    throw new Error("Use wss:// for non-loopback bridge endpoints");
  }
  if (!url.pathname.endsWith("/ws")) {
    url.pathname = `${url.pathname.replace(/\/+$/, "")}/ws`;
  }
  return url.toString();
}

export function encodeAuthToken(credential) {
  const trimmed = (credential || "").trim();
  if (!trimmed) return "";
  return toBase64Utf8(trimmed.includes(":") ? trimmed : `wt:${trimmed}`);
}

export function toHttpNonceUrl(wsUrl) {
  const url = new URL(wsUrl);
  url.protocol = url.protocol === "wss:" ? "https:" : "http:";
  url.pathname = url.pathname.replace(/\/ws$/, NONCE_PATH);
  url.search = "";
  url.hash = "";
  return url.toString();
}

async function computeBridgeProof(secret, origin, path, nonce) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto unavailable — open WebTerm Studio over https:// or localhost");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msg = encoder.encode(`${AUTH_SUBPROTOCOL_PREFIX}|${origin}|${path}|${nonce}`);
  const sig = await crypto.subtle.sign("HMAC", key, msg);
  return bytesToBase64Url(new Uint8Array(sig));
}

export async function prepareBridgeProtocols(wsUrl, rawSecret = "") {
  const url = new URL(wsUrl);
  if (url.protocol === "ws:" && !isLoopbackHost(url.hostname)) {
    throw new Error("Use wss:// for non-loopback bridge endpoints");
  }
  const secret = (rawSecret || "").trim();
  const nonceUrl = toHttpNonceUrl(wsUrl);
  let res;
  try {
    res = await fetch(nonceUrl, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      mode: "cors",
    });
  } catch {
    throw new Error(
      "Bridge unreachable — verify the bridge launcher is running, this origin is allowed, and Local Network Access is permitted",
    );
  }
  if (res.status === HTTP_OK) {
    if (!secret) {
      throw new Error("Bridge requires a secret token — enter the token from the bridge launcher");
    }
    let body;
    try {
      body = await res.json();
    } catch {
      throw new Error("Invalid nonce response from bridge");
    }
    const nonce = typeof body?.nonce === "string" ? body.nonce.trim() : "";
    if (!nonce) throw new Error("Bridge returned an empty authentication nonce");
    const proof = await computeBridgeProof(secret, location.origin, url.pathname, nonce);
    return [TTYD_SUBPROTOCOL, `${AUTH_SUBPROTOCOL_PREFIX}.${nonce}.${proof}`];
  }
  if (res.status === HTTP_UNAUTHORIZED) {
    throw new Error(
      "Bridge rejected handshake (HTTP 401) — start the bridge via scripts/install.ps1 or scripts/install.sh instead of raw ttyd -c",
    );
  }
  if (res.status === HTTP_FORBIDDEN) {
    throw new Error("Bridge rejected this app origin (HTTP 403) — add this origin to WT_ORIGIN");
  }
  if (res.status === HTTP_TOO_MANY) {
    throw new Error("Too many failed bridge auth attempts (HTTP 429) — wait briefly and retry");
  }
  if (res.status === HTTP_NOT_FOUND) {
    if (secret) {
      throw new Error(
        "Bridge Auth Gate not detected (/wt-nonce returned 404) — refusing to connect without authenticating your secret",
      );
    }
    const httpOrigin = new URL(nonceUrl).origin;
    if (!isLoopbackHost(url.hostname) && httpOrigin !== location.origin) {
      throw new Error("Refusing unauthenticated cross-origin remote bridge connection");
    }
    return [TTYD_SUBPROTOCOL];
  }
  throw new Error(`Bridge pre-auth failed (HTTP ${res.status})`);
}

export function encodeInitFrame(authToken, columns, rows) {
  const dims = clampDims(columns, rows);
  return encoder.encode(JSON.stringify({ AuthToken: authToken, ...dims }));
}

export function encodeCommand(cmdByte, payload) {
  if (payload === undefined) return new Uint8Array([cmdByte]);
  const body = payload instanceof Uint8Array ? payload : encoder.encode(payload);
  const out = new Uint8Array(1 + body.byteLength);
  out[0] = cmdByte;
  out.set(body, 1);
  return out;
}

export function encodeResize(columns, rows) {
  return encodeCommand(CMD_RESIZE, JSON.stringify(clampDims(columns, rows)));
}

export function decodeServerFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength === 0) return null;
  return { cmd: bytes[0], payload: bytes.subarray(1) };
}

export function decodeText(bytes) {
  return decoder.decode(bytes);
}

export function createTextDecoder() {
  const instance = new TextDecoder();
  return {
    decode(bytes, stream = true) {
      return instance.decode(bytes, { stream });
    },
    flush() {
      return instance.decode();
    },
  };
}

// Extracts VS Code OSC 133 command exit badges from terminal output.
export function parseShellExit(text) {
  const osc133 = /\x1b\]133;D(?:;(\d+))?\x07/g;
  let lastExit = null;
  let match;
  while ((match = osc133.exec(text)) !== null) {
    lastExit = match[1] !== undefined ? Number(match[1]) : 0;
  }
  return lastExit;
}

// Extracts directory changes from OSC 7, OSC 9;9, or Windows PowerShell/CMD prompts.
export function parseCwdSignal(text) {
  const osc = /\x1b\](?:7;file:\/\/[^/]*|9;9;)([^\x07\x1b]+)(?:\x07|\x1b\\)/g;
  let cwd = null;
  let match;
  while ((match = osc.exec(text)) !== null) {
    try {
      cwd = decodeURIComponent(match[1]);
    } catch {
      cwd = match[1];
    }
  }
  if (cwd) return cwd;

  const psPrompt = /(?:^|[\r\n])(?:PS )?([A-Za-z]:\\[^\r\n>]*?)>/g;
  while ((match = psPrompt.exec(text)) !== null) {
    cwd = match[1];
  }
  return cwd;
}
