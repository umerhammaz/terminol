export const TTYD_SUBPROTOCOL = "tty";

export const CMD_INPUT = 0x30;
export const CMD_RESIZE = 0x31;
export const CMD_PAUSE = 0x32;
export const CMD_RESUME = 0x33;

export const SRV_OUTPUT = 0x30;
export const SRV_SET_TITLE = 0x31;
export const SRV_SET_PREFS = 0x32;

export const FLOW_HIGH_WATER = 64 * 1024;
export const FLOW_LOW_WATER = 16 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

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
  if (!url.pathname.endsWith("/ws")) {
    url.pathname = `${url.pathname.replace(/\/+$/, "")}/ws`;
  }
  return url.toString();
}

export function encodeAuthToken(credential) {
  const trimmed = (credential || "").trim();
  if (!trimmed) return "";
  return trimmed.includes(":") ? btoa(trimmed) : trimmed;
}

export function encodeInitFrame(authToken, columns, rows) {
  return encoder.encode(JSON.stringify({ AuthToken: authToken, columns, rows }));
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
  return encodeCommand(CMD_RESIZE, JSON.stringify({ columns, rows }));
}

export function decodeServerFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength === 0) return null;
  return { cmd: bytes[0], payload: bytes.subarray(1) };
}

export function decodeText(bytes) {
  return decoder.decode(bytes);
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
