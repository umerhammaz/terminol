export const LANE_PTY = 0x01;
export const LANE_CTRL = 0x02;
export const LANE_FS = 0x03;
export const LANE_TUNNEL = 0x04;
export const LANE_STATS = 0x05;

export const FRAME_HEADER_SIZE = 5;
export const CREDIT_STEP = 32 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function encodeFrame(lane, sessionId, payload) {
  const body = payload instanceof Uint8Array ? payload : encoder.encode(JSON.stringify(payload));
  const out = new Uint8Array(FRAME_HEADER_SIZE + body.byteLength);
  out[0] = lane;
  new DataView(out.buffer).setUint32(1, sessionId >>> 0, false);
  out.set(body, FRAME_HEADER_SIZE);
  return out;
}

export function decodeFrame(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (bytes.byteLength < FRAME_HEADER_SIZE) {
    throw new Error("truncated frame");
  }
  const lane = bytes[0];
  const session = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(1, false);
  return { lane, session, payload: bytes.subarray(FRAME_HEADER_SIZE) };
}

export function decodeJsonPayload(bytes) {
  return JSON.parse(decoder.decode(bytes));
}

// Extracts VS Code OSC 133 command status and OSC 7/9;9 CWD notifications.
export function parseShellSignals(text) {
  const events = [];
  const osc133 = /\x1b\]133;([ABCD])(?:;(\d+))?\x07/g;
  let match;
  while ((match = osc133.exec(text)) !== null) {
    events.push({ kind: "osc133", code: match[1], exit: match[2] ? Number(match[2]) : null });
  }
  const oscCwd = /\x1b\](?:7;file:\/\/[^/]*|9;9;)([^\x07\x1b]+)(?:\x07|\x1b\\)/g;
  while ((match = oscCwd.exec(text)) !== null) {
    events.push({ kind: "cwd", path: decodeURIComponent(match[1]) });
  }
  return events;
}
