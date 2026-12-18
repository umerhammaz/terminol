import { base64ToBytes, bytesToBase64, randomHex } from "./protocol.js";

export const MAX_KEY_BYTES = 256 * 1024;
export const WARN_KEY_BYTES = 64 * 1024;
export const ARGON2_CDN = "https://cdn.jsdelivr.net/npm/hash-wasm@4.12.0/dist/argon2.umd.min.js/+esm";
export const BCRYPT_CDN = "https://cdn.jsdelivr.net/npm/bcrypt-pbkdf@1.0.2/+esm";

const MAX_ARGON2_MEMORY_KIB = 262144;
const MAX_ARGON2_PASSES = 64;
const MAX_ARGON2_PARALLELISM = 16;
const MIN_SALT_BYTES = 8;
const MAX_SALT_BYTES = 128;
const BCRYPT_ROUNDS = 16;

const UTF16_UNIT_BYTES = 2;
const UTF16_MIN_SAMPLE = 4;
const UTF16_NUL_RATIO = 0.25;
const PEM_LINE_WIDTH = 64;
const BASE64_GROUP = 4;
const HEX_RADIX = 16;
const HEX_CHARS_PER_BYTE = 2;
const UINT32_BYTES = 4;
const BYTE_BASE = 256;
const AES_BLOCK_BYTES = 16;
const AES_KEY_BYTES = 32;
const PPK_V2 = 2;
const PPK2_MAC_HEX_LEN = 40;
const PPK3_MAC_HEX_LEN = 64;
const PPK3_DERIVED_BYTES = 80;
const PPK3_EMPTY_HMAC_BYTES = 64;
const ED25519_KEY_BYTES = 32;
const OPENSSH_BLOCK_PLAIN = 8;
const OPENSSH_CHECKINT_BYTES = 4;
const OPENSSH_BCRYPT_SALT_BYTES = 16;
const OPENSSH_BCRYPT_DK_BYTES = 48;
const AES_CTR_LENGTH_BITS = 128;
const KEY_FILENAME_HEX_BYTES = 3;
const KEY_FILENAME_MAX_SLUG = 32;
const MIN_PUBKEY_TOKENS = 2;
const ASN1_SEQUENCE = 0x30;
const ASN1_INTEGER = 0x02;
const ASN1_OCTET_STRING = 0x04;
const ASN1_LONG_LEN_FLAG = 0x80;
const ASN1_LEN_MASK = 0x7f;
const ASN1_MAX_LEN_BYTES = 4;
const DER_HEADER_BYTES = 2;
const PKCS12_VERSION = 3;
const PKCS12_OID_BYTES = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const PKCS12_BER_MIN_BYTES = 16;
const PKCS12_BER_SCAN_BYTES = 64;
const PKCS12_BER_PREFIX = [ASN1_SEQUENCE, ASN1_LONG_LEN_FLAG, ASN1_INTEGER, 1, PKCS12_VERSION];
const BOM_UTF8 = [0xef, 0xbb, 0xbf];
const BOM_UTF16_LE = [0xff, 0xfe];
const BOM_UTF16_BE = [0xfe, 0xff];
const BOM_UTF32_LE = [0xff, 0xfe, 0x00, 0x00];
const BOM_UTF32_BE = [0x00, 0x00, 0xfe, 0xff];
const OPENSSH_MAGIC = "openssh-key-v1\0";
const PPK2_MAC_PREFIX = "putty-private-key-file-mac-key";

const RSA_PUB_FIELDS = 3;
const RSA_PRIV_FIELDS = 4;
const DSS_PUB_FIELDS = 5;
const ECDSA_PUB_FIELDS = 3;
const ED25519_PUB_FIELDS = 2;

const SSH_CERT_LINE_RE =
  /^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)-cert-v01@openssh\.com\s+[A-Za-z0-9+/=]+/;
const PUBLIC_LINE_RE = /^(?:ssh-rsa |ssh-ed25519 |ecdsa-sha2-|ssh-dss |sk-)/;
const PUBLIC_HEADER_RE = /---- BEGIN SSH2 PUBLIC KEY ----|-----BEGIN (?:RSA )?PUBLIC KEY-----/;
const OPENSSH_BLOCK_RE = /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]*?-----END OPENSSH PRIVATE KEY-----/;
const PEM_BLOCK_RE = /-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY)-----[\s\S]*?-----END \1-----/;
const PPK_HEADER_RE = /^PuTTY-User-Key-File-([23]):\s*(\S+)/m;
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f]/;
const COMMENT_CTRL_RE = /[\x00-\x1f\x7f]/g;
const ARGON2_VARIANTS = new Set(["argon2d", "argon2i", "argon2id"]);
const ECDSA_ALGS = new Set(["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"]);
const EC_CURVE_ALGS = {
  "P-256": "ecdsa-sha2-nistp256",
  "P-384": "ecdsa-sha2-nistp384",
  "P-521": "ecdsa-sha2-nistp521",
};
const PEM_ALG_MAP = {
  "RSA PRIVATE KEY": "ssh-rsa",
  "EC PRIVATE KEY": "ecdsa",
  "DSA PRIVATE KEY": "ssh-dss",
};
const DER_PEM_MAP = {
  pkcs8: { label: "PRIVATE KEY", algorithm: "unknown", encrypted: false, formatLabel: "DER PKCS#8" },
  "pkcs8-enc": { label: "ENCRYPTED PRIVATE KEY", algorithm: "unknown", encrypted: true, formatLabel: "DER PKCS#8" },
  "pkcs1-rsa": { label: "RSA PRIVATE KEY", algorithm: "ssh-rsa", encrypted: false, formatLabel: "DER PKCS#1 RSA" },
  "sec1-ec": { label: "EC PRIVATE KEY", algorithm: "ecdsa", encrypted: false, formatLabel: "DER SEC1 EC" },
};

const encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function asBytes(input) {
  return input instanceof Uint8Array ? input : new Uint8Array(input);
}

function concatBytes(chunks) {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function hasBytesAt(bytes, needle, offset) {
  if (offset + needle.length > bytes.length) return false;
  for (let i = 0; i < needle.length; i++) {
    if (bytes[offset + i] !== needle[i]) return false;
  }
  return true;
}

function containsBytes(bytes, needle, start, end) {
  const limit = end - needle.length;
  for (let i = start; i <= limit; i++) {
    if (hasBytesAt(bytes, needle, i)) return true;
  }
  return false;
}

function u32be(value) {
  const out = new Uint8Array(UINT32_BYTES);
  new DataView(out.buffer).setUint32(0, value >>> 0, false);
  return out;
}

function sshStr(value) {
  const body = typeof value === "string" ? encoder.encode(value) : value;
  return concatBytes([u32be(body.length), body]);
}

function createSshReader(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;
  return {
    readU32() {
      if (offset + UINT32_BYTES > bytes.length) return null;
      const val = view.getUint32(offset, false);
      offset += UINT32_BYTES;
      return val;
    },
    readBytes() {
      const len = this.readU32();
      if (len === null || offset + len > bytes.length) return null;
      const slice = bytes.subarray(offset, offset + len);
      offset += len;
      return slice;
    },
  };
}

function readFields(reader, count) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const field = reader.readBytes();
    if (!field) throw new Error("Truncated SSH key blob");
    out.push(field);
  }
  return out;
}

function base64UrlToBytes(str) {
  if (typeof str !== "string" || !str) throw new Error("Invalid base64url field");
  const std = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (BASE64_GROUP - (std.length % BASE64_GROUP)) % BASE64_GROUP;
  return base64ToBytes(std + "=".repeat(pad));
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % HEX_CHARS_PER_BYTE !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / HEX_CHARS_PER_BYTE);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * HEX_CHARS_PER_BYTE, (i + 1) * HEX_CHARS_PER_BYTE), HEX_RADIX);
  }
  return out;
}

function parseStrictInt(raw) {
  if (typeof raw !== "string" || !/^\d+$/.test(raw)) return null;
  const num = Number(raw);
  return Number.isSafeInteger(num) ? num : null;
}

function wrapPem(label, b64) {
  const lines = [];
  for (let i = 0; i < b64.length; i += PEM_LINE_WIDTH) {
    lines.push(b64.slice(i, i + PEM_LINE_WIDTH));
  }
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function sanitizeComment(comment) {
  return String(comment || "").replace(COMMENT_CTRL_RE, "");
}

function algoWarning(algorithm) {
  if (algorithm.startsWith("sk-")) return "Security key (sk-*) requires physical touch on each connection.";
  if (algorithm === "ssh-dss") return "DSA (ssh-dss) keys are deprecated in modern OpenSSH.";
  return "";
}

function readDerTlv(bytes, offset, end) {
  if (offset + DER_HEADER_BYTES > end) return null;
  const tag = bytes[offset];
  let len = bytes[offset + 1];
  let pos = offset + DER_HEADER_BYTES;
  if (len & ASN1_LONG_LEN_FLAG) {
    const count = len & ASN1_LEN_MASK;
    if (count === 0 || count > ASN1_MAX_LEN_BYTES || pos + count > end) return null;
    len = 0;
    for (let i = 0; i < count; i++) len = len * BYTE_BASE + bytes[pos + i];
    pos += count;
  }
  if (pos + len > end) return null;
  return { tag, start: pos, len, next: pos + len };
}

export function decodeKeyBytesToText(bytes) {
  const view = asBytes(bytes);
  if (hasBytesAt(view, BOM_UTF32_LE, 0) || hasBytesAt(view, BOM_UTF32_BE, 0)) {
    return { text: null, encoding: "utf-32" };
  }
  let encoding = "utf-8";
  let payload = view;
  if (hasBytesAt(view, BOM_UTF8, 0)) {
    payload = view.subarray(BOM_UTF8.length);
  } else if (hasBytesAt(view, BOM_UTF16_LE, 0)) {
    encoding = "utf-16le";
    payload = view.subarray(BOM_UTF16_LE.length);
  } else if (hasBytesAt(view, BOM_UTF16_BE, 0)) {
    encoding = "utf-16be";
    payload = view.subarray(BOM_UTF16_BE.length);
  } else if (view.length >= UTF16_MIN_SAMPLE && view.length % UTF16_UNIT_BYTES === 0) {
    let evenNuls = 0;
    let oddNuls = 0;
    for (let i = 0; i < view.length; i += UTF16_UNIT_BYTES) {
      if (view[i] === 0) evenNuls++;
      if (view[i + 1] === 0) oddNuls++;
    }
    const minNuls = (view.length / UTF16_UNIT_BYTES) * UTF16_NUL_RATIO;
    if (oddNuls >= minNuls && evenNuls < minNuls) encoding = "utf-16le";
    else if (evenNuls >= minNuls && oddNuls < minNuls) encoding = "utf-16be";
  }
  if (encoding !== "utf-8" && payload.length % UTF16_UNIT_BYTES !== 0) {
    return { text: null, encoding: "binary" };
  }
  try {
    const raw = new TextDecoder(encoding, { fatal: true }).decode(payload);
    const text = raw.replace(/^\ufeff/, "").replace(/\r\n?/g, "\n");
    if (CONTROL_CHAR_RE.test(text)) return { text: null, encoding: "binary" };
    return { text, encoding };
  } catch {
    return { text: null, encoding: "binary" };
  }
}

export function classifyDer(bytes) {
  const view = asBytes(bytes);
  if (
    view.length >= PKCS12_BER_MIN_BYTES &&
    hasBytesAt(view, PKCS12_BER_PREFIX, 0) &&
    containsBytes(view, PKCS12_OID_BYTES, 0, Math.min(view.length, PKCS12_BER_SCAN_BYTES))
  ) {
    return "pkcs12";
  }
  const outer = readDerTlv(view, 0, view.length);
  if (!outer || outer.tag !== ASN1_SEQUENCE || outer.next !== view.length) return null;
  const first = readDerTlv(view, outer.start, outer.next);
  if (!first) return null;
  const second = readDerTlv(view, first.next, outer.next);
  if (!second) return null;
  if (first.tag === ASN1_SEQUENCE && second.tag === ASN1_OCTET_STRING) return "pkcs8-enc";
  if (first.tag !== ASN1_INTEGER || first.len !== 1) return null;
  const version = view[first.start];
  if (version === PKCS12_VERSION && containsBytes(view, PKCS12_OID_BYTES, outer.start, outer.next)) {
    return "pkcs12";
  }
  if (version === 0 && second.tag === ASN1_SEQUENCE) return "pkcs8";
  if (version === 0 && second.tag === ASN1_INTEGER) return "pkcs1-rsa";
  if (version === 1 && second.tag === ASN1_OCTET_STRING) return "sec1-ec";
  return null;
}

export function unwrapRfc4716PublicKey(text) {
  const normalized = String(text || "").replace(/\r\n?/g, "\n");
  const match = normalized.match(
    /^[ \t]*---- BEGIN SSH2 PUBLIC KEY ----[ \t]*\n([\s\S]*?)\n[ \t]*---- END SSH2 PUBLIC KEY ----[ \t]*$/m
  );
  if (!match) return null;
  const bodyLines = [];
  let inContinuation = false;
  for (const line of match[1].split("\n")) {
    if (inContinuation) {
      inContinuation = line.endsWith("\\");
      continue;
    }
    if (bodyLines.length === 0 && /^[A-Za-z0-9-]+:/.test(line)) {
      inContinuation = line.endsWith("\\");
      continue;
    }
    const trimmed = line.trim();
    if (trimmed) bodyLines.push(trimmed);
  }
  const b64 = bodyLines.join("");
  if (!b64) return null;
  try {
    const algBytes = createSshReader(base64ToBytes(b64)).readBytes();
    if (!algBytes || algBytes.length === 0) return null;
    const alg = utf8Decoder.decode(algBytes);
    return /^[a-z0-9@._-]+$/i.test(alg) ? `${alg} ${b64}` : null;
  } catch {
    return null;
  }
}

export function inspectCertInput(bytes, filename = "") {
  const view = asBytes(bytes);
  if (view.byteLength === 0) return { ok: false, error: "Certificate file is empty.", filename };
  if (view.byteLength > MAX_KEY_BYTES) return { ok: false, error: "Certificate file exceeds 256 KB limit.", filename };
  const { text } = decodeKeyBytesToText(view);
  if (!text) return { ok: false, error: "Certificate file must be plain text.", filename };
  const firstLine = text.split("\n").map((line) => line.trim()).find(Boolean) || "";
  if (!SSH_CERT_LINE_RE.test(firstLine)) {
    return { ok: false, error: "Not a valid OpenSSH certificate.", filename };
  }
  return { ok: true, normalizedText: `${firstLine}\n`, filename };
}

function parseOpenSshMeta(block) {
  const b64 = block
    .replace("-----BEGIN OPENSSH PRIVATE KEY-----", "")
    .replace("-----END OPENSSH PRIVATE KEY-----", "");
  const raw = base64ToBytes(b64);
  try {
    const magic = encoder.encode(OPENSSH_MAGIC);
    if (!hasBytesAt(raw, magic, 0)) return null;
    const reader = createSshReader(raw.subarray(magic.length));
    const [cipherBytes, kdfBytes, kdfOpts] = [reader.readBytes(), reader.readBytes(), reader.readBytes()];
    const numKeys = reader.readU32();
    const pubBlob = reader.readBytes();
    if (!cipherBytes || !kdfBytes || !kdfOpts || !numKeys || !pubBlob) return null;
    const algBytes = createSshReader(pubBlob).readBytes();
    if (!algBytes || algBytes.length === 0) return null;
    return {
      ciphername: utf8Decoder.decode(cipherBytes),
      kdfname: utf8Decoder.decode(kdfBytes),
      numKeys,
      algorithm: utf8Decoder.decode(algBytes),
    };
  } finally {
    raw.fill(0);
  }
}

export function inspectKeyInput(bytes, filename = "") {
  const view = asBytes(bytes);
  if (view.byteLength === 0) return { ok: false, kind: "unknown", error: "Key file is empty." };
  if (view.byteLength > MAX_KEY_BYTES) return { ok: false, kind: "unknown", error: "Key file exceeds 256 KB limit." };
  const sizeWarn = view.byteLength > WARN_KEY_BYTES ? "Key file exceeds 64 KB." : "";
  const { text } = decodeKeyBytesToText(view);
  if (text !== null) {
    const cleaned = text.replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"');
    const trimmed = cleaned.trim();
    if (!trimmed) return { ok: false, kind: "unknown", error: "Key file is empty." };
    const firstLine = trimmed.split("\n")[0].trim();
    if (SSH_CERT_LINE_RE.test(firstLine)) {
      return { ok: false, kind: "cert", error: "This is an SSH certificate. Use the Certificate slot instead." };
    }
    if (PUBLIC_LINE_RE.test(firstLine) || PUBLIC_HEADER_RE.test(trimmed)) {
      return { ok: false, kind: "public", error: "This is a public key. Upload the private key instead." };
    }
    if (trimmed.includes("-----BEGIN CERTIFICATE-----")) {
      return { ok: false, kind: "x509", error: "This is an X.509 certificate, not a private key." };
    }
    if (/^PuTTY-User-Key-File-1:/m.test(trimmed) || /^Private-Hash:/m.test(trimmed)) {
      return { ok: false, kind: "ppk1", error: "Legacy PPK v1 keys are not supported." };
    }
    const opensshMatch = trimmed.match(OPENSSH_BLOCK_RE);
    if (opensshMatch) {
      let meta = null;
      try {
        meta = parseOpenSshMeta(opensshMatch[0]);
      } catch {
        meta = null;
      }
      if (!meta) return { ok: false, kind: "openssh", error: "Malformed OpenSSH private key." };
      const encrypted = meta.ciphername !== "none" || meta.kdfname !== "none";
      return {
        ok: true,
        kind: "openssh",
        algorithm: meta.algorithm,
        formatLabel: "OpenSSH",
        encrypted,
        needsPassphrase: false,
        needsHostTool: null,
        comment: "",
        warning: [sizeWarn, algoWarning(meta.algorithm)].filter(Boolean).join(" "),
        normalizedText: `${opensshMatch[0].trim()}\n`,
        rawBytes: view,
        filename,
      };
    }
    const pemMatch = trimmed.match(PEM_BLOCK_RE);
    if (pemMatch) {
      const header = pemMatch[1];
      const encrypted = header.startsWith("ENCRYPTED") || /Proc-Type:\s*4,\s*ENCRYPTED/i.test(pemMatch[0]);
      const algorithm = PEM_ALG_MAP[header] || "unknown";
      const formatLabel = header.includes("PRIVATE KEY") && PEM_ALG_MAP[header]
        ? `PEM ${header.replace(" PRIVATE KEY", "")}`
        : "PEM PKCS#8";
      return {
        ok: true,
        kind: "pem",
        algorithm,
        formatLabel,
        encrypted,
        needsPassphrase: false,
        needsHostTool: null,
        comment: "",
        warning: [sizeWarn, algoWarning(algorithm)].filter(Boolean).join(" "),
        normalizedText: `${pemMatch[0].trim()}\n`,
        rawBytes: view,
        filename,
      };
    }
    const rawTrimmed = text.trim();
    const ppkMatch = rawTrimmed.match(PPK_HEADER_RE);
    if (ppkMatch) {
      const version = Number(ppkMatch[1]);
      const algorithm = ppkMatch[2];
      const kind = `ppk${version}`;
      if (algorithm === "ssh-ed448") {
        return { ok: false, kind, error: "Ed448 keys are not supported by OpenSSH." };
      }
      const encMatch = trimmed.match(/^Encryption:[ \t]*(\S+)/m);
      const encryption = encMatch ? encMatch[1] : "";
      if (encryption !== "none" && encryption !== "aes256-cbc") {
        return { ok: false, kind, error: `Unsupported PPK encryption: ${encryption || "missing"}.` };
      }
      const cmtMatch = rawTrimmed.match(/^Comment: ?(.*)$/m);
      const encrypted = encryption === "aes256-cbc";
      return {
        ok: true,
        kind,
        algorithm,
        formatLabel: `PuTTY PPK v${version}`,
        encrypted,
        needsPassphrase: encrypted,
        needsHostTool: null,
        comment: sanitizeComment(cmtMatch ? cmtMatch[1] : ""),
        warning: [sizeWarn, algoWarning(algorithm)].filter(Boolean).join(" "),
        normalizedText: `${rawTrimmed.slice(ppkMatch.index)}\n`,
        rawBytes: view,
        filename,
      };
    }
    if (trimmed.includes("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----")) {
      return {
        ok: true,
        kind: "tectia",
        algorithm: "unknown",
        formatLabel: "Tectia SSH2",
        encrypted: true,
        needsPassphrase: true,
        needsHostTool: "puttygen",
        comment: "",
        warning: sizeWarn,
        normalizedText: `${trimmed}\n`,
        rawBytes: view,
        filename,
      };
    }
    if (trimmed.startsWith("{")) {
      let jwk = null;
      try {
        jwk = JSON.parse(trimmed);
      } catch {
        jwk = null;
      }
      if (jwk && typeof jwk === "object" && !Array.isArray(jwk)) {
        if (jwk.protected && jwk.ciphertext) {
          return { ok: false, kind: "jwe", error: "Encrypted JWE keys are not supported." };
        }
        if (jwk.kty === "RSA" || jwk.kty === "EC" || jwk.kty === "OKP") {
          if (typeof jwk.d !== "string" || !jwk.d) {
            return { ok: false, kind: "public", error: "This is a public JWK. Upload the private key instead." };
          }
          let algorithm = "";
          if (jwk.kty === "RSA") algorithm = "ssh-rsa";
          else if (jwk.kty === "OKP" && jwk.crv === "Ed25519") algorithm = "ssh-ed25519";
          else if (jwk.kty === "EC" && EC_CURVE_ALGS[jwk.crv]) algorithm = EC_CURVE_ALGS[jwk.crv];
          if (!algorithm) return { ok: false, kind: "jwk", error: "Unsupported JWK curve or algorithm." };
          return {
            ok: true,
            kind: "jwk",
            algorithm,
            formatLabel: "JWK",
            encrypted: false,
            needsPassphrase: false,
            needsHostTool: null,
            comment: sanitizeComment(typeof jwk.kid === "string" ? jwk.kid : ""),
            warning: sizeWarn,
            normalizedText: `${trimmed}\n`,
            rawBytes: view,
            jwk,
            filename,
          };
        }
      }
    }
    return { ok: false, kind: "unknown", error: "Unrecognized key format." };
  }
  const derKind = classifyDer(view);
  if (derKind === "pkcs12") {
    return {
      ok: true,
      kind: "pkcs12",
      algorithm: "unknown",
      formatLabel: "PKCS#12",
      encrypted: true,
      needsPassphrase: true,
      needsHostTool: "openssl",
      comment: "",
      warning: sizeWarn,
      normalizedText: "",
      rawBytes: view,
      filename,
    };
  }
  if (derKind && DER_PEM_MAP[derKind]) {
    const meta = DER_PEM_MAP[derKind];
    return {
      ok: true,
      kind: "der",
      algorithm: meta.algorithm,
      formatLabel: meta.formatLabel,
      encrypted: meta.encrypted,
      needsPassphrase: false,
      needsHostTool: null,
      comment: "",
      warning: sizeWarn,
      normalizedText: wrapPem(meta.label, bytesToBase64(view)),
      rawBytes: view,
      filename,
    };
  }
  return { ok: false, kind: "unknown", error: "Unrecognized key format." };
}

function parsePpk(text) {
  const lines = text.split("\n");
  const head = (lines[0] || "").trim().match(/^PuTTY-User-Key-File-([23]):\s*(\S+)$/);
  if (!head) throw new Error("Malformed PPK header");
  const headers = Object.create(null);
  let publicB64 = null;
  let privateB64 = null;
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i]) continue;
    const match = lines[i].match(/^([A-Za-z0-9-]+): ?(.*)$/);
    if (!match) throw new Error("Malformed PPK line");
    const [, key, rawVal] = match;
    const val = key === "Comment" ? rawVal : rawVal.trim();
    if (key === "Public-Lines" || key === "Private-Lines") {
      const count = parseStrictInt(val);
      if (count === null || count < 1 || i + count >= lines.length) throw new Error(`Invalid PPK ${key}`);
      const joined = lines.slice(i + 1, i + 1 + count).join("");
      if (key === "Public-Lines") {
        if (publicB64 !== null) throw new Error("Duplicate PPK Public-Lines");
        publicB64 = joined;
      } else {
        if (privateB64 !== null) throw new Error("Duplicate PPK Private-Lines");
        privateB64 = joined;
      }
      i += count;
    } else {
      headers[key] = val;
    }
  }
  const version = Number(head[1]);
  const macHex = headers["Private-MAC"] || "";
  const expectedLen = version === PPK_V2 ? PPK2_MAC_HEX_LEN : PPK3_MAC_HEX_LEN;
  const macBytes = macHex.length === expectedLen ? hexToBytes(macHex) : null;
  if (!publicB64 || !privateB64 || !macBytes) throw new Error("Incomplete PPK file");
  return {
    version,
    alg: head[2],
    encryption: headers.Encryption || "",
    comment: headers.Comment ?? "",
    headers,
    publicBlob: base64ToBytes(publicB64),
    privateBlob: base64ToBytes(privateB64),
    macBytes,
  };
}

async function buildOpenSshKey(publicBlob, privateFields, comment, outPass, track) {
  const checkint = track(crypto.getRandomValues(new Uint8Array(OPENSSH_CHECKINT_BYTES)));
  const parts = [checkint, checkint];
  for (const field of privateFields) parts.push(track(sshStr(field)));
  parts.push(sshStr(sanitizeComment(comment)));
  const body = track(concatBytes(parts));
  let pbkdfFn = null;
  let fallbackHost = "";
  if (outPass) {
    try {
      const mod = await import(BCRYPT_CDN);
      const candidate = mod.pbkdf || mod.default?.pbkdf || mod.default;
      if (typeof candidate === "function") pbkdfFn = candidate;
    } catch {
      pbkdfFn = null;
    }
    if (!pbkdfFn) fallbackHost = "ssh-keygen-p";
  }
  const blockSize = pbkdfFn ? AES_BLOCK_BYTES : OPENSSH_BLOCK_PLAIN;
  const padLen = (blockSize - (body.length % blockSize)) % blockSize;
  const padded = track(new Uint8Array(body.length + padLen));
  padded.set(body, 0);
  for (let i = 0; i < padLen; i++) padded[body.length + i] = i + 1;
  let ciphername = "none";
  let kdfname = "none";
  let kdfoptions = new Uint8Array(0);
  let privateSection = padded;
  if (pbkdfFn) {
    const salt = track(crypto.getRandomValues(new Uint8Array(OPENSSH_BCRYPT_SALT_BYTES)));
    const passBytes = track(encoder.encode(outPass));
    const dk = track(new Uint8Array(OPENSSH_BCRYPT_DK_BYTES));
    const rc = pbkdfFn(passBytes, passBytes.length, salt, salt.length, dk, dk.length, BCRYPT_ROUNDS);
    if (rc !== 0) throw new Error("Failed to derive OpenSSH passphrase key");
    const aesKeyBytes = track(dk.slice(0, AES_KEY_BYTES));
    const counter = track(dk.slice(AES_KEY_BYTES, OPENSSH_BCRYPT_DK_BYTES));
    const aesKey = await crypto.subtle.importKey("raw", aesKeyBytes, "AES-CTR", false, ["encrypt"]);
    privateSection = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-CTR", counter, length: AES_CTR_LENGTH_BITS }, aesKey, padded)
    );
    ciphername = "aes256-ctr";
    kdfname = "bcrypt";
    kdfoptions = concatBytes([sshStr(salt), u32be(BCRYPT_ROUNDS)]);
  }
  const container = track(concatBytes([
    encoder.encode(OPENSSH_MAGIC),
    sshStr(ciphername),
    sshStr(kdfname),
    sshStr(kdfoptions),
    u32be(1),
    sshStr(publicBlob),
    track(sshStr(privateSection)),
  ]));
  const text = wrapPem("OPENSSH PRIVATE KEY", bytesToBase64(container));
  return { text, encrypted: Boolean(pbkdfFn), fallbackHost };
}

async function convertPpk(descriptor, opts, track) {
  const ppk = parsePpk(descriptor.normalizedText);
  track(ppk.privateBlob);
  if (ppk.encryption !== "none" && ppk.encryption !== "aes256-cbc") {
    throw new Error(`Unsupported PPK encryption: ${ppk.encryption}`);
  }
  const isEncrypted = ppk.encryption === "aes256-cbc";
  const passBytes = track(isEncrypted ? encoder.encode(opts.passphrase) : new Uint8Array(0));
  const cleanComment = sanitizeComment(ppk.comment);
  let aesKey = null;
  let iv = null;
  let macKey = null;
  if (ppk.version === PPK_V2) {
    macKey = track(new Uint8Array(
      await crypto.subtle.digest("SHA-1", track(concatBytes([encoder.encode(PPK2_MAC_PREFIX), passBytes])))
    ));
    if (isEncrypted) {
      const h0 = track(new Uint8Array(await crypto.subtle.digest("SHA-1", track(concatBytes([u32be(0), passBytes])))));
      const h1 = track(new Uint8Array(await crypto.subtle.digest("SHA-1", track(concatBytes([u32be(1), passBytes])))));
      aesKey = track(track(concatBytes([h0, h1])).slice(0, AES_KEY_BYTES));
      iv = new Uint8Array(AES_BLOCK_BYTES);
    }
  } else if (!isEncrypted) {
    // RFC 2104 pads an empty HMAC-SHA-256 key to 64 zero bytes; WebCrypto rejects 0-length keys.
    macKey = new Uint8Array(PPK3_EMPTY_HMAC_BYTES);
  } else {
    const kdfName = (ppk.headers["Key-Derivation"] || "").toLowerCase();
    if (!ARGON2_VARIANTS.has(kdfName)) throw new Error("Unsupported PPK key derivation");
    const memory = parseStrictInt(ppk.headers["Argon2-Memory"]);
    const passes = parseStrictInt(ppk.headers["Argon2-Passes"]);
    const parallelism = parseStrictInt(ppk.headers["Argon2-Parallelism"]);
    const saltBytes = hexToBytes(ppk.headers["Argon2-Salt"] || "");
    if (
      memory === null || memory < 1 || memory > MAX_ARGON2_MEMORY_KIB ||
      passes === null || passes < 1 || passes > MAX_ARGON2_PASSES ||
      parallelism === null || parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM ||
      !saltBytes || saltBytes.length < MIN_SALT_BYTES || saltBytes.length > MAX_SALT_BYTES
    ) {
      throw new Error("PPK Argon2 parameters exceed safe limits");
    }
    let argon2Fn = null;
    try {
      const mod = await import(ARGON2_CDN);
      const api = mod.argon2id ? mod : mod.default;
      if (typeof api?.[kdfName] === "function") argon2Fn = api[kdfName];
    } catch {
      argon2Fn = null;
    }
    if (!argon2Fn) {
      return {
        text: "",
        encrypted: true,
        algorithm: descriptor.algorithm,
        formatLabel: descriptor.formatLabel,
        comment: cleanComment,
        fallbackHost: "puttygen",
      };
    }
    const dk = track(await argon2Fn({
      password: passBytes,
      salt: saltBytes,
      parallelism,
      iterations: passes,
      memorySize: memory,
      hashLength: PPK3_DERIVED_BYTES,
      outputType: "binary",
    }));
    aesKey = track(dk.slice(0, AES_KEY_BYTES));
    iv = track(dk.slice(AES_KEY_BYTES, AES_KEY_BYTES + AES_BLOCK_BYTES));
    macKey = track(dk.slice(AES_KEY_BYTES + AES_BLOCK_BYTES, PPK3_DERIVED_BYTES));
  }
  let privatePlain = ppk.privateBlob;
  if (isEncrypted) {
    if (ppk.privateBlob.length === 0 || ppk.privateBlob.length % AES_BLOCK_BYTES !== 0) {
      throw new Error("Invalid encrypted PPK payload length");
    }
    const cryptoKey = await crypto.subtle.importKey("raw", aesKey, "AES-CBC", false, ["encrypt", "decrypt"]);
    // Append a synthetic PKCS#7 pad block so WebCrypto returns raw PuTTY-padded plaintext bytes.
    const lastBlock = ppk.privateBlob.subarray(ppk.privateBlob.length - AES_BLOCK_BYTES);
    const padBlock = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-CBC", iv: lastBlock }, cryptoKey, new Uint8Array(0))
    );
    privatePlain = track(new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-CBC", iv }, cryptoKey, concatBytes([ppk.privateBlob, padBlock]))
    ));
  }
  const hash = ppk.version === PPK_V2 ? "SHA-1" : "SHA-256";
  const macData = track(concatBytes([
    sshStr(ppk.alg),
    sshStr(ppk.encryption),
    sshStr(ppk.comment),
    sshStr(ppk.publicBlob),
    track(sshStr(privatePlain)),
  ]));
  const hmacKey = await crypto.subtle.importKey("raw", macKey, { name: "HMAC", hash }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", hmacKey, ppk.macBytes, macData);
  if (!valid) throw new Error("Incorrect passphrase or corrupted PPK file");
  const pubReader = createSshReader(ppk.publicBlob);
  const privReader = createSshReader(privatePlain);
  let fields;
  if (ppk.alg === "ssh-rsa") {
    const [alg, e, n] = readFields(pubReader, RSA_PUB_FIELDS);
    const [d, p, q, iqmp] = readFields(privReader, RSA_PRIV_FIELDS);
    fields = [alg, n, e, d, iqmp, p, q];
  } else if (ppk.alg === "ssh-dss") {
    const [alg, p, q, g, y] = readFields(pubReader, DSS_PUB_FIELDS);
    const [x] = readFields(privReader, 1);
    fields = [alg, p, q, g, y, x];
  } else if (ECDSA_ALGS.has(ppk.alg)) {
    const [alg, curve, q] = readFields(pubReader, ECDSA_PUB_FIELDS);
    const [d] = readFields(privReader, 1);
    fields = [alg, curve, q, d];
  } else if (ppk.alg === "ssh-ed25519") {
    const [alg, pk] = readFields(pubReader, ED25519_PUB_FIELDS);
    const [sk] = readFields(privReader, 1);
    if (pk.length !== ED25519_KEY_BYTES || sk.length !== ED25519_KEY_BYTES) {
      throw new Error("Invalid Ed25519 key length");
    }
    fields = [alg, pk, track(concatBytes([sk, pk]))];
  } else {
    throw new Error(`Unsupported PPK algorithm: ${ppk.alg}`);
  }
  if (utf8Decoder.decode(fields[0]) !== ppk.alg) throw new Error("PPK algorithm mismatch");
  const outPass = descriptor.encrypted && opts.keepPassphrase ? (opts.newPassphrase || opts.passphrase) : "";
  const built = await buildOpenSshKey(ppk.publicBlob, fields, cleanComment, outPass, track);
  const result = {
    text: built.text,
    encrypted: built.encrypted,
    algorithm: descriptor.algorithm,
    formatLabel: descriptor.formatLabel,
    comment: cleanComment,
    warning: descriptor.warning,
  };
  if (built.fallbackHost) result.fallbackHost = built.fallbackHost;
  return result;
}

async function convertJwk(descriptor, opts, track) {
  const jwk = descriptor.jwk || JSON.parse(descriptor.normalizedText);
  const comment = sanitizeComment(descriptor.comment || "");
  if (jwk.kty === "OKP") {
    if (jwk.crv !== "Ed25519") throw new Error("Unsupported OKP curve");
    const pk = base64UrlToBytes(jwk.x);
    const sk = track(base64UrlToBytes(jwk.d));
    if (pk.length !== ED25519_KEY_BYTES || sk.length !== ED25519_KEY_BYTES) {
      throw new Error("Invalid Ed25519 JWK");
    }
    const algBytes = encoder.encode("ssh-ed25519");
    const publicBlob = concatBytes([sshStr(algBytes), sshStr(pk)]);
    const outPass = opts.keepPassphrase && opts.newPassphrase ? opts.newPassphrase : "";
    const built = await buildOpenSshKey(publicBlob, [algBytes, pk, track(concatBytes([sk, pk]))], comment, outPass, track);
    const result = {
      text: built.text,
      encrypted: built.encrypted,
      algorithm: "ssh-ed25519",
      formatLabel: descriptor.formatLabel,
      comment,
      warning: descriptor.warning,
    };
    if (built.fallbackHost) result.fallbackHost = built.fallbackHost;
    return result;
  }
  if (jwk.kty === "EC" && !EC_CURVE_ALGS[jwk.crv]) throw new Error("Unsupported EC curve");
  const cleanJwk = { ...jwk, ext: true };
  delete cleanJwk.alg;
  delete cleanJwk.use;
  delete cleanJwk.key_ops;
  const alg = jwk.kty === "RSA"
    ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
    : { name: "ECDSA", namedCurve: jwk.crv };
  const key = await crypto.subtle.importKey("jwk", cleanJwk, alg, true, ["sign"]);
  const pkcs8 = track(new Uint8Array(await crypto.subtle.exportKey("pkcs8", key)));
  return {
    text: wrapPem("PRIVATE KEY", bytesToBase64(pkcs8)),
    encrypted: false,
    algorithm: descriptor.algorithm,
    formatLabel: descriptor.formatLabel,
    comment,
    warning: descriptor.warning,
  };
}

export async function convertKeyToOpenSsh(
  descriptor,
  { passphrase = "", keepPassphrase = true, newPassphrase = "" } = {}
) {
  if (!descriptor || !descriptor.ok) throw new Error(descriptor?.error || "Invalid key descriptor");
  if (descriptor.kind === "openssh" || descriptor.kind === "pem" || descriptor.kind === "der") {
    return {
      text: descriptor.normalizedText,
      encrypted: descriptor.encrypted,
      algorithm: descriptor.algorithm,
      formatLabel: descriptor.formatLabel,
      comment: descriptor.comment || "",
      warning: descriptor.warning,
    };
  }
  if (descriptor.needsHostTool) {
    return {
      text: "",
      encrypted: true,
      algorithm: descriptor.algorithm,
      formatLabel: descriptor.formatLabel,
      comment: descriptor.comment || "",
      fallbackHost: descriptor.needsHostTool,
    };
  }
  const secrets = [];
  const track = (buf) => {
    secrets.push(buf);
    return buf;
  };
  try {
    const opts = { passphrase, keepPassphrase, newPassphrase };
    if (descriptor.kind === "ppk2" || descriptor.kind === "ppk3") {
      return await convertPpk(descriptor, opts, track);
    }
    if (descriptor.kind === "jwk") {
      return await convertJwk(descriptor, opts, track);
    }
    throw new Error(`Unsupported key format: ${descriptor.kind}`);
  } finally {
    for (const buf of secrets) buf.fill(0);
  }
}

export function makeKeyFilename(label, originalName = "") {
  const source = String(label || originalName || "key").split(/[\\/]/).pop() || "key";
  const slug = source
    .replace(/\.[^.]+$/, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, KEY_FILENAME_MAX_SLUG)
    .replace(/-+$/, "");
  return `${slug || "key"}-${randomHex(KEY_FILENAME_HEX_BYTES).toLowerCase()}.key`;
}

export async function computePublicKeyFingerprint(pubKeyLine) {
  const parts = String(pubKeyLine || "").trim().split(/\s+/);
  if (parts.length < MIN_PUBKEY_TOKENS || !parts[1]) {
    throw new Error("Invalid SSH public key line");
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", base64ToBytes(parts[1])));
  return `SHA256:${bytesToBase64(digest).replace(/=+$/g, "")}`;
}