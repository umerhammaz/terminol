const MAX_KEY_BYTES = 64 * 1024;
const PEM_LINE_WIDTH = 64;
const OPENSSH_LINE_WIDTH = 70;
const OPENSSH_BLOCK_SIZE = 8;
const AES_BLOCK_SIZE = 16;
const AES_KEY_BYTES = 32;
const HMAC_SHA256_BLOCK_BYTES = 64;

const PUBLIC_KEY_RE = /^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+[A-Za-z0-9+/=]+/;
const CERT_KEY_RE = /^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-[^\s]+)-cert-v01@openssh\.com\s+[A-Za-z0-9+/=]+/;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u32be(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function readU32be(bytes, off) {
  if (off + 4 > bytes.length) throw new Error("Truncated binary key structure");
  return ((bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]) >>> 0;
}

function sshString(val) {
  const data = typeof val === "string" ? encoder.encode(val) : val;
  return concatBytes(u32be(data.length), data);
}

function readSshString(bytes, off) {
  const len = readU32be(bytes, off);
  const end = off + 4 + len;
  if (end > bytes.length) throw new Error("Corrupted SSH binary field");
  return { data: bytes.subarray(off + 4, end), next: end };
}

function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return hex;
}

function wrapLines(str, width) {
  const lines = [];
  for (let i = 0; i < str.length; i += width) lines.push(str.slice(i, i + width));
  return lines.join("\n");
}

function normalizePemText(raw) {
  const stripped = raw.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").trim();
  return `${stripped}\n`;
}

function isLikelyText(bytes) {
  const sample = Math.min(bytes.length, 512);
  let nonPrintable = 0;
  for (let i = 0; i < sample; i++) {
    const b = bytes[i];
    if (b === 0) return false;
    if (b < 9 || (b > 13 && b < 32)) nonPrintable++;
  }
  return nonPrintable / Math.max(1, sample) < 0.05;
}

function containsBytes(haystack, needle) {
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function inspectOpenSshPem(pem) {
  const bodyMatch = pem.match(/-----BEGIN OPENSSH PRIVATE KEY-----\n([\s\S]+?)\n-----END OPENSSH PRIVATE KEY-----/);
  if (!bodyMatch) return { encrypted: false, algo: "OpenSSH" };
  try {
    const raw = base64ToBytes(bodyMatch[1]);
    const magic = "openssh-key-v1\0";
    if (raw.length < magic.length || decoder.decode(raw.subarray(0, magic.length)) !== magic) {
      return { encrypted: false, algo: "OpenSSH" };
    }
    let off = magic.length;
    const cipher = readSshString(raw, off);
    off = cipher.next;
    const kdf = readSshString(raw, off);
    off = kdf.next;
    const kdfOpts = readSshString(raw, off);
    off = kdfOpts.next;
    const numKeys = readU32be(raw, off);
    off += 4;
    let algo = "OpenSSH";
    if (numKeys >= 1 && off + 4 <= raw.length) {
      const pub = readSshString(raw, off);
      const keyType = readSshString(pub.data, 0);
      algo = decoder.decode(keyType.data);
    }
    return { encrypted: decoder.decode(cipher.data) !== "none", algo };
  } catch {
    return { encrypted: false, algo: "OpenSSH" };
  }
}

function parsePpkDocument(text) {
  const lines = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
  const head = lines[0]?.match(/^PuTTY-User-Key-File-([23]):\s*(\S+)\s*$/);
  if (!head) throw new Error("Unsupported PuTTY key header");
  const version = Number(head[1]);
  const algo = head[2];
  let encryption = "none";
  let comment = "";
  let pubLines = [];
  let privLines = [];
  let macHex = "";

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1).trim();
    if (key === "Encryption") encryption = val;
    else if (key === "Comment") comment = val;
    else if (key === "Public-Lines") {
      const count = Number(val) || 0;
      pubLines = lines.slice(i + 1, i + 1 + count);
      i += count;
    } else if (key === "Private-Lines") {
      const count = Number(val) || 0;
      privLines = lines.slice(i + 1, i + 1 + count);
      i += count;
    } else if (key === "Private-MAC") {
      macHex = val.toLowerCase();
    }
  }

  return {
    version,
    algo,
    encryption,
    comment,
    pubBlob: base64ToBytes(pubLines.join("")),
    privRaw: base64ToBytes(privLines.join("")),
    macHex,
  };
}

async function sha1(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", bytes));
}

async function hmacHex(hashName, keyBytes, data) {
  // WebCrypto rejects zero-length HMAC keys; HMAC pads short keys with 0x00 to block size.
  const effectiveKey = keyBytes.length > 0 ? keyBytes : new Uint8Array(HMAC_SHA256_BLOCK_BYTES);
  const key = await crypto.subtle.importKey("raw", effectiveKey, { name: "HMAC", hash: hashName }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
  return bytesToHex(sig);
}

// Decrypts PuTTY's unpadded AES-256-CBC payload via WebCrypto by appending a synthetic PKCS#7 pad block.
async function decryptPpkV2Payload(cipherBytes, passphrase) {
  if (cipherBytes.length === 0 || cipherBytes.length % AES_BLOCK_SIZE !== 0) {
    throw new Error("Invalid encrypted .ppk payload length");
  }
  const passBytes = encoder.encode(passphrase);
  const h0 = await sha1(concatBytes(u32be(0), passBytes));
  const h1 = await sha1(concatBytes(u32be(1), passBytes));
  const keyBytes = concatBytes(h0, h1).subarray(0, AES_KEY_BYTES);

  const encKey = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CBC" }, false, ["encrypt", "decrypt"]);
  const lastBlock = cipherBytes.subarray(cipherBytes.length - AES_BLOCK_SIZE);
  const padBlock = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-CBC", iv: lastBlock }, encKey, new Uint8Array(0))
  );
  const extended = concatBytes(cipherBytes, padBlock);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: new Uint8Array(AES_BLOCK_SIZE) },
    encKey,
    extended
  );
  return new Uint8Array(plain);
}

function buildOpenSshPrivateBody(algo, pubBlob, privPlain) {
  let pOff = 0;
  const pubType = readSshString(pubBlob, pOff);
  pOff = pubType.next;
  let sOff = 0;

  if (algo === "ssh-rsa") {
    const e = readSshString(pubBlob, pOff);
    const n = readSshString(pubBlob, e.next);
    const d = readSshString(privPlain, sOff);
    const p = readSshString(privPlain, d.next);
    const q = readSshString(privPlain, p.next);
    const iqmp = readSshString(privPlain, q.next);
    return concatBytes(
      sshString(algo),
      sshString(n.data),
      sshString(e.data),
      sshString(d.data),
      sshString(iqmp.data),
      sshString(p.data),
      sshString(q.data)
    );
  }

  if (algo === "ssh-ed25519") {
    const pub32 = readSshString(pubBlob, pOff);
    const seed32 = readSshString(privPlain, sOff);
    return concatBytes(
      sshString(algo),
      sshString(pub32.data),
      sshString(concatBytes(seed32.data, pub32.data))
    );
  }

  if (algo.startsWith("ecdsa-sha2-nistp")) {
    const curve = readSshString(pubBlob, pOff);
    const qPoint = readSshString(pubBlob, curve.next);
    const d = readSshString(privPlain, sOff);
    return concatBytes(
      sshString(algo),
      sshString(curve.data),
      sshString(qPoint.data),
      sshString(d.data)
    );
  }

  if (algo === "ssh-dss") {
    const p = readSshString(pubBlob, pOff);
    const q = readSshString(pubBlob, p.next);
    const g = readSshString(pubBlob, q.next);
    const y = readSshString(pubBlob, g.next);
    const x = readSshString(privPlain, sOff);
    return concatBytes(
      sshString(algo),
      sshString(p.data),
      sshString(q.data),
      sshString(g.data),
      sshString(y.data),
      sshString(x.data)
    );
  }

  throw new Error(`Unsupported PuTTY key algorithm: ${algo}`);
}

export async function convertPpkToOpenSsh(ppkText, passphrase = "") {
  const ppk = parsePpkDocument(ppkText);
  const encrypted = ppk.encryption !== "none";

  if (ppk.version === 3 && encrypted) {
    throw new Error("Encrypted PuTTY v3 keys use Argon2id and must be converted on host");
  }
  if (encrypted && ppk.encryption !== "aes256-cbc") {
    throw new Error(`Unsupported PuTTY cipher: ${ppk.encryption}`);
  }
  if (encrypted && !passphrase) {
    throw new Error("Passphrase required to unlock encrypted .ppk key");
  }

  const privPlain = encrypted ? await decryptPpkV2Payload(ppk.privRaw, passphrase) : ppk.privRaw;
  const macData = concatBytes(
    sshString(ppk.algo),
    sshString(ppk.encryption),
    sshString(ppk.comment),
    sshString(ppk.pubBlob),
    sshString(privPlain)
  );

  let expectedMac;
  if (ppk.version === 2) {
    const macKey = await sha1(concatBytes(encoder.encode("putty-private-key-file-mac-key"), encoder.encode(passphrase || "")));
    expectedMac = await hmacHex("SHA-1", macKey, macData);
  } else {
    expectedMac = await hmacHex("SHA-256", new Uint8Array(0), macData);
  }

  if (ppk.macHex && expectedMac !== ppk.macHex) {
    throw new Error(encrypted ? "Incorrect passphrase for .ppk key" : "Corrupted .ppk file (MAC check failed)");
  }

  const checkInt = crypto.getRandomValues(new Uint8Array(4));
  const keyBody = buildOpenSshPrivateBody(ppk.algo, ppk.pubBlob, privPlain);
  const unpadded = concatBytes(checkInt, checkInt, keyBody, sshString(ppk.comment));
  const padLen = (OPENSSH_BLOCK_SIZE - (unpadded.length % OPENSSH_BLOCK_SIZE)) % OPENSSH_BLOCK_SIZE;
  const pad = new Uint8Array(padLen);
  for (let i = 0; i < padLen; i++) pad[i] = i + 1;

  const fullBlob = concatBytes(
    encoder.encode("openssh-key-v1\0"),
    sshString("none"),
    sshString("none"),
    sshString(""),
    u32be(1),
    sshString(ppk.pubBlob),
    sshString(concatBytes(unpadded, pad))
  );

  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapLines(bytesToBase64(fullBlob), OPENSSH_LINE_WIDTH)}\n-----END OPENSSH PRIVATE KEY-----\n`;
  return { pem, algo: ppk.algo, comment: ppk.comment };
}

function swapExt(name, newExt) {
  const base = (name || "id_key").replace(/\.[^.]+$/, "");
  return `${base}${newExt}`;
}

export async function inspectKeyInput(bytes, rawName = "key.pem") {
  if (!bytes || bytes.length === 0) throw new Error("Key file is empty");
  if (bytes.length > MAX_KEY_BYTES) throw new Error("Key file exceeds 64 KB limit");

  const name = rawName || "key.pem";
  const lower = name.toLowerCase();

  if (isLikelyText(bytes)) {
    const text = normalizePemText(decoder.decode(bytes));
    const firstLine = text.split("\n")[0].trim();

    if (CERT_KEY_RE.test(firstLine) || lower.endsWith("-cert.pub")) {
      return {
        kind: "cert",
        format: "SSH Certificate",
        name,
        b64: bytesToBase64(encoder.encode(text)),
        encrypted: false,
        needsPassphrase: false,
        hostConvert: "",
      };
    }

    if (PUBLIC_KEY_RE.test(firstLine) || firstLine.startsWith("---- BEGIN SSH2 PUBLIC KEY") || lower.endsWith(".pub")) {
      throw new Error("This is a public key (.pub). Drop your private key instead.");
    }

    if (/^PuTTY-User-Key-File-([23]):/.test(firstLine)) {
      const ppk = parsePpkDocument(text);
      const encrypted = ppk.encryption !== "none";
      if (!encrypted) {
        const { pem, algo } = await convertPpkToOpenSsh(text);
        return {
          kind: "private",
          format: `PPK v${ppk.version} → OpenSSH (${algo})`,
          name: swapExt(name, ".pem"),
          b64: bytesToBase64(encoder.encode(pem)),
          encrypted: false,
          needsPassphrase: false,
          hostConvert: "",
        };
      }
      if (ppk.version === 2) {
        return {
          kind: "private",
          format: `Encrypted PPK v2 (${ppk.algo})`,
          name: swapExt(name, ".pem"),
          ppkText: text,
          b64: "",
          encrypted: true,
          needsPassphrase: true,
          hostConvert: "",
        };
      }
      return {
        kind: "private",
        format: `Encrypted PPK v3 (${ppk.algo})`,
        name: swapExt(name, ".pem"),
        b64: bytesToBase64(encoder.encode(text)),
        encrypted: true,
        needsPassphrase: true,
        hostConvert: "ppk-v3-enc",
      };
    }

    if (text.includes("-----BEGIN OPENSSH PRIVATE KEY-----")) {
      const info = inspectOpenSshPem(text);
      return {
        kind: "private",
        format: `OpenSSH (${info.algo})`,
        name,
        b64: bytesToBase64(encoder.encode(text)),
        encrypted: info.encrypted,
        needsPassphrase: false,
        hostConvert: "",
      };
    }

    if (/-----BEGIN (?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(text)) {
      const encrypted = text.includes("BEGIN ENCRYPTED PRIVATE KEY") || /Proc-Type:\s*4,\s*ENCRYPTED/i.test(text);
      return {
        kind: "private",
        format: encrypted ? "Encrypted PEM" : "PEM Private Key",
        name,
        b64: bytesToBase64(encoder.encode(text)),
        encrypted,
        needsPassphrase: false,
        hostConvert: "",
      };
    }

    if (text.includes("---- BEGIN SSH2") && text.includes("PRIVATE KEY")) {
      return {
        kind: "private",
        format: "SSH2 RFC 4716 → OpenSSH",
        name: swapExt(name, ".pem"),
        b64: bytesToBase64(encoder.encode(text)),
        encrypted: false,
        needsPassphrase: false,
        hostConvert: "ssh2",
      };
    }

    throw new Error("Unrecognized key format. Supports .pem, .ppk, OpenSSH, .key, .der, .p8, .p12, .pfx, .ssh2, and *-cert.pub.");
  }

  // Binary formats: PKCS#12 (.p12/.pfx) or raw ASN.1 DER private key (.der/.p8).
  const isP12Ext = lower.endsWith(".p12") || lower.endsWith(".pfx");
  // PKCS#12 ASN.1 prefix contains OID 1.2.840.113549.1.7.1 (pkcs7-data) or version integer 3.
  const pkcs7DataOid = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
  if (isP12Ext || (bytes[0] === 0x30 && containsBytes(bytes.subarray(0, 64), pkcs7DataOid))) {
    return {
      kind: "private",
      format: "PKCS#12 Bundle (.p12/.pfx)",
      name: swapExt(name, ".pem"),
      b64: bytesToBase64(bytes),
      encrypted: true,
      needsPassphrase: true,
      hostConvert: "pkcs12",
    };
  }

  if (bytes[0] === 0x30) {
    // Detect PBES2 OID 1.2.840.113549.1.5.13 for EncryptedPrivateKeyInfo vs plain PrivateKeyInfo.
    const pbes2Oid = new Uint8Array([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]);
    const encrypted = containsBytes(bytes.subarray(0, 80), pbes2Oid);
    const label = encrypted ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY";
    const pem = `-----BEGIN ${label}-----\n${wrapLines(bytesToBase64(bytes), PEM_LINE_WIDTH)}\n-----END ${label}-----\n`;
    return {
      kind: "private",
      format: encrypted ? "Encrypted DER → PEM" : "DER → PKCS#8 PEM",
      name: swapExt(name, ".pem"),
      b64: bytesToBase64(encoder.encode(pem)),
      encrypted,
      needsPassphrase: false,
      hostConvert: "",
    };
  }

  throw new Error("Unsupported binary key file");
}
