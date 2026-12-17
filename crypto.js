const DIR_CLIENT_TO_AGENT = 1;
const DIR_AGENT_TO_CLIENT = 2;
const NONCE_SIZE = 12;
const HANDSHAKE_DOMAIN = "webterm-v1";
const PIN_STORE_KEY = "webterm.pinned.devices";

const textEncoder = new TextEncoder();

export async function startE2EEHandshake(ws, pairCode) {
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const clientPub = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const salt = crypto.getRandomValues(new Uint8Array(32));

  ws.send(
    JSON.stringify({
      type: "e2ee_hello",
      clientPub: toBase64(clientPub),
      salt: toBase64(salt),
    })
  );

  const ack = await waitForAck(ws);
  const agentPubBytes = fromBase64(ack.agentPub);
  const identityPubBytes = fromBase64(ack.identityPub);
  const signatureBytes = fromBase64(ack.signature);

  const transcript = concatBytes(
    textEncoder.encode(HANDSHAKE_DOMAIN),
    clientPub,
    agentPubBytes,
    salt
  );
  const idKey = await crypto.subtle.importKey("raw", identityPubBytes, { name: "Ed25519" }, false, ["verify"]);
  const valid = await crypto.subtle.verify({ name: "Ed25519" }, idKey, signatureBytes, transcript);
  if (!valid) {
    throw new Error("E2EE identity signature failed");
  }

  verifyOrPinDevice(pairCode, ack.identityPub);

  const agentX25519 = await crypto.subtle.importKey("raw", agentPubBytes, { name: "X25519" }, false, []);
  const sharedBits = await crypto.subtle.deriveBits({ name: "X25519", public: agentX25519 }, ephemeral.privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);

  const txKey = await deriveAesKey(hkdfKey, salt, "webterm-c2a", ["encrypt"]);
  const rxKey = await deriveAesKey(hkdfKey, salt, "webterm-a2c", ["decrypt"]);

  return createCipherChannel(txKey, rxKey);
}

function createCipherChannel(txKey, rxKey) {
  let txSeq = 0n;
  let rxSeq = 0n;

  return {
    async seal(plainBytes) {
      txSeq += 1n;
      const nonce = makeNonce(DIR_CLIENT_TO_AGENT, txSeq);
      const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, txKey, plainBytes);
      return concatBytes(nonce, new Uint8Array(cipher));
    },
    async open(sealedBuffer) {
      const sealed = new Uint8Array(sealedBuffer);
      if (sealed.byteLength < NONCE_SIZE + 16) {
        throw new Error("ciphertext too short");
      }
      const nonce = sealed.subarray(0, NONCE_SIZE);
      const view = new DataView(nonce.buffer, nonce.byteOffset, NONCE_SIZE);
      const dir = view.getUint32(0, false);
      const seq = view.getBigUint64(4, false);
      if (dir !== DIR_AGENT_TO_CLIENT || seq <= rxSeq) {
        throw new Error("invalid or replayed frame");
      }
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, rxKey, sealed.subarray(NONCE_SIZE));
      rxSeq = seq;
      return new Uint8Array(plain);
    },
  };
}

const memoryPins = new Map();

function readPinnedDevices() {
  try {
    return JSON.parse(localStorage.getItem(PIN_STORE_KEY) || "{}");
  } catch {
    return Object.fromEntries(memoryPins);
  }
}

function writePinnedDevices(pins) {
  try {
    localStorage.setItem(PIN_STORE_KEY, JSON.stringify(pins));
  } catch {
    // Storage blocked by tracking prevention or quota; in-memory pin still guards this session.
  }
}

function verifyOrPinDevice(pairCode, identityPub) {
  const pins = readPinnedDevices();
  const existing = pins[pairCode] || memoryPins.get(pairCode);
  if (existing && existing !== identityPub) {
    throw new Error("Pinned device identity mismatch — possible MITM");
  }
  memoryPins.set(pairCode, identityPub);
  pins[pairCode] = identityPub;
  writePinnedDevices(pins);
}

function waitForAck(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("E2EE handshake timeout")), 8000);
    const onMessage = (ev) => {
      if (typeof ev.data !== "string") return;
      const msg = JSON.parse(ev.data);
      if (msg.type === "e2ee_ack") {
        clearTimeout(timer);
        ws.removeEventListener("message", onMessage);
        resolve(msg);
      }
    };
    ws.addEventListener("message", onMessage);
  });
}

function deriveAesKey(hkdfKey, salt, info, usages) {
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: textEncoder.encode(info) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

function makeNonce(dir, seq) {
  const out = new Uint8Array(NONCE_SIZE);
  const view = new DataView(out.buffer);
  view.setUint32(0, dir, false);
  view.setBigUint64(4, seq, false);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

function toBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function fromBase64(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}
