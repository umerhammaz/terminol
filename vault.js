export const VAULT_STORAGE_KEY = "webterm.vault.v1";
export const IDLE_LOCK_MS = 15 * 60 * 1000;

const PBKDF2_ITERATIONS = 600000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const VAULT_VERSION = 1;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

let memoryVault = null;

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function readRawVault() {
  try {
    return localStorage.getItem(VAULT_STORAGE_KEY) || memoryVault;
  } catch {
    return memoryVault;
  }
}

function writeRawVault(raw) {
  memoryVault = raw;
  try {
    if (raw === null) {
      localStorage.removeItem(VAULT_STORAGE_KEY);
    } else {
      localStorage.setItem(VAULT_STORAGE_KEY, raw);
    }
  } catch {
    // Storage blocked under strict privacy mode; in-memory vault remains active.
  }
}

export function wipePlaintextKeys(keys) {
  for (const key of keys) {
    try {
      localStorage.removeItem(key);
    } catch {
      // Ignore blocked storage.
    }
  }
}

async function deriveVaultKey(password, saltBytes) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export function hasVault() {
  return Boolean(readRawVault());
}

export async function createVault(password, data) {
  if (!password || password.length < 6) {
    throw new Error("Master password must be at least 6 characters");
  }
  const saltBytes = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const saltB64 = bytesToBase64(saltBytes);
  const key = await deriveVaultKey(password, saltBytes);
  await saveVault(key, saltB64, data);
  return { key, saltB64 };
}

export async function saveVault(key, saltB64, data) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const plain = textEncoder.encode(JSON.stringify(data));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  const envelope = {
    v: VAULT_VERSION,
    kdf: "PBKDF2-SHA256",
    iter: PBKDF2_ITERATIONS,
    salt: saltB64,
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(cipher)),
  };
  writeRawVault(JSON.stringify(envelope));
}

export async function unlockVault(password) {
  const raw = readRawVault();
  if (!raw) throw new Error("No encrypted vault found");
  const env = JSON.parse(raw);
  if (env.v !== VAULT_VERSION || !env.salt || !env.iv || !env.ct) {
    throw new Error("Corrupted vault format");
  }
  const key = await deriveVaultKey(password, base64ToBytes(env.salt));
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(env.iv) },
      key,
      base64ToBytes(env.ct)
    );
    return { key, saltB64: env.salt, data: JSON.parse(textDecoder.decode(plain)) };
  } catch {
    throw new Error("Incorrect master password");
  }
}

export function exportVaultJson() {
  const raw = readRawVault();
  if (!raw) throw new Error("Create and lock a vault before exporting");
  return raw;
}

export function importVaultJson(rawText) {
  const parsed = JSON.parse(rawText);
  if (parsed.v !== VAULT_VERSION || !parsed.salt || !parsed.iv || !parsed.ct) {
    throw new Error("Invalid WebTerm vault backup file");
  }
  writeRawVault(JSON.stringify(parsed));
}
