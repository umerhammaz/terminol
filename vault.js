import { base64ToBytes, bytesToBase64 } from "./protocol.js";

export const VAULT_STORAGE_KEY = "webterm.vault.v1";
export const IDLE_LOCK_MS = 15 * 60 * 1000;
export const MIN_NEW_PASSWORD_LEN = 10;
export const MIN_PBKDF2_ITER = 100000;
export const MAX_PBKDF2_ITER = 5000000;
export const MAX_VAULT_BYTES = 2 * 1024 * 1024;

const PBKDF2_ITERATIONS = 600000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const VAULT_VERSION = 1;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

let memoryVault = null;

const VAULT_KDF = "PBKDF2-SHA256";
const VAULT_COLLECTIONS = ["sessions", "snippets", "macros", "tunnels", "keys"];
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(value) {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isSafeScalar(value) {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function sanitizeRecord(entry) {
  const clean = {};
  for (const [key, value] of Object.entries(entry)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    if (isSafeScalar(value)) clean[key] = value;
  }
  return clean;
}

function decodeBase64Field(value, label) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`Invalid vault ${label}`);
  }
  try {
    return base64ToBytes(value);
  } catch {
    throw new Error(`Invalid vault ${label}`);
  }
}

export function validateVaultEnvelope(rawText) {
  if (typeof rawText !== "string") throw new Error("Vault payload must be a string");
  if (rawText.length > MAX_VAULT_BYTES) throw new Error("Vault payload exceeds maximum size");
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error("Invalid WebTerm vault backup file");
  }
  if (!isPlainObject(parsed)) throw new Error("Invalid WebTerm vault backup file");
  const { v, kdf, iter, salt, iv, ct } = parsed;
  if (v !== VAULT_VERSION || kdf !== VAULT_KDF) throw new Error("Corrupted vault format");
  if (!Number.isInteger(iter) || iter < MIN_PBKDF2_ITER || iter > MAX_PBKDF2_ITER) {
    throw new Error("Invalid vault KDF iteration count");
  }
  if (decodeBase64Field(salt, "salt").byteLength !== SALT_BYTES) {
    throw new Error("Invalid vault salt length");
  }
  if (decodeBase64Field(iv, "iv").byteLength !== IV_BYTES) {
    throw new Error("Invalid vault IV length");
  }
  if (decodeBase64Field(ct, "ciphertext").byteLength === 0) {
    throw new Error("Invalid vault ciphertext");
  }
  return { v, kdf, iter, salt, iv, ct };
}

export function sanitizeVaultData(raw) {
  const result = {};
  const source = isPlainObject(raw) ? raw : null;
  for (const name of VAULT_COLLECTIONS) {
    const items = source && Object.hasOwn(source, name) && Array.isArray(source[name])
      ? source[name]
      : [];
    result[name] = items.filter(isPlainObject).map(sanitizeRecord);
  }
  return result;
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

async function deriveVaultKey(password, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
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
  if (typeof password !== "string" || password.length < MIN_NEW_PASSWORD_LEN) {
    throw new Error(`Master password must be at least ${MIN_NEW_PASSWORD_LEN} characters`);
  }
  const saltBytes = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const saltB64 = bytesToBase64(saltBytes);
  const key = await deriveVaultKey(password, saltBytes);
  await saveVault(key, saltB64, data, PBKDF2_ITERATIONS);
  return { key, saltB64, iter: PBKDF2_ITERATIONS };
}

export async function saveVault(key, saltB64, data, iter = PBKDF2_ITERATIONS) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const plain = textEncoder.encode(JSON.stringify(data));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  const envelope = {
    v: VAULT_VERSION,
    kdf: VAULT_KDF,
    iter,
    salt: saltB64,
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(cipher)),
  };
  writeRawVault(JSON.stringify(envelope));
}

export async function unlockVault(password, rawOverride = null) {
  if (typeof password !== "string" || !password) {
    throw new Error("Master password is required");
  }
  const raw = rawOverride ?? readRawVault();
  if (!raw) throw new Error("No encrypted vault found");
  const env = validateVaultEnvelope(raw);
  const key = await deriveVaultKey(password, base64ToBytes(env.salt), env.iter);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(env.iv) },
      key,
      base64ToBytes(env.ct)
    );
    return {
      key,
      saltB64: env.salt,
      iter: env.iter,
      data: sanitizeVaultData(JSON.parse(textDecoder.decode(plain))),
    };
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
  const env = validateVaultEnvelope(rawText);
  writeRawVault(JSON.stringify(env));
}

export async function commitImportedVault(rawText, password) {
  const env = validateVaultEnvelope(rawText);
  const unlocked = await unlockVault(password, rawText);
  writeRawVault(JSON.stringify(env));
  return unlocked;
}