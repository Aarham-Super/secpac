import fs from "fs";
import path from "path";
import crypto from "crypto";

const VAULT_MAGIC = "secpac-vault-v1";
const PQC_VAULT_MAGIC = "secpac-vault-pqc-v1";

// Free / Standard tier matches rival vault strength: Argon2id + AES-256-GCM
const FREE_ARGON2 = { memory: 65536, passes: 3, parallelism: 4, tagLength: 32 }; // 64 MiB
const EPMAX_ARGON2 = { memory: 262144, passes: 4, parallelism: 4, tagLength: 32 }; // 256 MiB

// Fallback KDF for runtimes without native crypto.argon2Sync
const FREE_SCRYPT = { N: 65536, r: 8, p: 1, keyLen: 32 };
const EPMAX_SCRYPT = { N: 262144, r: 8, p: 1, keyLen: 32 };

let cache = {};
let locked = false;
let passwordHashRecord = null;
let currentVaultMeta = null;
let currentVaultPath = null;
let needsMigration = false;

export function hasNativeArgon2() {
  return typeof crypto.argon2Sync === "function";
}

export function supportsNativePqc() {
  return (
    typeof crypto.encapsulate === "function" &&
    typeof crypto.decapsulate === "function" &&
    typeof crypto.generateKeyPairSync === "function"
  );
}

function deriveKey(secret, saltBuf, spec) {
  if (spec?.kdf === "argon2id" && hasNativeArgon2()) {
    const derived = crypto.argon2Sync("argon2id", {
      message: Buffer.from(secret, "utf8"),
      nonce: saltBuf,
      memory: spec.memory ?? FREE_ARGON2.memory,
      passes: spec.passes ?? FREE_ARGON2.passes,
      parallelism: spec.parallelism ?? FREE_ARGON2.parallelism,
      tagLength: spec.tagLength || 32
    });
    return Buffer.from(derived);
  }

  const p = spec?.params || spec || FREE_SCRYPT;
  return crypto.scryptSync(secret, saltBuf, p.keyLen || 32, {
    N: p.N ?? FREE_SCRYPT.N,
    r: p.r ?? FREE_SCRYPT.r,
    p: p.p ?? FREE_SCRYPT.p,
    maxmem: 512 * 1024 * 1024
  });
}

function buildKdfSpec(tier = "standard") {
  const isEpmax = tier === "epmax";
  if (hasNativeArgon2()) {
    const base = isEpmax ? EPMAX_ARGON2 : FREE_ARGON2;
    return { kdf: "argon2id", ...base };
  }
  return { kdf: "scrypt", params: isEpmax ? EPMAX_SCRYPT : FREE_SCRYPT };
}

function makeHashRecord(pass, tier = "standard") {
  const spec = buildKdfSpec(tier);
  const salt = crypto.randomBytes(16);
  const hash = deriveKey(pass, salt, spec);
  return {
    ...spec,
    salt: salt.toString("base64"),
    hash: hash.toString("base64")
  };
}

function verifyHashRecord(pass, record) {
  if (!pass || !record?.salt || !record?.hash) return false;
  const salt = Buffer.from(record.salt, "base64");
  const expected = Buffer.from(record.hash, "base64");
  const actual = deriveKey(pass, salt, record);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function parseEnvText(data) {
  const parsed = {};
  for (const line of data.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIndex = line.indexOf("=");
    if (eqIndex === -1) continue;
    const key = line.slice(0, eqIndex).trim();
    const value = line.slice(eqIndex + 1).trim();
    if (key) parsed[key] = value;
  }
  return parsed;
}

function encryptEnvelope(entriesObj, pass, tier = "standard") {
  const normalizedTier = tier === "epmax" ? "epmax" : "standard";
  const kdfSpec = buildKdfSpec(normalizedTier);
  const authRecord = makeHashRecord(pass, normalizedTier);
  const encSalt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(pass, encSalt, kdfSpec);

  const aad = Buffer.from(JSON.stringify({ magic: VAULT_MAGIC, tier: normalizedTier }), "utf8");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);

  const plaintext = Buffer.from(JSON.stringify(entriesObj), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);

  return {
    magic: VAULT_MAGIC,
    version: 1,
    tier: normalizedTier,
    auth: authRecord,
    enc: {
      cipher: "aes-256-gcm",
      kdf: kdfSpec,
      salt: encSalt.toString("base64"),
      iv: iv.toString("base64"),
      tag: tag.toString("base64"),
      ciphertext: ciphertext.toString("base64")
    }
  };
}

function decryptEnvelope(envelope, pass) {
  if (!verifyHashRecord(pass, envelope.auth)) {
    throw new Error("❌ Wrong password");
  }

  const tier = envelope.tier === "epmax" ? "epmax" : "standard";
  const enc = envelope.enc;
  const salt = Buffer.from(enc.salt, "base64");
  const iv = Buffer.from(enc.iv, "base64");
  const tag = Buffer.from(enc.tag, "base64");
  const ciphertext = Buffer.from(enc.ciphertext, "base64");

  const spec = typeof enc.kdf === "string"
    ? { kdf: enc.kdf, ...(enc.params || {}) }
    : enc.kdf;
  const key = deriveKey(pass, salt, spec);

  const aad = Buffer.from(JSON.stringify({ magic: VAULT_MAGIC, tier }), "utf8");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  let decrypted;
  try {
    decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    key.fill(0);
    throw new Error("❌ Vault integrity check failed or wrong password");
  }
  key.fill(0);
  return JSON.parse(decrypted.toString("utf8"));
}

export function sealEnvelopeWithMlKem(envelope, recipientPublicKeyPem, kemName = "ML-KEM-1024") {
  if (!supportsNativePqc()) {
    throw new Error("❌ Native ML-KEM requires Node 24.7+ / OpenSSL 3.5+ (no downgrade)");
  }
  const pubKey = crypto.createPublicKey(recipientPublicKeyPem);
  const { ciphertext: kemCiphertext, sharedKey } = crypto.encapsulate(pubKey, { name: kemName });
  const wrapIv = crypto.randomBytes(12);
  const wrapKey = crypto.createHash("sha256").update(Buffer.from(sharedKey)).digest();
  const cipher = crypto.createCipheriv("aes-256-gcm", wrapKey, wrapIv);
  const rawEnv = Buffer.from(JSON.stringify(envelope), "utf8");
  const wrapped = Buffer.concat([cipher.update(rawEnv), cipher.final()]);
  const wrapTag = cipher.getAuthTag();
  wrapKey.fill(0);

  return {
    magic: PQC_VAULT_MAGIC,
    kem: kemName,
    kemCiphertext: Buffer.from(kemCiphertext).toString("base64"),
    wrapIv: wrapIv.toString("base64"),
    wrapTag: wrapTag.toString("base64"),
    wrappedEnvelope: wrapped.toString("base64")
  };
}

export function openEnvelopeWithMlKem(pqcBundle, recipientPrivateKeyPem) {
  if (!supportsNativePqc()) {
    throw new Error("❌ Native ML-KEM requires Node 24.7+ / OpenSSL 3.5+");
  }
  const privKey = crypto.createPrivateKey(recipientPrivateKeyPem);
  const sharedKey = crypto.decapsulate(
    privKey,
    Buffer.from(pqcBundle.kemCiphertext, "base64")
  );
  const wrapKey = crypto.createHash("sha256").update(Buffer.from(sharedKey)).digest();
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    wrapKey,
    Buffer.from(pqcBundle.wrapIv, "base64")
  );
  decipher.setAuthTag(Buffer.from(pqcBundle.wrapTag, "base64"));
  const rawEnv = Buffer.concat([
    decipher.update(Buffer.from(pqcBundle.wrappedEnvelope, "base64")),
    decipher.final()
  ]);
  wrapKey.fill(0);
  return JSON.parse(rawEnv.toString("utf8"));
}

function applyToEnv(entriesObj) {
  cache = { ...entriesObj };
  for (const [k, v] of Object.entries(cache)) {
    process.env[k] = String(v ?? "");
  }
}

export function load(filePath = ".secpac") {
  const fullPath = path.join(process.cwd(), filePath);
  currentVaultPath = fullPath;

  if (!fs.existsSync(fullPath)) {
    throw new Error("❌ .secpac file not found. Run 'secpac init' to create one.");
  }

  const raw = fs.readFileSync(fullPath, "utf8");
  cache = {};
  currentVaultMeta = null;
  needsMigration = false;

  try {
    const parsed = JSON.parse(raw);
    if (parsed?.magic === PQC_VAULT_MAGIC && parsed?.wrappedEnvelope) {
      currentVaultMeta = parsed;
      passwordHashRecord = null;
      locked = true;
      return { locked: true, tier: "epmax", pqc: true, kem: parsed.kem };
    }
    if (parsed?.magic === VAULT_MAGIC && parsed?.enc) {
      currentVaultMeta = parsed;
      passwordHashRecord = parsed.auth || null;
      locked = true;
      return { locked: true, tier: parsed.tier || "standard", pqc: false };
    }
  } catch {
    // Legacy plaintext .secpac fallback for migration only
  }

  const legacyEntries = parseEnvText(raw);
  needsMigration = true;
  locked = false;
  applyToEnv(legacyEntries);
  return cache;
}

export function saveVault(
  entriesObj,
  pass,
  { filePath = ".secpac", tier = "standard", mlKemPublicKeyPem = null, kemName = "ML-KEM-1024" } = {}
) {
  if (!pass) {
    throw new Error("❌ Password is required to save an encrypted .secpac vault");
  }
  const fullPath = path.join(process.cwd(), filePath);
  let payload = encryptEnvelope(entriesObj, pass, tier);

  if (tier === "epmax" && mlKemPublicKeyPem) {
    payload = sealEnvelopeWithMlKem(payload, mlKemPublicKeyPem, kemName);
  }

  fs.writeFileSync(fullPath, JSON.stringify(payload, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600
  });
  currentVaultPath = fullPath;
  currentVaultMeta = payload;
  passwordHashRecord = payload.auth || null;
  needsMigration = false;
  locked = false;
  applyToEnv(entriesObj);
  return {
    filePath: fullPath,
    tier: payload.tier || "epmax",
    pqc: payload.magic === PQC_VAULT_MAGIC
  };
}

export function setPassword(pass, tier = "standard") {
  if (!pass) return;
  passwordHashRecord = makeHashRecord(pass, tier);
  locked = true;
}

export function lockVault() {
  cache = {};
  locked = true;
}

export function isLocked() {
  return locked;
}

export function unlock(pass, { mlKemPrivateKeyPem = null } = {}) {
  if (!currentVaultMeta && !passwordHashRecord) return true;

  if (currentVaultMeta?.magic === PQC_VAULT_MAGIC) {
    if (!mlKemPrivateKeyPem) {
      throw new Error("❌ ML-KEM private key PEM is required to unwrap this vault");
    }
    const innerEnvelope = openEnvelopeWithMlKem(currentVaultMeta, mlKemPrivateKeyPem);
    const entries = decryptEnvelope(innerEnvelope, pass);
    currentVaultMeta = innerEnvelope;
    passwordHashRecord = innerEnvelope.auth || null;
    locked = false;
    applyToEnv(entries);
    return true;
  }

  if (currentVaultMeta?.enc) {
    const entries = decryptEnvelope(currentVaultMeta, pass);
    locked = false;
    applyToEnv(entries);
    return true;
  }

  if (verifyHashRecord(pass, passwordHashRecord)) {
    locked = false;
    return true;
  }

  throw new Error("❌ Wrong password");
}

export function get(key) {
  if (locked) {
    throw new Error("❌ Vault is locked. Unlock it first.");
  }
  return cache[key];
}

export function all() {
  if (locked) {
    throw new Error("❌ Vault is locked. Unlock it first.");
  }
  return cache;
}

export function keys() {
  if (currentVaultMeta && locked) {
    return [];
  }
  return Object.keys(cache);
}

export function safe() {
  if (!locked) return cache;
  const hidden = {};
  for (const key in cache) {
    hidden[key] = "[LOCKED]";
  }
  return hidden;
}

export function adminDump(pass, options = {}) {
  if (!currentVaultMeta && !passwordHashRecord) return cache;
  if (currentVaultMeta?.magic === PQC_VAULT_MAGIC) {
    unlock(pass, options);
    return cache;
  }
  if (currentVaultMeta?.enc) {
    const entries = decryptEnvelope(currentVaultMeta, pass);
    locked = false;
    applyToEnv(entries);
    return entries;
  }
  if (verifyHashRecord(pass, passwordHashRecord)) {
    locked = false;
    return cache;
  }
  throw new Error("❌ Admin access denied");
}

export function vaultStatus() {
  return {
    filePath: currentVaultPath,
    locked,
    needsMigration,
    tier:
      currentVaultMeta?.magic === PQC_VAULT_MAGIC
        ? "epmax"
        : currentVaultMeta?.tier || "legacy-plaintext",
    pqc: currentVaultMeta?.magic === PQC_VAULT_MAGIC
  };
}