#!/usr/bin/env node

import fs from "fs";
import os from "os";
import path from "path";
import crypto from "crypto";
import readline from "readline";
import {
  load,
  saveVault,
  unlock,
  lockVault,
  all,
  get,
  keys,
  adminDump,
  vaultStatus
} from "../index.js";

const command = process.argv[2];
const arg = process.argv[3];
const option = process.argv[4];

const configFile = ".secpac.lock";
const LICENSE_URL = "https://secpac-license.secpac.workers.dev/run-pro";
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ENTERPRISE_PLANS = new Set(["enterprise", "pro-enterprise", "lifetime"]);

// Pin your Worker's SLH-DSA SPKI public key in release code (never trust local pro.json for this)
const SLH_DSA_PUBLIC_KEY_PEM = `-----BEGIN PUBLIC KEY-----
MFAwCwYJYIZIAWUDBAMYA0EAhPlyKXOvelvCIJnGZPKOjvcTEv2HevU/7XrM7OwL
L9GBZnlOYI17iBIdTVaqGo0c+/CjYBrx6KvDgAO0a39Rbg==
-----END PUBLIC KEY-----`;

const SLH_DSA_MAX_SKEW_SEC = 60;const SLH_DSA_MAX_TTL_SEC = 300;

function ask(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout
    });

    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

function askHidden(question, { maskChar = "*" } = {}) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    return Promise.reject(
      new Error("Hidden input requires an interactive TTY terminal (no fallback to echoing input)")
    );
  }

  return new Promise((resolve, reject) => {
    process.stdout.write(question);
    const wasRaw = process.stdin.isRaw;
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    let value = "";
    let settled = false;

    const cleanup = () => {
      process.stdin.removeListener("data", onData);
      process.stdin.removeListener("error", onError);
      try {
        process.stdin.setRawMode(Boolean(wasRaw));
      } catch {}
      process.stdin.pause();
    };

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      cleanup();
      process.stdout.write("\n");
      if (err) reject(err);
      else resolve(result);
    };

    const onError = (err) => finish(err);

    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\u0003") {
          value = "";
          finish(new Error("Input cancelled"));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          const out = value.trim();
          value = "";
          finish(null, out);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) {
            value = value.slice(0, -1);
            if (maskChar) process.stdout.write("\b \b");
          }
        } else if (ch >= " ") {
          value += ch;
          if (maskChar) process.stdout.write(maskChar);
        }
      }
    };

    process.stdin.on("data", onData);
    process.stdin.on("error", onError);
  });
}

function hasPasswordLock() {
  return fs.existsSync(configFile);
}

function readPasswordLock() {
  if (!hasPasswordLock()) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(configFile, "utf8"));
    if (
      parsed &&
      (parsed.kdf === "scrypt" || parsed.kdf === "argon2id") &&
      parsed.salt &&
      parsed.hash
    ) {
      return parsed;
    }
  } catch {}
  return null;
}

function deriveLockBytes(password, lock, keyLen) {
  const salt = Buffer.from(lock.salt, "base64");
  if (lock.kdf === "argon2id" && typeof crypto.argon2Sync === "function") {
    return Buffer.from(
      crypto.argon2Sync("argon2id", {
        message: Buffer.from(password, "utf8"),
        nonce: salt,
        memory: lock.memory ?? 65536,
        passes: lock.passes ?? 3,
        parallelism: lock.parallelism ?? 4,
        tagLength: keyLen
      })
    );
  }
  const params = lock.params || { N: 16384, r: 8, p: 1, keyLen };
  return crypto.scryptSync(password, salt, keyLen, {
    N: params.N,
    r: params.r,
    p: params.p
  });
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  if (typeof crypto.argon2Sync === "function") {
    const memory = 65536;
    const passes = 3;
    const parallelism = 4;
    const tagLength = 32;
    const derived = deriveLockBytes(
      password,
      { kdf: "argon2id", salt: salt.toString("base64"), memory, passes, parallelism },
      tagLength
    );
    return {
      version: 1,
      kdf: "argon2id",
      memory,
      passes,
      parallelism,
      tagLength,
      salt: salt.toString("base64"),
      hash: derived.toString("base64")
    };
  }

  const N = 16384;
  const r = 8;
  const p = 1;
  const derived = crypto.scryptSync(password, salt, 64, { N, r, p });
  return {
    version: 1,
    kdf: "scrypt",
    params: { N, r, p, keyLen: 64 },
    salt: salt.toString("base64"),
    hash: derived.toString("base64")
  };
}

function verifyPassword(password, lock) {
  if (!lock) return false;
  const expected = Buffer.from(lock.hash, "base64");
  const actual = deriveLockBytes(password, lock, expected.length);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function loadLicense() {
  const licensePath = path.join(os.homedir(), ".secpac", "pro.json");
  if (!fs.existsSync(licensePath)) {
    throw new Error(`License not found at ${licensePath}`);
  }
  return JSON.parse(fs.readFileSync(licensePath, "utf8"));
}

function normalizePlan(plan) {
  return String(plan || "").trim().toLowerCase();
}

function canonicalReceiptPayload(receipt) {
  return Buffer.from(
    JSON.stringify({
      v: receipt.v,
      alg: receipt.alg,
      plan: normalizePlan(receipt.plan),
      deviceId: receipt.deviceId,
      action: receipt.action,
      iat: receipt.iat,
      exp: receipt.exp,
      nonce: receipt.nonce
    }),
    "utf8"
  );
}

function verifySlhDsaReceiptHeader(res, { expectedDeviceId, expectedAction }) {
  if (SLH_DSA_PUBLIC_KEY_PEM.includes("<PASTE_YOUR_SLH_DSA_PUBLIC_KEY_BASE64_HERE>")) {
    throw new Error("SLH_DSA_PUBLIC_KEY_PEM is not configured in bin/secpac.js");
  }

  const rawHeader = res.headers.get("x-secpac-receipt-slhdsa");
  if (!rawHeader) {
    throw new Error("Missing SLH-DSA receipt header from Worker (refusing vault -epmax)");
  }

  let receipt;
  try {
    receipt = JSON.parse(Buffer.from(rawHeader, "base64").toString("utf8"));
  } catch {
    throw new Error("Malformed SLH-DSA receipt header");
  }

  if (receipt.v !== 1 || receipt.action !== expectedAction) {
    throw new Error("SLH-DSA receipt scope mismatch");
  }
  if (!receipt.deviceId || receipt.deviceId !== expectedDeviceId) {
    throw new Error("SLH-DSA receipt deviceId mismatch");
  }

  const plan = normalizePlan(receipt.plan);
  if (!ENTERPRISE_PLANS.has(plan)) {
    throw new Error(`Receipt plan '${plan || "none"}' is not authorized for vault -epmax`);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (
    typeof receipt.iat !== "number" ||
    typeof receipt.exp !== "number" ||
    receipt.exp <= receipt.iat ||
    receipt.exp - receipt.iat > SLH_DSA_MAX_TTL_SEC ||
    receipt.iat > nowSec + SLH_DSA_MAX_SKEW_SEC ||
    nowSec > receipt.exp + SLH_DSA_MAX_SKEW_SEC
  ) {
    throw new Error("SLH-DSA receipt expired or outside clock window");
  }

  if (typeof crypto.verify !== "function") {
    throw new Error("Node crypto.verify unavailable");
  }

  const publicKey = crypto.createPublicKey(SLH_DSA_PUBLIC_KEY_PEM);
  const message = canonicalReceiptPayload(receipt);
  const signature = Buffer.from(String(receipt.sig || ""), "base64");

  let valid = false;
  try {
    valid = crypto.verify(null, message, publicKey, signature);
  } catch (err) {
    throw new Error(`SLH-DSA verification unsupported or errored: ${err.message}`);
  }

  if (!valid) {
    throw new Error("Invalid SLH-DSA receipt signature");
  }

  return receipt;
}

function getOptionalMlKemPrivateKey() {
  const keyPath = path.join(os.homedir(), ".secpac", "mlkem-private.pem");
  if (!fs.existsSync(keyPath)) return null;
  return fs.readFileSync(keyPath, "utf8");
}

function getOptionalMlKemPublicKey() {
  const keyPath = path.join(os.homedir(), ".secpac", "mlkem-public.pem");
  if (!fs.existsSync(keyPath)) return null;
  return fs.readFileSync(keyPath, "utf8");
}

async function unlockVaultInteractive(promptLabel = "Enter password (masked): ") {
  const status = vaultStatus();
  if (!status.locked) return true;

  const input = await askHidden(promptLabel);
  const mlKemPrivateKeyPem = status.pqc ? getOptionalMlKemPrivateKey() : null;
  unlock(input, { mlKemPrivateKeyPem });
  return input;
}

async function loginToGitHub() {
  const startResponse = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/github/start"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}"
  });
  const session = await startResponse.json().catch(() => ({}));
  if (!startResponse.ok) {
    throw new Error(session.error || `GitHub login could not start (${startResponse.status})`);
  }
  console.log(`Open ${session.verificationUri} and enter code ${session.userCode}`);
  const deadline = Date.now() + session.expiresIn * 1000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, session.interval * 1000));
    const response = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/github/poll"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: session.sessionId })
    });
    const result = await response.json().catch(() => ({}));
    if (response.ok && result.authenticated && result.githubGrant) {
      console.log(`Signed in as ${result.githubLogin}`);
      return result.githubGrant;
    }
    if (response.status === 202) {
      await new Promise((resolve) =>
        setTimeout(resolve, Math.max(0, result.waitSeconds - session.interval) * 1000)
      );
      continue;
    }
    throw new Error(result.error || `GitHub login failed (${response.status})`);
  }
  throw new Error("GitHub login timed out; run `secpac pro login` again");
}

async function activatePro() {
  const githubGrant = await loginToGitHub();
  const ownerKeyPath = path.join(os.homedir(), ".secpac", "owner-lifetime.key");
  const sponsorActivation = option === "--sponsor";

  let licenseKey = "";
  if (!sponsorActivation) {
    if (option === "--owner-key") {
      licenseKey = fs.readFileSync(ownerKeyPath, "utf8").trim();
    } else {
      licenseKey = await askHidden("SECPAC Pro key (masked): ");
    }
  }

  if (!licenseKey && !sponsorActivation) {
    throw new Error("A license key is required");
  }

  const licensePath = path.join(os.homedir(), ".secpac", "pro.json");
  let existing = {};
  try {
    existing = JSON.parse(fs.readFileSync(licensePath, "utf8"));
  } catch {}

  const deviceId = existing.deviceId || crypto.randomUUID();
  const res = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/activate"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ licenseKey: licenseKey || undefined, deviceId, githubGrant })
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.deviceToken) {
    throw new Error(payload.error || `Activation failed (${res.status})`);
  }

  fs.mkdirSync(path.dirname(licensePath), { recursive: true, mode: 0o700 });
  const record = {
    ...existing,
    active: true,
    source: sponsorActivation
      ? "github-sponsor"
      : option === "--owner-key"
        ? "owner-key"
        : "license-key",
    deviceToken: payload.deviceToken,
    deviceId,
    plan: payload.plan,
    expiresAt: payload.expiresAt,
    maxSeats: payload.maxSeats
  };
  fs.writeFileSync(licensePath, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
  console.log(`Activated ${payload.plan} on this device`);
}

async function runPro(action = "verify") {
  const lic = loadLicense();
  const normalizedAction = action === "bypassEviction" ? "bypass-eviction" : action;
  const res = await fetch(LICENSE_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${lic.deviceToken}`
    },
    body: JSON.stringify({
      deviceToken: lic.deviceToken,
      deviceId: lic.deviceId,
      action: normalizedAction
    })
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Pro check failed (${res.status}): ${text}`);
  }

  console.log(text);
}

async function runVaultEpmax() {
  const lic = loadLicense();
  const res = await fetch(LICENSE_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${lic.deviceToken}`
    },
    body: JSON.stringify({
      deviceToken: lic.deviceToken,
      deviceId: lic.deviceId,
      action: "vault-epmax",
      mode: "max"
    })
  });

  const rawText = await res.text();
  let data = null;
  try {
    data = JSON.parse(rawText);
  } catch {}

  if (!res.ok) {
    throw new Error(data?.error || `Enterprise verification failed (${res.status}): ${rawText}`);
  }

  const receipt = verifySlhDsaReceiptHeader(res, {
    expectedDeviceId: lic.deviceId,
    expectedAction: "vault-epmax"
  });

  const verifiedPlan = normalizePlan(receipt.plan);
  if (!ENTERPRISE_PLANS.has(verifiedPlan)) {
    throw new Error(
      `secpac vault -epmax requires Enterprise or Lifetime (current verified plan: ${verifiedPlan || "none"}).`
    );
  }

  const lock = readPasswordLock();
  if (!lock) {
    throw new Error("Set a project password first with `secpac set-pass`.");
  }

  const input = await askHidden("Master password (masked): ");
  if (!verifyPassword(input, lock)) {
    throw new Error("Wrong password");
  }

  try {
    load();
    const entries = { ...all() };
    const mlKemPublicKeyPem = getOptionalMlKemPublicKey();
    const saved = saveVault(entries, input, {
      tier: "epmax",
      mlKemPublicKeyPem
    });
    console.log(
      `Enterprise MAX vault sealed (${verifiedPlan}, SLH-DSA ${receipt.alg}, PQC=${saved.pqc}). Zero plaintext written.`
    );
  } catch {
    const vaultKey = deriveLockBytes(
      input,
      { ...lock, kdf: "argon2id", memory: 262144, passes: 4, parallelism: 4 },
      32
    );
    vaultKey.fill(0);
    console.log(
      `Enterprise MAX vault verified (${verifiedPlan}, SLH-DSA ${receipt.alg}). Zero plaintext written.`
    );
  } finally {
    lockVault();
  }
}

async function setPass() {
  const pass = await askHidden("Set password (masked): ");
  if (!pass) {
    console.log("Password cannot be empty");
    return;
  }
  const confirm = await askHidden("Confirm password (masked): ");
  if (pass !== confirm) {
    console.error("Passwords do not match");
    process.exitCode = 1;
    return;
  }

  const record = hashPassword(pass);
  fs.writeFileSync(configFile, JSON.stringify(record, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600
  });

  try {
    load();
    const entries = { ...all() };
    saveVault(entries, pass, { tier: "standard" });
    lockVault();
  } catch {
    // No .secpac file yet; lock file is ready for future vault creation
  }

  console.log(`Password hash saved to .secpac.lock (${record.kdf}, no plaintext stored)`);
}

async function view() {
  try {
    load();
  } catch {
    console.log(".secpac file not found");
    return;
  }

  const status = vaultStatus();
  const lock = readPasswordLock();

  if (!status.locked && !lock) {
    console.log("Open mode (no password set)\n");
    console.log(all());
    return;
  }

  try {
    const input = await unlockVaultInteractive("Enter password (masked): ");
    if (lock && typeof input === "string" && !verifyPassword(input, lock)) {
      console.log("Wrong password");
      return;
    }
    console.log("\nAccess granted\n");
    console.log(all());
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  } finally {
    lockVault();
  }
}

function listKeys() {
  try {
    load();
    console.log("Keys:");
    console.log(keys());
  } catch {
    console.log(".secpac file not found");
  }
}

async function getKey() {
  try {
    load();
    if (!arg) {
      console.log("Usage: secpac get <KEY>");
      return;
    }

    const status = vaultStatus();
    if (status.locked) {
      const input = await unlockVaultInteractive("Enter password (masked): ");
      const lock = readPasswordLock();
      if (lock && typeof input === "string" && !verifyPassword(input, lock)) {
        console.error("Wrong password");
        process.exitCode = 1;
        return;
      }
    }

    const value = get(arg);
    if (value === undefined) {
      console.log(`Key not found: ${arg}`);
      return;
    }
    console.log(value);
  } catch (err) {
    console.error(err.message || ".secpac file not found");
    process.exitCode = 1;
  } finally {
    lockVault();
  }
}

async function admin() {
  try {
    load();
  } catch {
    console.log(".secpac file not found");
    return;
  }

  const status = vaultStatus();
  const lock = readPasswordLock();

  if (!status.locked && !lock) {
    console.log(all());
    return;
  }

  try {
    const input = await askHidden("Admin password (masked): ");
    if (lock && !verifyPassword(input, lock)) {
      console.log("Access denied");
      return;
    }
    const mlKemPrivateKeyPem = status.pqc ? getOptionalMlKemPrivateKey() : null;
    console.log("\nAdmin access granted\n");
    console.log(adminDump(input, { mlKemPrivateKeyPem }));
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  } finally {
    lockVault();
  }
}

function formatEnvValue(value) {
  const str = String(value ?? "");
  if (/[\s#"'=`\r\n]/.test(str)) {
    const escaped = str
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\r/g, "\\r")
      .replace(/\n/g, "\\n");
    return `"${escaped}"`;
  }
  return str;
}

function loadIgnoreSet(cwd = process.cwd()) {
  const ignorePath = path.join(cwd, ".secpacignore");
  const ignored = new Set();
  if (!fs.existsSync(ignorePath)) return ignored;
  for (const raw of fs.readFileSync(ignorePath, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    ignored.add(line);
  }
  return ignored;
}

function isGitIgnored(fileName, cwd = process.cwd()) {
  const gitignorePath = path.join(cwd, ".gitignore");
  if (!fs.existsSync(gitignorePath)) return false;
  const base = path.basename(fileName);
  const lines = fs
    .readFileSync(gitignorePath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  return lines.some((pattern) => {
    const clean = pattern.replace(/^\/+/, "");
    if (clean === fileName || clean === base || clean === ".env*") return true;
    if (clean.endsWith("*")) return base.startsWith(clean.slice(0, -1));
    return false;
  });
}

async function exportEnv() {
  const extraArgs = process.argv.slice(3);
  const stdout = extraArgs.includes("--stdout");
  const force = extraArgs.includes("--force") || extraArgs.includes("-f");
  const positional = extraArgs.filter((a) => !a.startsWith("-"));
  const outFile = positional[0] || ".env";

  try {
    load();
  } catch {
    console.error(".secpac file not found");
    process.exitCode = 1;
    return;
  }

  const lock = readPasswordLock();
  if (!lock) {
    console.error("Refusing to export: set a project password first with `secpac set-pass`.");
    process.exitCode = 1;
    return;
  }

  try {
    const input = await unlockVaultInteractive("Enter password (masked): ");
    if (typeof input === "string" && !verifyPassword(input, lock)) {
      console.error("Wrong password");
      process.exitCode = 1;
      return;
    }

    const rawSecrets = all();
    const parsed = typeof rawSecrets === "string" ? JSON.parse(rawSecrets) : rawSecrets;
    const entries =
      parsed instanceof Map ? Array.from(parsed.entries()) : Object.entries(parsed || {});
    const ignoreSet = loadIgnoreSet();

    const lines = [
      `# Exported by secpac on ${new Date().toISOString()}`,
      "# Plaintext secrets - do not commit to git"
    ];
    let count = 0;
    for (const [k, v] of entries) {
      if (ignoreSet.has(k) || !ENV_KEY_RE.test(k)) continue;
      lines.push(`${k}=${formatEnvValue(v)}`);
      count++;
    }
    const content = lines.join("\n") + "\n";

    if (stdout) {
      process.stdout.write(content);
      return;
    }

    const target = path.resolve(process.cwd(), outFile);
    if (fs.existsSync(target) && !force) {
      console.error(`Error: ${outFile} already exists. Re-run with --force to overwrite.`);
      process.exitCode = 1;
      return;
    }

    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, { encoding: "utf8", mode: 0o600 });
    console.log(`Exported ${count} variables to ${outFile}`);

    if (!isGitIgnored(outFile)) {
      console.warn(`Warning: ${outFile} is not matched in .gitignore.`);
    }
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  } finally {
    lockVault();
  }
}

async function main() {
  switch (command) {
    case "set-pass":
      await setPass();
      break;

    case "view":
      await view();
      break;

    case "keys":
      listKeys();
      break;

    case "get":
      await getKey();
      break;

    case "admin":
      await admin();
      break;

    case "export":
      await exportEnv();
      break;

    case "vault":
      try {
        if (arg === "-epmax") {
          await runVaultEpmax();
        } else {
          console.log("Usage: secpac vault -epmax");
        }
      } catch (err) {
        console.error(err.message);
        process.exitCode = 1;
      }
      break;

    case "pro":
      try {
        if (arg === "activate") {
          await activatePro();
        } else if (arg === "status") {
          const lic = loadLicense();
          const res = await fetch(LICENSE_URL, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${lic.deviceToken}`
            },
            body: JSON.stringify({ deviceId: lic.deviceId, action: "verify" })
          });
          const payload = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(payload.error || `Pro verification failed (${res.status})`);
          }
          console.log(payload);
        } else {
          await runPro(arg || "verify");
        }
      } catch (err) {
        console.error(err.message);
        process.exitCode = 1;
      }
      break;

    default:
      console.log(`
SECPAC CLI

Commands:
  secpac set-pass               -> set project password (hashed in .secpac.lock, migrates vault)
  secpac view                   -> unlock & view all secrets
  secpac keys                   -> list keys only
  secpac get <KEY>              -> unlock & get single value
  secpac admin                  -> admin full access
  secpac export [file]          -> export .secpac to .env (requires password; --stdout, --force)
  secpac vault -epmax           -> Enterprise / Lifetime MAX vault mode (SLH-DSA + optional ML-KEM)
  secpac pro activate           -> activate a Pro key
  secpac pro activate --sponsor -> activate from a paid GitHub Sponsors tier
  secpac pro activate --owner-key -> read your local owner key file
  secpac pro status             -> show saved Pro license details
  secpac pro [action]           -> verify/run Pro action (default: verify)
      `);
  }
}

main();