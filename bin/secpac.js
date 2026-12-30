#!/usr/bin/env node

import fs from "fs";
import os from "os";
import path from "path";
import crypto from "crypto";
import readline from "readline";
import { load, all, get, keys } from "../index.js";

const command = process.argv[2];
const arg = process.argv[3];
const option = process.argv[4];

const configFile = ".secpac.lock";
const LICENSE_URL = "https://secpac-license.secpac.workers.dev/run-pro";
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
- Prompt helper (CLI input)
 */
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

function askHidden(question) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    return Promise.reject(new Error("Hidden key entry requires an interactive terminal"));
  }
  return new Promise((resolve, reject) => {
    process.stdout.write(question);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    let value = "";
    const cleanup = () => {
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdin.removeListener("data", onData);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\u0003") {
          cleanup();
          process.stdout.write("\n");
          reject(new Error("Activation cancelled"));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stdout.write("\n");
          resolve(value.trim());
          return;
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
    };
    process.stdin.on("data", onData);
  });
}

/**
- Check if password exists
 */
function hasPassword() {
  return fs.existsSync(configFile);
}

/**
- Read saved password safely
 */
function readPassword() {
  if (!hasPassword()) return null;
  return fs.readFileSync(configFile, "utf8").trim();
}

/**
- Load saved SECPAC Pro license from user home directory
 */
function loadLicense() {
  const licensePath = path.join(os.homedir(), ".secpac", "pro.json");
  if (!fs.existsSync(licensePath)) {
    throw new Error(`License not found at ${licensePath}`);
  }
  return JSON.parse(fs.readFileSync(licensePath, "utf8"));
}

async function activatePro() {
  const githubGrant = await loginToGitHub();
  const ownerKeyPath = path.join(os.homedir(), ".secpac", "owner-lifetime.key");
  const sponsorActivation = option === "--sponsor";
  const licenseKey = sponsorActivation
    ? ""
    : option === "--owner-key"
      ? fs.readFileSync(ownerKeyPath, "utf8").trim()
      : await askHidden("SECPAC Pro key (input hidden): ");
  if (!licenseKey && !sponsorActivation) throw new Error("A license key is required");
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
  if (!res.ok || !payload.deviceToken) throw new Error(payload.error || `Activation failed (${res.status})`);
  fs.mkdirSync(path.dirname(licensePath), { recursive: true, mode: 0o700 });
  const record = {
    ...existing,
    active: true,
    source: sponsorActivation ? "github-sponsor" : option === "--owner-key" ? "owner-key" : "license-key",
    deviceToken: payload.deviceToken,
    deviceId,
    plan: payload.plan,
    expiresAt: payload.expiresAt,
    maxSeats: payload.maxSeats
  };
  fs.writeFileSync(licensePath, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });
  console.log(`Activated ${payload.plan} on this device`);
}

/**
- Execute a verified Pro action against the Worker
 */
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

async function loginToGitHub() {
  const startResponse = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/github/start"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}"
  });
  const session = await startResponse.json().catch(() => ({}));
  if (!startResponse.ok) throw new Error(session.error || `GitHub login could not start (${startResponse.status})`);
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
      await new Promise((resolve) => setTimeout(resolve, Math.max(0, result.waitSeconds - session.interval) * 1000));
      continue;
    }
    throw new Error(result.error || `GitHub login failed (${response.status})`);
  }
  throw new Error("GitHub login timed out; run `secpac pro login` again");
}

/**
- SET PASSWORD
 */
async function setPass() {
  const pass = await ask("Set password: ");

  if (!pass) {
    console.log("Password cannot be empty");
    return;
  }

  fs.writeFileSync(configFile, pass, "utf8");
  console.log("Password enabled for this project");
}

/**
- VIEW SECRETS
 */
async function view() {
  try {
    load();
  } catch (err) {
    console.log(".secpac file not found");
    return;
  }

  const saved = readPassword();

  // OPEN MODE
  if (!saved) {
    console.log("Open mode (no password set)\n");
    console.log(all());
    return;
  }

  // SECURE MODE
  const input = await ask("Enter password: ");

  if (input === saved) {
    console.log("\nAccess granted\n");
    console.log(all());
  } else {
    console.log("Wrong password");
  }
}

/**
- LIST KEYS ONLY
 */
function listKeys() {
  try {
    load();
    console.log("Keys:");
    console.log(keys());
  } catch {
    console.log(".secpac file not found");
  }
}

/**
- GET SINGLE KEY
 */
function getKey() {
  try {
    load();

    if (!arg) {
      console.log("Usage: secpac get <KEY>");
      return;
    }

    const value = get(arg);

    if (value === undefined) {
      console.log(`Key not found: ${arg}`);
      return;
    }

    console.log(value);
  } catch {
    console.log(".secpac file not found");
  }
}

/**
- ADMIN MODE
 */
async function admin() {
  try {
    load();
  } catch {
    console.log(".secpac file not found");
    return;
  }

  const saved = readPassword();

  // If no password -> full access
  if (!saved) {
    console.log(all());
    return;
  }

  const input = await ask("Admin password: ");

  if (input === saved) {
    console.log("\nAdmin access granted\n");
    console.log(all());
  } else {
    console.log("Access denied");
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

/**
- EXPORT SECRETS TO DOTENV (FREE TIER, PASSWORD-GATED)
 */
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

  const saved = readPassword();
  if (!saved) {
    console.error("Refusing to export: set a project password first with `secpac set-pass`.");
    process.exitCode = 1;
    return;
  }

  const input = await ask("Enter password: ");
  if (input !== saved) {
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
}

/**
- CLI ROUTER
 */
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
      getKey();
      break;

    case "admin":
      await admin();
      break;

    case "export":
      await exportEnv();
      break;

    case "pro":
      try {
        if (arg === "activate") {
          await activatePro();
        } else if (arg === "status") {
          const lic = loadLicense();
          const res = await fetch(LICENSE_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${lic.deviceToken}` },
            body: JSON.stringify({ deviceId: lic.deviceId, action: "verify" })
          });
          const payload = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(payload.error || `Pro verification failed (${res.status})`);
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
  secpac set-pass          -> set project password
  secpac view              -> view all secrets
  secpac keys              -> list keys only
  secpac get <KEY>         -> get single value
  secpac admin             -> admin full access
  secpac export [file]     -> export .secpac to .env (requires password; --stdout, --force)
  secpac pro activate      -> activate a Pro key
  secpac pro activate --sponsor -> activate from a paid GitHub Sponsors tier
  secpac pro activate --owner-key -> read your local owner key file
  secpac pro status        -> show saved Pro license details
  secpac pro [action]      -> verify/run Pro action (default: verify)
      `);
  }
}

main();