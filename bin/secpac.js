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

/**
 * Prompt helper (CLI input)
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
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") return Promise.reject(new Error("Hidden key entry requires an interactive terminal"));
  return new Promise((resolve, reject) => {
    process.stdout.write(question);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    let value = "";
    const cleanup = () => { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.removeListener("data", onData); };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\u0003") { cleanup(); process.stdout.write("\n"); reject(new Error("Activation cancelled")); return; }
        if (ch === "\r" || ch === "\n") { cleanup(); process.stdout.write("\n"); resolve(value.trim()); return; }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
    };
    process.stdin.on("data", onData);
  });
}

/**
 * Check if password exists
 */
function hasPassword() {
  return fs.existsSync(configFile);
}

/**
 * Read saved password safely
 */
function readPassword() {
  if (!hasPassword()) return null;
  return fs.readFileSync(configFile, "utf8").trim();
}

/**
 * Load saved SECPAC Pro license from user home directory
 */
function loadLicense() {
  const licensePath = path.join(os.homedir(), ".secpac", "license.json");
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
  const licensePath = path.join(os.homedir(), ".secpac", "license.json");
  let deviceId = crypto.randomUUID();
  try { deviceId = JSON.parse(fs.readFileSync(licensePath, "utf8")).deviceId || deviceId; } catch {}
  const res = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/activate"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ licenseKey: licenseKey || undefined, deviceId, githubGrant })
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok || !payload.deviceToken) throw new Error(payload.error || `Activation failed (${res.status})`);
  fs.mkdirSync(path.dirname(licensePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(licensePath, JSON.stringify({ deviceToken: payload.deviceToken, deviceId }), { mode: 0o600 });
  console.log(`Activated ${payload.plan} on this device`);
}

/**
 * Execute a verified Pro action against the Worker
 */
async function runPro(action = "verify") {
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
      action
    })
  });

  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Pro check failed (${res.status}): ${text}`);
  }

  console.log(text);
}

async function loginToGitHub() {
  const startResponse = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/github/start"), { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const session = await startResponse.json().catch(() => ({}));
  if (!startResponse.ok) throw new Error(session.error || `GitHub login could not start (${startResponse.status})`);
  console.log(`Open ${session.verificationUri} and enter code ${session.userCode}`);
  const deadline = Date.now() + session.expiresIn * 1000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, session.interval * 1000));
    const response = await fetch(LICENSE_URL.replace(/\/run-pro$/, "/github/poll"), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sessionId: session.sessionId }) });
    const result = await response.json().catch(() => ({}));
    if (response.ok && result.authenticated && result.githubGrant) { console.log(`Signed in as ${result.githubLogin}`); return result.githubGrant; }
    if (response.status === 202) { await new Promise((resolve) => setTimeout(resolve, Math.max(0, result.waitSeconds - session.interval) * 1000)); continue; }
    throw new Error(result.error || `GitHub login failed (${response.status})`);
  }
  throw new Error("GitHub login timed out; run `secpac pro login` again");
}

/**
 * SET PASSWORD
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
 * VIEW SECRETS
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
 * LIST KEYS ONLY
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
 * GET SINGLE KEY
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
 * ADMIN MODE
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

/**
 * CLI ROUTER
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

    case "pro":
      try {
        if (arg === "activate") {
          await activatePro();
        } else if (arg === "status") {
          const lic = loadLicense();
          const res = await fetch(LICENSE_URL, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${lic.deviceToken}` }, body: JSON.stringify({ deviceId: lic.deviceId, action: "verify" }) });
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
  secpac pro activate      -> activate a Pro key
  secpac pro activate --sponsor -> activate from a paid GitHub Sponsors tier
  secpac pro activate --owner-key -> read your local owner key file
  secpac pro status        -> show saved Pro license details
  secpac pro [action]      -> verify/run Pro action (default: verify)
      `);
  }
}

main();
