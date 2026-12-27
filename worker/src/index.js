const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}

async function digest(value) {
  const bytes = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sign(payload, secret) {
  const body = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(body));
  return `${body}.${toBase64Url(mac)}`;
}

async function verify(token, secret) {
  const [body, signature, extra] = String(token || "").split(".");
  if (!body || !signature || extra) return null;
  const expected = await signBody(body, secret);
  if (signature !== expected) return null;
  try {
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(body.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
}

async function signBody(body, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toBase64Url(await crypto.subtle.sign("HMAC", key, encoder.encode(body)));
}

function readKeys(raw) {
  try {
    const parsed = JSON.parse(raw || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return json({ error: "POST required" }, 405);
    if (!env.LICENSE_SIGNING_SECRET || !env.LICENSES) return json({ error: "License service is not configured" }, 503);
    const url = new URL(request.url);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400); }

    if (url.pathname === "/activate") {
      const key = typeof body.licenseKey === "string" ? body.licenseKey.trim() : "";
      const deviceId = typeof body.deviceId === "string" ? body.deviceId : "";
      const entitlement = readKeys(env.SECPAC_KEYS)[key];
      if (!key || !deviceId || !entitlement || entitlement.enabled === false) return json({ error: "License key is invalid or disabled" }, 403);
      const maxSeats = Number(entitlement.maxSeats);
      if (!Number.isInteger(maxSeats) || maxSeats < 1) return json({ error: "License entitlement is misconfigured" }, 500);
      const licenseId = await digest(key);
      const stub = env.LICENSES.get(env.LICENSES.idFromName(licenseId));
      const claim = await stub.fetch("https://license.internal/claim", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId, plan: entitlement.plan, expiresAt: entitlement.expiresAt || null, maxSeats, oneTime: entitlement.oneTime === true, bypassEviction: entitlement.bypassEviction === true })
      });
      const result = await claim.json();
      if (!claim.ok) return json(result, claim.status);
      const deviceToken = await sign({ licenseId, deviceId }, env.LICENSE_SIGNING_SECRET);
      return json({ deviceToken, plan: result.plan, expiresAt: result.expiresAt, maxSeats: result.maxSeats });
    }

    if (!["/run-pro", "/github/start", "/github/poll"].includes(url.pathname)) return json({ error: "Not found" }, 404);
    const token = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "") || body.deviceToken;
    const claims = await verify(token, env.LICENSE_SIGNING_SECRET);
    if (!claims?.licenseId || !claims?.deviceId || claims.deviceId !== body.deviceId) return json({ error: "Invalid device token" }, 401);
    let activeEntitlement;
    for (const [key, value] of Object.entries(readKeys(env.SECPAC_KEYS))) {
      if (await digest(key) === claims.licenseId) { activeEntitlement = value; break; }
    }
    if (!activeEntitlement || activeEntitlement.enabled === false) return json({ error: "License is disabled or no longer configured" }, 403);
    if (activeEntitlement.expiresAt && Date.parse(activeEntitlement.expiresAt) <= Date.now()) return json({ error: "License expired" }, 403);
    const stub = env.LICENSES.get(env.LICENSES.idFromName(claims.licenseId));

    if (url.pathname === "/github/start") {
      if (!env.GITHUB_CLIENT_ID) return json({ error: "GitHub sign-in is not configured" }, 503);
      if (!activeEntitlement.githubLogin) return json({ error: "This license has no GitHub account binding" }, 403);
      const started = await fetch("https://github.com/login/device/code", {
        method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, scope: "read:user" })
      });
      const device = await started.json().catch(() => ({}));
      if (!started.ok || !device.device_code || !device.user_code) return json({ error: device.error_description || "GitHub device sign-in could not start" }, 502);
      const saved = await stub.fetch("https://license.internal/github-start", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: claims.deviceId, deviceCode: device.device_code, interval: device.interval || 5, expiresIn: device.expires_in || 900, expectedLogin: activeEntitlement.githubLogin })
      });
      if (!saved.ok) return new Response(saved.body, { status: saved.status, headers: { "content-type": "application/json" } });
      const session = await saved.json();
      return json({ sessionId: session.sessionId, userCode: device.user_code, verificationUri: device.verification_uri || "https://github.com/login/device", interval: device.interval || 5, expiresIn: device.expires_in || 900 });
    }

    if (url.pathname === "/github/poll") {
      const sessionResponse = await stub.fetch("https://license.internal/github-session", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId: claims.deviceId, sessionId: body.sessionId })
      });
      if (!sessionResponse.ok) return new Response(sessionResponse.body, { status: sessionResponse.status, headers: { "content-type": "application/json" } });
      const session = await sessionResponse.json();
      if (Date.now() < session.nextPollAt) return json({ pending: true, waitSeconds: Math.ceil((session.nextPollAt - Date.now()) / 1000) }, 202);
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, device_code: session.deviceCode, grant_type: "urn:ietf:params:oauth:grant-type:device_code" })
      });
      const auth = await tokenResponse.json().catch(() => ({}));
      if (auth.error === "authorization_pending") {
        await stub.fetch("https://license.internal/github-wait", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sessionId: body.sessionId, waitSeconds: session.interval }) });
        return json({ pending: true, waitSeconds: session.interval }, 202);
      }
      if (auth.error === "slow_down") {
        await stub.fetch("https://license.internal/github-wait", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ sessionId: body.sessionId, waitSeconds: session.interval + 5 }) });
        return json({ pending: true, waitSeconds: session.interval + 5 }, 202);
      }
      if (!auth.access_token) return json({ error: auth.error_description || "GitHub sign-in failed; start a new login" }, 403);
      const githubUserResponse = await fetch("https://api.github.com/user", { headers: { "Authorization": `Bearer ${auth.access_token}`, "Accept": "application/vnd.github+json", "User-Agent": "secpac-license-worker" } });
      const githubUser = await githubUserResponse.json().catch(() => ({}));
      if (!githubUserResponse.ok || String(githubUser.login || "").toLowerCase() !== String(activeEntitlement.githubLogin).toLowerCase()) return json({ error: "Signed-in GitHub account does not match this license" }, 403);
      const linked = await stub.fetch("https://license.internal/github-confirm", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ deviceId: claims.deviceId, sessionId: body.sessionId, githubLogin: githubUser.login }) });
      if (!linked.ok) return new Response(linked.body, { status: linked.status, headers: { "content-type": "application/json" } });
      return json({ authenticated: true, githubLogin: githubUser.login });
    }

    const action = body.action || "verify";
    if (!["verify", "bypass-eviction"].includes(action)) return json({ error: "Unsupported Pro action" }, 400);
    if (action === "bypass-eviction" && activeEntitlement.bypassEviction !== true) return json({ error: "This plan does not include bypassEviction" }, 403);
    const checked = await stub.fetch("https://license.internal/verify", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ deviceId: claims.deviceId, action, expectedGithubLogin: activeEntitlement.githubLogin || null })
    });
    return new Response(checked.body, { status: checked.status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }
};

export class LicenseRecord {
  constructor(state) { this.state = state; }

  async fetch(request) {
    const body = await request.json();
    const current = await this.state.storage.get("entitlement");
    if (new URL(request.url).pathname === "/claim") {
      const devices = new Set(current?.devices || []);
      if (!devices.has(body.deviceId) && devices.size >= body.maxSeats) return json({ error: "Seat limit reached" }, 409);
      devices.add(body.deviceId);
      if (body.oneTime && devices.size > 0 && !devices.has(body.deviceId)) return json({ error: "This one-time key is already activated" }, 409);
      const entitlement = { plan: body.plan, expiresAt: body.expiresAt, maxSeats: body.maxSeats, oneTime: body.oneTime === true || current?.oneTime === true, bypassEviction: body.bypassEviction, devices: [...devices] };
      await this.state.storage.put("entitlement", entitlement);
      return json(entitlement);
    }

    if (new URL(request.url).pathname === "/github-start") {
      const sessionId = crypto.randomUUID();
      await this.state.storage.put(`github:${sessionId}`, { deviceId: body.deviceId, deviceCode: body.deviceCode, interval: body.interval, expiresAt: Date.now() + body.expiresIn * 1000, expectedLogin: body.expectedLogin, nextPollAt: 0 });
      return json({ sessionId });
    }

    if (new URL(request.url).pathname === "/github-session") {
      const session = await this.state.storage.get(`github:${body.sessionId}`);
      if (!session || session.deviceId !== body.deviceId || session.expiresAt <= Date.now()) return json({ error: "GitHub login session expired; start again" }, 403);
      return json(session);
    }

    if (new URL(request.url).pathname === "/github-wait") {
      const session = await this.state.storage.get(`github:${body.sessionId}`);
      if (!session || session.expiresAt <= Date.now()) return json({ error: "GitHub login session expired; start again" }, 403);
      session.nextPollAt = Date.now() + body.waitSeconds * 1000;
      await this.state.storage.put(`github:${body.sessionId}`, session);
      return json({ ok: true });
    }

    if (new URL(request.url).pathname === "/github-confirm") {
      const session = await this.state.storage.get(`github:${body.sessionId}`);
      if (!session || session.deviceId !== body.deviceId || session.expiresAt <= Date.now() || String(session.expectedLogin).toLowerCase() !== String(body.githubLogin).toLowerCase()) return json({ error: "GitHub account does not match this license" }, 403);
      const entitlement = await this.state.storage.get("entitlement");
      if (!entitlement || !entitlement.devices.includes(body.deviceId)) return json({ error: "Device is not activated" }, 403);
      entitlement.githubLogin = body.githubLogin;
      await this.state.storage.put("entitlement", entitlement);
      await this.state.storage.delete(`github:${body.sessionId}`);
      return json({ authenticated: true });
    }

    if (!current || !current.devices.includes(body.deviceId)) return json({ error: "Device is not activated" }, 403);
    if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) return json({ error: "License expired" }, 403);
    if (body.expectedGithubLogin && String(current.githubLogin || "").toLowerCase() !== String(body.expectedGithubLogin).toLowerCase()) return json({ error: "GitHub account has not been linked; run `secpac pro login`" }, 403);
    if (body.action === "bypass-eviction" && current.bypassEviction !== true) return json({ error: "This plan does not include bypassEviction" }, 403);
    return json({ active: true, plan: current.plan, expiresAt: current.expiresAt, maxSeats: current.maxSeats, bypassEviction: current.bypassEviction, action: body.action || "verify" });
  }
}
