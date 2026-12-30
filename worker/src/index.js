const encoder = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });
}

function corsHeaders(request) {
  const origin = request.headers.get("origin") || "*";
  return {
    "access-control-allow-origin": origin,
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "content-type, authorization, stripe-signature"
  };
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

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function verifyStripeSignature(rawBody, header, secret, toleranceSec = 300) {
  if (!header || !secret) return false;
  const parts = header.split(",").reduce((acc, part) => {
    const [k, v] = part.split("=");
    if (k && v) acc[k.trim()] = v.trim();
    return acc;
  }, {});
  const timestamp = Number(parts.t);
  const expectedSig = parts.v1;
  if (!Number.isFinite(timestamp) || !expectedSig) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > toleranceSec) return false;

  const signedPayload = `${timestamp}.${rawBody}`;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(signedPayload));
  const computedHex = [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return timingSafeEqualHex(computedHex.toLowerCase(), expectedSig.toLowerCase());
}

function mapStripeTier(session) {
  const metaTier = String(session?.metadata?.tier || session?.metadata?.plan || "").toLowerCase();
  const amount = Number(session?.amount_total);
  const now = Date.now();
  const addDays = (days) => new Date(now + days * 24 * 60 * 60 * 1000).toISOString();

  if (metaTier === "lifetime" || amount === 299900) {
    return { plan: "lifetime", maxSeats: 100, cloudEnabled: true, bypassEviction: true, oneTime: true, expiresAt: null };
  }
  if (metaTier === "enterprise" || amount === 8300) {
    return { plan: "enterprise", maxSeats: 100, cloudEnabled: true, bypassEviction: true, oneTime: false, expiresAt: null };
  }
  if (metaTier === "pro-bundle-35-week" || amount === 7000) {
    return { plan: "pro-bundle-35-week", maxSeats: 1, cloudEnabled: true, bypassEviction: false, oneTime: true, expiresAt: addDays(35 * 7) };
  }
  if (metaTier === "pro-pass-5-week" || amount === 1000) {
    return { plan: "pro-pass-5-week", maxSeats: 1, cloudEnabled: true, bypassEviction: false, oneTime: true, expiresAt: addDays(5 * 7) };
  }
  return { plan: metaTier || "pro-plus", maxSeats: 1, cloudEnabled: true, bypassEviction: false, oneTime: false, expiresAt: null };
}

async function getOrCreateKey(env, { paymentRef, email, plan, maxSeats, cloudEnabled, bypassEviction, oneTime, expiresAt }) {
  const dedupeKey = `payment:${paymentRef}`;
  const existingKey = await env.KEYS.get(dedupeKey);
  if (existingKey) {
    const raw = await env.KEYS.get(existingKey);
    let record = null;
    try { record = raw ? JSON.parse(raw) : null; } catch {}
    return { key: existingKey, record, created: false };
  }

  const key = `secpac_live_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const record = {
    enabled: true,
    status: "active",
    email: email || null,
    plan,
    maxSeats,
    cloudEnabled: cloudEnabled !== false,
    bypassEviction: bypassEviction === true,
    oneTime: oneTime === true,
    expiresAt: expiresAt || null,
    paymentRef,
    createdAt: new Date().toISOString()
  };

  await env.KEYS.put(key, JSON.stringify(record));
  await env.KEYS.put(dedupeKey, key);
  return { key, record, created: true };
}

async function sendBackupEmail(env, { to, key, record }) {
  if (!env.RESEND_API_KEY || !to) return { sent: false, reason: "missing_config" };
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from: "SECPAC <licenses@secpac.dev>",
      to: [to],
      subject: "Your SECPAC License Key",
      text: [
        "Thanks for your SECPAC purchase.",
        "",
        `License Key: ${key}`,
        `Plan: ${record.plan}`,
        `Seats: ${record.maxSeats}`,
        `Expires: ${record.expiresAt || "Never"}`,
        `Reference: ${record.paymentRef}`
      ].join("\n")
    })
  });
  return { sent: res.ok, status: res.status };
}

async function lookupLicenseByKey(env, key) {
  if (!key) return null;
  if (env.KEYS) {
    const raw = await env.KEYS.get(key);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") return parsed;
      } catch {}
    }
  }
  const legacy = readKeys(env.SECPAC_KEYS)[key];
  return legacy || null;
}

async function findLicenseByDigest(env, targetDigest) {
  if (env.KEYS) {
    let cursor;
    do {
      const page = await env.KEYS.list({ cursor });
      for (const item of page.keys) {
        if (item.name.startsWith("payment:")) continue;
        if (await digest(item.name) === targetDigest) {
          const raw = await env.KEYS.get(item.name);
          try {
            const parsed = JSON.parse(raw || "null");
            if (parsed) return parsed;
          } catch {}
        }
      }
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
  }
  for (const [key, value] of Object.entries(readKeys(env.SECPAC_KEYS))) {
    if (await digest(key) === targetDigest) return value;
  }
  return null;
}

// These amounts match the published GitHub Sponsors tiers. Custom-amount
// sponsorships are intentionally ignored so a supporter cannot select a
// custom price and receive a paid plan.
function sponsorTier(tier) {
  if (!tier || tier.is_custom_amount === true) return null;
  const cents = Number(tier.monthly_price_in_cents);
  const oneTime = tier.is_one_time === true;
  const tiers = {
    "false:500": { plan: "pro-starter", maxSeats: 1, oneTime: false },
    "false:1000": { plan: "pro-plus", maxSeats: 1, oneTime: false },
    "false:8300": { plan: "enterprise", maxSeats: 100, oneTime: false },
    "true:1000": { plan: "pro-pass-5-week", maxSeats: 1, oneTime: true, durationWeeks: 5 },
    "true:7000": { plan: "pro-bundle-35-week", maxSeats: 1, oneTime: true, durationWeeks: 35 },
    "true:299900": { plan: "lifetime", maxSeats: 100, oneTime: true }
  };
  return tiers[`${oneTime}:${cents}`] || null;
}

async function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  const match = /^sha256=([0-9a-f]{64})$/i.exec(signatureHeader || "");
  if (!match || !secret) return false;
  const signature = Uint8Array.from(match[1].match(/../g), (byte) => parseInt(byte, 16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("HMAC", key, signature, rawBody);
}

async function processSponsorWebhook(request, env) {
  if (request.method !== "POST") return json({ error: "POST required" }, 405);
  if (!env.WEBHOOK_SECRET) return json({ error: "Sponsor webhook is not configured" }, 503);
  const rawBody = await request.arrayBuffer();
  if (!await verifyWebhookSignature(rawBody, request.headers.get("x-hub-signature-256"), env.WEBHOOK_SECRET)) {
    return json({ error: "Invalid webhook signature" }, 401);
  }

  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(rawBody)); } catch { return json({ error: "Invalid JSON" }, 400); }
  const event = request.headers.get("x-github-event");
  if (event === "ping") return json({ ok: true });
  if (event !== "sponsorship") return json({ ok: true, ignored: true });

  const sponsorship = payload.sponsorship;
  const sponsorLogin = sponsorship?.sponsor?.login;
  const sponsorableLogin = sponsorship?.sponsorable?.login;
  if (!sponsorLogin || String(sponsorableLogin || "").toLowerCase() !== "aarham-super") {
    return json({ error: "Sponsorship is missing the expected accounts" }, 400);
  }
  const licenseId = await digest(`sponsor:${String(sponsorLogin).toLowerCase()}`);
  const stub = env.LICENSES.get(env.LICENSES.idFromName(`sponsor:${licenseId}`));
  const action = payload.action;

  if (action === "cancelled") {
    const response = await stub.fetch("https://license.internal/sponsor-revoke", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ githubLogin: sponsorLogin }) });
    return new Response(response.body, { status: response.status, headers: { "content-type": "application/json" } });
  }
  if (action === "pending_cancellation") {
    const effectiveDate = Date.parse(payload.effective_date || "");
    if (!Number.isFinite(effectiveDate)) return json({ error: "Cancellation is missing its effective date" }, 400);
    const expiresAt = new Date(effectiveDate).toISOString();
    const response = await stub.fetch("https://license.internal/sponsor-expiry", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ githubLogin: sponsorLogin, expiresAt }) });
    return new Response(response.body, { status: response.status, headers: { "content-type": "application/json" } });
  }
  if (!["created", "tier_changed"].includes(action)) return json({ ok: true, ignored: true });

  const tier = sponsorship.tier;
  const plan = sponsorTier(tier);
  if (!plan) return json({ error: "This sponsorship tier is not configured for SECPAC Pro" }, 400);
  const createdAt = Date.parse(sponsorship.created_at);
  if (!Number.isFinite(createdAt)) return json({ error: "Sponsorship creation time is invalid" }, 400);
  const expiresAt = plan.durationWeeks ? new Date(createdAt + plan.durationWeeks * 7 * 24 * 60 * 60 * 1000).toISOString() : null;
  const entitlement = {
    enabled: true,
    githubLogin: sponsorLogin,
    plan: plan.plan,
    maxSeats: plan.maxSeats,
    oneTime: plan.oneTime,
    expiresAt,
    bypassEviction: false
  };
  const response = await stub.fetch("https://license.internal/sponsor-upsert", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(entitlement)
  });
  return new Response(response.body, { status: response.status, headers: { "content-type": "application/json" } });
}

async function handleStripeWebhook(request, env) {
  if (request.method !== "POST") return json({ error: "POST required" }, 405);
  if (!env.STRIPE_WEBHOOK_SECRET || !env.KEYS) return json({ error: "Stripe webhook is not configured" }, 503);

  const rawBody = await request.text();
  const sigHeader = request.headers.get("stripe-signature");
  if (!await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET)) {
    return json({ error: "Invalid Stripe webhook signature" }, 401);
  }

  let event;
  try { event = JSON.parse(rawBody); } catch { return json({ error: "Invalid JSON" }, 400); }
  if (event.type !== "checkout.session.completed") return json({ ok: true, ignored: true, type: event.type });

  const session = event.data?.object || {};
  if (session.payment_status && session.payment_status !== "paid") {
    return json({ ok: true, pending: true });
  }

  const email = session.customer_details?.email || session.customer_email || null;
  const tierConfig = mapStripeTier(session);
  const { key, record } = await getOrCreateKey(env, {
    paymentRef: session.id,
    email,
    ...tierConfig
  });

  const emailResult = await sendBackupEmail(env, { to: email, key, record });
  return json({ ok: true, paymentRef: session.id, emailSent: emailResult.sent });
}

async function handleClaimKey(request, env) {
  const cors = corsHeaders(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") return json({ error: "POST required" }, 405, cors);
  if (!env.STRIPE_SECRET_KEY || !env.KEYS) return json({ error: "License claim service is not configured" }, 503, cors);

  let body;
  try { body = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400, cors); }

  const sessionId = typeof body?.session_id === "string" ? body.session_id.trim() : "";
  if (!sessionId || !/^cs_(test|live)_[A-Za-z0-9_]+$/.test(sessionId)) {
    return json({ error: "Valid session_id is required" }, 400, cors);
  }

  const stripeRes = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}`, {
    headers: { "Authorization": `Bearer ${env.STRIPE_SECRET_KEY}` }
  });
  const session = await stripeRes.json().catch(() => ({}));
  if (!stripeRes.ok) {
    return json({ error: session?.error?.message || "Unable to verify Stripe checkout session" }, 400, cors);
  }
  if (session.payment_status !== "paid") {
    return json({ error: "Checkout session is not paid yet", payment_status: session.payment_status }, 409, cors);
  }

  const email = session.customer_details?.email || session.customer_email || null;
  const tierConfig = mapStripeTier(session);
  const { key, record } = await getOrCreateKey(env, {
    paymentRef: session.id,
    email,
    ...tierConfig
  });

  return json({
    key,
    plan: record.plan,
    maxSeats: record.maxSeats,
    expiresAt: record.expiresAt,
    email
  }, 200, cors);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/claim-key") {
      return handleClaimKey(request, env);
    }
    if (url.pathname === "/api/webhook") {
      return handleStripeWebhook(request, env);
    }
    if (url.pathname === "/webhook") {
      if (!env.LICENSES) return json({ error: "License service is not configured" }, 503);
      return processSponsorWebhook(request, env);
    }
    if (request.method !== "POST") return json({ error: "POST required" }, 405);
    if (!env.LICENSE_SIGNING_SECRET || !env.LICENSES) return json({ error: "License service is not configured" }, 503);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400); }

    if (url.pathname === "/github/start") {
      if (!env.GITHUB_CLIENT_ID) return json({ error: "GitHub sign-in is not configured" }, 503);
      const started = await fetch("https://github.com/login/device/code", { method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" }, body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, scope: "read:user" }) });
      const device = await started.json().catch(() => ({}));
      if (!started.ok || !device.device_code || !device.user_code) return json({ error: device.error_description || "GitHub device sign-in could not start" }, 502);
      const sessionId = crypto.randomUUID();
      const stub = env.LICENSES.get(env.LICENSES.idFromName(`github-preauth:${sessionId}`));
      await stub.fetch("https://license.internal/preauth-start", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ deviceCode: device.device_code, interval: device.interval || 5, expiresIn: device.expires_in || 900 }) });
      return json({ sessionId, userCode: device.user_code, verificationUri: device.verification_uri || "https://github.com/login/device", interval: device.interval || 5, expiresIn: device.expires_in || 900 });
    }

    if (url.pathname === "/github/poll") {
      if (!env.GITHUB_CLIENT_ID) return json({ error: "GitHub sign-in is not configured" }, 503);
      const stub = env.LICENSES.get(env.LICENSES.idFromName(`github-preauth:${body.sessionId}`));
      const stored = await stub.fetch("https://license.internal/preauth-session", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      if (!stored.ok) return new Response(stored.body, { status: stored.status, headers: { "content-type": "application/json" } });
      const session = await stored.json();
      if (Date.now() < session.nextPollAt) return json({ pending: true, waitSeconds: Math.ceil((session.nextPollAt - Date.now()) / 1000) }, 202);
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", { method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" }, body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, device_code: session.deviceCode, grant_type: "urn:ietf:params:oauth:grant-type:device_code" }) });
      const auth = await tokenResponse.json().catch(() => ({}));
      if (auth.error === "authorization_pending" || auth.error === "slow_down") {
        const waitSeconds = session.interval + (auth.error === "slow_down" ? 5 : 0);
        await stub.fetch("https://license.internal/preauth-wait", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ waitSeconds }) });
        return json({ pending: true, waitSeconds }, 202);
      }
      if (!auth.access_token) return json({ error: auth.error_description || "GitHub sign-in failed; start again" }, 403);
      const userResponse = await fetch("https://api.github.com/user", { headers: { "Authorization": `Bearer ${auth.access_token}`, "Accept": "application/vnd.github+json", "User-Agent": "secpac-license-worker" } });
      const user = await userResponse.json().catch(() => ({}));
      if (!userResponse.ok || !user.login) return json({ error: "GitHub did not confirm the signed-in account" }, 502);
      await stub.fetch("https://license.internal/preauth-consume", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      return json({ authenticated: true, githubLogin: user.login, githubGrant: await sign({ scope: "license-activation", githubLogin: user.login, expiresAt: Date.now() + 5 * 60 * 1000, nonce: crypto.randomUUID() }, env.LICENSE_SIGNING_SECRET) });
    }

    if (url.pathname === "/activate") {
      const key = typeof body.licenseKey === "string"
        ? body.licenseKey.trim()
        : (typeof body.key === "string" ? body.key.trim() : "");
      const deviceId = typeof body.deviceId === "string" ? body.deviceId : "";
      const githubGrant = body.githubGrant ? await verify(body.githubGrant, env.LICENSE_SIGNING_SECRET) : null;
      const validGrant = githubGrant && githubGrant.scope === "license-activation" && githubGrant.expiresAt > Date.now();
      if (!deviceId) return json({ error: "deviceId is required" }, 400);

      let entitlement;
      let licenseId;
      let stub;
      let githubLogin = validGrant ? githubGrant.githubLogin : null;

      if (key) {
        entitlement = await lookupLicenseByKey(env, key);
        if (!entitlement || entitlement.enabled === false) return json({ error: "License key is invalid or disabled" }, 403);
        if (entitlement.githubLogin) {
          if (!validGrant) return json({ error: "Sign in with GitHub before activating this key" }, 403);
          if (String(githubGrant.githubLogin).toLowerCase() !== String(entitlement.githubLogin).toLowerCase()) {
            return json({ error: "Sign in with the GitHub account assigned to this key before activating it" }, 403);
          }
          githubLogin = githubGrant.githubLogin;
        }
        licenseId = await digest(key);
        stub = env.LICENSES.get(env.LICENSES.idFromName(licenseId));
      } else {
        if (!validGrant) return json({ error: "Sign in with GitHub before activating Pro" }, 403);
        licenseId = await digest(`sponsor:${String(githubGrant.githubLogin).toLowerCase()}`);
        stub = env.LICENSES.get(env.LICENSES.idFromName(`sponsor:${licenseId}`));
        const recordResponse = await stub.fetch("https://license.internal/entitlement", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
        if (!recordResponse.ok) return json({ error: "No active SECPAC Sponsor tier was found for this GitHub account" }, 403);
        entitlement = await recordResponse.json();
        if (entitlement.enabled !== true || String(entitlement.githubLogin || "").toLowerCase() !== String(githubGrant.githubLogin).toLowerCase()) {
          return json({ error: "No active SECPAC Sponsor tier was found for this GitHub account" }, 403);
        }
      }

      const maxSeats = Number(entitlement.maxSeats);
      if (!Number.isInteger(maxSeats) || maxSeats < 1) return json({ error: "License entitlement is misconfigured" }, 500);
      const claim = await stub.fetch("https://license.internal/claim", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId, plan: entitlement.plan, expiresAt: entitlement.expiresAt || null, maxSeats, oneTime: entitlement.oneTime === true, githubLogin, bypassEviction: entitlement.bypassEviction === true })
      });
      const result = await claim.json();
      if (!claim.ok) return json(result, claim.status);
      const deviceToken = await sign({ licenseId, deviceId, githubLogin }, env.LICENSE_SIGNING_SECRET);
      return json({ deviceToken, plan: result.plan, expiresAt: result.expiresAt, maxSeats: result.maxSeats, githubLogin });
    }

    if (url.pathname !== "/run-pro") return json({ error: "Not found" }, 404);
    const token = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "") || body.deviceToken;
    const claims = await verify(token, env.LICENSE_SIGNING_SECRET);
    if (!claims?.licenseId || !claims?.deviceId || claims.deviceId !== body.deviceId) return json({ error: "Invalid device token" }, 401);
    let activeEntitlement = await findLicenseByDigest(env, claims.licenseId);
    const sponsorLicenseId = await digest(`sponsor:${String(claims.githubLogin || "").toLowerCase()}`);
    if (!activeEntitlement && claims.githubLogin && sponsorLicenseId === claims.licenseId) {
      const sponsorStub = env.LICENSES.get(env.LICENSES.idFromName(`sponsor:${claims.licenseId}`));
      const response = await sponsorStub.fetch("https://license.internal/entitlement", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      if (response.ok) activeEntitlement = await response.json();
    }
    if (!activeEntitlement || activeEntitlement.enabled === false) return json({ error: "License is disabled or no longer configured" }, 403);
    if (activeEntitlement.expiresAt && Date.parse(activeEntitlement.expiresAt) <= Date.now()) return json({ error: "License expired" }, 403);
    const stub = env.LICENSES.get(env.LICENSES.idFromName(claims.licenseId));
    const recordStub = claims.githubLogin && sponsorLicenseId === claims.licenseId
      ? env.LICENSES.get(env.LICENSES.idFromName(`sponsor:${claims.licenseId}`))
      : stub;

    const action = body.action || "verify";
    if (!["verify", "bypass-eviction"].includes(action)) return json({ error: "Unsupported Pro action" }, 400);
    if (action === "bypass-eviction" && activeEntitlement.bypassEviction !== true) return json({ error: "This plan does not include bypassEviction" }, 403);
    const checked = await recordStub.fetch("https://license.internal/verify", {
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
      const entitlement = { plan: body.plan, expiresAt: body.expiresAt, maxSeats: body.maxSeats, oneTime: body.oneTime === true || current?.oneTime === true, githubLogin: body.githubLogin, bypassEviction: body.bypassEviction, devices: [...devices] };
      await this.state.storage.put("entitlement", entitlement);
      return json(entitlement);
    }

    if (new URL(request.url).pathname === "/entitlement") {
      if (!current) return json({ error: "No entitlement" }, 404);
      if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) {
        current.enabled = false;
        await this.state.storage.put("entitlement", current);
      }
      return json(current);
    }

    if (new URL(request.url).pathname === "/sponsor-upsert") {
      const next = { ...body, devices: current?.devices || [] };
      await this.state.storage.put("entitlement", next);
      return json({ ok: true });
    }

    if (new URL(request.url).pathname === "/sponsor-expiry") {
      if (!current || String(current.githubLogin || "").toLowerCase() !== String(body.githubLogin || "").toLowerCase()) return json({ error: "Sponsor entitlement not found" }, 404);
      current.expiresAt = body.expiresAt;
      await this.state.storage.put("entitlement", current);
      return json({ ok: true });
    }

    if (new URL(request.url).pathname === "/sponsor-revoke") {
      if (!current || String(current.githubLogin || "").toLowerCase() !== String(body.githubLogin || "").toLowerCase()) return json({ error: "Sponsor entitlement not found" }, 404);
      current.enabled = false;
      await this.state.storage.put("entitlement", current);
      return json({ ok: true });
    }

    if (new URL(request.url).pathname === "/preauth-start") {
      await this.state.storage.put("preauth", { deviceCode: body.deviceCode, interval: body.interval, expiresAt: Date.now() + body.expiresIn * 1000, nextPollAt: 0 });
      return json({ ok: true });
    }
    if (new URL(request.url).pathname === "/preauth-session") {
      const session = await this.state.storage.get("preauth");
      if (!session || session.expiresAt <= Date.now() || session.consumed) return json({ error: "GitHub login expired; run activation again" }, 403);
      return json(session);
    }
    if (new URL(request.url).pathname === "/preauth-wait") {
      const session = await this.state.storage.get("preauth");
      if (!session || session.expiresAt <= Date.now()) return json({ error: "GitHub login expired" }, 403);
      session.nextPollAt = Date.now() + body.waitSeconds * 1000;
      await this.state.storage.put("preauth", session);
      return json({ ok: true });
    }
    if (new URL(request.url).pathname === "/preauth-consume") {
      const session = await this.state.storage.get("preauth");
      if (!session || session.expiresAt <= Date.now()) return json({ error: "GitHub login expired" }, 403);
      session.consumed = true;
      await this.state.storage.put("preauth", session);
      return json({ ok: true });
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