# SECPAC license Worker

This Worker keeps owner/manual activation keys in Cloudflare secrets and stores entitlement metadata and device IDs in a Durable Object. GitHub Sponsors purchases are granted automatically from signed sponsorship webhooks. Sponsors activate by signing in to the same GitHub account that made the sponsorship; no Pro key is shown or passed around.

## Configure private secrets

`SECPAC_KEYS` is a JSON object whose keys are raw license strings. Do not put this JSON in Git, a package, an issue, or a CLI argument. Each value uses this shape:

```json
{
  "plan": "pro-starter",
  "maxSeats": 1,
  "githubLogin": "your-github-username",
  "expiresAt": "2027-06-01T00:00:00Z",
  "bypassEviction": false,
  "enabled": true
}
```

Use `expiresAt: null` for a non-expiring entitlement. A no-charge owner lifetime entitlement is an ordinary server-side record with `plan: "lifetime"`, `maxSeats: 1`, `oneTime: true`, `expiresAt: null`, `bypassEviction: false`, and `enabled: true`. It has no payment requirement. Set `bypassEviction` to `true` only for an entitlement that includes that capability. A one-time key can be re-used by its already-bound device, but a different device is rejected.

The owner files are already generated privately under `%USERPROFILE%\.secpac`. From PowerShell, load the secret values from those files without printing them, then deploy the Worker:

```powershell
$workerConfig = 'C:\AARHAM\secpac\worker\wrangler.toml'
Get-Content -Raw "$env:USERPROFILE\.secpac\worker-secpac-keys.json" | npx wrangler secret put SECPAC_KEYS --config $workerConfig
Get-Content -Raw "$env:USERPROFILE\.secpac\license-signing-secret.txt" | npx wrangler secret put LICENSE_SIGNING_SECRET --config $workerConfig
npx wrangler deploy --config $workerConfig
```

These commands need your Cloudflare login and deploy the Worker to the account shown by Wrangler. They update the backend at `https://secpac-license.secpac.workers.dev/`.

## Routes

- `POST /github/start` and `/github/poll` perform GitHub device sign-in and return a short-lived signed grant. The grant contains the authenticated login, not a GitHub access token.
- `POST /activate` requires that grant. It either checks a manually provisioned key against the assigned GitHub login or grants the authenticated sponsor's active entitlement, then claims a seat in a Durable Object.
- `POST /run-pro` verifies the signed device token and checks the server-side entitlement and expiry on every request. The `bypass-eviction` action succeeds only when `bypassEviction` is true in the stored entitlement.
- Pro requests require the account bound to the entitlement; another GitHub login cannot redeem its key.
- A key disabled or removed from `SECPAC_KEYS` is rejected on subsequent verification.
- `POST /webhook` validates GitHub's `X-Hub-Signature-256` using the `WEBHOOK_SECRET` Cloudflare secret. It accepts only the `sponsorship` event for `Aarham-Super`, ignores custom amounts and unknown tiers, and maps the published tier price/frequency to an entitlement.
- A completed monthly sponsorship activates Pro. A `pending_cancellation` event sets access to end at GitHub's `effective_date`; the `cancelled` event disables it. One-time passes expire automatically (the current published $10 tier is 5 weeks and the $70 tier is 35 weeks). Lifetime is non-expiring. Each entitlement is tied to the purchaser's GitHub login and seat limit.

The Sponsors webhook must subscribe to the `sponsorship` event and use the same secret configured as `WEBHOOK_SECRET` in Cloudflare. The webhook signature protects against forged purchase notices; `created` sponsorship events are emitted after payment processing. Activation is `secpac pro activate --sponsor` (npm or Python). To inspect or manually disable sponsor entitlements, use the Cloudflare Durable Object storage tools; never put purchaser keys in source or packages.
