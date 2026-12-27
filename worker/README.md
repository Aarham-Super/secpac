# SECPAC license Worker

This Worker keeps the raw activation keys in Cloudflare secrets and stores only entitlement metadata and device IDs in a Durable Object. The npm and Python CLIs send an entered key only to `/activate` over HTTPS, then save the signed device token under the user's home directory.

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

- `POST /activate` accepts a license key and device ID, checks `SECPAC_KEYS`, and claims one of that plan's seats in a Durable Object.
- `POST /run-pro` verifies the signed device token and checks the server-side entitlement and expiry on every request. The `bypass-eviction` action succeeds only when `bypassEviction` is true in the stored entitlement.
- If an entitlement has `githubLogin`, `secpac pro login` completes GitHub's device flow and the Worker checks that account on every Pro request.
- A key disabled or removed from `SECPAC_KEYS` is rejected on subsequent verification.

GitHub Sponsors payments do not currently call this Worker automatically. Confirm payment and provision or disable the corresponding record in `SECPAC_KEYS` manually. The CLI and Worker cannot independently confirm GitHub account billing status.
