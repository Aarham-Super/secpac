# SECPAC

Secure Environment Config & Protected Access Controller — a lightweight, structured alternative to `.env` for **Node.js and Python**. Keep your config workflow consistent across CLI and app code, with optional password gating, key-only inspection, and `.secpacignore` rules.

## Links & Community

- Reddit: `r/secpac` (feature requests, bug reports, security chat)
- npm (Node.js): https://www.npmjs.com/package/secpac
- PyPI (Python): https://pypi.org/project/secpac/
- GitHub: https://github.com/Aarham-Super/secpac

## What It Does

Manage API keys, database URLs, tokens, and runtime flags from one `.secpac` file instead of scattering raw `.env` files across services.

## Install

### Node.js
```bash
npm install -g secpac
```

### Python
```bash
pip install secpac
```

Windows can have a Python `secpac.exe` earlier on `PATH` than the npm shim. Check which command Windows will run with `Get-Command secpac -All`. To invoke the npm install directly, run:

```powershell
& "$env:APPDATA\npm\secpac.cmd" --help
```

If that path does not exist, reinstall with `npm install -g secpac` and check `%APPDATA%\npm` is on your user `PATH`.

## Quick Start

```bash
secpac set-pass
secpac keys
secpac view
```

In your app:

```js
import { load, get } from "secpac";

load();
console.log(get("API_KEY"));
```

```python
import os
import secpac

secpac.load()
print(secpac.get("API_KEY"))
print(os.environ.get("PORT"))
```

## Commands

| Command | What it does |
| :--- | :--- |
| `secpac set-pass` | Set or update the project password (`.secpac.lock`) |
| `secpac view` | Print all stored variables |
| `secpac get <KEY>` | Print a single value (for example, `secpac get API_KEY`) |
| `secpac keys` | List key names only, without exposing values |
| `secpac admin` | Enter admin view mode |
| `secpac pro activate` | Enter a Pro key privately and activate this device |
| `secpac pro status` | Ask the license service to verify this device's entitlement |
| `secpac pro bypass-eviction` | Request the server-only `bypassEviction` entitlement |

## Pro plans

| Plan | Price | Term | Scope |
| --- | ---: | --- | --- |
| Free / OSS | $0 | Ongoing | Local CLI workflows, masking, and `.secpacignore` |
| 5-Week Pass | $5 | One-time, 5 weeks | Individual Pro access |
| Pro Starter | $5 | Monthly | Individual Pro access |
| Pro Plus | $10 | Monthly | Pro Starter with additional headroom |
| 30-Week Pro Bundle | $70 | One-time, 30 weeks | Prepaid Pro access |
| Cloud Server | $50 | Monthly | Hosted access for up to 5 people |
| Enterprise | $999 | Annual | Server and cloud access for up to 100 seats |
| Lifetime Buyout | $2,999 | One-time | Organization or self-hosted entitlement |

Pro keys are entered at the activation prompt and are not written to the project or package. The CLI stores a device token under `~/.secpac/license.json`; the license Worker makes the entitlement decision. Sponsorship/payment does not automatically issue or revoke keys in this release: the maintainer must provision the matching `SECPAC_KEYS` Worker secret after checking the payment. Your maintainer lifetime entitlement is a separate $0 owner record and does not need a sponsor payment.

## Ignore Rules (`.secpacignore`)

Add keys you want excluded from management—one per line:

```text
PASSWORD
SECRET_KEY
DEBUG
TEMP
```

## Example `.secpac`

```ini
API_KEY=123456
DATABASE_URL=localhost
PORT=3000
DEBUG=true
```

## Notes on Security

The local `.secpac.lock` password is a lightweight workflow gate, not full hardware-backed secret storage. Keep `.secpac`, `.secpac.lock`, and license credentials out of Git. Old clips and tutorials may show commands that are no longer available; use this README and the installed CLI help as the command reference.

## Author & License

- Aarham — [GitHub](https://github.com/Aarham-Super) · Reddit: `u/Aarham-Super`
- MIT License
