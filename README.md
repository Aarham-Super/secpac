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

Current `v1.0.3` builds use `.secpac.lock` for local password checks—treat it as a lightweight workflow gate rather than full hardware-backed secret storage, and keep `.secpac` and `.secpac.lock` out of Git.

## Author & License

- Aarham — [GitHub](https://github.com/Aarham-Super) · Reddit: `u/Aarham-Super`
- MIT License
