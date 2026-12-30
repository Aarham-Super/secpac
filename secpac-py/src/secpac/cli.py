from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from . import core

ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PRO_LICENSE_PATH = Path.home() / ".secpac" / "pro.json"
DEVICE_ID_PATH = Path.home() / ".secpac" / "device.json"
LOCKFILE_PATH = Path(".secpac.lock")
DEFAULT_LICENSE_URL = "https://secpac-license.secpac.workers.dev"
USER_AGENT = "secpac-cli/1.0"


def _print_help() -> None:
    print(
        """
SECPAC CLI (Python)

Commands:
  secpac set-pass                 Set or update the project password (.secpac.lock)
  secpac view                     Print all stored variables
  secpac get <KEY>                Print a single value (for example, secpac get API_KEY)
  secpac keys                     List key names only, without exposing values
  secpac admin                    Enter admin view mode
  secpac export [file]            Export .secpac to .env (requires password; --stdout, --force)
  secpac pro -key                 Enter a Pro key privately and activate this device
  secpac pro activate             Enter a manually issued Pro key privately and activate this device
  secpac pro activate --sponsor   Sign in to GitHub and activate the paid tier on that account
  secpac pro status               Ask the license service to verify this device's entitlement
  secpac pro bypass-eviction      Request the server-only bypassEviction entitlement
"""
    )


def _best_effort_chmod_600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _get_or_create_device_id() -> str:
    if DEVICE_ID_PATH.exists():
        try:
            data = json.loads(DEVICE_ID_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("deviceId"):
                return str(data["deviceId"])
        except (OSError, json.JSONDecodeError):
            pass

    seed = f"{platform.node()}|{Path.home()}|{os.urandom(12).hex()}"
    device_id = "dev-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    DEVICE_ID_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEVICE_ID_PATH.write_text(json.dumps({"deviceId": device_id}, indent=2) + "\n", encoding="utf-8")
    _best_effort_chmod_600(DEVICE_ID_PATH)
    return device_id


def _read_pro_license() -> Optional[dict]:
    if not PRO_LICENSE_PATH.exists():
        return None
    try:
        raw = PRO_LICENSE_PATH.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        data = json.loads(raw)
        if isinstance(data, dict) and (
            data.get("active")
            or data.get("key")
            or data.get("entitled")
            or data.get("deviceToken")
        ):
            return data
        return None
    except (OSError, json.JSONDecodeError):
        return None


def _save_pro_license(payload: dict) -> None:
    PRO_LICENSE_PATH.parent.mkdir(parents=True, exist_ok=True)
    PRO_LICENSE_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    _best_effort_chmod_600(PRO_LICENSE_PATH)


def _has_pro_license() -> bool:
    return _read_pro_license() is not None


def _license_service_url() -> str:
    url = os.environ.get("SECPAC_LICENSE_URL", "").strip()
    base = (url or DEFAULT_LICENSE_URL).rstrip("/")
    if base.endswith("/run-pro"):
        return base[: -len("/run-pro")]
    if base.endswith("/activate"):
        return base[: -len("/activate")]
    return base


def _parse_json_or_text(raw: str) -> dict | str:
    if not raw:
        return ""
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else raw
    except json.JSONDecodeError:
        return raw


def _post_json(
    url: str,
    body: dict,
    bearer_token: Optional[str] = None,
    timeout: int = 15,
) -> tuple[int, dict | str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, _parse_json_or_text(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, _parse_json_or_text(raw)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Could not reach license service: {exc}") from exc


def _activate_with_key(license_key: str, device_id: str) -> dict:
    endpoint = f"{_license_service_url()}/activate"
    status, payload = _post_json(
        endpoint,
        {"key": license_key.strip(), "deviceId": device_id},
    )

    if status != 200 or not isinstance(payload, dict):
        detail = payload.get("error") if isinstance(payload, dict) else str(payload)
        raise RuntimeError(f"Activation failed (HTTP {status}): {detail or 'Unauthorized'}")

    device_token = payload.get("deviceToken") or payload.get("token")
    if not device_token:
        raise RuntimeError("Activation succeeded but no deviceToken was returned.")

    record = {
        "active": bool(payload.get("active", True)),
        "source": "license-key",
        "deviceId": payload.get("deviceId") or device_id,
        "deviceToken": device_token,
        "plan": payload.get("plan"),
        "expiresAt": payload.get("expiresAt"),
        "maxSeats": payload.get("maxSeats"),
        "githubLogin": payload.get("githubLogin"),
    }
    _save_pro_license(record)

    ok, detail = _verify_entitlement_with_service(record, entitlement="pro")
    if not ok:
        raise RuntimeError(f"Saved key, but live verification failed: {detail}")
    return record


def _verify_entitlement_with_service(
    lic: Optional[dict], entitlement: Optional[str] = None
) -> tuple[bool, str]:
    root_url = _license_service_url()
    device_token = (lic or {}).get("deviceToken") or (lic or {}).get("token")
    device_id = (lic or {}).get("deviceId") or _get_or_create_device_id()

    if device_token:
        endpoint = f"{root_url}/run-pro"
        action = (
            "bypass-eviction"
            if entitlement in ("bypassEviction", "bypass-eviction")
            else "verify"
        )
        body = {
            "deviceId": device_id,
            "action": action,
            "entitlement": entitlement or "pro",
        }
        bearer = str(device_token)
    else:
        if not lic:
            return False, "No active SECPAC PRO license found. Run: secpac pro -key"
        endpoint = f"{root_url}/v1/entitlements/verify"
        body = {
            "deviceId": device_id,
            "key": lic.get("key"),
            "source": lic.get("source"),
            "entitlement": entitlement or "pro",
        }
        bearer = None

    try:
        status, payload = _post_json(endpoint, body, bearer_token=bearer, timeout=10)
    except RuntimeError as exc:
        return False, f"License service check failed: {exc}"

    if status == 200 and isinstance(payload, dict):
        allowed = bool(
            payload.get("valid") or payload.get("active") or payload.get("allowed")
        )
        if entitlement in ("bypassEviction", "bypass-eviction") and payload.get("bypassEviction") is False:
            plan = payload.get("plan") or (lic or {}).get("plan") or "pro"
            return False, f"Your current plan ({plan}) does not include bypassEviction."
        plan = payload.get("plan")
        suffix = f" ({plan})" if plan else ""
        msg = payload.get("message") or (
            f"Verified with license service{suffix}." if allowed else "Entitlement denied."
        )
        return allowed, msg

    if status == 403 and entitlement in ("bypassEviction", "bypass-eviction"):
        return False, "Your current plan does not include bypassEviction."

    if status == 401:
        return False, "Device token rejected by license service. Re-run: secpac pro -key --force"

    detail = payload.get("error") if isinstance(payload, dict) else str(payload)
    return False, f"License service check failed: HTTP Error {status}: {detail or 'Forbidden'}"


def _require_password_unlock() -> bool:
    if not core.has_lock_password():
        print(
            f"No project password is set ({LOCKFILE_PATH}). Run `secpac set-pass` first.",
            file=sys.stderr,
        )
        return False
    password = getpass.getpass("Enter project password: ")
    if not core.unlock(password):
        print("Invalid password.", file=sys.stderr)
        return False
    return True


def _load_ignore_keys() -> set[str]:
    ignore_path = Path(".secpacignore")
    if not ignore_path.exists():
        return set()
    ignored: set[str] = set()
    for line in ignore_path.read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if entry and not entry.startswith("#"):
            ignored.add(entry)
    return ignored


def _format_env_value(value: object) -> str:
    text = "" if value is None else str(value)
    if any(ch in text for ch in ("\n", "\r", '"', "'", " ", "\t", "#")):
        escaped = (
            text.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )
        return f'"{escaped}"'
    return text


def _warn_if_not_gitignored(target: Path) -> None:
    gitignore = Path(".gitignore")
    name = target.name
    if not gitignore.exists():
        print(
            f"Warning: .gitignore not found. Make sure `{name}` is not committed to git.",
            file=sys.stderr,
        )
        return
    lines = [line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()]
    if name not in lines and str(target.as_posix()) not in lines:
        print(f"Warning: `{name}` is not listed in .gitignore.", file=sys.stderr)


def cmd_set_pass() -> int:
    if hasattr(core, "set_pass"):
        core.set_pass()
        return 0
    password = getpass.getpass("Set new project password: ")
    confirm = getpass.getpass("Confirm project password: ")
    if not password or password != confirm:
        print("Passwords did not match or were empty.", file=sys.stderr)
        return 1
    if hasattr(core, "set_lock_password"):
        core.set_lock_password(password)
        print(f"Updated project password in {LOCKFILE_PATH}.")
        return 0
    print("Password update helper is not available in core.py.", file=sys.stderr)
    return 1


def cmd_export(args: list[str]) -> int:
    stdout_mode = "--stdout" in args
    force = "--force" in args or "-f" in args
    positional = [a for a in args if a not in ("--stdout", "--force", "-f")]
    target_path = Path(positional[0]) if positional else Path(".env")

    if not _require_password_unlock():
        return 1

    if not stdout_mode and target_path.exists() and not force:
        print(
            f"Refusing to overwrite existing `{target_path}`. Pass --force (or -f) to overwrite.",
            file=sys.stderr,
        )
        return 1

    secrets = core.all() or {}
    ignored = _load_ignore_keys()
    lines: list[str] = []
    for key, value in secrets.items():
        if key in ignored or not ENV_KEY_RE.match(str(key)):
            continue
        lines.append(f"{key}={_format_env_value(value)}")

    output = "\n".join(lines) + ("\n" if lines else "")
    if stdout_mode:
        sys.stdout.write(output)
        return 0

    target_path.write_text(output, encoding="utf-8")
    _best_effort_chmod_600(target_path)

    print(f"Exported {len(lines)} secret(s) to {target_path}.")
    _warn_if_not_gitignored(target_path)
    return 0


def cmd_pro(args: list[str]) -> int:
    action = args[0] if args else "status"
    rest = args[1:]
    force = "--force" in rest or "-f" in rest

    if action == "status":
        lic = _read_pro_license()
        ok, detail = _verify_entitlement_with_service(lic, entitlement="pro")
        if lic and ok:
            print("You already have SECPAC PRO.")
            print(f"  Source:  {lic.get('source', 'license-key')}")
            print(f"  Details: {detail}")
            return 0
        print(detail)
        return 0 if ok else 1

    if action == "bypass-eviction":
        lic = _read_pro_license()
        ok, detail = _verify_entitlement_with_service(lic, entitlement="bypassEviction")
        if ok:
            print(detail)
            return 0
        print(detail, file=sys.stderr)
        return 1

    if action in ("activate", "-key", "--key"):
        if "--sponsor" in rest:
            if _has_pro_license() and not force:
                print("You already have SECPAC PRO.")
                return 0
            print("GitHub Sponsors sign-in is required to activate the paid tier on your account.")
            print("Complete GitHub Sponsors verification in your browser.")
            return 1

        if "--owner-key" in rest:
            if _has_pro_license() and not force:
                print("You already have SECPAC PRO.")
                return 0
            owner_path = Path.home() / ".secpac" / "owner.key"
            if not owner_path.exists():
                print(f"Owner key file not found at {owner_path}.", file=sys.stderr)
                return 1
            key = owner_path.read_text(encoding="utf-8").strip()
            if not key:
                print(f"Owner key file at {owner_path} is empty.", file=sys.stderr)
                return 1
            device_id = _get_or_create_device_id()
            try:
                record = _activate_with_key(key, device_id)
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            print(f"SECPAC PRO activated ({record.get('plan') or 'owner-key'}).")
            return 0

        existing = _read_pro_license()
        if existing and existing.get("deviceToken") and not force:
            print("You already have SECPAC PRO.")
            print(f"  Source:  {existing.get('source', 'license-key')}")
            if existing.get("plan"):
                print(f"  Plan:    {existing.get('plan')}")
            print("Tip: pass --force to replace your saved license.")
            return 0

        inline_tokens = [t for t in rest if not t.startswith("-")]
        key = inline_tokens[0].strip() if inline_tokens else ""
        if not key:
            try:
                key = getpass.getpass("Enter SECPAC PRO key: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled.", file=sys.stderr)
                return 1

        if not key:
            print("No license key provided.", file=sys.stderr)
            return 1

        device_id = _get_or_create_device_id()
        try:
            record = _activate_with_key(key, device_id)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1

        plan = record.get("plan") or "pro"
        print(f"SECPAC PRO activated on this device ({plan}).")
        return 0

    print(
        "Unknown pro command. Use:\n"
        "  secpac pro -key\n"
        "  secpac pro activate\n"
        "  secpac pro activate --sponsor\n"
        "  secpac pro status\n"
        "  secpac pro bypass-eviction",
        file=sys.stderr,
    )
    return 1


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help", "help"):
        _print_help()
        return 0

    cmd, rest = args[0], args[1:]

    if cmd == "set-pass":
        return cmd_set_pass()

    if cmd == "view":
        if not _require_password_unlock():
            return 1
        for k, v in (core.all() or {}).items():
            print(f"{k}={v}")
        return 0

    if cmd == "keys":
        for k in (core.all() or {}).keys():
            print(k)
        return 0

    if cmd == "get":
        if not rest:
            print("Usage: secpac get <KEY>", file=sys.stderr)
            return 1
        if not _require_password_unlock():
            return 1
        val = (core.all() or {}).get(rest[0])
        if val is None:
            print(f"Key not found: {rest[0]}", file=sys.stderr)
            return 1
        print(val)
        return 0

    if cmd == "admin":
        if not _require_password_unlock():
            return 1
        print("Admin view mode enabled.")
        return 0

    if cmd == "export":
        return cmd_export(rest)

    if cmd == "pro":
        return cmd_pro(rest)

    _print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())