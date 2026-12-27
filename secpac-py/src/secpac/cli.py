import sys
import json
import secrets
import urllib.error
import urllib.request
from urllib.parse import urljoin
from pathlib import Path
from typing import Optional

from . import all as get_all
from . import get, keys, load

CONFIG_FILE = Path(".secpac.lock")
LICENSE_URL = "https://secpac-license.secpac.workers.dev/run-pro"
LICENSE_FILE = Path.home() / ".secpac" / "license.json"


def _ask(question: str) -> str:
    return input(question).strip()


def _has_password() -> bool:
    return CONFIG_FILE.exists()


def _read_password() -> Optional[str]:
    if not _has_password():
        return None
    return CONFIG_FILE.read_text(encoding="utf-8").strip()


def _set_pass() -> None:
    password = _ask("🔐 Set password: ")
    if not password:
        print("❌ Password cannot be empty")
        return

    CONFIG_FILE.write_text(password, encoding="utf-8")
    print("✅ Password enabled for this project")


def _view() -> None:
    try:
        load()
    except FileNotFoundError:
        print("❌ .secpac file not found")
        return

    saved = _read_password()

    # OPEN MODE
    if not saved:
        print("⚡ Open mode (no password set)\n")
        print(get_all())
        return

    # SECURE MODE
    entered = _ask("🔐 Enter password: ")
    if entered == saved:
        print("\n🔓 Access granted\n")
        print(get_all())
    else:
        print("❌ Wrong password")


def _list_keys() -> None:
    try:
        load()
        print("📦 Keys:")
        print(keys())
    except FileNotFoundError:
        print("❌ .secpac file not found")


def _get_key(arg: Optional[str]) -> None:
    try:
        load()

        if not arg:
            print("❌ Usage: secpac get <KEY>")
            return

        value = get(arg)
        if value is None:
            print(f"❌ Key not found: {arg}")
            return

        print(value)
    except FileNotFoundError:
        print("❌ .secpac file not found")


def _admin() -> None:
    try:
        load()
    except FileNotFoundError:
        print("❌ .secpac file not found")
        return

    saved = _read_password()

    if not saved:
        print(get_all())
        return

    entered = _ask("🔐 Admin password: ")
    if entered == saved:
        print("\n🛡️ Admin access granted\n")
        print(get_all())
    else:
        print("❌ Access denied")


def _license_request(url: str, payload: dict, token: Optional[str] = None) -> dict:
    headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "secpac-python/1.1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            details = json.loads(exc.read().decode()).get("error", "request rejected")
        except (ValueError, AttributeError):
            details = "request rejected"
        raise RuntimeError(f"Pro request failed ({exc.code}): {details}") from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RuntimeError(f"Could not reach the SECPAC license service: {exc}") from None


def _pro(action: Optional[str], use_owner_key: bool = False) -> None:
    if action == "activate":
        key = (Path.home() / ".secpac" / "owner-lifetime.key").read_text(encoding="utf-8").strip() if use_owner_key else _ask("SECPAC Pro key (input is not saved): ")
        if not key:
            raise RuntimeError("A license key is required")
        try:
            device_id = json.loads(LICENSE_FILE.read_text(encoding="utf-8")).get("deviceId") or secrets.token_hex(16)
        except (OSError, ValueError):
            device_id = secrets.token_hex(16)
        result = _license_request(urljoin(LICENSE_URL, "/activate"), {"licenseKey": key, "deviceId": device_id})
        if not result.get("deviceToken"):
            raise RuntimeError("Activation response did not include a device token")
        LICENSE_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        LICENSE_FILE.write_text(json.dumps({"deviceToken": result["deviceToken"], "deviceId": device_id}), encoding="utf-8")
        try:
            LICENSE_FILE.chmod(0o600)
        except OSError:
            pass
        print(f"Activated {result.get('plan', 'Pro')} on this device")
        return

    if action == "login":
        saved = json.loads(LICENSE_FILE.read_text(encoding="utf-8"))
        session = _license_request(urljoin(LICENSE_URL, "/github/start"), {"deviceId": saved.get("deviceId")}, saved.get("deviceToken"))
        print(f"Open {session['verificationUri']} and enter code {session['userCode']}")
        import time
        deadline = time.monotonic() + session.get("expiresIn", 900)
        while time.monotonic() < deadline:
            time.sleep(session.get("interval", 5))
            request = urllib.request.Request(urljoin(LICENSE_URL, "/github/poll"), data=json.dumps({"deviceId": saved.get("deviceId"), "sessionId": session["sessionId"]}).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {saved['deviceToken']}"}, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    result = json.loads(response.read().decode())
            except urllib.error.HTTPError as exc:
                result = json.loads(exc.read().decode())
                if exc.code == 202:
                    time.sleep(max(0, result.get("waitSeconds", session.get("interval", 5)) - session.get("interval", 5)))
                    continue
                raise RuntimeError(result.get("error", "GitHub login failed")) from None
            if result.get("authenticated"):
                print(f"Signed in as {result['githubLogin']}")
                return
        raise RuntimeError("GitHub login timed out; run `secpac pro login` again")

    try:
        saved = json.loads(LICENSE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RuntimeError("No valid Pro activation found; run `secpac pro activate`") from None
    if action not in (None, "verify", "status", "bypass-eviction"):
        raise RuntimeError("Supported Pro actions: activate, status, verify, bypass-eviction")
    result = _license_request(LICENSE_URL, {"deviceId": saved.get("deviceId"), "action": "verify" if action in (None, "status") else action}, saved.get("deviceToken"))
    print(json.dumps(result, indent=2))


def _print_help() -> None:
    print(
        """
📦 SECPAC CLI

Commands:
  secpac set-pass     → set project password
  secpac view         → view all secrets
  secpac keys         → list keys only
  secpac get <KEY>    → get single value
  secpac admin        → admin full access
  secpac pro activate → activate a Pro key
  secpac pro status   → verify Pro entitlement with the server
  secpac pro login    → link this device to your GitHub account
        """.strip()
    )


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else None
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    option = sys.argv[3] if len(sys.argv) > 3 else None

    if command == "set-pass":
        _set_pass()
    elif command == "view":
        _view()
    elif command == "keys":
        _list_keys()
    elif command == "get":
        _get_key(arg)
    elif command == "admin":
        _admin()
    elif command == "pro":
        try:
            _pro(arg, use_owner_key=option == "--owner-key")
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(1) from None
    else:
        _print_help()


if __name__ == "__main__":
    main()
