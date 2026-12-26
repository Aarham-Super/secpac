import sys
from pathlib import Path
from typing import Optional

from . import all as get_all
from . import get, keys, load

CONFIG_FILE = Path(".secpac.lock")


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
        """.strip()
    )


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else None
    arg = sys.argv[2] if len(sys.argv) > 2 else None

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
    else:
        _print_help()


if __name__ == "__main__":
    main()