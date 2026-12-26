import os
from pathlib import Path
from typing import Dict, List, Optional

_cache: Dict[str, str] = {}
_locked: bool = False
_password: Optional[str] = None


def load(file_path: str = ".secpac") -> Dict[str, str]:
    """Load a .secpac file and inject variables into os.environ."""
    global _cache

    full_path = Path.cwd() / file_path
    if not full_path.exists():
        raise FileNotFoundError(
            "❌ .secpac file not found. Run 'secpac init' to create one."
        )

    data = full_path.read_text(encoding="utf-8")
    _cache = {}

    for line in data.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue

        key, value = stripped.split("=", 1)
        trimmed_key = key.strip()
        trimmed_value = value.strip()

        if trimmed_key and trimmed_value:
            _cache[trimmed_key] = trimmed_value
            os.environ[trimmed_key] = trimmed_value

    return _cache


def set_password(pass_value: Optional[str]) -> None:
    """Set password protection (optional in-memory lock layer)."""
    global _password, _locked
    _password = pass_value
    _locked = True


def unlock(pass_value: Optional[str]) -> bool:
    """Unlock the system for sensitive viewing."""
    global _locked
    if not _password:
        return True

    if pass_value == _password:
        _locked = False
        return True

    raise PermissionError("❌ Wrong password")


def get(key: str) -> Optional[str]:
    """Get a single value from the cache, falling back to os.environ."""
    return _cache.get(key) or os.environ.get(key)


def all() -> Dict[str, str]:
    """Get all cached values."""
    return _cache


def keys() -> List[str]:
    """List cached key names without exposing values."""
    return list(_cache.keys())


def safe() -> Dict[str, str]:
    """Mask values if locked."""
    if not _locked:
        return _cache
    return {key: "[LOCKED]" for key in _cache}


def admin_dump(pass_value: Optional[str]) -> Dict[str, str]:
    """Full dump if no password is set or the password matches."""
    if not _password or pass_value == _password:
        return _cache
    raise PermissionError("❌ Admin access denied")


# Optional camelCase aliases to match JS naming if desired
setPassword = set_password
adminDump = admin_dump

__all__ = [
    "load",
    "set_password",
    "unlock",
    "get",
    "all",
    "keys",
    "safe",
    "admin_dump",
    "setPassword",
    "adminDump",
]