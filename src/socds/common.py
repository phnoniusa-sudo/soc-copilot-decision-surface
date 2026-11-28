"""Shared helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ALLOW = "ALLOW"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class SocError(ValueError):
    """Raised when a scenario, case or policy is malformed."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value: Any) -> str:
    payload = value if isinstance(value, str) else canonical_json(value)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def require(obj: Any, keys: Iterable[str], where: str) -> None:
    if not isinstance(obj, dict):
        raise SocError(f"{where}: expected an object")
    missing = [k for k in keys if obj.get(k) in (None, "", [])]
    if missing:
        raise SocError(f"{where}: missing required fields: {', '.join(missing)}")


def parse_time(value: Any, where: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise SocError(f"{where}: expected an ISO-8601 string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        t = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SocError(f"{where}: invalid ISO-8601 timestamp {value!r}") from exc
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def load_json(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SocError(f"{p}: file not found") from exc
    except json.JSONDecodeError as exc:
        raise SocError(f"{p}: invalid JSON: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise SocError(f"{p}: top level must be a JSON object")
    return data


def bundled(name: str) -> Path:
    return Path(__file__).parent / "data" / name


def median(values: list[float]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    mid = len(s) // 2
    return float(s[mid]) if len(s) % 2 else (s[mid - 1] + s[mid]) / 2
