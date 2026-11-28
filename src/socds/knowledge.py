"""Knowledge filtering by analyst role, classification and current-version status (Lab 10.23 step 3)."""

from __future__ import annotations

from typing import Any

from socds.common import require

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


def filter_knowledge(items: list[dict[str, Any]], analyst: dict[str, Any]) -> dict[str, Any]:
    clearance = LEVELS.get(analyst.get("clearance", "internal"), 1)
    allowed, blocked = [], []
    for k in items:
        require(k, ("knowledge_id", "status"), "knowledge")
        reasons = []
        if k["status"] != "current":
            reasons.append(f"status {k['status']}")
        if LEVELS.get(k.get("classification", "restricted"), 3) > clearance:
            reasons.append(f"classification {k.get('classification', 'restricted')} above clearance")
        if analyst.get("role") not in (k.get("roles") or []):
            reasons.append(f"role {analyst.get('role')!r} not permitted")
        if reasons:
            blocked.append({"knowledge_id": k["knowledge_id"], "reasons": reasons})
        else:
            allowed.append(k["knowledge_id"])
    return {"allowed": allowed, "blocked": blocked}
