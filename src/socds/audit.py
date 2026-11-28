"""Hash-chained audit trace so a case and its actions can be reconstructed end to end."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from socds.common import digest

GENESIS = "sha256:" + "0" * 64


@dataclass
class AuditLog:
    entries: list[dict[str, Any]] = field(default_factory=list)

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        prev = self.entries[-1]["hash"] if self.entries else GENESIS
        body = {"seq": len(self.entries) + 1, "event": event, "prev": prev, **data}
        entry = {**body, "hash": digest(body)}
        self.entries.append(entry)
        return entry

    def verify(self) -> dict[str, Any]:
        prev = GENESIS
        for i, e in enumerate(self.entries):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e.get("prev") != prev or digest(body) != e.get("hash") or e.get("seq") != i + 1:
                return {"valid": False, "broken_at": i + 1}
            prev = e["hash"]
        return {"valid": True, "entries": len(self.entries), "head": prev}

    def find(self, event: str) -> list[dict[str, Any]]:
        return [e for e in self.entries if e["event"] == event]
