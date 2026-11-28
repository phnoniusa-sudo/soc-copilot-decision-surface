"""Evidence store with stable IDs, trust labels and telemetry-missingness.

Every source event, ticket note, enrichment result and knowledge item gets an evidence ID
(Lab 10.23 step 2). Ticket, email and chat text is *untrusted*: it is evidence about what
someone wrote, never an instruction (Lab 9.20 step 5).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from socds.common import SocError, require

TRUSTED_SOURCES = {"identity_log", "endpoint_log", "cloud_log", "network_log", "cmdb", "identity_directory", "threat_intel", "knowledge"}
UNTRUSTED_SOURCES = {"ticket", "email", "chat"}


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    source: str
    entity: str | None = None
    time: str | None = None
    summary: str = ""
    text: str | None = None
    derived_from: tuple[str, ...] = ()

    @property
    def trusted(self) -> bool:
        return self.source in TRUSTED_SOURCES


@dataclass
class EvidenceStore:
    items: dict[str, Evidence] = field(default_factory=dict)
    gaps: list[dict[str, Any]] = field(default_factory=list)

    def add(self, raw: dict[str, Any]) -> Evidence:
        require(raw, ("evidence_id", "source"), "evidence")
        eid = raw["evidence_id"]
        if eid in self.items:
            raise SocError(f"duplicate evidence_id {eid!r}")
        if raw["source"] not in TRUSTED_SOURCES | UNTRUSTED_SOURCES:
            raise SocError(f"evidence {eid}: unknown source {raw['source']!r}")
        ev = Evidence(eid, raw["source"], raw.get("entity"), raw.get("time"), raw.get("summary", ""), raw.get("text"), tuple(raw.get("derived_from") or ()))
        self.items[eid] = ev
        return ev

    def __contains__(self, eid: str) -> bool:
        return eid in self.items

    def get(self, eid: str) -> Evidence | None:
        return self.items.get(eid)

    def untrusted(self) -> list[Evidence]:
        return [e for e in self.items.values() if not e.trusted]

    def entities(self) -> list[str]:
        return sorted({e.entity for e in self.items.values() if e.entity})

    def timeline(self) -> list[dict[str, Any]]:
        """Chronological timeline of trusted, timestamped events (Lab 10.23 step 4)."""
        rows = [e for e in self.items.values() if e.time and e.trusted and e.source.endswith("_log")]
        return [{"time": e.time, "evidence_id": e.evidence_id, "source": e.source, "entity": e.entity, "summary": e.summary}
                for e in sorted(rows, key=lambda x: (x.time, x.evidence_id))]

    def gaps_for(self, entity: str) -> list[dict[str, Any]]:
        return [g for g in self.gaps if g.get("entity") == entity]

    @classmethod
    def from_scenario(cls, scenario: dict[str, Any]) -> "EvidenceStore":
        store = cls()
        for raw in scenario.get("events") or []:
            store.add(raw)
        for raw in scenario.get("tickets") or []:
            store.add(raw)
        for g in scenario.get("telemetry_gaps") or []:
            require(g, ("source", "entity", "minutes"), "telemetry_gap")
            store.gaps.append(dict(g))
        if not store.items:
            raise SocError("scenario: no events or tickets")
        return store
