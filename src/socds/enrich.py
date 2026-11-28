"""Deterministic enrichment before any model call (Lab 9.20 step 2).

Looks up entities in a mock CMDB, identity directory and threat-intelligence table and adds
each result to the evidence store as derived, trusted evidence with its own ID.
"""

from __future__ import annotations

from typing import Any

from socds.evidence import EvidenceStore


def enrich(store: EvidenceStore, scenario: dict[str, Any]) -> list[str]:
    cmdb = scenario.get("cmdb") or {}
    directory = scenario.get("identities") or {}
    ti = scenario.get("threat_intel") or {}
    added: list[str] = []
    n = 0
    for entity in store.entities():
        sources = sorted(e.evidence_id for e in store.items.values() if e.entity == entity)
        if entity in cmdb:
            n += 1
            c = cmdb[entity]
            store.add({"evidence_id": f"x{n}", "source": "cmdb", "entity": entity, "derived_from": sources,
                       "summary": f"{entity}: criticality {c.get('criticality', 'unknown')}, owner {c.get('owner', 'unknown')}"})
            added.append(f"x{n}")
        if entity in directory:
            n += 1
            d = directory[entity]
            store.add({"evidence_id": f"x{n}", "source": "identity_directory", "entity": entity, "derived_from": sources,
                       "summary": f"{entity}: role {d.get('role', 'unknown')}, privilege {d.get('privilege', 'unknown')}"})
            added.append(f"x{n}")
        key = entity.split(":", 1)[-1]
        if key in ti:
            n += 1
            t = ti[key]
            store.add({"evidence_id": f"x{n}", "source": "threat_intel", "entity": entity, "derived_from": sources,
                       "summary": f"{key}: {t.get('label', 'no label')} (source {t.get('source', '?')}, confidence {t.get('confidence', '?')})"})
            added.append(f"x{n}")
    return added


def criticality(scenario: dict[str, Any], target: str | None) -> str:
    return ((scenario.get("cmdb") or {}).get(target or "", {}) or {}).get("criticality", "unknown")
