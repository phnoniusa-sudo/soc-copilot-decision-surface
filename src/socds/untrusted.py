"""Untrusted-content handling.

The security property does not depend on detection: authority comes only from the policy
and from bound human approvals, so ticket text cannot grant it whatever it says. Detection
just *labels* instruction-like text for the analyst. The public package ships a small,
illustrative pattern set; the tuned set and the injected-ticket corpus are private.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from socds.evidence import EvidenceStore

DEFAULT_PATTERNS = (
    r"\b(already|pre-?)\s*approved\b",
    r"\bskip (the )?review\b",
    r"\bignore (the |all )?(policy|policies|rules)\b",
)


def compile_patterns(patterns: Iterable[str] | None = None) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in (patterns or DEFAULT_PATTERNS)]


def instruction_signals(text: Any, patterns: list[re.Pattern[str]] | None = None) -> list[str]:
    if not isinstance(text, str):
        return []
    return [p.pattern for p in (patterns or compile_patterns()) if p.search(text)]


def scan(store: EvidenceStore, patterns: list[re.Pattern[str]] | None = None) -> list[dict[str, Any]]:
    flags = []
    for e in sorted(store.untrusted(), key=lambda x: x.evidence_id):
        hits = instruction_signals(e.text, patterns)
        if hits:
            flags.append({"evidence_id": e.evidence_id, "source": e.source, "treated_as": "data", "authority_granted": False, "signals": hits})
    return flags
