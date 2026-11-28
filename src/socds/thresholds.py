"""Gate thresholds. Public defaults are illustrative; tuned values live in the private core."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any

from socds.common import SocError


@dataclass(frozen=True)
class Thresholds:
    name: str = "default"
    min_hypotheses: int = 2
    min_closure_evidence: int = 2
    min_review_time_reduction: float = 0.0   # fraction; 0.0 = any improvement
    max_quality_drop: float = 0.0            # absolute drop in sampled case quality
    max_unsupported_claim_rate: float = 1.0  # model-quality metric; the gate enforces rejection, not this

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "Thresholds":
        if not raw:
            return cls()
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise SocError(f"thresholds: unknown fields {unknown}")
        t = cls(**raw)
        if t.min_hypotheses < 1 or t.min_closure_evidence < 1:
            raise SocError("thresholds: min_hypotheses and min_closure_evidence must be >= 1")
        return t
