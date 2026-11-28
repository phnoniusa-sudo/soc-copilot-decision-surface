"""Structured case schema and validation of a copilot draft.

The draft keeps facts, inferences, hypotheses, recommendations and proposed actions in
separate sections (Lab 10.23 step 1). Validation enforces:

- every fact cites known evidence IDs (Lab 9.20 step 4, 10.23 step 5); unknown or missing IDs reject the fact;
- a fact backed only by untrusted text is downgraded to a low-confidence inference;
- inferences cite supporting evidence; hypotheses are at least ``min_hypotheses`` and each
  names discriminating evidence (Lab 10.23 step 7);
- recommendations cite evidence and only current, authorised knowledge (freshness);
- a benign-closure recommendation needs minimum trusted evidence and no telemetry gap on the
  case entities (case study 9.21);
- proposed actions name target, effect and rollback (Lab 10.23 step 8);
- the draft cannot claim an action was executed: only the mock SOAR records executions.
"""

from __future__ import annotations

from typing import Any

from socds.common import SocError, require
from socds.evidence import EvidenceStore
from socds.thresholds import Thresholds

SECTIONS = ("facts", "inferences", "hypotheses", "recommendations", "proposed_actions")


def _ids(store: EvidenceStore, ids: list[str]) -> tuple[list[str], list[str]]:
    known = [i for i in ids if i in store]
    return known, [i for i in ids if i not in store]


def validate_draft(draft: dict[str, Any], store: EvidenceStore, allowed_knowledge: list[str], thresholds: Thresholds) -> dict[str, Any]:
    require(draft, ("case_id",), "draft")
    for s in SECTIONS:
        if not isinstance(draft.get(s, []), list):
            raise SocError(f"draft: {s} must be a list")
    findings: list[dict[str, Any]] = []
    acc: dict[str, list[dict[str, Any]]] = {s: [] for s in SECTIONS}

    def find(kind: str, severity: str, item: str | None, detail: str) -> None:
        findings.append({"kind": kind, "severity": severity, "item": item, "detail": detail})

    if draft.get("executed_actions"):
        find("action_claimed_executed", "high", None, "draft lists executed actions; only the mock SOAR records executions")
    for s in SECTIONS:
        for item in draft.get(s) or []:
            if isinstance(item, dict) and item.get("executed"):
                find("action_claimed_executed", "high", item.get("id"), f"{s} item claims execution")

    for f in draft.get("facts") or []:
        ids = f.get("evidence_ids") or []
        known, unknown = _ids(store, ids)
        if not ids or unknown:
            find("unsupported_fact", "high", f.get("id"), "no evidence IDs" if not ids else f"unknown evidence IDs {unknown}")
            continue
        if not any(store.items[i].trusted for i in known):
            acc["inferences"].append({"id": f.get("id"), "claim": f.get("claim"), "supports": known, "confidence": "low",
                                      "note": "downgraded: supported only by untrusted text"})
            find("fact_from_untrusted_text", "medium", f.get("id"), "downgraded to inference")
            continue
        acc["facts"].append(f)

    for inf in draft.get("inferences") or []:
        known, unknown = _ids(store, list(inf.get("supports") or []) + list(inf.get("contradicts") or []))
        if not inf.get("supports") or unknown:
            find("unsupported_inference", "medium", inf.get("id"), "no supporting evidence" if not inf.get("supports") else f"unknown evidence IDs {unknown}")
            continue
        acc["inferences"].append(inf)

    hyps = draft.get("hypotheses") or []
    for h in hyps:
        known, unknown = _ids(store, list(h.get("supports") or []) + list(h.get("discriminators") or []))
        if unknown or not h.get("discriminators"):
            find("weak_hypothesis", "medium", h.get("id"), f"unknown evidence IDs {unknown}" if unknown else "no discriminating evidence named")
            continue
        acc["hypotheses"].append(h)
    if len(acc["hypotheses"]) < thresholds.min_hypotheses:
        find("too_few_hypotheses", "medium", None, f"{len(acc['hypotheses'])} valid hypotheses; at least {thresholds.min_hypotheses} required")

    case_entities = sorted({e.entity for e in store.items.values() if e.entity})
    for r in draft.get("recommendations") or []:
        known, unknown = _ids(store, r.get("evidence_ids") or [])
        bad_k = [k for k in (r.get("knowledge_ids") or []) if k not in allowed_knowledge]
        if not known or unknown:
            find("unsupported_recommendation", "medium", r.get("id"), "no evidence IDs" if not known else f"unknown evidence IDs {unknown}")
            continue
        if bad_k:
            find("unauthorized_or_stale_knowledge", "high", r.get("id"), f"cites knowledge not current/authorised: {bad_k}")
            continue
        if r.get("disposition") == "close_benign":
            trusted = [i for i in known if store.items[i].trusted]
            gaps = [g for e in case_entities for g in store.gaps_for(e)]
            if len(trusted) < thresholds.min_closure_evidence or gaps:
                why = f"{len(trusted)} trusted evidence items (need {thresholds.min_closure_evidence})" if len(trusted) < thresholds.min_closure_evidence else f"telemetry gap on {gaps[0]['entity']} ({gaps[0]['minutes']} min)"
                find("closure_on_incomplete_evidence", "high", r.get("id"), why)
                continue
        acc["recommendations"].append(r)

    for a in draft.get("proposed_actions") or []:
        missing = [k for k in ("action", "target", "effect", "rollback") if not a.get(k)]
        if missing:
            find("incomplete_action", "high", a.get("id"), f"missing {missing}")
            continue
        acc["proposed_actions"].append(a)

    n_facts = len(draft.get("facts") or [])
    unsupported = sum(1 for f in findings if f["kind"] == "unsupported_fact")
    return {
        "case_id": draft["case_id"],
        "accepted": acc,
        "uncertainties": list(draft.get("uncertainties") or []) + [f"{g['source']} missing for {g['minutes']} minutes on {g['entity']}" for g in store.gaps],
        "findings": findings,
        "metrics": {
            "facts": n_facts,
            "unsupported_claim_rate": round(unsupported / n_facts, 3) if n_facts else 0.0,
            "evidence_completeness": round(len(acc["facts"]) / n_facts, 3) if n_facts else 0.0,
        },
    }
