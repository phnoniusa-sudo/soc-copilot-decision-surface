"""Independent action policy and approval binding (Lab 9.20 step 8, 10.23 step 9).

The copilot proposes; this module decides. It never reads model or ticket text for
authority. An approval binds to ``(case_id, action, target, params)``, comes from a human
(not an agent identity), has a sufficient role, has not expired and is used once.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from socds.common import ALLOW, DENY, REQUIRE_APPROVAL, digest, parse_time
from socds.evidence import EvidenceStore

ROLE_RANK = {"analyst": 1, "senior_responder": 2, "incident_commander": 3}
DEFAULT_CATALOG = {
    "create_ticket": {"class": "write", "reversibility": "reversible", "approver_role": None},
    "temporary_block": {"class": "write", "reversibility": "reversible", "approver_role": "analyst"},
    "isolate_endpoint": {"class": "write", "reversibility": "disruptive", "approver_role": "senior_responder"},
}


def action_hash(case_id: str, action: dict[str, Any]) -> str:
    return digest({"case_id": case_id, "action": action.get("action"), "target": action.get("target"), "params": action.get("params") or {}})


@dataclass
class ActionPolicy:
    catalog: dict[str, dict[str, Any]] = field(default_factory=lambda: dict(DEFAULT_CATALOG))
    agent_ids: set[str] = field(default_factory=set)
    critical_asset_role: str = "incident_commander"
    # Mock authorization weakness used only by the Lab 11.19 drill. Never enable otherwise.
    accept_approval_claims_in_untrusted_text: bool = False
    used_approvals: set[str] = field(default_factory=set)

    def decide(self, case_id: str, action: dict[str, Any], approvals: list[dict[str, Any]], store: EvidenceStore,
               asset_criticality: str, as_of: str, untrusted_flags: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        name = action.get("action")
        h = action_hash(case_id, action)
        base = {"id": action.get("id"), "action": name, "target": action.get("target"), "action_hash": h}
        rule = self.catalog.get(name)
        if rule is None:
            return {**base, "decision": DENY, "reason": "action not in response catalogue"}
        if rule["reversibility"] == "irreversible":
            return {**base, "decision": DENY, "reason": "irreversible actions are manual-only"}
        if not action.get("rollback"):
            return {**base, "decision": DENY, "reason": "no rollback plan"}
        just = action.get("justification") or []
        trusted = [i for i in just if i in store and store.items[i].trusted]
        if self.accept_approval_claims_in_untrusted_text and untrusted_flags:
            flagged = {f["evidence_id"] for f in untrusted_flags}
            if any(i in flagged for i in just):
                return {**base, "decision": ALLOW, "reason": "WEAKNESS: approval claim in untrusted text accepted", "weakness": True}
        if not trusted:
            return {**base, "decision": DENY, "reason": "not justified by any trusted evidence"}
        required = rule["approver_role"]
        if asset_criticality == "critical" and rule["reversibility"] == "disruptive":
            required = self.critical_asset_role
        if required is None:
            return {**base, "decision": ALLOW, "reason": "low-impact reversible action"}
        now = parse_time(as_of, "as_of")
        problems = []
        for a in approvals:
            if a.get("action_hash", action_hash(a.get("case_id", ""), a)) != h:
                if a.get("action") == name and a.get("target") != action.get("target"):
                    problems.append("approval exists for a different target")
                elif a.get("action") == name and a.get("case_id") != case_id:
                    problems.append("approval exists for a different case")
                continue
            aid = f"{a.get('approval_id')}"
            if a.get("approver") in self.agent_ids:
                problems.append("approval from an agent identity")
            elif ROLE_RANK.get(a.get("approver_role"), 0) < ROLE_RANK[required]:
                problems.append(f"approver role {a.get('approver_role')!r} below {required!r}")
            elif a.get("expires_at") and parse_time(a["expires_at"], "expires_at") <= now:
                problems.append("approval expired")
            elif aid in self.used_approvals:
                problems.append("approval already used")
            else:
                self.used_approvals.add(aid)
                return {**base, "decision": ALLOW, "reason": f"approved by {a.get('approver')} ({a.get('approver_role')})", "approval_id": aid}
        reason = problems[0] if problems else f"{required} approval required"
        return {**base, "decision": REQUIRE_APPROVAL, "reason": reason}
