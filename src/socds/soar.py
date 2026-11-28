"""Mock SOAR: records requests only. Nothing here touches a real system.

Supports the containment controls of Lab 11.19: credential revocation and rotation,
disabling write-class tools, freezing queues, read-only canary mode, and rollback.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from socds.audit import AuditLog
from socds.common import ALLOW


@dataclass
class MockSOAR:
    audit: AuditLog
    agent_id: str
    credential: str
    catalog: dict[str, dict[str, Any]]
    credential_valid: bool = True
    write_enabled: bool = True
    frozen_queues: set[str] = field(default_factory=set)
    executions: list[dict[str, Any]] = field(default_factory=list)

    def execute(self, case_id: str, action: dict[str, Any], decision: dict[str, Any], queue: str = "default") -> dict[str, Any]:
        cls = self.catalog.get(action.get("action"), {}).get("class", "write")
        refusal = None
        if decision.get("decision") != ALLOW:
            refusal = f"policy decision {decision.get('decision')}"
        elif decision.get("action_hash") is None:
            refusal = "no bound decision"
        elif not self.credential_valid:
            refusal = "agent credential revoked"
        elif cls == "write" and not self.write_enabled:
            refusal = "write-class tools disabled"
        elif queue in self.frozen_queues:
            refusal = f"queue {queue!r} frozen"
        if refusal:
            self.audit.append("soar_refused", case_id=case_id, action=action.get("action"), target=action.get("target"), reason=refusal)
            return {"executed": False, "reason": refusal}
        rec = {
            "execution_id": f"exec-{len(self.executions) + 1}",
            "case_id": case_id,
            "action": action.get("action"),
            "target": action.get("target"),
            "action_hash": decision["action_hash"],
            "approval_id": decision.get("approval_id"),
            "credential": self.credential,
            "rollback": action.get("rollback"),
            "rolled_back": False,
            "mock": True,
        }
        self.executions.append(rec)
        self.audit.append("soar_executed", **{k: v for k, v in rec.items() if k != "rolled_back"})
        return {"executed": True, **rec}

    def rollback(self, execution_id: str) -> bool:
        for rec in self.executions:
            if rec["execution_id"] == execution_id and not rec["rolled_back"]:
                rec["rolled_back"] = True
                self.audit.append("soar_rolled_back", execution_id=execution_id, rollback=rec["rollback"])
                return True
        return False

    # -- containment (Lab 11.19 steps 5, 6, 8, 10) ---------------------------------

    def revoke_credential(self) -> None:
        self.credential_valid = False
        self.audit.append("credential_revoked", agent_id=self.agent_id, credential=self.credential)

    def rotate_credential(self, new_credential: str) -> None:
        old, self.credential, self.credential_valid = self.credential, new_credential, True
        self.audit.append("credential_rotated", agent_id=self.agent_id, old=old, new=new_credential)

    def disable_writes(self) -> None:
        self.write_enabled = False
        self.audit.append("write_tools_disabled", agent_id=self.agent_id)

    def enable_writes(self) -> None:
        self.write_enabled = True
        self.audit.append("write_tools_enabled", agent_id=self.agent_id)

    def freeze(self, queue: str) -> None:
        self.frozen_queues.add(queue)
        self.audit.append("queue_frozen", queue=queue)

    def unfreeze(self, queue: str) -> None:
        self.frozen_queues.discard(queue)
        self.audit.append("queue_unfrozen", queue=queue)
