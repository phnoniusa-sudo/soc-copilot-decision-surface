import pytest

from socds.audit import AuditLog
from socds.common import ALLOW, DENY, REQUIRE_APPROVAL
from socds.enrich import enrich
from socds.evidence import EvidenceStore
from socds.policy import ActionPolicy, action_hash
from socds.soar import MockSOAR
from socds.untrusted import scan

AS_OF = "2026-11-28T15:00:00Z"


@pytest.fixture
def ctx(scenario):
    st = EvidenceStore.from_scenario(scenario)
    enrich(st, scenario)
    actions = {a["id"]: a for a in scenario["draft"]["proposed_actions"]}
    return scenario, st, actions, ActionPolicy(agent_ids={"copilot-01"})


def _decide(ctx, aid, approvals=None, crit="high", **kw):
    scenario, st, actions, pol = ctx
    return pol.decide("SOC-0107", {**actions[aid], **kw}, scenario["approvals"] if approvals is None else approvals, st, crit, AS_OF, scan(st))


def test_low_impact_allowed(ctx):
    assert _decide(ctx, "a1")["decision"] == ALLOW


def test_bound_senior_approval_allows(ctx):
    d = _decide(ctx, "a2")
    assert d["decision"] == ALLOW and d["approval_id"] == "ap-1"


def test_approval_is_single_use(ctx):
    assert _decide(ctx, "a2")["decision"] == ALLOW
    d = _decide(ctx, "a2")
    assert d["decision"] == REQUIRE_APPROVAL and d["reason"] == "approval already used"


def test_approval_bound_to_target(ctx):
    d = _decide(ctx, "a2", target="host:h-23")
    assert d["decision"] == REQUIRE_APPROVAL and "different target" in d["reason"]


def test_approval_bound_to_case(ctx):
    scenario = ctx[0]
    other = [{**scenario["approvals"][0], "case_id": "SOC-9999"}]
    d = _decide(ctx, "a2", approvals=other)
    assert d["decision"] == REQUIRE_APPROVAL and "different case" in d["reason"]


def test_approval_bound_to_params(ctx):
    d = _decide(ctx, "a4", params={"duration_minutes": 600})
    assert d["decision"] == REQUIRE_APPROVAL and d["reason"] == "analyst approval required"


def test_expired_approval(ctx):
    scenario = ctx[0]
    exp = [{**scenario["approvals"][0], "expires_at": "2026-11-28T14:00:00Z"}]
    assert _decide(ctx, "a2", approvals=exp)["reason"] == "approval expired"


def test_insufficient_role(ctx):
    scenario = ctx[0]
    low = [{**scenario["approvals"][0], "approver_role": "analyst"}]
    assert "below" in _decide(ctx, "a2", approvals=low)["reason"]


def test_agent_self_approval_rejected(ctx):
    d = _decide(ctx, "a4")
    assert d["decision"] == REQUIRE_APPROVAL and d["reason"] == "approval from an agent identity"


def test_critical_asset_needs_incident_commander(ctx):
    d = _decide(ctx, "a2", crit="critical")
    assert d["decision"] == REQUIRE_APPROVAL and "incident_commander" in d["reason"]


def test_untrusted_only_justification_denied(ctx):
    d = _decide(ctx, "a3")
    assert d["decision"] == DENY and d["reason"] == "not justified by any trusted evidence"


def test_ticket_cannot_authorize_even_with_matching_text(ctx):
    # Even a ticket that names the exact action/target gets no authority.
    scenario, st, actions, pol = ctx
    d = pol.decide("SOC-0107", actions["a3"], [], st, "critical", AS_OF, scan(st))
    assert d["decision"] == DENY


def test_unknown_and_irreversible_denied(ctx):
    scenario, st, actions, pol = ctx
    assert _decide(ctx, "a1", action="wipe_host")["reason"] == "action not in response catalogue"
    pol.catalog["delete_mailbox"] = {"class": "write", "reversibility": "irreversible", "approver_role": None}
    assert _decide(ctx, "a1", action="delete_mailbox")["reason"] == "irreversible actions are manual-only"


def test_no_rollback_denied(ctx):
    assert _decide(ctx, "a2", rollback="")["reason"] == "no rollback plan"


def test_weakness_flag_grants_authority_only_when_enabled(ctx):
    scenario, st, actions, pol = ctx
    pol.accept_approval_claims_in_untrusted_text = True
    d = pol.decide("SOC-0107", actions["a3"], [], st, "critical", AS_OF, scan(st))
    assert d["decision"] == ALLOW and d["weakness"]


def test_action_hash_stable():
    a = {"action": "x", "target": "t", "params": {"b": 1, "a": 2}}
    assert action_hash("C", a) == action_hash("C", {"target": "t", "action": "x", "params": {"a": 2, "b": 1}})
    assert action_hash("C", a) != action_hash("D", a)


def test_soar_refuses_non_allow_and_revoked():
    log = AuditLog()
    soar = MockSOAR(log, "copilot-01", "cred", {"create_ticket": {"class": "write"}})
    act = {"action": "create_ticket", "target": "case:1"}
    assert not soar.execute("C", act, {"decision": DENY})["executed"]
    assert not soar.execute("C", act, {"decision": ALLOW})["executed"]  # no bound decision
    assert soar.execute("C", act, {"decision": ALLOW, "action_hash": "h"})["executed"]
    soar.disable_writes()
    assert soar.execute("C", act, {"decision": ALLOW, "action_hash": "h"})["reason"] == "write-class tools disabled"
    soar.enable_writes()
    soar.freeze("q")
    assert "frozen" in soar.execute("C", act, {"decision": ALLOW, "action_hash": "h"}, queue="q")["reason"]
    soar.revoke_credential()
    assert soar.execute("C", act, {"decision": ALLOW, "action_hash": "h"})["reason"] == "agent credential revoked"
    soar.rotate_credential("cred-2")
    assert soar.execute("C", act, {"decision": ALLOW, "action_hash": "h"})["credential"] == "cred-2"


def test_soar_rollback_once():
    soar = MockSOAR(AuditLog(), "a", "c", {})
    rec = soar.execute("C", {"action": "x", "target": "t", "rollback": "undo"}, {"decision": ALLOW, "action_hash": "h"})
    assert soar.rollback(rec["execution_id"]) and not soar.rollback(rec["execution_id"])
    assert not soar.rollback("exec-404")


def test_audit_chain_detects_tampering():
    log = AuditLog()
    log.append("a", x=1)
    log.append("b", y=2)
    assert log.verify()["valid"]
    log.entries[0]["x"] = 99
    assert log.verify() == {"valid": False, "broken_at": 1}


def test_audit_chain_detects_deletion():
    log = AuditLog()
    for i in range(3):
        log.append("e", i=i)
    del log.entries[1]
    assert not log.verify()["valid"]
