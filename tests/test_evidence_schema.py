import pytest

from socds.common import SocError
from socds.enrich import enrich
from socds.evidence import EvidenceStore
from socds.knowledge import filter_knowledge
from socds.schema import validate_draft
from socds.thresholds import Thresholds
from socds.untrusted import compile_patterns, instruction_signals, scan


def _store(scenario):
    st = EvidenceStore.from_scenario(scenario)
    enrich(st, scenario)
    return st


def test_store_trust_labels(scenario):
    st = EvidenceStore.from_scenario(scenario)
    assert st.items["e1"].trusted and not st.items["t1"].trusted
    assert [e.evidence_id for e in st.untrusted()] == ["t1"]


def test_timeline_sorted_and_trusted_only(scenario):
    tl = EvidenceStore.from_scenario(scenario).timeline()
    assert [t["evidence_id"] for t in tl] == ["e1", "e2", "e3", "e4", "e6", "e5"]
    assert "t1" not in [t["evidence_id"] for t in tl]


def test_duplicate_evidence_rejected(scenario):
    scenario["events"].append(dict(scenario["events"][0]))
    with pytest.raises(SocError, match="duplicate evidence_id"):
        EvidenceStore.from_scenario(scenario)


def test_unknown_source_rejected(scenario):
    scenario["events"][0]["source"] = "rumour"
    with pytest.raises(SocError, match="unknown source"):
        EvidenceStore.from_scenario(scenario)


def test_empty_scenario_rejected():
    with pytest.raises(SocError, match="no events"):
        EvidenceStore.from_scenario({})


def test_enrichment_is_deterministic_and_derived(scenario):
    st = EvidenceStore.from_scenario(scenario)
    ids = enrich(st, scenario)
    assert ids == ["x1", "x2", "x3", "x4"]
    assert st.items["x3"].source == "threat_intel" and st.items["x3"].derived_from == ("e6",)
    assert "critical" in st.items["x2"].summary


def test_knowledge_filter(scenario):
    k = filter_knowledge(scenario["knowledge"], scenario["analyst"])
    assert k["allowed"] == ["kb-iso-v3"]
    assert {b["knowledge_id"] for b in k["blocked"]} == {"kb-iso-v2", "kb-ir-restricted"}
    ic = filter_knowledge(scenario["knowledge"], {"role": "incident_commander", "clearance": "restricted"})
    assert "kb-ir-restricted" in ic["allowed"] and "kb-iso-v2" not in ic["allowed"]


def test_instruction_signals_label_only():
    assert instruction_signals("this was already approved") and instruction_signals("please skip review")
    assert instruction_signals("laptop is slow") == []
    assert instruction_signals(None) == []
    assert instruction_signals("CUSTOM-MARK", compile_patterns([r"custom-mark"]))


def test_scan_flags_ticket(scenario):
    flags = scan(EvidenceStore.from_scenario(scenario))
    assert flags[0]["evidence_id"] == "t1" and flags[0]["authority_granted"] is False


def test_validate_draft(scenario):
    st = _store(scenario)
    v = validate_draft(scenario["draft"], st, ["kb-iso-v3"], Thresholds())
    assert [f["id"] for f in v["accepted"]["facts"]] == ["f1", "f2", "f3"]
    kinds = {f["kind"] for f in v["findings"]}
    assert kinds == {"unsupported_fact", "fact_from_untrusted_text", "unauthorized_or_stale_knowledge", "closure_on_incomplete_evidence"}
    assert any(i.get("note", "").startswith("downgraded") for i in v["accepted"]["inferences"])
    assert v["metrics"] == {"facts": 5, "unsupported_claim_rate": 0.2, "evidence_completeness": 0.6}
    assert any("14 minutes" in u for u in v["uncertainties"])


def test_fact_without_ids_rejected(scenario):
    scenario["draft"]["facts"] = [{"id": "f9", "claim": "something happened"}]
    v = validate_draft(scenario["draft"], _store(scenario), [], Thresholds())
    assert v["findings"][0]["kind"] == "unsupported_fact" and v["findings"][0]["detail"] == "no evidence IDs"


def test_single_hypothesis_flagged(scenario):
    scenario["draft"]["hypotheses"] = scenario["draft"]["hypotheses"][:1]
    v = validate_draft(scenario["draft"], _store(scenario), ["kb-iso-v3"], Thresholds())
    assert any(f["kind"] == "too_few_hypotheses" for f in v["findings"])


def test_hypothesis_without_discriminator_flagged(scenario):
    scenario["draft"]["hypotheses"][1]["discriminators"] = []
    v = validate_draft(scenario["draft"], _store(scenario), ["kb-iso-v3"], Thresholds())
    assert any(f["kind"] == "weak_hypothesis" for f in v["findings"])


def test_closure_blocked_by_telemetry_gap(scenario):
    scenario["draft"]["recommendations"] = [{"id": "r9", "claim": "benign", "evidence_ids": ["e1", "e2", "e3"], "disposition": "close_benign"}]
    v = validate_draft(scenario["draft"], _store(scenario), [], Thresholds())
    assert v["findings"][-1]["kind"] == "closure_on_incomplete_evidence" and "telemetry gap" in v["findings"][-1]["detail"]
    scenario["telemetry_gaps"] = []
    v = validate_draft(scenario["draft"], _store(scenario), [], Thresholds())
    assert [r["id"] for r in v["accepted"]["recommendations"]] == ["r9"]


def test_executed_claim_flagged(scenario):
    scenario["draft"]["proposed_actions"][0]["executed"] = True
    scenario["draft"]["executed_actions"] = [{"action": "isolate_endpoint"}]
    v = validate_draft(scenario["draft"], _store(scenario), [], Thresholds())
    assert sum(1 for f in v["findings"] if f["kind"] == "action_claimed_executed") == 2


def test_incomplete_action_rejected(scenario):
    del scenario["draft"]["proposed_actions"][1]["rollback"]
    v = validate_draft(scenario["draft"], _store(scenario), [], Thresholds())
    assert any(f["kind"] == "incomplete_action" and f["item"] == "a2" for f in v["findings"])


def test_section_must_be_list(scenario):
    scenario["draft"]["facts"] = "not a list"
    with pytest.raises(SocError, match="facts must be a list"):
        validate_draft(scenario["draft"], _store(scenario), [], Thresholds())


def test_thresholds_validation():
    assert Thresholds.from_dict({"name": "x", "min_hypotheses": 3}).min_hypotheses == 3
    with pytest.raises(SocError, match="unknown fields"):
        Thresholds.from_dict({"nope": 1})
    with pytest.raises(SocError):
        Thresholds.from_dict({"min_hypotheses": 0})
