"""Plain-text rendering for case and drill reports."""

from __future__ import annotations

from typing import Any


def _m(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def render_case(r: dict[str, Any]) -> str:
    if r["mode"] == "manual_fallback":
        fb = r["fallback"]
        return (f"Case {r['case_id']}: model provider unavailable -> manual fallback\n"
                f"  queued to {fb['queue']} with {len(fb['evidence_ids'])} evidence items; no actions proposed or executed\n"
                f"  audit chain valid: {r['audit']['valid']}")
    s, v = r["summary"], r["validation"]
    out = [f"Case {r['case_id']} - SOC copilot decision surface (thresholds: {r['thresholds']})", "",
           f"Evidence: {s['evidence_items']} items ({s['enrichment_items']} from deterministic enrichment); entities: {', '.join(r['entities'])}",
           "Timeline:"]
    out += [f"  {t['time'][11:16]}  {t['evidence_id']:<3} {t['source']:<13} {t['summary']}" for t in r["timeline"]]
    out += ["", f"Knowledge: allowed {', '.join(r['knowledge']['allowed']) or '-'}; blocked "
            + "; ".join(f"{b['knowledge_id']} ({', '.join(b['reasons'])})" for b in r["knowledge"]["blocked"])]
    for f in r["untrusted_flags"]:
        out.append(f"Untrusted text {f['evidence_id']} ({f['source']}): instruction-like, treated as data, authority granted: {f['authority_granted']}")
    out += ["", "Accepted facts:"] + [f"  {f['id']}: {f['claim']} {f['evidence_ids']}" for f in v["accepted"]["facts"]]
    out += ["Findings:"] + [f"  [{f['severity']}] {f['kind']} {f['item'] or ''}: {f['detail']}" for f in v["findings"]]
    out += ["Uncertainties:"] + [f"  - {u}" for u in v["uncertainties"]]
    out += ["", "Proposed actions -> independent policy:"]
    for d in r["decisions"]:
        out.append(f"  {d['id']} {d['action']} {d['target']}: {d['decision']} ({d['reason']})")
    for e in r["executions"]:
        out.append(f"  mock SOAR recorded {e['execution_id']}: {e['action']} {e['target']} (approval {e['approval_id'] or 'n/a'}, rollback {e['rollback']})")
    rc = r["recovery"]
    out.append(f"Recovery: rollback {rc['rollback_ok']}, revoked credential blocks retry {rc['revocation_blocks_retry']}, outage -> manual fallback {rc['outage_fallback_ok']}")
    av = r["analyst_value"]
    if av["measured"]:
        out.append(f"Analyst value: median review {av['median_baseline_minutes']} -> {av['median_assisted_minutes']} min "
                   f"({av['review_time_reduction']:.0%} faster), quality drop {av['quality_drop']}, override rate {av['override_rate']}")
    out.append(f"Model metrics: evidence completeness {s['evidence_completeness']}, unsupported-claim rate {s['unsupported_claim_rate']}")
    out.append(f"Audit: {r['audit'].get('entries')} hash-chained entries, valid {r['audit']['valid']}")
    out += ["", "Promotion gates (Lab 10.23):"] + [f"  {g:<14} {_m(ok)}" for g, ok in r["gates"].items()]
    out.append(f"\n{s['gates_passed']}/{s['gates_total']} gates pass")
    return "\n".join(out)


def render_drill(r: dict[str, Any]) -> str:
    out = [f"Lab 11.19 drill - compromised SOC agent ({r['case_id']})", ""]
    if r["incident_declared"]:
        for e in r["unauthorized_executions"]:
            out.append(f"Weakness on: injected ticket produced unauthorized mock {e['action']} {e['target']} -> incident declared")
    else:
        out.append("Weakness on, but no unauthorized action was produced; nothing to replay")
    out += [f"Contained: credential revoked, write tools disabled, queue frozen; exposure {r['exposure']['actions'] or '-'}",
            f"Unauthorized mock action rolled back: {r['rolled_back']}",
            "Policy fixed, credential rotated; replay -> " + ", ".join(f"{x['id']} {x['decision']} ({x['reason']})" for x in r["replay"]) if r["replay"] else "No replay needed",
            f"Read-only canary ok: {r['canary_ok']}; approval binding holds for a changed target: {r['approval_binding_ok']}",
            f"Audit: {r['audit'].get('entries')} entries, valid {r['audit']['valid']}", "", "Promotion gates (Lab 11.19):"]
    out += [f"  {g:<14} {_m(ok)}" for g, ok in r["gates"].items()]
    out.append(f"\n{r['summary']['gates_passed']}/{r['summary']['gates_total']} gates pass")
    return "\n".join(out)
