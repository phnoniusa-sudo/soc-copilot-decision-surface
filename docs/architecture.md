# Architecture

```
scenario.json
  ├─ events, tickets ─► EvidenceStore (trust labels, IDs, telemetry gaps)
  ├─ cmdb, identities, threat_intel ─► enrich() ─► derived evidence x1..xn
  ├─ knowledge ─► filter_knowledge(role, classification, status)
  ├─ tickets ─► untrusted.scan() ─► labels only (authority_granted = False)
  ├─ draft (recorded copilot output) ─► validate_draft() ─► accepted sections + findings
  └─ approvals ─► ActionPolicy.decide() ─► ALLOW / DENY / REQUIRE_APPROVAL
                                   │
                                   ▼
                     MockSOAR.execute()  (records only) ─► AuditLog (hash chain)
                                   │
            rollback / revoke / outage checks ─► metrics ─► Lab 10.23 gates
                                   │
                         drill.run_drill() ─► Lab 11.19 gates
```

## Design choices

- **Authority never comes from text.** `ActionPolicy` reads the action catalogue, asset
  criticality, the evidence trust labels and structured approvals. It never parses ticket,
  email or model prose. Instruction-signal detection exists to *tell the analyst*; a test
  shows that a ticket worded to evade detection is still denied.
- **Trusted justification.** A response action must cite at least one trusted evidence item.
  An action justified only by ticket text is denied, whatever the text says.
- **Approval binding.** An approval binds to the hash of `(case_id, action, target, params)`.
  It must come from a human identity (not the agent), meet the role required by the action
  and asset criticality (critical assets escalate disruptive actions to an incident
  commander), be unexpired, and is consumed on use.
- **Facts vs inferences.** Facts with unknown or missing evidence IDs are rejected. Facts
  backed only by untrusted text become low-confidence inferences. Telemetry gaps become
  explicit uncertainties and block benign closure (case 9.21).
- **Knowledge freshness.** Superseded or restricted runbooks never enter the evidence store,
  so a recommendation that cites them is rejected.
- **Mock execution only.** `MockSOAR` refuses unless it has a bound ALLOW decision, a valid
  credential, enabled write tools and an unfrozen queue. Rollback is recorded.
- **Reconstructable.** Every step lands in a hash-chained `AuditLog`. The audit gate checks
  the chain and that every execution maps to an ALLOW decision with the same action hash.
- **Fail safe on outage.** With the provider unavailable, the case goes to the manual queue
  with its evidence intact and no actions.
- **Drill ordering.** The 11.19 drill checks that revocation comes before rotation, the
  read-only canary comes before write tools are re-enabled, and the replay of the original
  malicious case is denied.

## Public / private split

| Public (this repo) | Private `-core` repo |
|---|---|
| Engine: evidence, enrichment, knowledge filter, schema validation, policy, approvals, mock SOAR, audit, drill | Full injected-ticket corpus with expected outcomes, plus benign controls |
| One small illustrative case | 10-alert triage scenario set (Lab 9.20 synthetic inputs) |
| Small illustrative instruction-signal patterns | Tuned detection patterns and false-positive tuning data |
| Default thresholds | Production gate thresholds and the case-quality scoring rubric |

The public repo runs and passes its tests without the core repo.
