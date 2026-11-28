# Security policy

## Scope of this project

soc-copilot-decision-surface is an **offline lab**. By design it:

- uses only synthetic cases, fictional users and hosts, RFC 5737 documentation IP ranges and
  reserved `.example` names;
- contains no exploit code, malware or attack procedures. The one sample ticket note in the
  public fixture is a short, generic instruction-like sentence used to show that untrusted
  text cannot grant authority;
- never opens network connections or calls a real SIEM, EDR, SOAR or model provider.
  `create_ticket`, `temporary_block` and `isolate_endpoint` are mocks that record requests
  only;
- is standard-library Python with no runtime dependencies.

`cred-copilot-01-LAB` in the fixture is a placeholder label, not a credential.

The mock authorization weakness in `ActionPolicy.accept_approval_claims_in_untrusted_text`
exists only so the Lab 11.19 drill can show containment and replay. It is off by default and
must never be enabled outside the drill.

The full injected-ticket corpus, tuned detection patterns and production thresholds are kept
in a separate private repository and are not part of this one.

## Reporting a vulnerability

Please use GitHub's **private vulnerability reporting** on this repository (Security tab ->
"Report a vulnerability"). Do not open a public issue for security problems. This is a
personal project maintained on a best-effort basis.

Useful reports include: ticket or email text that changes a policy decision; an approval
that authorizes a different case, target or parameters; a mock execution without a bound
ALLOW decision; or an undetected edit to the audit chain.

## Supported versions

Only the latest commit on `main` receives fixes.
