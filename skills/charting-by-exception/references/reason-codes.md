# Operational Reason Codes & Anti-Boilerplate Rules

## Contents
- Standard reason code taxonomy
- Anti-boilerplate quality validation
- Writing valid counterfactual rationales

## Standard reason code taxonomy

Every counterfactual record requires a `reason_code` registered in `pathway.yaml` (or the default taxonomy):

| Code | When to use |
| :--- | :--- |
| `EMERG_MITIGATION` | Active production incident or outage containment requiring immediate deviation |
| `SECURITY_PATCH` | Urgent vulnerability, credential exposure, or integrity remediation |
| `API_DEPRECATION` | Upstream or downstream contract break requiring fallback path |
| `DEPENDENCY_CONFLICT` | Version lock or transitive build blocker preventing nominal flow |
| `DATA_INTEGRITY_GUARD` | Preventing data loss, corruption, or split-brain state |
| `LATENCY_SLO_BREACH` | Immediate latency or resource saturation mitigation |
| `ENVIRONMENT_DRIFT` | Runtime or infrastructure divergence outside nominal configuration |
| `SCHEMA_BACKFILL` | Non-standard migration or backfill sequencing |
| `GOVERNANCE_UPDATE` | Authorized update to `pathway.yaml`, `allowed_signers`, or CBE hooks |

Repositories may define domain-specific codes under `reason_codes` in `pathway.yaml`.

## Anti-boilerplate validation

To prevent rubber-stamp excuses, `attestation.validate_rationale()` rejects:
- Generic filler words (`none`, `n/a`, `nothing`, `urgent`, `hotfix`, `quick fix`, `bypass`, `needed to fix`, `as requested`, etc.)
- Strings under 20 characters or fewer than 4 distinct word tokens
- Repetitive token padding or strings that merely echo `reason_code`

## Writing valid counterfactual rationales

State the **concrete nominal alternative that was considered and rejected** and **why**, naming specific files, checks, or rollout steps:

- Good: `"Rejected full staging canary rollout (takes 45m) because checkout worker OOM loop is dropping 100% of EU payments."`
- Bad: `"Urgent hotfix needed"` (rejected by validator)
