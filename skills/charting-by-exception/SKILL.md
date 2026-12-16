---
name: charting-by-exception
description: >-
  Use when initializing or tuning "pathway.yaml", ".cbe/allowed_signers", or pre-tool/pre-commit hooks ("charting by exception", "initialize CBE", "pathway governance"); resolving a blocked "[CBE Divergence Detected]" challenge via the 3-field counterfactual record ("rejected_alternative", "reason_code", "attested_approver") and human SSH attestation; silencing exploratory debugging noise; or auditing ".cbe/trace_ledger.jsonl" and "CBE-Span-Digest" trailers. Do NOT use when reviewing skills (use skill-auditor or skill-security-auditor), authoring new skills (use skill-creator), or running routine git commits and linters.
allowed-tools: [Bash, Read, Edit, Write, Grep, Glob]
---

# Charting by Exception

Nominal operating pathways execute silently (`{"decision": "allow"}` / exit `0`, sub-millisecond overhead). Only when an agent's tool sequence or a staged git diff diverges from `pathway.yaml` does CBE block and prompt for a 3-field counterfactual rationale cryptographically bound to the execution trace span.

All CLI examples below invoke `CBE_CLI`, which resolves to `scripts/cbe.py` inside this skill's directory (for example, `<skill_dir>/scripts/cbe.py`), not inside the target repository's working directory.

## Input Elicitation (with Defaults)

Before running `init` or `attest`, confirm any missing inputs using these defaults:
- **Repository root**: current workspace directory (`--repo .`).
- **Approver identity**: accountable human principal (e.g., `alice@example.com`), required before registering keys or attesting.
- **SSH public/signing key**: `~/.ssh/id_ed25519.pub` for `init`; `~/.ssh/id_ed25519` (or active `ssh-agent` key) for `attest`.
- **Enforcement calibration**: `audit` -> `interactive` (`force_ask`) -> `strict` as rules stabilize on nominal turns.

## Ordered Operating Procedure

### 1. Initialize CBE in a Repository

Run [cbe.py](./scripts/cbe.py) `init` to generate `pathway.yaml`, `.cbe/allowed_signers`, `.cbe/trace_ledger.jsonl`, `.agents/hooks.json`, and Git `pre-commit` / `prepare-commit-msg` hooks, then verify baseline status and sub-50 ms nominal latency:

```bash
CBE_CLI="<skill_dir>/scripts/cbe.py"
python3 "$CBE_CLI" init --repo /path/to/repo --approver "alice@example.com" --pubkey ~/.ssh/id_ed25519.pub
python3 "$CBE_CLI" status --repo /path/to/repo
python3 "$CBE_CLI" benchmark --repo /path/to/repo --iterations 100
```

### 2. Resolve a Blocked `[CBE Divergence Detected]` Challenge

1. **Prefer the nominal pathway first.** If `deploy-requires-fresh-tests` or `migration-requires-schema-read` fired, running the missing test suite or reading the schema/models file records a `PostToolUse` span event and clears the gate with zero documentation overhead.
2. **Escalate to the human approver** if the nominal path cannot be taken, and collect the 3-field counterfactual (see [reason-codes.md](./references/reason-codes.md) for the taxonomy):
   - `rejected_alternative`: specific nominal step not taken and why.
   - `reason_code`: registered uppercase code in `pathway.yaml`.
   - `attested_approver`: principal registered in `.cbe/allowed_signers`.
3. **Have the human sign the challenge** (`ssh-keygen -Y sign`, namespace `cbe-rationale-v1`); headless agent shells cannot and must not sign on a human's behalf:

```bash
python3 "$CBE_CLI" attest --repo /path/to/repo \
  --challenge ch_xxxxxx \
  --rejected "<concrete rejected nominal alternative>" \
  --reason EMERG_MITIGATION \
  --approver "alice@example.com" \
  --key ~/.ssh/id_ed25519
```

4. **Retry the exact blocked tool call or `git commit`.** Token verification binds to the canonical `action_fingerprint` / `git write-tree` hash, so changing any argument or staged byte invalidates the signature.

### 3. Tune `pathway.yaml` and Audit the Ledger

- Consult [pathway-schema.md](./references/pathway-schema.md) to scope `path_guards`, `sequence_guards`, `forbidden_patterns`, and `diff_thresholds`.
- Consult [cryptographic-attestation.md](./references/cryptographic-attestation.md) and run offline full-chain verification before release or incident review:

```bash
python3 "$CBE_CLI" verify-ledger --repo /path/to/repo
```

## Practitioner Thresholds & Defaults

| Control | Default | Purpose |
| :--- | :--- | :--- |
| Challenge / token TTL (`ttl_seconds`) | `900` (15 min) | Prevents stale attestation replay |
| `rejected_alternative` minimum | `>=20` chars, `>=4` words, `>=3` unique tokens | Blocks filler strings (`"urgent"`, `"n/a"`) |
| `hotfix/*` diff blast radius | `<=5` files, `<=200` changed lines | Bounds unreviewed emergency diffs |
| Path-guard debouncing | `debounce: true` (`path_guards`), `false` (critical rules) | Stops edit-loop spam without weakening gates |
| Nominal evaluation latency | `<50 ms` target (`~0.3 ms` p95 measured) | Preserves zero-friction exploratory turns |

## Worked Counterfactual Artifact (Good vs. Rejected)

- **Accepted (`EMERG_MITIGATION`)**: `"Rejected waiting 30m for full staging canary suite because EU checkout worker OOM loop is dropping live payments."`
- **Rejected (anti-boilerplate error)**: `"Urgent hotfix needed"` — fails minimum length/specificity and hides what nominal check was bypassed.

## Deliverable

- For setup: committed/installed `pathway.yaml`, `.cbe/allowed_signers`, `.agents/hooks.json`, Git hooks, plus passing `status` and `benchmark` output.
- For divergence resolution: signed token in `.cbe/attestations/`, hash-chained entry in `.cbe/trace_ledger.jsonl`, and (for commits) `CBE-Span-Digest` / `CBE-Ledger-Hash` git trailers.

## Do NOT (and Why)

- **Do NOT fabricate `rejected_alternative` or sign as a human approver** — undermines audit accountability; SSH verification fails closed without the human's private key.
- **Do NOT edit `pathway.yaml`, `.cbe/*`, `.agents/hooks.json`, or `.git/hooks/*` inline to silence a block** — triggers the immutable `governance-file-tampering` rule.
- **Do NOT put `src/**` under `strict` `path_guards` without `debounce: true`** — causes prompt fatigue during normal multi-file refactors.
- **Do NOT pass `git commit --no-verify`** — triggers `no-git-hook-bypass` and strips provenance trailers from emergency commits.

## Quality Bar

Before considering any CBE setup or exception complete:
- Nominal read-only tools (`read_file`, `grep_search`, `git status`, `pytest`) return `allow` silently (`<50 ms`).
- `python3 "$CBE_CLI" verify-ledger --repo /path/to/repo` exits `0` with zero chain or signature errors.
