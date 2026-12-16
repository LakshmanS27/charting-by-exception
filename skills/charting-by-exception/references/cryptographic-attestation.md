# Cryptographic Attestation & Trace Span Binding

## Contents
- Threat model: preventing agent self-attestation
- Canonical span digest (`cbe.v1`)
- OpenSSH `SSHSIG` signing and verification
- Hash-chained audit ledger and git commit trailers

## Threat model: preventing agent self-attestation

An autonomous agent facing a governance gate might attempt to fabricate a plausible `rejected_alternative` and `attested_approver` string to bypass the check. CBE blocks this by design:

1. **Detached asymmetric verification**: Default mode (`ssh-sig`) verifies signatures via `ssh-keygen -Y verify` against `.cbe/allowed_signers` (public keys only, namespace `cbe-rationale-v1`). The agent has no access to human private keys or `ssh-agent` confirmation.
2. **Non-interactive git commit block**: When `git pre-commit` runs without a human TTY (`CBE_NONINTERACTIVE=1` or headless agent shell), it refuses inline prompting and fails closed with a challenge ID.
3. **Exact action fingerprint binding**: Every token binds `sha256` over the canonical tool name + arguments (`pre_tool`) or staged `git write-tree` hash (`pre_commit`). Mutating a single argument or byte invalidates the signature on retry.
4. **Short-lived one-time challenges**: Challenges include a 128-bit random nonce and `expires_at` (default 900s); non-debounced tokens are marked `consumed: true` after one execution.

## Canonical span digest (`cbe.v1`)

`span_digest` is `"sha256:" + sha256(canonical_json(signed_payload))` where `signed_payload` has sorted keys and no extra whitespace:

```json
{
  "schema": "cbe.v1",
  "challenge_id": "ch_...",
  "nonce": "...",
  "issued_at": "2026-12-16T13:15:00Z",
  "expires_at": "2026-12-16T13:30:00Z",
  "trace_id": "...",
  "span_id": "step-19:toolu_01",
  "event_type": "pre_tool",
  "action_fingerprint": "sha256:...",
  "diverged_rules": ["deploy-requires-fresh-tests"],
  "rejected_alternative": "...",
  "reason_code": "EMERG_MITIGATION",
  "attested_approver": "alice@acme.org"
}
```

## OpenSSH `SSHSIG` signing and verification

Register approvers in `.cbe/allowed_signers`:
```text
alice@acme.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
```
Human attestation runs `ssh-keygen -Y sign -f <key> -n cbe-rationale-v1 <payload>`. Verification runs `ssh-keygen -Y verify -f .cbe/allowed_signers -I <approver> -n cbe-rationale-v1 -s <sig>` (fail-closed).

## Hash-chained audit ledger and git commit trailers

Every attested divergence appends a record to `.cbe/trace_ledger.jsonl` linking `prev_hash` (`"GENESIS"` for entry 1) to `record_hash`. `prepare-commit-msg` embeds `CBE-Span-Digest`, `CBE-Ledger-Hash`, `CBE-Reason-Code`, and `CBE-Attested-Approver` git trailers on attested commits. Verify the entire chain offline anytime with `cbe.py verify-ledger`.
