# `pathway.yaml` Schema & Anti-Spam Tuning Guide

## Contents
- Top-level structure
- Exploratory exemption (avoiding debugging spam)
- Guard types (`path_guards`, `sequence_guards`, `forbidden_patterns`, `diff_thresholds`)
- Built-in governance immutability invariant
- Tuning precision vs noise

## Top-level structure

```yaml
version: 1
attestation:
  mode: ssh-sig          # "ssh-sig" (production) or "dev-hmac" (local CI test only)
  ttl_seconds: 900       # Challenge/token expiration window
exploratory:
  exempt_read_only: true
  restricted_reads: [...]
  test_commands: [...]
reason_codes:
  CODE_NAME: "Operational description"
path_guards: [...]
sequence_guards: [...]
forbidden_patterns: [...]
diff_thresholds: [...]
```

## Exploratory exemption (avoiding debugging spam)

To prevent false-positive prompts during normal investigation:
1. Read-only tools (`read_file`, `view_file`, `grep_search`, `find_by_name`, `list_dir`) exit nominal immediately unless the target matches `exploratory.restricted_reads`.
2. Pure read-only or test shell commands (`git status`, `git diff`, `pytest`, `npm test`, `rg`, `ls`) are exempted unless they include shell redirection/chaining (`>`, `&&`, `;`, `rm`, `mv`, etc.).
3. Set `debounce: true` on `path_guards` so once a human attests a deviation in a trace span (e.g., an emergency migration edit), subsequent follow-up edits under that same rule do not re-prompt until TTL expiry. Keep `debounce: false` on high-risk `sequence_guards` and `forbidden_patterns`.

## Guard types

- **`path_guards`**: Evaluated on mutating file tools (`edit_file`, `write_file`). Checks `requires_prior`:
  - `read_matching`: glob or list of globs that must appear in prior successful `read` steps of the current conversation span.
  - `test_fresh`: `true` requires a passing test command *after* the most recent mutation in the span.
  - `command_matching`: regex that must match a prior successful command in the span.
- **`sequence_guards`**: Evaluated on `run_command` / `Bash` matching `command_regex`, enforcing `requires_prior`.
- **`forbidden_patterns`**: Regex `pattern` checked against `command`, `content` (proposed edit/write payload), `diff` (staged git additions), or `all`. Use `exclude_paths` (e.g. `tests/**`) to keep test fixtures silent.
- **`diff_thresholds`**: Evaluated in `git pre-commit` against staged diffs matching `branch_glob`:
  - `max_files`, `max_lines`: blast-radius ceilings (ideal for `hotfix/*`).
  - `require_test_for_paths` + `test_file_globs`: flags changes to governed code that omit test changes.

## Built-in governance immutability invariant

Regardless of `pathway.yaml`, mutating `pathway.yaml`, `.cbe/allowed_signers`, `.cbe/trace_ledger.jsonl`, `.cbe/attestations/*`, `.git/hooks/*`, or `.agents/hooks.json` always triggers `governance-file-tampering` (`enforcement: strict`, `debounce: false`). An agent cannot silence rules by editing `pathway.yaml` first.

## Tuning precision vs noise

- Keep `path_guards` scoped to genuinely sensitive directories (`db/migrations/**`, `infra/prod/**`, `auth/**`). Avoid putting `src/**` under `strict` `path_guards` unless paired with `debounce: true`.
- Use `enforcement: interactive` or `audit` while calibrating a new rule, then promote to `strict` once nominal paths are verified silent.
