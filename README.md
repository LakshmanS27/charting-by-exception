# Charting by Exception (CBE)

**Zero-overhead governance for compliant agent turns and hotfixes — cryptographic counterfactual capture only on divergence.**

> **Landing Page:** https://lakshmans27.github.io/charting-by-exception/

Modeled on ICU nursing **charting-by-exception**, CBE maps nominal operating pathways in `pathway.yaml` so routine engineering and exploratory debugging run silently in sub-millisecond time. The exact moment an agent's tool sequence or an engineer's staged Git diff diverges from the expected pathway, CBE injects a concise 3-field counterfactual prompt and cryptographically binds the human-attested rationale to the execution trace span.

---

## Why Charting by Exception?

Traditional governance tools either spam every edit with approval fatigue or allow autonomous agents to invent plausible excuses (`"urgent hotfix"`) and bypass guardrails. CBE solves both:

1. **Silent on Nominal & Exploratory Work (`< 0.5 ms` p95)**: Read-only tools (`read_file`, `grep_search`, `git status`, `pytest`) and compliant tool sequences (`read schema -> edit migration`, `edit -> tests pass -> deploy`) return `allow` / exit `0` with zero documentation overhead.
2. **Sub-Second Divergence Capture**: Out-of-sequence commands, protected-path edits, forbidden patterns (`--no-verify`, `verify=False`), or oversized `hotfix/*` diffs fire `[CBE Divergence Detected]` requesting a 3-field counterfactual record:
   - `rejected_alternative` — concrete nominal step not taken (`>= 20` chars, `>= 4` words, anti-boilerplate enforced)
   - `reason_code` — operational code from `pathway.yaml` (e.g., `EMERG_MITIGATION`, `SECURITY_PATCH`, `SCHEMA_BACKFILL`)
   - `attested_approver` — accountable human principal registered in `.cbe/allowed_signers`
3. **Zero-Trust Anti-Fabrication**:
   - **Detached OpenSSH Ed25519 (`ssh-keygen -Y`) verification** against `.cbe/allowed_signers` — autonomous agents cannot forge human signatures.
   - **Exact Action Fingerprint Binding** (`sha256` over tool name + args or staged `git write-tree` hash) — mutating a single argument or byte after signing invalidates the token.
   - **Immutable Governance Guard**: Inline edits to `pathway.yaml`, `.cbe/*`, `.agents/hooks.json`, or `.git/hooks/*` always trigger `governance-file-tampering`.
   - **Non-Interactive Git Block**: Headless agent `git commit` fails closed on divergence; human terminal commits prompt inline on `/dev/tty` and embed `CBE-Span-Digest` + `CBE-Ledger-Hash` trailers.
   - **Hash-Chained Audit Ledger**: Append-only `.cbe/trace_ledger.jsonl` verifiable offline via `cbe.py verify-ledger`.

---

## Architecture

```mermaid
flowchart LR
    A["Agent Tool Call / git commit"] --> B{"Exploratory or Nominal<br/>per pathway.yaml?"}
    B -- Yes --> C["Silent Allow / Exit 0<br/>(~0.16ms p50, zero overhead)"]
    B -- No: Divergence --> D["Create Challenge + Action Fingerprint<br/>(nonce + 900s TTL)"]
    D --> E{"Valid Human SSH Sig<br/>in .cbe/attestations?"}
    E -- No --> F["Block & Prompt 3-Field Counterfactual<br/>(rejected_alternative, reason_code, approver)"]
    F --> G["Human Signs via ssh-keygen -Y<br/>(cbe.py attest / inline /dev/tty)"]
    G --> H["Append Hash-Chained Entry<br/>.cbe/trace_ledger.jsonl"]
    H --> E
    E -- Yes --> I["Allow Once / Debounce Scope<br/>+ Attach Git Trailers"]
```

---

## Quickstart

### 1. Initialize in any Git repository

```bash
git clone https://github.com/LakshmanS27/charting-by-exception.git
python3 charting-by-exception/skills/charting-by-exception/scripts/cbe.py init \
  --repo /path/to/your-repo \
  --approver "you@example.com" \
  --pubkey ~/.ssh/id_ed25519.pub
```

This installs:
- `pathway.yaml` — nominal pathway & guard definitions
- `.cbe/allowed_signers` — authorized human SSH public keys
- `.cbe/trace_ledger.jsonl` — hash-chained counterfactual ledger
- `.agents/hooks.json` — Antigravity `PreToolUse` & `PostToolUse` lifecycle hooks
- `.git/hooks/pre-commit` & `.git/hooks/prepare-commit-msg` — diff guard + trailer attachment

### 2. Install as an Antigravity Skill or Plugin

- **Skill only**: Copy or symlink `skills/charting-by-exception/` into `~/.gemini/config/skills/charting-by-exception` (or `.agents/skills/` in a workspace).
- **Full Plugin (Skill + Hooks)**: Point Antigravity at the repository root containing `plugin.json` and `hooks.json`.

### 3. Attest a Divergence Challenge & Verify the Ledger

```bash
# Human signs a blocked challenge
python3 charting-by-exception/skills/charting-by-exception/scripts/cbe.py attest \
  --repo /path/to/your-repo \
  --challenge ch_xxxxxx \
  --rejected "Rejected 30m full staging canary because EU checkout pod is crash-looping." \
  --reason EMERG_MITIGATION \
  --approver "you@example.com" \
  --key ~/.ssh/id_ed25519

# Verify full hash chain + all SSH signatures offline
python3 charting-by-exception/skills/charting-by-exception/scripts/cbe.py verify-ledger --repo /path/to/your-repo
```

---

## Repository Structure

```text
charting-by-exception/
├── plugin.json                              # Antigravity plugin manifest
├── hooks.json                               # Antigravity PreToolUse + PostToolUse wiring
├── docs/                                    # GitHub Pages interactive landing page
├── skills/charting-by-exception/            # Self-contained, validated Agent Skill
│   ├── SKILL.md
│   ├── scripts/
│   │   ├── cbe.py                           # CLI: init, attest, verify-ledger, status, benchmark
│   │   ├── pathway_engine.py                # Tool-sequence & git-diff pathway evaluator
│   │   ├── attestation.py                   # OpenSSH SSHSIG binding & hash-chained ledger
│   │   ├── yaml_lite.py                     # PyYAML + pure-stdlib fallback parser
│   │   └── hook_*.py                        # Antigravity & Git hook entrypoints
│   ├── references/                          # Schema, reason-code taxonomy, threat model
│   └── assets/                              # pathway.yaml, hooks.json, allowed_signers templates
└── tests/                                   # 17 unit, crypto, PTY git-hook, and latency tests
```

---

## Verification

Run the test suite and nominal latency benchmark locally:

```bash
python3 -m unittest discover -s tests -v
python3 skills/charting-by-exception/scripts/cbe.py benchmark --repo skills/charting-by-exception --iterations 100
```
