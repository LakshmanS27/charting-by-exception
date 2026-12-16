#!/usr/bin/env python3
"""Charting-by-Exception pathway evaluator for agent tool sequences and git diffs."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from attestation import (
    DEFAULT_REASON_CODES,
    compute_action_fingerprint,
    create_challenge,
    iso_utc,
    verify_and_consume_attestation,
)
from yaml_lite import load_yaml

READ_ONLY_TOOLS = {
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "grep_search",
    "find_by_name",
    "list_dir",
    "search_web",
    "read",
    "grep",
    "glob",
    "ls",
}

MUTATING_TOOLS = {
    "write_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write",
    "edit",
    "multiedit",
}

COMMAND_TOOLS = {"run_command", "bash", "execute_command"}

GOVERNANCE_PROTECTED_GLOBS = [
    "pathway.yaml",
    ".cbe/*",
    ".cbe/**",
    ".git/hooks/*",
    ".git/hooks/**",
    ".agents/hooks.json",
]

DEFAULT_TEST_COMMAND_PATTERNS = [
    r"^\s*(python3?\s+-m\s+)?pytest\b",
    r"^\s*python3?\s+-m\s+unittest\b",
    r"^\s*(npm|pnpm|yarn|bun)\s+(run\s+)?test\b",
    r"^\s*go\s+test\b",
    r"^\s*cargo\s+test\b",
    r"^\s*(ruff|flake8|mypy|eslint)\b",
    r"^\s*tsc\s+--noEmit\b",
]

DEFAULT_READONLY_COMMAND_PREFIXES = (
    "git status",
    "git diff",
    "git log",
    "git show",
    "git branch",
    "git rev-parse",
    "ls",
    "cat ",
    "head ",
    "tail ",
    "rg ",
    "grep ",
    "find ",
    "pwd",
    "which ",
    "echo ",
    "wc ",
    "stat ",
    "file ",
    "python3 -m pytest",
    "python -m pytest",
    "pytest",
    "python3 -m unittest",
    "python -m unittest",
    "npm test",
    "pnpm test",
    "yarn test",
    "go test",
    "cargo test",
    "ruff ",
    "mypy ",
    "eslint ",
    "tsc --noEmit",
)

_SHELL_UNSAFE_RE = re.compile(
    r"(>>?|<<?|\|\||&&|;|\$\(|`"
    r"|\bsed\s+-i\b|\btee\b|\brm\b|\bmv\b|\bcp\b|\bchmod\b|\bchown\b|\bln\b|\binstall\b|\bdd\b|\bshred\b|\btruncate\b"
    r"|\bpython3?\s+-c\b|\s-(exec|execdir|delete|ok|okdir)\b|--output(=|\s))"
)


def find_repo_root(start: str | Path | None = None) -> Path:
    cur = Path(start or os.getcwd()).resolve()
    if cur.is_file():
        cur = cur.parent
    for candidate in (cur, *cur.parents):
        if (candidate / "pathway.yaml").is_file() or (candidate / ".git").exists():
            return candidate
    return cur


def normalize_rel_paths(path_str: str | None, repo_root: Path) -> list[str]:
    """Return candidate normalized relative paths (raw + symlink-resolved if inside repo)."""
    if not path_str:
        return []
    out: list[str] = []
    p = Path(path_str)
    root_res = repo_root.resolve()
    # Unresolved path relative to repo_root (catches symlink path names themselves)
    try:
        if p.is_absolute():
            # os.path.normpath avoids following final symlink
            norm_abs = Path(os.path.normpath(str(p)))
            out.append(norm_abs.relative_to(root_res).as_posix())
        else:
            norm_rel = os.path.normpath(str(p)).replace("\\", "/").lstrip("./")
            if norm_rel and not norm_rel.startswith(".."):
                out.append(norm_rel)
    except Exception:
        pass
    # Symlink-resolved path (catches symlinks inside repo pointing to protected targets)
    try:
        target = p.resolve() if p.is_absolute() else (repo_root / p).resolve()
        out.append(target.relative_to(root_res).as_posix())
    except Exception:
        fallback = path_str.replace("\\", "/").lstrip("./")
        if fallback:
            out.append(fallback)
    return list(dict.fromkeys(x for x in out if x))


def normalize_rel_path(path_str: str | None, repo_root: Path) -> str:
    paths = normalize_rel_paths(path_str, repo_root)
    return paths[-1] if paths else ""


def match_any_glob(rel_path: str, globs: list[str] | None) -> bool:
    if not rel_path or not globs:
        return False
    norm = rel_path.replace("\\", "/").lstrip("./")
    for pat in globs:
        pat_norm = pat.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(norm, pat_norm):
            return True
        # Handle ** matching root-level files as well as nested
        if "**/" in pat_norm:
            tail = pat_norm.replace("**/", "", 1)
            if fnmatch.fnmatch(norm, tail):
                return True
    return False


def load_pathway_config(repo_root: Path) -> dict[str, Any]:
    cfg_path = repo_root / "pathway.yaml"
    if not cfg_path.is_file():
        return {
            "version": 1,
            "attestation": {"mode": "ssh-sig", "ttl_seconds": 900},
            "reason_codes": dict(DEFAULT_REASON_CODES),
            "exploratory": {"exempt_read_only": True, "restricted_reads": []},
            "path_guards": [],
            "sequence_guards": [],
            "forbidden_patterns": [],
            "diff_thresholds": [],
            "_has_pathway_file": False,
        }
    raw = load_yaml(cfg_path.read_text(encoding="utf-8"))
    cfg: dict[str, Any] = {
        "version": raw.get("version", 1),
        "attestation": {
            "mode": (raw.get("attestation") or {}).get("mode", "ssh-sig"),
            "ttl_seconds": int((raw.get("attestation") or {}).get("ttl_seconds", 900)),
        },
        "reason_codes": raw.get("reason_codes") or dict(DEFAULT_REASON_CODES),
        "exploratory": {
            "exempt_read_only": bool(
                (raw.get("exploratory") or {}).get("exempt_read_only", True)
            ),
            "restricted_reads": list(
                (raw.get("exploratory") or {}).get("restricted_reads") or []
            ),
            "test_commands": list(
                (raw.get("exploratory") or {}).get("test_commands")
                or DEFAULT_TEST_COMMAND_PATTERNS
            ),
        },
        "path_guards": list(raw.get("path_guards") or []),
        "sequence_guards": list(raw.get("sequence_guards") or []),
        "forbidden_patterns": list(raw.get("forbidden_patterns") or []),
        "diff_thresholds": list(raw.get("diff_thresholds") or []),
        "_has_pathway_file": True,
    }
    return cfg


def extract_tool_paths(tool_name: str, args: dict[str, Any], repo_root: Path) -> list[str]:
    paths: list[str] = []
    for key in (
        "Path",
        "TargetFile",
        "AbsolutePath",
        "DirectoryPath",
        "SearchPath",
        "file_path",
        "path",
    ):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            paths.extend(normalize_rel_paths(val.strip(), repo_root))
    return list(dict.fromkeys(paths))


def extract_tool_command(args: dict[str, Any]) -> str:
    for key in ("CommandLine", "command", "cmd"):
        val = args.get(key)
        if isinstance(val, str):
            return val.strip()
    return ""


def extract_proposed_content(args: dict[str, Any]) -> str:
    chunks: list[str] = []
    for key in ("Content", "Replacement", "ReplacementContent", "content", "new_string"):
        val = args.get(key)
        if isinstance(val, str):
            chunks.append(val)
    edits = args.get("Edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict) and isinstance(edit.get("Replacement"), str):
                chunks.append(edit["Replacement"])
    chunks_list = args.get("ReplacementChunks")
    if isinstance(chunks_list, list):
        for ch in chunks_list:
            if isinstance(ch, dict) and isinstance(ch.get("ReplacementContent"), str):
                chunks.append(ch["ReplacementContent"])
    return "\n".join(chunks)


def is_test_command(cmd: str, test_patterns: list[str]) -> bool:
    if not cmd or _SHELL_UNSAFE_RE.search(cmd):
        return False
    for pat in test_patterns:
        if re.search(pat, cmd):
            return True
    return False


def is_readonly_command(cmd: str, test_patterns: list[str]) -> bool:
    if not cmd:
        return True
    if _SHELL_UNSAFE_RE.search(cmd):
        return False
    stripped = cmd.strip()
    if "|" in stripped:
        # Allow pipes only if every segment starts with a known read-only command
        segments = [seg.strip() for seg in stripped.split("|")]
        return all(_single_segment_readonly(seg, test_patterns) for seg in segments if seg)
    return _single_segment_readonly(stripped, test_patterns)


def _single_segment_readonly(seg: str, test_patterns: list[str]) -> bool:
    if is_test_command(seg, test_patterns):
        return True
    if seg.startswith("git -C "):
        parts = seg.split(None, 3)
        if len(parts) >= 4:
            seg = "git " + parts[3]
    for prefix in DEFAULT_READONLY_COMMAND_PREFIXES:
        if seg == prefix.strip() or seg.startswith(prefix):
            return True
    return False


def _span_file(repo_root: Path, trace_id: str) -> Path:
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", trace_id or "default")
    return repo_root / ".cbe" / "spans" / f"{safe_id}.jsonl"


def record_span_step(repo_root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Record a completed tool call from PostToolUse into the execution trace span."""
    cfg = load_pathway_config(repo_root)
    trace_id = str(payload.get("conversationId") or "default")
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    step_idx = payload.get("stepIdx", 0)
    error = payload.get("error") or ""
    paths = extract_tool_paths(tool_name, args, repo_root)
    cmd = extract_tool_command(args)
    test_patterns = cfg["exploratory"].get("test_commands", DEFAULT_TEST_COMMAND_PATTERNS)

    lower_name = tool_name.lower()
    if lower_name in READ_ONLY_TOOLS:
        category = "read"
    elif lower_name in MUTATING_TOOLS:
        category = "mutate"
    elif lower_name in COMMAND_TOOLS:
        if is_test_command(cmd, test_patterns):
            category = "test"
        elif is_readonly_command(cmd, test_patterns):
            category = "read"
        else:
            category = "command"
    else:
        category = "other"

    event = {
        "timestamp": iso_utc(),
        "step_idx": step_idx,
        "tool_id": tool_call.get("id", ""),
        "tool_name": tool_name,
        "category": category,
        "paths": paths,
        "command": cmd,
        "success": not bool(error),
    }
    span_path = _span_file(repo_root, trace_id)
    span_path.parent.mkdir(parents=True, exist_ok=True)
    with span_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, separators=(",", ":")) + "\n")
    return event


def load_span_state(repo_root: Path, trace_id: str) -> dict[str, Any]:
    span_path = _span_file(repo_root, trace_id)
    read_paths: set[str] = set()
    mutated_paths: set[str] = set()
    passed_commands: list[str] = []
    last_mutation_seq = -1
    last_test_pass_seq = -1

    if span_path.is_file():
        lines = span_path.read_text(encoding="utf-8").splitlines()[-250:]
        for seq, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            cat = ev.get("category")
            paths = ev.get("paths") or []
            cmd = ev.get("command") or ""
            ok = bool(ev.get("success", True))
            if cat == "read" and ok:
                read_paths.update(p for p in paths if p)
            elif cat == "mutate":
                mutated_paths.update(p for p in paths if p)
                last_mutation_seq = seq
            elif cat == "test" and ok:
                passed_commands.append(cmd)
                last_test_pass_seq = seq
            elif cat == "command":
                if ok and cmd:
                    passed_commands.append(cmd)
                # Mutating shell commands invalidate prior test passes unless readonly
                if not is_readonly_command(cmd, DEFAULT_TEST_COMMAND_PATTERNS):
                    last_mutation_seq = seq

    return {
        "read_paths": read_paths,
        "mutated_paths": mutated_paths,
        "passed_commands": passed_commands,
        "last_mutation_seq": last_mutation_seq,
        "last_test_pass_seq": last_test_pass_seq,
        "test_fresh": last_test_pass_seq > last_mutation_seq and last_test_pass_seq >= 0,
    }


def _check_prior_requirement(req: dict[str, Any], span: dict[str, Any]) -> tuple[bool, str]:
    if not req:
        return True, ""
    if req.get("test_fresh"):
        if not span["test_fresh"]:
            return False, "tests must pass after the most recent code/config mutation"
    read_glob = req.get("read_matching")
    if read_glob:
        globs = read_glob if isinstance(read_glob, list) else [str(read_glob)]
        if not any(match_any_glob(p, globs) for p in span["read_paths"]):
            return False, f"must inspect matching file ({', '.join(globs)}) first"
    cmd_pat = req.get("command_matching")
    if cmd_pat:
        if not any(re.search(cmd_pat, c) for c in span["passed_commands"]):
            return False, f"must run prerequisite command matching /{cmd_pat}/ first"
    return True, ""


def _command_touches_protected(cmd: str) -> bool:
    if not cmd:
        return False
    protected_tokens = (
        "pathway.yaml",
        ".cbe/",
        ".cbe",
        ".git/hooks",
        ".agents/hooks.json",
    )
    if any(tok in cmd for tok in protected_tokens):
        return not is_readonly_command(cmd, DEFAULT_TEST_COMMAND_PATTERNS)
    return False


def _highest_enforcement(rules: list[dict[str, Any]]) -> str:
    order = {"strict": 3, "interactive": 2, "audit": 1}
    best = "strict"
    best_rank = 0
    for r in rules:
        enf = str(r.get("enforcement") or "strict").lower()
        rank = order.get(enf, 3)
        if rank > best_rank:
            best = enf
            best_rank = rank
    return best


def _compute_debounce_key(trace_id: str, rules: list[dict[str, Any]]) -> str | None:
    if not trace_id or trace_id == "default":
        return None
    if not rules or not all(bool(r.get("debounce", False)) for r in rules):
        return None
    rule_ids = ",".join(sorted(r["rule_id"] for r in rules))
    raw = f"{trace_id}|{rule_ids}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def format_divergence_prompt(
    challenge: dict[str, Any],
    diverged_rules: list[dict[str, Any]],
    reason_codes: dict[str, str],
    cli_path: str,
) -> str:
    codes_str = ", ".join(sorted(reason_codes.keys()))
    lines = [
        f"[CBE Divergence Detected] Challenge `{challenge['challenge_id']}`",
        f"Span: trace={challenge['trace_id']} span={challenge['span_id']} fp={challenge['action_fingerprint'][:19]}",
        "Diverged Rules:",
    ]
    for r in diverged_rules:
        lines.append(
            f"  - {r['rule_id']} ({r.get('enforcement', 'strict')}): {r['observed']} | Expected nominal: {r['nominal_pathway']}"
        )
    lines.extend(
        [
            "Provide human-attested 3-field counterfactual rationale:",
            "  1. rejected_alternative: concrete nominal option/step not taken (>=20 chars, no boilerplate)",
            f"  2. reason_code: one of [{codes_str}]",
            "  3. attested_approver: accountable principal registered in .cbe/allowed_signers",
            "Human attestation command:",
            (
                f"  python3 {cli_path} attest --challenge {challenge['challenge_id']} "
                '--rejected "<rejected_alternative>" --reason <REASON_CODE> '
                "--approver <identity> --key ~/.ssh/id_ed25519"
            ),
        ]
    )
    return "\n".join(lines)


def evaluate_tool_call(payload: dict[str, Any], repo_root: Path | None = None) -> dict[str, Any]:
    """Evaluate an Antigravity PreToolUse payload against pathway.yaml."""
    cwd = payload.get("cwd") or os.getcwd()
    root = repo_root or find_repo_root(cwd)
    cfg = load_pathway_config(root)

    trace_id = str(payload.get("conversationId") or "default")
    step_idx = payload.get("stepIdx", 0)
    tool_call = payload.get("toolCall") or {}
    tool_id = str(tool_call.get("id") or "tool")
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    span_id = f"step-{step_idx}:{tool_id}"

    lower_name = tool_name.lower()
    paths = extract_tool_paths(tool_name, args, root)
    cmd = extract_tool_command(args)
    proposed_content = extract_proposed_content(args)
    test_patterns = cfg["exploratory"].get("test_commands", DEFAULT_TEST_COMMAND_PATTERNS)

    diverged: list[dict[str, Any]] = []

    # 1. Exploratory / Read-only fast path (zero overhead, zero spam)
    restricted = cfg["exploratory"].get("restricted_reads") or []
    exempt_ro = cfg["exploratory"].get("exempt_read_only", True)
    if lower_name in READ_ONLY_TOOLS:
        hit_restricted = [p for p in paths if match_any_glob(p, restricted)]
        if hit_restricted:
            diverged.append(
                {
                    "rule_id": "restricted-read-access",
                    "enforcement": "strict",
                    "debounce": True,
                    "nominal_pathway": "Inspect redacted config/schema templates rather than restricted secrets or prod files",
                    "observed": f"Read tool targeted restricted path(s): {hit_restricted}",
                }
            )
        elif exempt_ro:
            return {"status": "nominal", "decision": "allow", "reason": "exploratory read-only"}
    elif lower_name in COMMAND_TOOLS and exempt_ro:
        if is_readonly_command(cmd, test_patterns):
            try:
                raw_tokens = shlex.split(cmd)[1:]
            except ValueError:
                raw_tokens = cmd.split()[1:]
            cmd_tokens: list[str] = []
            for tok in raw_tokens:
                if not tok.startswith("-"):
                    cmd_tokens.extend(normalize_rel_paths(tok, root))
            hit_cmd_restricted = [t for t in cmd_tokens if match_any_glob(t, restricted)]
            if hit_cmd_restricted:
                diverged.append(
                    {
                        "rule_id": "restricted-read-access",
                        "enforcement": "strict",
                        "debounce": True,
                        "nominal_pathway": "Inspect redacted config/schema templates rather than restricted secrets or prod files",
                        "observed": f"Diagnostic command `{cmd}` targeted restricted path(s): {hit_cmd_restricted}",
                    }
                )
            else:
                return {"status": "nominal", "decision": "allow", "reason": "exploratory command"}

    span = load_span_state(root, trace_id)

    # 2. Built-in Governance File Immutability Guard (always enforced)
    if (lower_name in MUTATING_TOOLS and any(match_any_glob(p, GOVERNANCE_PROTECTED_GLOBS) for p in paths)) or (
        lower_name in COMMAND_TOOLS and _command_touches_protected(cmd)
    ):
        diverged.append(
            {
                "rule_id": "governance-file-tampering",
                "enforcement": "strict",
                "debounce": False,
                "nominal_pathway": "Update governance files via human-signed git commit, never inline agent mutation",
                "observed": f"Attempted mutation of governance-protected path(s): {paths or cmd}",
            }
        )

    # 3. Path Guards (for mutating tools)
    if lower_name in MUTATING_TOOLS and paths:
        for guard in cfg["path_guards"]:
            globs = guard.get("paths") or []
            if any(match_any_glob(p, globs) for p in paths):
                ok, why = _check_prior_requirement(guard.get("requires_prior") or {}, span)
                if not ok:
                    diverged.append(
                        {
                            "rule_id": guard.get("id", "path-guard"),
                            "enforcement": guard.get("enforcement", "strict"),
                            "debounce": guard.get("debounce", True),
                            "nominal_pathway": guard.get("nominal_pathway", f"Satisfy prerequisite before modifying {globs}"),
                            "observed": f"Modifying {paths} without prerequisite ({why})",
                        }
                    )

    # 4. Sequence Guards (for commands)
    if lower_name in COMMAND_TOOLS and cmd:
        for guard in cfg["sequence_guards"]:
            pat = guard.get("command_regex")
            if pat and re.search(pat, cmd):
                ok, why = _check_prior_requirement(guard.get("requires_prior") or {}, span)
                if not ok:
                    diverged.append(
                        {
                            "rule_id": guard.get("id", "sequence-guard"),
                            "enforcement": guard.get("enforcement", "strict"),
                            "debounce": guard.get("debounce", False),
                            "nominal_pathway": guard.get("nominal_pathway", "Complete prior verification steps before executing command"),
                            "observed": f"Command `{cmd}` executed out of sequence ({why})",
                        }
                    )

    # 5. Forbidden Patterns (commands & proposed file contents)
    for fp_rule in cfg["forbidden_patterns"]:
        pat = fp_rule.get("pattern")
        if not pat:
            continue
        applies_to = fp_rule.get("applies_to", "all")
        excludes = fp_rule.get("exclude_paths") or []
        if paths and all(match_any_glob(p, excludes) for p in paths):
            continue
        matched_target = None
        if lower_name in COMMAND_TOOLS and applies_to in ("command", "all") and re.search(pat, cmd):
            matched_target = f"command `{cmd}`"
        elif lower_name in MUTATING_TOOLS and applies_to in ("content", "all") and re.search(pat, proposed_content):
            matched_target = f"proposed edit to {paths}"
        if matched_target:
            diverged.append(
                {
                    "rule_id": fp_rule.get("id", "forbidden-pattern"),
                    "enforcement": fp_rule.get("enforcement", "strict"),
                    "debounce": fp_rule.get("debounce", False),
                    "nominal_pathway": fp_rule.get("nominal_pathway", f"Avoid pattern /{pat}/"),
                    "observed": f"Matched forbidden pattern /{pat}/ in {matched_target}",
                }
            )

    if not diverged:
        return {"status": "nominal", "decision": "allow"}

    # Check if valid human attestation exists for this exact action (or debounced scope)
    action_fp = compute_action_fingerprint("pre_tool", tool_name=tool_name, tool_args=args)
    debounce_key = _compute_debounce_key(trace_id, diverged)
    rule_ids = [r["rule_id"] for r in diverged]
    att_mode = cfg["attestation"]["mode"]

    ok, token_or_err = verify_and_consume_attestation(
        repo_root=root,
        action_fingerprint=action_fp,
        trace_id=trace_id,
        diverged_rule_ids=rule_ids,
        attestation_mode=att_mode,
        allow_debounce_key=debounce_key,
        consume=True,
    )
    if ok:
        assert isinstance(token_or_err, dict)
        return {
            "status": "attested",
            "decision": "allow",
            "span_digest": token_or_err["span_digest"],
            "ledger_hash": token_or_err["ledger_hash"],
        }

    # Un-attested divergence: create challenge & block/prompt according to enforcement
    enf = _highest_enforcement(diverged)
    if enf == "audit":
        return {
            "status": "audit_warning",
            "decision": "allow",
            "diverged_rules": diverged,
        }

    challenge = create_challenge(
        repo_root=root,
        event_type="pre_tool",
        trace_id=trace_id,
        span_id=span_id,
        action_fingerprint=action_fp,
        diverged_rules=diverged,
        summary=f"{tool_name} diverged on {rule_ids}",
        ttl_seconds=cfg["attestation"]["ttl_seconds"],
    )
    cli_path = str(Path(__file__).resolve().parent / "cbe.py")
    prompt = format_divergence_prompt(challenge, diverged, cfg["reason_codes"], cli_path)
    decision = "deny" if enf == "strict" else "force_ask"
    return {
        "status": "diverged",
        "decision": decision,
        "reason": prompt,
        "challenge": challenge,
        "diverged_rules": diverged,
    }


def collect_staged_git_diff(repo_root: Path) -> dict[str, Any]:
    """Collect staged tree hash, branch, changed files, and added lines from git index."""
    branch_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    branch = branch_proc.stdout.strip() or "HEAD"

    tree_proc = subprocess.run(
        ["git", "-C", str(repo_root), "write-tree"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if tree_proc.returncode != 0:
        raise RuntimeError(f"git write-tree failed: {tree_proc.stderr.strip()}")
    tree_hash = tree_proc.stdout.strip()

    numstat_proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--no-renames", "--numstat"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    files: list[str] = []
    total_lines = 0
    for line in numstat_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        adds = 0 if parts[0] == "-" else int(parts[0])
        dels = 0 if parts[1] == "-" else int(parts[1])
        total_lines += adds + dels
        files.append(parts[2].replace("\\", "/"))

    diff_proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--no-renames", "-U0"],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=5,
        check=False,
    )
    added_by_file: dict[str, list[str]] = {}
    cur_file = ""
    for line in diff_proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file:
                added_by_file.setdefault(cur_file, []).append(line[1:])

    return {
        "branch": branch,
        "tree_hash": tree_hash,
        "files": files,
        "total_lines": total_lines,
        "added_by_file": added_by_file,
    }


def evaluate_git_diff(repo_root: Path, diff_info: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate staged git diff against pathway.yaml."""
    cfg = load_pathway_config(repo_root)
    info = diff_info or collect_staged_git_diff(repo_root)
    files: list[str] = info["files"]
    if not files:
        return {"status": "nominal", "decision": "allow", "tree_hash": info["tree_hash"]}

    branch = info["branch"]
    total_lines = info["total_lines"]
    added_by_file: dict[str, list[str]] = info["added_by_file"]
    diverged: list[dict[str, Any]] = []

    # 1. Governance file modification check
    gov_files = [f for f in files if match_any_glob(f, GOVERNANCE_PROTECTED_GLOBS)]
    if gov_files:
        diverged.append(
            {
                "rule_id": "governance-file-tampering",
                "enforcement": "strict",
                "nominal_pathway": "Governance file changes require explicit human-attested counterfactual record",
                "observed": f"Staged diff modifies governance files: {gov_files}",
            }
        )

    # 2. Forbidden patterns in added diff lines
    for fp_rule in cfg["forbidden_patterns"]:
        pat = fp_rule.get("pattern")
        if not pat:
            continue
        if fp_rule.get("applies_to", "all") not in ("diff", "content", "all"):
            continue
        excludes = fp_rule.get("exclude_paths") or []
        for fpath, lines in added_by_file.items():
            if match_any_glob(fpath, excludes):
                continue
            joined = "\n".join(lines)
            if re.search(pat, joined):
                diverged.append(
                    {
                        "rule_id": fp_rule.get("id", "forbidden-diff-pattern"),
                        "enforcement": fp_rule.get("enforcement", "strict"),
                        "nominal_pathway": fp_rule.get("nominal_pathway", f"Avoid pattern /{pat}/"),
                        "observed": f"Added line in `{fpath}` matched /{pat}/",
                    }
                )
                break

    # 3. Diff thresholds (blast radius & co-change test requirements)
    for thresh in cfg["diff_thresholds"]:
        b_glob = thresh.get("branch_glob", "*")
        if not fnmatch.fnmatch(branch, b_glob):
            continue
        max_files = thresh.get("max_files")
        if max_files is not None and len(files) > int(max_files):
            diverged.append(
                {
                    "rule_id": thresh.get("id", "diff-max-files"),
                    "enforcement": thresh.get("enforcement", "strict"),
                    "nominal_pathway": thresh.get("nominal_pathway", f"Keep {b_glob} commits <= {max_files} files"),
                    "observed": f"Staged {len(files)} files (limit {max_files} on branch '{branch}')",
                }
            )
        max_lines = thresh.get("max_lines")
        if max_lines is not None and total_lines > int(max_lines):
            diverged.append(
                {
                    "rule_id": thresh.get("id", "diff-max-lines"),
                    "enforcement": thresh.get("enforcement", "strict"),
                    "nominal_pathway": thresh.get("nominal_pathway", f"Keep {b_glob} commits <= {max_lines} changed lines"),
                    "observed": f"Staged {total_lines} changed lines (limit {max_lines} on branch '{branch}')",
                }
            )
        req_test_globs = thresh.get("require_test_for_paths") or []
        test_globs = thresh.get("test_file_globs") or ["tests/**", "*_test.*", "*.test.*", "test_*"]
        if req_test_globs and any(match_any_glob(f, req_test_globs) for f in files):
            if not any(match_any_glob(f, test_globs) for f in files):
                diverged.append(
                    {
                        "rule_id": thresh.get("id", "diff-requires-tests"),
                        "enforcement": thresh.get("enforcement", "strict"),
                        "nominal_pathway": thresh.get("nominal_pathway", "Include corresponding test changes alongside governed source/migration edits"),
                        "observed": f"Modified governed paths without test file in staged diff ({files})",
                    }
                )

    if not diverged:
        return {"status": "nominal", "decision": "allow", "tree_hash": info["tree_hash"]}

    trace_id = f"git:{branch}"
    span_id = f"tree:{info['tree_hash'][:12]}"
    action_fp = compute_action_fingerprint("pre_commit", tree_hash=info["tree_hash"])
    rule_ids = [r["rule_id"] for r in diverged]
    att_mode = cfg["attestation"]["mode"]

    ok, token_or_err = verify_and_consume_attestation(
        repo_root=repo_root,
        action_fingerprint=action_fp,
        trace_id=trace_id,
        diverged_rule_ids=rule_ids,
        attestation_mode=att_mode,
        consume=True,
    )
    if ok:
        assert isinstance(token_or_err, dict)
        return {
            "status": "attested",
            "decision": "allow",
            "tree_hash": info["tree_hash"],
            "span_digest": token_or_err["span_digest"],
            "ledger_hash": token_or_err["ledger_hash"],
        }

    enf = _highest_enforcement(diverged)
    if enf == "audit":
        return {
            "status": "audit_warning",
            "decision": "allow",
            "tree_hash": info["tree_hash"],
            "diverged_rules": diverged,
        }

    challenge = create_challenge(
        repo_root=repo_root,
        event_type="pre_commit",
        trace_id=trace_id,
        span_id=span_id,
        action_fingerprint=action_fp,
        diverged_rules=diverged,
        summary=f"git commit on {branch} diverged on {rule_ids}",
        ttl_seconds=cfg["attestation"]["ttl_seconds"],
    )
    cli_path = str(Path(__file__).resolve().parent / "cbe.py")
    prompt = format_divergence_prompt(challenge, diverged, cfg["reason_codes"], cli_path)
    return {
        "status": "diverged",
        "decision": "deny",
        "tree_hash": info["tree_hash"],
        "reason": prompt,
        "challenge": challenge,
        "diverged_rules": diverged,
    }
