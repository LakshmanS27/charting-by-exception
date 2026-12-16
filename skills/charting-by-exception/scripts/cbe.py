#!/usr/bin/env python3
"""Charting-by-Exception (CBE) Counterfactual Rationale CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from attestation import (  # noqa: E402
    attest_challenge,
    cbe_dir,
    load_challenge,
    verify_ledger,
)
from pathway_engine import (  # noqa: E402
    evaluate_git_diff,
    evaluate_tool_call,
    find_repo_root,
    load_pathway_config,
)


def cmd_init(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    assets = SKILL_DIR / "assets"

    pathway_dst = repo / "pathway.yaml"
    if not pathway_dst.exists() or args.force:
        shutil.copyfile(assets / "pathway.yaml.template", pathway_dst)
        print(f"created {pathway_dst}")
    else:
        print(f"kept existing {pathway_dst}")

    cbe_root = cbe_dir(repo)
    cbe_root.mkdir(parents=True, exist_ok=True)
    signers_dst = cbe_root / "allowed_signers"
    if not signers_dst.exists() or args.force:
        shutil.copyfile(assets / "allowed_signers.template", signers_dst)
        if args.approver and args.pubkey:
            if not re.fullmatch(r"[A-Za-z0-9_.@+-]+", args.approver):
                raise ValueError("Invalid --approver identity (allowed: [A-Za-z0-9_.@+-]+)")
            pub_text = Path(args.pubkey).expanduser().read_text(encoding="utf-8").strip()
            if "\n" in pub_text or "\r" in pub_text or not pub_text.startswith(("ssh-", "ecdsa-", "sk-")):
                raise ValueError("Invalid SSH public key file (expected single OpenSSH public key line)")
            with signers_dst.open("a", encoding="utf-8") as fh:
                fh.write(f"\n{args.approver} {pub_text}\n")
        print(f"created {signers_dst}")

    ledger_path = cbe_root / "trace_ledger.jsonl"
    ledger_path.touch(exist_ok=True)

    # Install Antigravity hooks.json
    if not args.skip_agent_hooks:
        agents_dir = repo / ".agents"
        agents_dir.mkdir(parents=True, exist_ok=True)
        hooks_dst = agents_dir / "hooks.json"
        if not hooks_dst.exists() or args.force:
            tpl = (assets / "hooks.json.template").read_text(encoding="utf-8")
            tpl = tpl.replace("{{SCRIPTS_DIR}}", str(SCRIPT_DIR))
            hooks_dst.write_text(tpl, encoding="utf-8")
            print(f"created {hooks_dst}")

    # Install Git hooks if .git exists
    git_hooks = repo / ".git" / "hooks"
    if not args.skip_git_hooks and git_hooks.is_dir():
        for hook_name, script_name in (
            ("pre-commit", "hook_pre_commit.py"),
            ("prepare-commit-msg", "hook_prepare_commit_msg.py"),
        ):
            hook_file = git_hooks / hook_name
            wrapper = (
                "#!/usr/bin/env bash\n"
                f"exec python3 {shlex.quote(str(SCRIPT_DIR / script_name))} \"$@\"\n"
            )
            hook_file.write_text(wrapper, encoding="utf-8")
            hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            print(f"installed git hook {hook_file}")

    return 0


def cmd_attest(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    cfg = load_pathway_config(repo)
    challenge = load_challenge(repo, args.challenge)

    rejected = args.rejected
    reason = args.reason
    approver = args.approver

    if not rejected or not reason or not approver:
        print(f"Challenge {challenge['challenge_id']}: {challenge.get('summary')}")
        print(f"Reason codes: {', '.join(sorted(cfg['reason_codes'].keys()))}")
        if not rejected:
            rejected = input("1/3 rejected_alternative: ").strip()
        if not reason:
            reason = input("2/3 reason_code: ").strip()
        if not approver:
            approver = input("3/3 attested_approver: ").strip()

    # Determine debounce key if all rules are debounceable
    rule_ids = challenge.get("diverged_rules") or []
    debounce_key = None
    rule_details = challenge.get("rule_details") or []
    if rule_details and all(bool(r.get("debounce", False)) for r in rule_details):
        debounce_key = hashlib.sha256(
            f"{challenge['trace_id']}|{','.join(sorted(rule_ids))}".encode("utf-8")
        ).hexdigest()[:16]

    key_path = Path(args.key).expanduser() if args.key else None
    mode = args.mode or cfg["attestation"]["mode"]
    token = attest_challenge(
        repo_root=repo,
        challenge_id=args.challenge,
        rejected_alternative=rejected,
        reason_code=reason,
        attested_approver=approver,
        key_path=key_path,
        attestation_mode=mode,
        allowed_reason_codes=cfg["reason_codes"],
        debounce_key=debounce_key,
    )
    print(
        json.dumps(
            {
                "status": "attested",
                "challenge_id": token["challenge_id"],
                "span_digest": token["span_digest"],
                "ledger_seq": token["ledger_seq"],
                "ledger_hash": token["ledger_hash"],
                "attestation_mode": token["attestation_mode"],
            },
            indent=2,
        )
    )
    return 0


def cmd_verify_ledger(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    ok, errors, count = verify_ledger(repo)
    if ok:
        print(f"Ledger OK: {count} attested counterfactual record(s) verified.")
        return 0
    print(f"Ledger INVALID ({len(errors)} error(s) across {count} record(s)):", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    return 1


def cmd_check_tool(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    payload = json.loads(Path(args.payload_file).read_text(encoding="utf-8"))
    res = evaluate_tool_call(payload, repo_root=repo)
    print(json.dumps(res, indent=2))
    return 0 if res.get("decision") == "allow" else 2


def cmd_check_diff(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    res = evaluate_git_diff(repo)
    print(json.dumps(res, indent=2))
    return 0 if res.get("decision") == "allow" else 2


def cmd_status(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    cfg = load_pathway_config(repo)
    ch_dir = cbe_dir(repo) / "challenges"
    pending = []
    if ch_dir.is_dir():
        for p in sorted(ch_dir.glob("ch_*.json")):
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("status") == "pending":
                pending.append(
                    {
                        "challenge_id": data["challenge_id"],
                        "event_type": data["event_type"],
                        "diverged_rules": data["diverged_rules"],
                        "expires_at": data["expires_at"],
                    }
                )
    ok, errors, count = verify_ledger(repo)
    print(
        json.dumps(
            {
                "repo_root": str(repo),
                "has_pathway_yaml": cfg["_has_pathway_file"],
                "attestation_mode": cfg["attestation"]["mode"],
                "pending_challenges": pending,
                "ledger_records": count,
                "ledger_valid": ok,
                "ledger_errors": errors,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def cmd_benchmark(args: argparse.Namespace) -> int:
    repo = find_repo_root(args.repo)
    samples = [
        {
            "conversationId": "bench-conv",
            "stepIdx": 1,
            "cwd": str(repo),
            "toolCall": {"id": "t1", "name": "read_file", "args": {"Path": "src/app.py"}},
        },
        {
            "conversationId": "bench-conv",
            "stepIdx": 2,
            "cwd": str(repo),
            "toolCall": {"id": "t2", "name": "run_command", "args": {"CommandLine": "git status"}},
        },
        {
            "conversationId": "bench-conv",
            "stepIdx": 3,
            "cwd": str(repo),
            "toolCall": {
                "id": "t3",
                "name": "edit_file",
                "args": {"Path": "src/helper.py", "Replacement": "return x + 1"},
            },
        },
    ]
    latencies_ms: list[float] = []
    iters = int(args.iterations)
    for i in range(iters):
        payload = samples[i % len(samples)]
        t0 = time.perf_counter()
        evaluate_tool_call(payload, repo_root=repo)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    latencies_ms.sort()
    p50 = latencies_ms[len(latencies_ms) // 2]
    p95 = latencies_ms[int(len(latencies_ms) * 0.95)]
    print(
        json.dumps(
            {
                "iterations": iters,
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "max_ms": round(latencies_ms[-1], 3),
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Charting-by-Exception Counterfactual Rationale CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Bootstrap pathway.yaml, allowed_signers, and local hooks")
    p_init.add_argument("--repo", default=".", help="Target repository directory")
    p_init.add_argument("--approver", default="", help="Initial approver identity (e.g. alice@acme.org)")
    p_init.add_argument("--pubkey", default="", help="Path to approver public key (.pub)")
    p_init.add_argument("--skip-agent-hooks", action="store_true")
    p_init.add_argument("--skip-git-hooks", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_att = sub.add_parser("attest", help="Sign a 3-field counterfactual rationale for a pending challenge")
    p_att.add_argument("--repo", default=".")
    p_att.add_argument("--challenge", required=True)
    p_att.add_argument("--rejected", default="")
    p_att.add_argument("--reason", default="")
    p_att.add_argument("--approver", default="")
    p_att.add_argument("--key", default="", help="Path to SSH private (or agent pub) signing key")
    p_att.add_argument("--mode", default="", choices=["", "ssh-sig", "dev-hmac"])
    p_att.set_defaults(func=cmd_attest)

    p_ver = sub.add_parser("verify-ledger", help="Verify hash chain and signatures in .cbe/trace_ledger.jsonl")
    p_ver.add_argument("--repo", default=".")
    p_ver.set_defaults(func=cmd_verify_ledger)

    p_ct = sub.add_parser("check-tool", help="Evaluate a PreToolUse JSON payload file")
    p_ct.add_argument("payload_file")
    p_ct.add_argument("--repo", default=".")
    p_ct.set_defaults(func=cmd_check_tool)

    p_cd = sub.add_parser("check-diff", help="Evaluate staged git diff against pathway.yaml")
    p_cd.add_argument("--repo", default=".")
    p_cd.set_defaults(func=cmd_check_diff)

    p_st = sub.add_parser("status", help="Show active challenges and ledger status")
    p_st.add_argument("--repo", default=".")
    p_st.set_defaults(func=cmd_status)

    p_bm = sub.add_parser("benchmark", help="Measure nominal evaluation latency")
    p_bm.add_argument("--repo", default=".")
    p_bm.add_argument("--iterations", type=int, default=100)
    p_bm.set_defaults(func=cmd_benchmark)

    return ap


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
