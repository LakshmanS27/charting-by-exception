#!/usr/bin/env python3
"""Git pre-commit hook for Charting-by-Exception counterfactual rationale capture."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from attestation import attest_challenge, cbe_dir, verify_and_consume_attestation  # noqa: E402
from pathway_engine import evaluate_git_diff, find_repo_root, load_pathway_config  # noqa: E402


def _write_pending_trailer(repo_root: Path, tree_hash: str, token: dict) -> None:
    trailer_path = cbe_dir(repo_root) / "pending_commit_trailer.json"
    trailer_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tree_hash": tree_hash,
        "span_digest": token["span_digest"],
        "ledger_hash": token["ledger_hash"],
        "reason_code": token["signed_payload"]["reason_code"],
        "attested_approver": token["signed_payload"]["attested_approver"],
    }
    trailer_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _open_tty():
    if os.environ.get("CBE_NONINTERACTIVE") == "1":
        return None
    if sys.stdin.isatty():
        return sys.stdin
    try:
        return open("/dev/tty", "r", encoding="utf-8")
    except OSError:
        return None


def _default_signing_key() -> Path | None:
    env_key = os.environ.get("CBE_SIGNING_KEY")
    if env_key:
        return Path(env_key).expanduser()
    for name in ("id_ed25519", "id_ecdsa", "id_rsa"):
        cand = Path.home() / ".ssh" / name
        if cand.is_file():
            return cand
    return None


def _prompt_inline_tty(tty_in, repo_root: Path, res: dict) -> int:
    cfg = load_pathway_config(repo_root)
    challenge = res["challenge"]
    codes = ", ".join(sorted(cfg["reason_codes"].keys()))

    sys.stderr.write("\n" + res["reason"] + "\n")
    sys.stderr.write(f"Available reason_codes: {codes}\n")
    sys.stderr.flush()

    def ask(label: str) -> str:
        sys.stderr.write(label)
        sys.stderr.flush()
        line = tty_in.readline()
        if not line:
            raise EOFError("aborted")
        return line.strip()

    try:
        rejected = ask("1/3 rejected_alternative: ")
        reason = ask("2/3 reason_code: ")
        approver = ask("3/3 attested_approver: ")
    except EOFError:
        sys.stderr.write("\nCommit aborted: counterfactual attestation incomplete.\n")
        return 1

    att_mode = cfg["attestation"]["mode"]
    key_path = _default_signing_key() if att_mode == "ssh-sig" else None
    try:
        token = attest_challenge(
            repo_root=repo_root,
            challenge_id=challenge["challenge_id"],
            rejected_alternative=rejected,
            reason_code=reason,
            attested_approver=approver,
            key_path=key_path,
            attestation_mode=att_mode,
            allowed_reason_codes=cfg["reason_codes"],
        )
        ok, verified = verify_and_consume_attestation(
            repo_root=repo_root,
            action_fingerprint=challenge["action_fingerprint"],
            trace_id=challenge["trace_id"],
            diverged_rule_ids=challenge["diverged_rules"],
            attestation_mode=att_mode,
            consume=True,
        )
        if not ok:
            sys.stderr.write(f"\nAttestation verification failed: {verified}\n")
            return 1
        _write_pending_trailer(repo_root, res["tree_hash"], token)
        sys.stderr.write(
            f"[CBE] Attested {token['span_digest']} -> ledger #{token['ledger_seq']}\n"
        )
        return 0
    except Exception as exc:
        sys.stderr.write(f"\n[CBE] Attestation rejected: {exc}\n")
        return 1


def main() -> int:
    repo_root = find_repo_root(os.getcwd())
    res = evaluate_git_diff(repo_root)
    status = res.get("status")

    if status == "nominal" or status == "audit_warning":
        return 0

    if status == "attested":
        # Fetch full token metadata from ledger/attestation for commit trailer
        fp_hash = res["span_digest"]
        trailer_path = cbe_dir(repo_root) / "pending_commit_trailer.json"
        if not trailer_path.exists():
            # Read latest matching ledger entry for trailer fields
            ledger = cbe_dir(repo_root) / "trace_ledger.jsonl"
            if ledger.is_file():
                for line in reversed(ledger.read_text(encoding="utf-8").splitlines()):
                    if not line.strip():
                        continue
                    entry = json.loads(line)
                    if entry.get("span_digest") == fp_hash:
                        _write_pending_trailer(
                            repo_root,
                            res["tree_hash"],
                            {
                                "span_digest": entry["span_digest"],
                                "ledger_hash": entry["record_hash"],
                                "signed_payload": entry["signed_payload"],
                            },
                        )
                        break
        return 0

    tty_in = _open_tty()
    if tty_in is not None:
        try:
            return _prompt_inline_tty(tty_in, repo_root, res)
        finally:
            if tty_in is not sys.stdin:
                tty_in.close()

    sys.stderr.write(res["reason"] + "\n")
    sys.stderr.write(
        "\nNon-interactive commit blocked: an autonomous agent cannot self-attest.\n"
        "Ask a registered human approver to run the attestation command above, then re-run `git commit`.\n"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
