#!/usr/bin/env python3
"""Git prepare-commit-msg hook attaching attested CBE counterfactual trailers."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from attestation import cbe_dir  # noqa: E402
from pathway_engine import find_repo_root  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        return 0
    msg_file = Path(sys.argv[1])
    repo_root = find_repo_root(os.getcwd())
    trailer_path = cbe_dir(repo_root) / "pending_commit_trailer.json"
    if not trailer_path.is_file():
        return 0

    try:
        data = json.loads(trailer_path.read_text(encoding="utf-8"))
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "write-tree"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0 or proc.stdout.strip() != data.get("tree_hash"):
            return 0

        existing = msg_file.read_text(encoding="utf-8")
        if "CBE-Span-Digest:" not in existing:
            trailers = (
                f"\nCBE-Span-Digest: {data['span_digest']}\n"
                f"CBE-Ledger-Hash: {data['ledger_hash']}\n"
                f"CBE-Reason-Code: {data['reason_code']}\n"
                f"CBE-Attested-Approver: {data['attested_approver']}\n"
            )
            msg_file.write_text(existing.rstrip("\n") + "\n" + trailers, encoding="utf-8")
    finally:
        trailer_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
