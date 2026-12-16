#!/usr/bin/env python3
"""Antigravity PostToolUse hook entrypoint recording execution trace spans."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pathway_engine import find_repo_root, record_span_step  # noqa: E402


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print("{}")
        return 0
    try:
        payload = json.loads(raw)
    except Exception:
        print("{}")
        return 0

    cwd = payload.get("cwd") or os.getcwd()
    repo_root = find_repo_root(cwd)
    record_span_step(repo_root, payload)
    print("{}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
