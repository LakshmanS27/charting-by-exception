#!/usr/bin/env python3
"""Antigravity PreToolUse hook entrypoint for Charting-by-Exception."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pathway_engine import evaluate_tool_call  # noqa: E402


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

    result = evaluate_tool_call(payload)
    decision = result.get("decision", "allow")
    out: dict[str, str] = {"decision": decision}
    if decision in ("deny", "ask", "force_ask") and result.get("reason"):
        out["reason"] = str(result["reason"])
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
