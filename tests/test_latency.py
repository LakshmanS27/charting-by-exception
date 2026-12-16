#!/usr/bin/env python3
"""Latency benchmark ensuring sub-second (<50ms) nominal path overhead."""

from __future__ import annotations

import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "scripts"
ASSETS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "assets"
sys.path.insert(0, str(SCRIPTS_DIR))

from pathway_engine import evaluate_tool_call  # noqa: E402


class TestLatency(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cbe_test_lat_"))
        shutil.copyfile(ASSETS_DIR / "pathway.yaml.template", self.tmp / "pathway.yaml")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_nominal_evaluation_sub_50ms_p95(self) -> None:
        payloads = [
            {
                "conversationId": "lat-1",
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t1", "name": "read_file", "args": {"Path": "src/app.py"}},
            },
            {
                "conversationId": "lat-1",
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t2", "name": "edit_file", "args": {"Path": "src/app.py", "Replacement": "x = 1"}},
            },
        ]
        times_ms = []
        for i in range(100):
            p = payloads[i % 2]
            t0 = time.perf_counter()
            res = evaluate_tool_call(p, repo_root=self.tmp)
            times_ms.append((time.perf_counter() - t0) * 1000.0)
            self.assertEqual(res["decision"], "allow")
        times_ms.sort()
        p95 = times_ms[94]
        self.assertLess(p95, 50.0, f"Expected p95 < 50ms, got {p95:.2f}ms")


if __name__ == "__main__":
    unittest.main()
