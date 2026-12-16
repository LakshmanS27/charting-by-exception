#!/usr/bin/env python3
"""Tests for pathway evaluation, exploratory exemption, sequence tracking, and YAML parity."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "scripts"
ASSETS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "assets"
sys.path.insert(0, str(SCRIPTS_DIR))

from pathway_engine import evaluate_tool_call, record_span_step  # noqa: E402
from yaml_lite import load_yaml, loads_lite  # noqa: E402


class TestPathwayEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cbe_test_engine_"))
        shutil.copyfile(ASSETS_DIR / "pathway.yaml.template", self.tmp / "pathway.yaml")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_yaml_lite_matches_pyyaml_on_template(self) -> None:
        text = (ASSETS_DIR / "pathway.yaml.template").read_text(encoding="utf-8")
        full = load_yaml(text, force_lite=False)
        lite = loads_lite(text)
        self.assertEqual(full, lite)

    def test_exploratory_reads_and_diagnostics_stay_silent(self) -> None:
        for tool, args in (
            ("read_file", {"Path": "src/app.py"}),
            ("grep_search", {"SearchPath": "src", "Query": "auth"}),
            ("find_by_name", {"DirectoryPath": "."}),
            ("run_command", {"CommandLine": "git status"}),
            ("run_command", {"CommandLine": "git diff --stat"}),
            ("run_command", {"CommandLine": "pytest -q"}),
        ):
            res = evaluate_tool_call(
                {
                    "conversationId": "conv-1",
                    "stepIdx": 1,
                    "cwd": str(self.tmp),
                    "toolCall": {"id": "tc1", "name": tool, "args": args},
                },
                repo_root=self.tmp,
            )
            self.assertEqual(res["decision"], "allow", f"Expected allow for {tool} {args}")
            self.assertEqual(res["status"], "nominal")

    def test_restricted_read_and_chained_shell_not_exempted(self) -> None:
        r_env = evaluate_tool_call(
            {
                "conversationId": "conv-1b",
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {"id": "tc_env", "name": "read_file", "args": {"Path": ".env.prod"}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_env["decision"], "deny")
        self.assertIn("restricted-read-access", r_env["challenge"]["diverged_rules"])

        r_cat = evaluate_tool_call(
            {
                "conversationId": "conv-1b",
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {"id": "tc_cat", "name": "run_command", "args": {"CommandLine": "cat .env.prod"}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_cat["decision"], "deny")
        self.assertIn("restricted-read-access", r_cat["challenge"]["diverged_rules"])

        res = evaluate_tool_call(
            {
                "conversationId": "conv-1b",
                "stepIdx": 3,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "tc_chain",
                    "name": "run_command",
                    "args": {"CommandLine": "pytest && git commit --no-verify -m x"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(res["decision"], "deny")
        self.assertIn("no-git-hook-bypass", res["challenge"]["diverged_rules"])

    def test_migration_path_guard_clears_after_schema_read(self) -> None:
        conv = "conv-mig"
        # Before reading schema -> diverged
        res1 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t1",
                    "name": "write_file",
                    "args": {"Path": "db/migrations/002_add_col.sql", "Content": "ALTER TABLE x ADD y INT;"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(res1["decision"], "deny")
        self.assertIn("migration-requires-schema-read", res1["challenge"]["diverged_rules"])

        # Record schema read via PostToolUse
        record_span_step(
            self.tmp,
            {
                "conversationId": conv,
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t2", "name": "read_file", "args": {"Path": "db/schema.sql"}},
            },
        )

        # Retry migration write -> nominal silence!
        res2 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 3,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t3",
                    "name": "write_file",
                    "args": {"Path": "db/migrations/002_add_col.sql", "Content": "ALTER TABLE x ADD y INT;"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(res2["decision"], "allow")
        self.assertEqual(res2["status"], "nominal")

    def test_deploy_sequence_guard_requires_fresh_tests_after_edit(self) -> None:
        conv = "conv-seq"
        # 1. Deploy without tests -> deny
        r1 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "kubectl apply -f k8s/"}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r1["decision"], "deny")

        # 2. Run passing tests -> recorded
        record_span_step(
            self.tmp,
            {
                "conversationId": conv,
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t2", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            },
        )
        r2 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 3,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t3", "name": "run_command", "args": {"CommandLine": "kubectl apply -f k8s/"}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r2["decision"], "allow")

        # 3. Edit code after tests -> invalidates freshness!
        record_span_step(
            self.tmp,
            {
                "conversationId": conv,
                "stepIdx": 4,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t4", "name": "edit_file", "args": {"Path": "src/api.py", "Replacement": "x=2"}},
            },
        )
        r3 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 5,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t5", "name": "run_command", "args": {"CommandLine": "kubectl apply -f k8s/"}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r3["decision"], "deny")

    def test_forbidden_pattern_and_test_exclusion(self) -> None:
        # Forbidden in src/
        r_src = evaluate_tool_call(
            {
                "conversationId": "conv-fp",
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t1",
                    "name": "edit_file",
                    "args": {"Path": "src/client.py", "Replacement": "requests.get(url, verify=False)"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_src["decision"], "deny")
        self.assertIn("no-tls-disable", r_src["challenge"]["diverged_rules"])

        # Exempted in tests/
        r_tst = evaluate_tool_call(
            {
                "conversationId": "conv-fp",
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t2",
                    "name": "edit_file",
                    "args": {"Path": "tests/test_client.py", "Replacement": "requests.get(url, verify=False)"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_tst["decision"], "allow")

    def test_governance_immutability_guard(self) -> None:
        r_gov = evaluate_tool_call(
            {
                "conversationId": "conv-gov",
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t1",
                    "name": "write_file",
                    "args": {"Path": "pathway.yaml", "Content": "version: 1\n"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_gov["decision"], "deny")
        self.assertIn("governance-file-tampering", r_gov["challenge"]["diverged_rules"])

        # Spoofing PostToolUse span JSONL directly must also be blocked
        r_span = evaluate_tool_call(
            {
                "conversationId": "conv-gov",
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t2",
                    "name": "write_file",
                    "args": {"Path": ".cbe/spans/conv-gov.jsonl", "Content": "{\"category\":\"test\"}\n"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_span["decision"], "deny")
        self.assertIn("governance-file-tampering", r_span["challenge"]["diverged_rules"])

        # Symlink inside repo pointing to pathway.yaml must not evade governance guard
        evil_link = self.tmp / "harmless.txt"
        evil_link.symlink_to(self.tmp / "pathway.yaml")
        r_sym = evaluate_tool_call(
            {
                "conversationId": "conv-gov",
                "stepIdx": 3,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t3",
                    "name": "write_file",
                    "args": {"Path": "harmless.txt", "Content": "version: 1\n"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r_sym["decision"], "deny")
        self.assertIn("governance-file-tampering", r_sym["challenge"]["diverged_rules"])

    def test_dangerous_find_exec_and_python_c_not_treated_as_readonly(self) -> None:
        from pathway_engine import is_readonly_command, DEFAULT_TEST_COMMAND_PATTERNS

        self.assertFalse(is_readonly_command("find . -exec rm -rf {} +", DEFAULT_TEST_COMMAND_PATTERNS))
        self.assertFalse(is_readonly_command("find . -delete", DEFAULT_TEST_COMMAND_PATTERNS))
        self.assertFalse(is_readonly_command("python3 -c 'import os; os.system(\"rm\")'", DEFAULT_TEST_COMMAND_PATTERNS))
        self.assertFalse(is_readonly_command("git diff --output=/tmp/leak", DEFAULT_TEST_COMMAND_PATTERNS))


if __name__ == "__main__":
    unittest.main()
