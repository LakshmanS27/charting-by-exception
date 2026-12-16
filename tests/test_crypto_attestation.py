#!/usr/bin/env python3
"""Tests for Ed25519 SSH attestation, anti-boilerplate, anti-tampering, and hash-chained ledger."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "scripts"
ASSETS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "assets"
sys.path.insert(0, str(SCRIPTS_DIR))

from attestation import attest_challenge, cbe_dir, load_challenge, verify_ledger  # noqa: E402
from pathway_engine import evaluate_tool_call  # noqa: E402


def _gen_ed25519(directory: Path, name: str) -> tuple[Path, Path]:
    priv = directory / name
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(priv), "-q"],
        check=True,
    )
    return priv, Path(str(priv) + ".pub")


class TestCryptoAttestation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cbe_test_crypto_"))
        self.keys = Path(tempfile.mkdtemp(prefix="cbe_test_keys_"))
        shutil.copyfile(ASSETS_DIR / "pathway.yaml.template", self.tmp / "pathway.yaml")
        self.alice_priv, self.alice_pub = _gen_ed25519(self.keys, "alice_ed25519")
        self.eve_priv, _ = _gen_ed25519(self.keys, "eve_ed25519")

        cbe_dir(self.tmp).mkdir(parents=True, exist_ok=True)
        pub_line = self.alice_pub.read_text(encoding="utf-8").strip()
        (cbe_dir(self.tmp) / "allowed_signers").write_text(
            f"alice@acme.org {pub_line}\n", encoding="utf-8"
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
        shutil.rmtree(self.keys, ignore_errors=True)

    def _trigger_deploy_challenge(self, cmd: str = "kubectl apply -f k8s/prod.yaml") -> dict:
        res = evaluate_tool_call(
            {
                "conversationId": "conv-sec",
                "stepIdx": 10,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t10", "name": "run_command", "args": {"CommandLine": cmd}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(res["decision"], "deny")
        return res["challenge"]

    def test_boilerplate_and_unregistered_approver_rejected(self) -> None:
        ch = self._trigger_deploy_challenge()
        with self.assertRaises(ValueError):
            attest_challenge(
                self.tmp,
                ch["challenge_id"],
                rejected_alternative="urgent hotfix",
                reason_code="EMERG_MITIGATION",
                attested_approver="alice@acme.org",
                key_path=self.alice_priv,
            )
        with self.assertRaises(ValueError):
            attest_challenge(
                self.tmp,
                ch["challenge_id"],
                rejected_alternative="Rejected waiting for full CI integration suite during SEV-1 outage.",
                reason_code="BOGUS_CODE",
                attested_approver="alice@acme.org",
                key_path=self.alice_priv,
            )
        with self.assertRaises(ValueError):
            attest_challenge(
                self.tmp,
                ch["challenge_id"],
                rejected_alternative="Rejected waiting for full CI integration suite during SEV-1 outage.",
                reason_code="EMERG_MITIGATION",
                attested_approver="eve@acme.org",
                key_path=self.eve_priv,
            )

    def test_untrusted_key_cannot_forge_alice_signature(self) -> None:
        ch = self._trigger_deploy_challenge()
        with self.assertRaises(ValueError):
            attest_challenge(
                self.tmp,
                ch["challenge_id"],
                rejected_alternative="Rejected waiting for full CI integration suite during SEV-1 outage.",
                reason_code="EMERG_MITIGATION",
                attested_approver="alice@acme.org",
                key_path=self.eve_priv,
            )

    def test_valid_attestation_binds_exact_action_and_prevents_replay_or_mutation(self) -> None:
        cmd = "kubectl apply -f k8s/prod.yaml"
        ch = self._trigger_deploy_challenge(cmd)
        token = attest_challenge(
            self.tmp,
            ch["challenge_id"],
            rejected_alternative="Rejected waiting 30m for full integration suite while EU checkout pod is crash-looping.",
            reason_code="EMERG_MITIGATION",
            attested_approver="alice@acme.org",
            key_path=self.alice_priv,
        )
        self.assertTrue(token["span_digest"].startswith("sha256:"))

        # Mutated command on retry MUST be blocked!
        mutated = evaluate_tool_call(
            {
                "conversationId": "conv-sec",
                "stepIdx": 11,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "t11",
                    "name": "run_command",
                    "args": {"CommandLine": "kubectl apply -f k8s/other.yaml"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(mutated["decision"], "deny")

        # Exact command succeeds once
        exact = evaluate_tool_call(
            {
                "conversationId": "conv-sec",
                "stepIdx": 12,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t12", "name": "run_command", "args": {"CommandLine": cmd}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(exact["decision"], "allow")
        self.assertEqual(exact["status"], "attested")

        # Replay of non-debounced command is blocked
        replay = evaluate_tool_call(
            {
                "conversationId": "conv-sec",
                "stepIdx": 13,
                "cwd": str(self.tmp),
                "toolCall": {"id": "t13", "name": "run_command", "args": {"CommandLine": cmd}},
            },
            repo_root=self.tmp,
        )
        self.assertEqual(replay["decision"], "deny")

        ok, errs, count = verify_ledger(self.tmp)
        self.assertTrue(ok, f"Ledger failed: {errs}")
        self.assertEqual(count, 1)

    def test_debounced_path_guard_allows_followup_edits_in_same_span(self) -> None:
        conv = "conv-deb"
        r1 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 1,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "m1",
                    "name": "write_file",
                    "args": {"Path": "db/migrations/001.sql", "Content": "CREATE TABLE a (id INT);"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r1["decision"], "deny")
        ch = r1["challenge"]
        attest_challenge(
            self.tmp,
            ch["challenge_id"],
            rejected_alternative="Rejected pausing migration to inspect legacy schema dump; emergency index drop needed.",
            reason_code="SCHEMA_BACKFILL",
            attested_approver="alice@acme.org",
            key_path=self.alice_priv,
            debounce_key=__import__("hashlib")
            .sha256(f"{conv}|migration-requires-schema-read".encode())
            .hexdigest()[:16],
        )
        r2 = evaluate_tool_call(
            {
                "conversationId": conv,
                "stepIdx": 2,
                "cwd": str(self.tmp),
                "toolCall": {
                    "id": "m2",
                    "name": "edit_file",
                    "args": {"Path": "db/migrations/001.sql", "Replacement": "CREATE INDEX idx_a ON a(id);"},
                },
            },
            repo_root=self.tmp,
        )
        self.assertEqual(r2["decision"], "allow")

    def test_ledger_detects_tampering(self) -> None:
        ch = self._trigger_deploy_challenge()
        attest_challenge(
            self.tmp,
            ch["challenge_id"],
            rejected_alternative="Rejected waiting 30m for full integration suite while EU checkout pod is crash-looping.",
            reason_code="EMERG_MITIGATION",
            attested_approver="alice@acme.org",
            key_path=self.alice_priv,
        )
        ledger = cbe_dir(self.tmp) / "trace_ledger.jsonl"
        entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[0])
        entry["signed_payload"]["rejected_alternative"] = "Tampered excuse after signing"
        ledger.write_text(json.dumps(entry) + "\n", encoding="utf-8")

        ok, errs, _ = verify_ledger(self.tmp)
        self.assertFalse(ok)
        self.assertTrue(len(errs) >= 1)

    def test_challenge_path_traversal_and_symlink_ledger_rejected(self) -> None:
        with self.assertRaises(ValueError):
            load_challenge(self.tmp, "../../etc/passwd")
        with self.assertRaises(ValueError):
            load_challenge(self.tmp, "ch_nothex")

        outside = self.keys / "fake_ledger.jsonl"
        outside.write_text("", encoding="utf-8")
        ledger_link = cbe_dir(self.tmp) / "trace_ledger.jsonl"
        ledger_link.symlink_to(outside)
        ok, errs, _ = verify_ledger(self.tmp)
        self.assertFalse(ok)
        self.assertIn("symlink", errs[0])


if __name__ == "__main__":
    unittest.main()
