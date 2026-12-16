#!/usr/bin/env python3
"""End-to-end tests for Antigravity hooks.json contracts and Git pre-commit/prepare-commit-msg."""

from __future__ import annotations

import fcntl
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "skills" / "charting-by-exception" / "scripts"


class TestHooksContract(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp(prefix="cbe_test_git_"))
        self.keys = Path(tempfile.mkdtemp(prefix="cbe_test_git_keys_"))
        subprocess.run(["git", "-C", str(self.repo), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "dev@acme.org"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Dev"], check=True)

        self.priv = self.keys / "id_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(self.priv), "-q"],
            check=True,
        )
        pub = Path(str(self.priv) + ".pub")

        subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "cbe.py"),
                "init",
                "--repo",
                str(self.repo),
                "--approver",
                "alice@acme.org",
                "--pubkey",
                str(pub),
            ],
            check=True,
            capture_output=True,
        )
        # Initial commit of baseline files (bypassing hook once only for initial repo bootstrap)
        (self.repo / "src").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "src" / "app.py").write_text("def ok():\n    return True\n", encoding="utf-8")
        (self.repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "src", "tests"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "--no-verify", "-q", "-m", "chore: baseline"], check=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.repo, ignore_errors=True)
        shutil.rmtree(self.keys, ignore_errors=True)

    def test_antigravity_pre_and_post_tool_hooks_json_contract(self) -> None:
        # Nominal read -> {"decision": "allow"}
        p_allow = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "hook_pre_tool.py")],
            input=json.dumps(
                {
                    "conversationId": "c1",
                    "stepIdx": 1,
                    "cwd": str(self.repo),
                    "toolCall": {"id": "t1", "name": "read_file", "args": {"Path": "src/app.py"}},
                }
            ),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(json.loads(p_allow.stdout), {"decision": "allow"})

        # PostToolUse -> {}
        p_post = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "hook_post_tool.py")],
            input=json.dumps(
                {
                    "conversationId": "c1",
                    "stepIdx": 1,
                    "cwd": str(self.repo),
                    "toolCall": {"id": "t1", "name": "read_file", "args": {"Path": "src/app.py"}},
                }
            ),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(json.loads(p_post.stdout), {})

        # Divergent PreToolUse -> {"decision": "deny", "reason": "..."}
        p_deny = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "hook_pre_tool.py")],
            input=json.dumps(
                {
                    "conversationId": "c1",
                    "stepIdx": 2,
                    "cwd": str(self.repo),
                    "toolCall": {
                        "id": "t2",
                        "name": "run_command",
                        "args": {"CommandLine": "terraform apply -auto-approve"},
                    },
                }
            ),
            text=True,
            capture_output=True,
            check=True,
        )
        out_deny = json.loads(p_deny.stdout)
        self.assertEqual(out_deny["decision"], "deny")
        self.assertIn("[CBE Divergence Detected]", out_deny["reason"])

    def test_nominal_git_commit_succeeds_silently_without_trailers(self) -> None:
        (self.repo / "src" / "app.py").write_text("def ok():\n    return 42\n", encoding="utf-8")
        (self.repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert 42 == 42\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "src/app.py", "tests/test_app.py"], check=True)
        proc = subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "feat: nominal update"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log = subprocess.run(
            ["git", "-C", str(self.repo), "log", "-1", "--pretty=%B"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertNotIn("CBE-Span-Digest:", log)

    def test_divergent_git_commit_blocked_headless_and_allowed_via_tty_attestation(self) -> None:
        # Modify src/app.py with forbidden TLS disable & without test update
        (self.repo / "src" / "app.py").write_text("OPT = {'verify': False}\nverify = False\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "src/app.py"], check=True)

        env_headless = dict(os.environ, CBE_NONINTERACTIVE="1")
        blocked = subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "hotfix: quick tls bypass"],
            env=env_headless,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("[CBE Divergence Detected]", blocked.stderr)
        self.assertIn("Non-interactive commit blocked", blocked.stderr)

        # Now simulate interactive engineer TTY prompting via real controlling pty
        master_fd, slave_fd = pty.openpty()
        env_tty = dict(os.environ, CBE_SIGNING_KEY=str(self.priv))
        env_tty.pop("CBE_NONINTERACTIVE", None)

        def _attach_ctty() -> None:
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            ["git", "-C", str(self.repo), "commit", "-m", "hotfix: temporary tls workaround"],
            cwd=str(self.repo),
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env_tty,
            preexec_fn=_attach_ctty,
            close_fds=True,
        )
        os.close(slave_fd)

        answers = [
            b"Rejected rotating internal CA cert bundle right now because vendor endpoint expired mid-incident.\n",
            b"EMERG_MITIGATION\n",
            b"alice@acme.org\n",
        ]
        sent = 0
        output = bytearray()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([master_fd], [], [], 0.2)
            if rlist:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output.extend(chunk)
                if sent == 0 and b"1/3 rejected_alternative:" in output:
                    os.write(master_fd, answers[0])
                    sent = 1
                elif sent == 1 and b"2/3 reason_code:" in output:
                    os.write(master_fd, answers[1])
                    sent = 2
                elif sent == 2 and b"3/3 attested_approver:" in output:
                    os.write(master_fd, answers[2])
                    sent = 3
            if proc.poll() is not None and not rlist:
                break
        rc = proc.wait(timeout=5)
        os.close(master_fd)
        self.assertEqual(rc, 0, output.decode("utf-8", errors="replace"))

        log = subprocess.run(
            ["git", "-C", str(self.repo), "log", "-1", "--pretty=%B"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("CBE-Span-Digest: sha256:", log)
        self.assertIn("CBE-Ledger-Hash: sha256:", log)
        self.assertIn("CBE-Reason-Code: EMERG_MITIGATION", log)
        self.assertIn("CBE-Attested-Approver: alice@acme.org", log)

        verify_proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "cbe.py"), "verify-ledger", "--repo", str(self.repo)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_git_mv_into_governance_file_blocked(self) -> None:
        subprocess.run(
            ["git", "-C", str(self.repo), "mv", "-f", "src/app.py", "pathway.yaml"],
            check=True,
        )
        env_headless = dict(os.environ, CBE_NONINTERACTIVE="1")
        blocked = subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "sneaky rename into pathway.yaml"],
            env=env_headless,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("governance-file-tampering", blocked.stderr)


if __name__ == "__main__":
    unittest.main()
