"""Security and structural tests for the ssh_certificates Ansible role.

Uses only the Python standard library so `pytest tests/` and `ty check` run
without extra dependencies.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROLE_ROOT = Path(__file__).resolve().parent.parent
TASKS_DIR = ROLE_ROOT / "tasks"


def _task_chunks(text: str) -> list[str]:
    """Split an Ansible task file into individual task-level text chunks."""
    return re.split(r"(?m)^(?=\s*-\s+name:)", text)


class SshCertificatesSecurityTest(unittest.TestCase):
    """Verify controller-only CA key handling and fail-loud behavior."""

    def test_no_silent_rescue_blocks_in_tasks(self) -> None:
        """Role tasks must never swallow failures via `rescue: set_fact: task_failed`."""
        for path in sorted(TASKS_DIR.glob("*.yml")):
            content = path.read_text(encoding="utf-8")
            self.assertIsNone(
                re.search(r"(?m)^\s*rescue:\s*$", content),
                f"{path.name} contains a rescue block",
            )
            self.assertNotIn(
                "task_failed",
                content,
                f"{path.name} sets task_failed instead of failing loudly",
            )

    def test_ca_private_key_handling_is_controller_only_and_no_log(self) -> None:
        """Every task touching the CA private key must run on localhost without become."""
        for filename in ("sign_host_key.yml", "sign_user_key.yml"):
            with self.subTest(filename=filename):
                content = (TASKS_DIR / filename).read_text(encoding="utf-8")
                chunks = _task_chunks(content)

                # Private key must never be stored in an Ansible fact.
                fact_chunks = "\n".join(c for c in chunks if "set_fact:" in c)
                self.assertNotIn("bitwarden_secrets_manager", fact_chunks)

                ca_write_tasks = [c for c in chunks if "bitwarden_secrets_manager" in c]
                self.assertEqual(
                    len(ca_write_tasks),
                    1,
                    f"Expected 1 BWS private-key lookup task in {filename}",
                )
                ca_write = ca_write_tasks[0]
                self.assertIn("delegate_to: localhost", ca_write)
                self.assertIn("become: false", ca_write)
                self.assertIn("no_log: true", ca_write)
                self.assertIn('mode: "0600"', ca_write)

                # Every task referencing the CA key file must stay strictly on
                # localhost with become: false.
                for chunk in chunks:
                    if re.search(r"/ca_key\b", chunk):
                        self.assertIn("delegate_to: localhost", chunk)
                        self.assertIn("become: false", chunk)

                # Signing must use command argv (no shell interpolation) on localhost.
                sign_tasks = [c for c in chunks if "- -s" in c and "ssh-keygen" in c]
                self.assertEqual(
                    len(sign_tasks),
                    1,
                    f"Expected 1 argv ssh-keygen signing task in {filename}",
                )
                self.assertIn("ansible.builtin.command:", sign_tasks[0])
                self.assertNotIn("ansible.builtin.shell:", sign_tasks[0])
                self.assertIn("delegate_to: localhost", sign_tasks[0])
                self.assertIn("become: false", sign_tasks[0])

                # Always block must clean up the controller temp directory on localhost.
                always_match = re.search(r"(?ms)^\s*always:\s*(.*)\Z", content)
                self.assertIsNotNone(
                    always_match,
                    f"{filename} missing always cleanup block",
                )
                assert always_match is not None
                always_block = always_match.group(1)
                self.assertIn("state: absent", always_block)
                self.assertIn("delegate_to: localhost", always_block)
                self.assertIn("become: false", always_block)

    def test_sign_host_key_validates_pubkey_and_sshd(self) -> None:
        """Host key signing must validate remote .pub, bind fingerprint, and check sshd -t."""
        content = (TASKS_DIR / "sign_host_key.yml").read_text(encoding="utf-8")
        self.assertIn("ansible.builtin.slurp:", content)
        self.assertIn("- -l", content)
        self.assertIn("'host certificate' in _signed_host_cert_inspect.stdout", content)
        self.assertIn('validate: "sshd -t -f %s"', content)
        self.assertIn("- sshd\n", content)
        self.assertIn("- -t\n", content)

    def test_public_ca_tasks_do_not_create_private_key_tempfiles(self) -> None:
        """Public-key trust tasks should not create unused private-key tempfiles."""
        for filename in ("accept_user_ca.yml", "accept_host_ca.yml"):
            with self.subTest(filename=filename):
                content = (TASKS_DIR / filename).read_text(encoding="utf-8")
                self.assertNotIn("ansible.builtin.tempfile:", content)
                self.assertNotIn("_ca_private_key", content)

    def test_accept_user_ca_installs_atomically_and_validates_sshd(self) -> None:
        """accept_user_ca must not delete the CA file before writing and must validate sshd."""
        content = (TASKS_DIR / "accept_user_ca.yml").read_text(encoding="utf-8")
        self.assertNotIn("state: absent", content)
        self.assertIn("ansible.builtin.copy:", content)
        self.assertIn('validate: "sshd -t -f %s"', content)

    def test_controller_signing_workflow_with_ssh_keygen(self) -> None:
        """Exercise the exact ssh-keygen argv sequence used by sign_host_key.yml."""
        if shutil.which("ssh-keygen") is None:
            self.skipTest("ssh-keygen not available")

        with tempfile.TemporaryDirectory(prefix="ssh_certs_test_") as tmp:
            tmp_path = Path(tmp)
            ca_key = tmp_path / "ca_key"
            host_key = tmp_path / "host_ed25519"
            subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    str(ca_key),
                    "-C",
                    "test-ca",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    str(host_key),
                    "-C",
                    "test-host",
                ],
                check=True,
                capture_output=True,
            )

            fp_proc = subprocess.run(
                ["ssh-keygen", "-l", "-f", f"{host_key}.pub"],
                check=True,
                capture_output=True,
                text=True,
            )
            fingerprint = fp_proc.stdout.split()[1]
            self.assertTrue(fingerprint.startswith("SHA256:"))

            subprocess.run(
                [
                    "ssh-keygen",
                    "-s",
                    str(ca_key),
                    "-I",
                    "test-host",
                    "-h",
                    "-n",
                    "test-host,test-host.example.test",
                    "-V",
                    "+14d",
                    f"{host_key}.pub",
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            inspect_proc = subprocess.run(
                ["ssh-keygen", "-L", "-f", f"{host_key}-cert.pub"],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("host certificate", inspect_proc.stdout)
            self.assertIn(fingerprint, inspect_proc.stdout)
            self.assertIn("test-host.example.test", inspect_proc.stdout)
