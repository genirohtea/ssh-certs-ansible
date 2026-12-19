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
DEFAULTS_FILE = ROLE_ROOT / "defaults" / "main.yml"


def _strip_comments(text: str) -> str:
    """Remove full-line YAML comments so commented directives never satisfy assertions."""
    return "\n".join(line for line in text.splitlines() if not re.match(r"^\s*#", line))


def _task_chunks(text: str) -> list[str]:
    """Split an Ansible task file into individual task-level text chunks."""
    return re.split(r"(?m)^(?=\s*-\s+name:)", _strip_comments(text))


def _extract_pubkey_regex(content: str) -> str:
    match = re.search(
        r"_openssh_pubkey_regex:\s*>-\s*\n\s*(\S[^\n]+)",
        content,
    )
    if not match:
        raise AssertionError("Could not find _openssh_pubkey_regex")
    return match.group(1).strip()


class SshCertificatesSecurityTest(unittest.TestCase):
    """Verify controller-only CA key handling, validation, and fail-loud behavior."""

    def test_no_silent_rescue_blocks_in_tasks(self) -> None:
        """Role tasks must never swallow failures via `rescue: set_fact: task_failed`."""
        for path in sorted(TASKS_DIR.glob("*.yml")):
            content = _strip_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(
                re.search(r"(?m)^\s*rescue:\s*$", content),
                f"{path.name} contains a rescue block",
            )
            self.assertNotIn(
                "task_failed",
                content,
                f"{path.name} sets task_failed instead of failing loudly",
            )

    def test_no_broken_cr_literal_jinja_assertions(self) -> None:
        """Ensure tasks use regex([\\r\\n]) instead of YAML-decoded '\\r' literals."""
        for path in sorted(TASKS_DIR.glob("*.yml")):
            content = _strip_comments(path.read_text(encoding="utf-8"))
            self.assertNotIn(
                r"'\r' not in",
                content,
                f"{path.name} uses YAML double-quoted '\\r' which Jinja normalizes to \\n",
            )

    def test_ca_private_key_handling_is_controller_only_and_no_log(self) -> None:
        """Every controller task and CA private-key operation must stay on localhost."""
        for filename, tmpvar, expected_ca_tasks in (
            ("sign_host_key.yml", "_hostca_tmpdir", 2),
            ("sign_user_key.yml", "_userca_tmpdir", 1),
        ):
            with self.subTest(filename=filename):
                content = _strip_comments(
                    (TASKS_DIR / filename).read_text(encoding="utf-8"),
                )
                chunks = _task_chunks(content)

                # Check-mode guard must wrap controller private-key signing.
                self.assertIn("when: not ansible_check_mode", content)

                # Private key must never be stored in an Ansible fact.
                fact_chunks = "\n".join(c for c in chunks if "set_fact:" in c)
                self.assertNotIn("bitwarden_secrets_manager", fact_chunks)

                ca_tasks = [c for c in chunks if "bitwarden_secrets_manager" in c]
                self.assertEqual(
                    len(ca_tasks),
                    expected_ca_tasks,
                    f"Expected {expected_ca_tasks} BWS private-key lookup task(s) in {filename}",
                )
                for ca_sign in ca_tasks:
                    self.assertIn("ansible.builtin.command:", ca_sign)
                    self.assertIn("stdin:", ca_sign)
                    self.assertIn("delegate_to: localhost", ca_sign)
                    self.assertIn("connection: local", ca_sign)
                    self.assertIn("become: false", ca_sign)
                    self.assertIn("no_log: true", ca_sign)
                    self.assertIn("diff: false", ca_sign)
                    self.assertIn("trap 'rm -f -- \"$ca_key\"' EXIT INT TERM", ca_sign)
                    self.assertIn('SSH_ASKPASS_REQUIRE: "never"', ca_sign)
                    self.assertNotIn("register:", ca_sign)

                # Every task referencing the controller tempdir (except the
                # copy task that uploads only the signed *-cert.pub to target)
                # must enforce delegate_to: localhost, connection: local, become: false.
                for chunk in chunks:
                    if tmpvar not in chunk:
                        continue
                    if "ansible.builtin.copy:" in chunk and "-cert.pub" in chunk:
                        self.assertNotIn("ca_key", chunk)
                        continue
                    self.assertIn("delegate_to: localhost", chunk)
                    self.assertIn("connection: local", chunk)
                    self.assertIn("become: false", chunk)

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
                self.assertIn("connection: local", always_block)
                self.assertIn("become: false", always_block)

    def test_sign_user_key_creates_ssh_dir_before_keygen_and_uses_bash(self) -> None:
        """~/.ssh must exist before openssh_keypair, and agent shell must use /bin/bash."""
        content = _strip_comments(
            (TASKS_DIR / "sign_user_key.yml").read_text(encoding="utf-8"),
        )
        mkdir_idx = content.index('path: "~/.ssh"')
        keygen_idx = content.index("community.crypto.openssh_keypair:")
        self.assertLess(mkdir_idx, keygen_idx)
        self.assertIn("executable: /bin/bash", content)
        self.assertIn('ENVIRON["AGENT_KEY_COMMENT"]', content)

    def test_sshd_validation_uses_explicit_sshd_binary(self) -> None:
        """Both server tasks must validate sshd_config and sshd -t using sshd_binary."""
        defaults = _strip_comments(DEFAULTS_FILE.read_text(encoding="utf-8"))
        self.assertIn('sshd_binary: "/usr/sbin/sshd"', defaults)
        for filename in ("sign_host_key.yml", "accept_user_ca.yml"):
            with self.subTest(filename=filename):
                content = _strip_comments(
                    (TASKS_DIR / filename).read_text(encoding="utf-8"),
                )
                self.assertIn('validate: "{{ sshd_binary }} -t -f %s"', content)
                self.assertIn('- "{{ sshd_binary }}"', content)
                self.assertIn("- -t", content)
                self.assertIn("insertbefore: BOF", content)
                if filename == "sign_host_key.yml":
                    self.assertIn("HostKey {{ host_key_path }}", content)

    def test_public_ca_tasks_do_not_create_private_key_tempfiles(self) -> None:
        """Public-key trust tasks should not create unused private-key tempfiles."""
        for filename in ("accept_user_ca.yml", "accept_host_ca.yml"):
            with self.subTest(filename=filename):
                content = _strip_comments(
                    (TASKS_DIR / filename).read_text(encoding="utf-8"),
                )
                self.assertNotIn("ansible.builtin.tempfile:", content)
                self.assertNotIn("_ca_private_key", content)

    def test_accept_user_ca_installs_atomically_and_restarts_only_on_change(
        self,
    ) -> None:
        """accept_user_ca must copy atomically and only restart sshd when changed."""
        content = _strip_comments(
            (TASKS_DIR / "accept_user_ca.yml").read_text(encoding="utf-8"),
        )
        self.assertNotIn("state: absent", content)
        self.assertIn("ansible.builtin.copy:", content)
        self.assertIn("_user_ca_file.changed", content)
        self.assertIn("_sshd_trusted_ca_cfg.changed", content)

    def test_accept_host_ca_validates_domain_against_config_injection(self) -> None:
        """accept_host_ca must validate domain against newlines before writing ssh config."""
        content = _strip_comments(
            (TASKS_DIR / "accept_host_ca.yml").read_text(encoding="utf-8"),
        )
        self.assertIn("domain is string", content)
        self.assertIn("domain is not regex('[\\r\\n]')", content)

    def test_openssh_pubkey_regex_accepts_valid_and_rejects_malformed_keys(
        self,
    ) -> None:
        """Verify _openssh_pubkey_regex across all task files."""
        valid_keys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDxg6A6cc9BDPKGZhxotwaXvkEigf2a6jLwiV4PeqbyN",
            "ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAIDxg6A6cc9BDPKGZhxotwaXvkEigf2a6jLwiV4PeqbyN user@host",
            "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t comment with spaces",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
            "ssh-mldsa44-ed25519 AAAAFHNzaC1tbGRzYTQ0LWVkMjU1MTk= pqc@host",
            "ssh-mldsa87-p384 AAAAEHNzaC1tbGRzYTg3LXAzODQ= pqc@host",
        ]
        invalid_keys = [
            "",
            "ssh-rsa@openssh.com AAAA1234",
            "sk-ssh-ed25519 AAAA1234",
            "ssh-mldsa44-ed25519@openssh.com AAAA1234",
            'cert-authority,principals="root" ssh-ed25519 AAAA1234',
            "ssh-ed25519 AAAA1234\nProxyCommand evil",
            "ssh-ed25519 AAAA1234\rProxyCommand evil",
            "ssh-mldsa44-ed25519 AAAA1234\nProxyCommand evil",
        ]
        for filename in (
            "sign_host_key.yml",
            "sign_user_key.yml",
            "accept_user_ca.yml",
            "accept_host_ca.yml",
        ):
            with self.subTest(filename=filename):
                pattern = re.compile(
                    _extract_pubkey_regex(
                        (TASKS_DIR / filename).read_text(encoding="utf-8"),
                    ),
                )
                for key in valid_keys:
                    self.assertIsNotNone(pattern.match(key), f"Should accept {key!r}")
                for key in invalid_keys:
                    self.assertIsNone(pattern.match(key), f"Should reject {key!r}")

    def test_controller_signing_workflows_with_ssh_keygen(self) -> None:
        """Exercise host and user cert signing with negative validity offset and wildcards."""
        if shutil.which("ssh-keygen") is None:
            self.skipTest("ssh-keygen not available")

        with tempfile.TemporaryDirectory(prefix="ssh_certs_test_") as tmp:
            tmp_path = Path(tmp)
            ca_key = tmp_path / "ca_key"
            host_key = tmp_path / "host_ed25519"
            user_key = tmp_path / "user_ed25519"
            for path, comment in (
                (ca_key, "test-ca"),
                (host_key, "test-host"),
                (user_key, "test-user"),
            ):
                subprocess.run(
                    [
                        "ssh-keygen",
                        "-t",
                        "ed25519",
                        "-N",
                        "",
                        "-f",
                        str(path),
                        "-C",
                        comment,
                    ],
                    check=True,
                    capture_output=True,
                )

            # Host certificate with negative start offset and wildcard principal.
            host_fp = subprocess.run(
                ["ssh-keygen", "-E", "sha256", "-l", "-f", f"{host_key}.pub"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.split()[1]
            self.assertTrue(host_fp.startswith("SHA256:"))

            subprocess.run(
                [
                    "ssh-keygen",
                    "-s",
                    str(ca_key),
                    "-I",
                    "test-host",
                    "-h",
                    "-n",
                    "test-host,*.example.test",
                    "-V",
                    "-5m:+14d",
                    "--",
                    f"{host_key}.pub",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            host_inspect = subprocess.run(
                ["ssh-keygen", "-E", "sha256", "-L", "-f", f"{host_key}-cert.pub"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertRegex(
                host_inspect,
                r"(?m)^[ \t]*Type:[ \t]+\S+[ \t]+host certificate$",
            )
            self.assertRegex(
                host_inspect,
                rf"(?m)^[ \t]*Public key:[ \t]+\S+[ \t]+{re.escape(host_fp)}$",
            )
            self.assertIn("*.example.test", host_inspect)

            # User certificate with negative start offset and multiple principals.
            user_fp = subprocess.run(
                ["ssh-keygen", "-E", "sha256", "-l", "-f", f"{user_key}.pub"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.split()[1]
            subprocess.run(
                [
                    "ssh-keygen",
                    "-s",
                    str(ca_key),
                    "-I",
                    "alice",
                    "-n",
                    "alice,root",
                    "-V",
                    "-5m:+90d",
                    "--",
                    f"{user_key}.pub",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            user_inspect = subprocess.run(
                ["ssh-keygen", "-E", "sha256", "-L", "-f", f"{user_key}-cert.pub"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertRegex(
                user_inspect,
                r"(?m)^[ \t]*Type:[ \t]+\S+[ \t]+user certificate$",
            )
            self.assertRegex(
                user_inspect,
                rf"(?m)^[ \t]*Public key:[ \t]+\S+[ \t]+{re.escape(user_fp)}$",
            )
