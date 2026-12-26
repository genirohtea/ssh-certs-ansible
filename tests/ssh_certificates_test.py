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


class SshConfigHostOverridesTest(unittest.TestCase):
    """Verify per-host User overrides in accept_host_ca and OpenSSH first-match semantics."""

    @staticmethod
    def _render_ssh_config_block(
        *,
        domain: str,
        default_user: str = "root",
        overrides: list[dict[str, object]] | None = None,
        cert_file: str = "~/.ssh/geniroh-prod-klaus-cert.pub",
        identity_file: str | None = None,
        kex_algorithms: str | None = None,
    ) -> str:
        """Render the exact Host block structure written by tasks/accept_host_ca.yml."""
        lines: list[str] = []
        for override in overrides or []:
            hosts = override["hosts"]
            assert isinstance(hosts, list)
            user = override["user"]
            assert isinstance(user, str)
            lines.append(f"Host {' '.join(hosts)}")
            lines.append(f"  User {user}")
            lines.append("")

        lines.extend(
            [
                f"Host {domain}",
                "  StrictHostKeyChecking yes",
                f"  User {default_user}",
                f"  CertificateFile {cert_file}",
            ],
        )
        if identity_file is not None:
            lines.append(f"  IdentityFile {identity_file}")
        if kex_algorithms is not None:
            lines.append(f"  KexAlgorithms {kex_algorithms}")
        lines.extend(
            [
                "  AddKeysToAgent yes",
                "  ControlMaster auto",
                "  ControlPersist 600",
                "  ForwardAgent no",
            ],
        )
        return "\n".join(lines) + "\n"

    @staticmethod
    def _ssh_resolve(config_path: Path, target: str) -> dict[str, list[str]]:
        """Run `ssh -F <config> -G <target>` and parse effective key/value lines."""
        proc = subprocess.run(
            ["ssh", "-F", str(config_path), "-G", target],
            check=True,
            capture_output=True,
            text=True,
        )
        resolved: dict[str, list[str]] = {}
        for line in proc.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                resolved.setdefault(parts[0].lower(), []).append(parts[1])
        return resolved

    def test_defaults_define_ssh_config_user_override_parameters(self) -> None:
        defaults = _strip_comments(DEFAULTS_FILE.read_text(encoding="utf-8"))
        self.assertIn('ssh_config_default_user: "root"', defaults)
        self.assertIn("ssh_config_host_overrides: []", defaults)

    def test_main_include_tasks_carry_subtask_tags(self) -> None:
        """Dynamic include_tasks entries must declare their subtask tag so --tags works."""
        chunks = _task_chunks((TASKS_DIR / "main.yml").read_text(encoding="utf-8"))
        for subtask in (
            "sign_host_key",
            "accept_user_ca",
            "sign_user_key",
            "accept_host_ca",
        ):
            with self.subTest(subtask=subtask):
                matching = [c for c in chunks if f'file: "{subtask}.yml"' in c]
                self.assertEqual(len(matching), 1)
                self.assertIn(f"- {subtask}", matching[0])

    def test_accept_host_ca_renders_overrides_before_wildcard_and_validates_inputs(
        self,
    ) -> None:
        content = _strip_comments(
            (TASKS_DIR / "accept_host_ca.yml").read_text(encoding="utf-8"),
        )
        # Validate default user and override entries against SSH config injection.
        self.assertIn("ssh_config_default_user is match('^[A-Za-z0-9._-]+$')", content)
        self.assertIn("ssh_config_default_user is not regex('[\\r\\n]')", content)
        self.assertIn("difference(['hosts', 'user'])", content)
        self.assertIn("select('regex', '[\\r\\n]')", content)
        self.assertIn("reject('match', '^[!A-Za-z0-9._*?:-]+$')", content)
        self.assertIn("item.user is match('^[A-Za-z0-9._-]+$')", content)

        # Override loop must appear strictly before the wildcard `Host {{ domain }}` stanza.
        override_idx = content.index("{% for override in ssh_config_host_overrides %}")
        override_host_idx = content.index("Host {{ override.hosts | join(' ') }}")
        override_user_idx = content.index("User {{ override.user }}")
        domain_host_idx = content.index("Host {{ domain }}")
        default_user_idx = content.index("User {{ ssh_config_default_user }}")
        self.assertLess(override_idx, override_host_idx)
        self.assertLess(override_host_idx, override_user_idx)
        self.assertLess(override_user_idx, domain_host_idx)
        self.assertLess(domain_host_idx, default_user_idx)
        self.assertNotIn("User root", content)

    def test_override_validation_regexes_accept_valid_and_reject_injection(
        self,
    ) -> None:
        content = _strip_comments(
            (TASKS_DIR / "accept_host_ca.yml").read_text(encoding="utf-8"),
        )
        host_match = re.search(
            r"item\.hosts\s*\|\s*reject\('match',\s*'([^']+)'\)",
            content,
        )
        user_match = re.search(
            r"item\.user is match\('([^']+)'\)",
            content,
        )
        self.assertIsNotNone(host_match)
        self.assertIsNotNone(user_match)
        assert host_match is not None and user_match is not None

        host_re = re.compile(host_match.group(1))
        user_re = re.compile(user_match.group(1))
        newline_re = re.compile(r"[\r\n]")

        for valid_host in (
            "nas-prod-0.internal.klaus.geniroh.com",
            "frigate.internal.klaus.geniroh.com",
            "frigate-prod-0.internal.klaus.geniroh.com",
            "*.nix.internal.klaus.geniroh.com",
            "!excluded.internal.klaus.geniroh.com",
            "2001:db8::1",
        ):
            self.assertIsNone(newline_re.search(valid_host))
            self.assertIsNotNone(
                host_re.match(valid_host),
                f"Should accept {valid_host!r}",
            )

        for invalid_host in (
            "",
            "host with spaces",
            "nas.example.com\nProxyCommand evil",
            "nas.example.com\rProxyCommand evil",
            "nas.example.com\n",
            "nas.example.com#comment",
            "User=evil",
        ):
            accepted = (newline_re.search(invalid_host) is None) and (
                host_re.match(invalid_host) is not None
            )
            self.assertFalse(accepted, f"Should reject {invalid_host!r}")

        for valid_user in ("geniroh", "root", "deploy-user", "ops_1.0"):
            self.assertIsNone(newline_re.search(valid_user))
            self.assertIsNotNone(
                user_re.match(valid_user),
                f"Should accept {valid_user!r}",
            )

        for invalid_user in (
            "",
            "geniroh evil",
            "geniroh\nProxyCommand evil",
            "geniroh\n",
            "geniroh\tProxyCommand",
            "geniroh#comment",
        ):
            accepted = (newline_re.search(invalid_user) is None) and (
                user_re.match(invalid_user) is not None
            )
            self.assertFalse(accepted, f"Should reject {invalid_user!r}")

    def test_openssh_first_match_wins_and_inherits_wildcard_options(self) -> None:
        """Verify with real `ssh -G` that pre-wildcard overrides set User while inheriting options."""
        if shutil.which("ssh") is None:
            self.skipTest("ssh not available")

        overrides: list[dict[str, object]] = [
            {
                "hosts": [
                    "nas-prod-0.internal.klaus.geniroh.com",
                    "frigate.internal.klaus.geniroh.com",
                    "frigate-prod-0.internal.klaus.geniroh.com",
                ],
                "user": "geniroh",
            },
            {
                "hosts": ["*.internal.klaus.geniroh.com"],
                "user": "ops",
            },
        ]
        config_text = self._render_ssh_config_block(
            domain="*klaus.geniroh.com",
            default_user="root",
            overrides=overrides,
            cert_file="~/.ssh/geniroh-prod-klaus-cert.pub",
            identity_file="~/.ssh/geniroh-prod-klaus",
        )

        with tempfile.TemporaryDirectory(prefix="ssh_config_override_test_") as tmp:
            cfg_path = Path(tmp) / "config"
            cfg_path.write_text(config_text, encoding="utf-8")

            # NixOS hosts get User geniroh AND inherit every wildcard option.
            for nixos_host in (
                "nas-prod-0.internal.klaus.geniroh.com",
                "frigate.internal.klaus.geniroh.com",
                "frigate-prod-0.internal.klaus.geniroh.com",
            ):
                with self.subTest(host=nixos_host):
                    resolved = self._ssh_resolve(cfg_path, nixos_host)
                    self.assertEqual(resolved["user"], ["geniroh"])
                    self.assertIn(resolved["stricthostkeychecking"][0], {"yes", "true"})
                    self.assertIn(
                        "~/.ssh/geniroh-prod-klaus-cert.pub",
                        resolved["certificatefile"],
                    )
                    self.assertIn(
                        "~/.ssh/geniroh-prod-klaus",
                        resolved["identityfile"],
                    )
                    self.assertIn(resolved["addkeystoagent"][0], {"yes", "true"})
                    self.assertEqual(resolved["controlmaster"], ["auto"])
                    self.assertEqual(resolved["controlpersist"], ["600"])
                    self.assertEqual(resolved["forwardagent"], ["no"])

            # Ordering between multiple overrides: second override applies to other internal hosts.
            ops_resolved = self._ssh_resolve(
                cfg_path,
                "other.internal.klaus.geniroh.com",
            )
            self.assertEqual(ops_resolved["user"], ["ops"])
            self.assertIn(
                "~/.ssh/geniroh-prod-klaus-cert.pub",
                ops_resolved["certificatefile"],
            )

            # Non-overridden host matching wildcard keeps default_user=root.
            root_resolved = self._ssh_resolve(cfg_path, "curie.klaus.geniroh.com")
            self.assertEqual(root_resolved["user"], ["root"])
            self.assertIn(
                "~/.ssh/geniroh-prod-klaus-cert.pub",
                root_resolved["certificatefile"],
            )

            # Explicit CLI user@host still takes precedence over config User.
            explicit_resolved = self._ssh_resolve(
                cfg_path,
                "root@nas-prod-0.internal.klaus.geniroh.com",
            )
            self.assertEqual(explicit_resolved["user"], ["root"])

            # Prove ordering matters: placing overrides AFTER `Host *klaus.geniroh.com`
            # loses to `User root` under OpenSSH's first-match-wins rule.
            wrong_order_path = Path(tmp) / "config_wrong_order"
            wrong_order_path.write_text(
                "Host *klaus.geniroh.com\n"
                "  User root\n"
                "  CertificateFile ~/.ssh/geniroh-prod-klaus-cert.pub\n\n"
                "Host nas-prod-0.internal.klaus.geniroh.com\n"
                "  User geniroh\n",
                encoding="utf-8",
            )
            wrong_resolved = self._ssh_resolve(
                wrong_order_path,
                "nas-prod-0.internal.klaus.geniroh.com",
            )
            self.assertEqual(wrong_resolved["user"], ["root"])
