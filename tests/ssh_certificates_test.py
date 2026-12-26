"""Security and structural tests for the ssh_certificates Ansible role.

Runs with only the Python standard library so CI's `pytest tests/` and
`ty check` need no extra dependencies; automatically uses real Jinja2
(`trim_blocks=True`) and `ansible-playbook` when installed.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest import mock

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


def _extract_ssh_config_block_template(content: str) -> str:
    """Extract the literal `block: |` SSH config template from tasks/accept_host_ca.yml."""
    chunks = re.split(r"(?m)^(?=\s*-\s+name:)", content)
    matching = [
        chunk
        for chunk in chunks
        if '"Add host stanza to ssh config"' in chunk
        and 'path: "~/.ssh/config"' in chunk
    ]
    if len(matching) != 1:
        raise AssertionError(
            f"Expected 1 SSH config blockinfile task, found {len(matching)}",
        )

    lines = matching[0].splitlines()
    block_start: int | None = None
    block_key_indent = 0
    for idx, line in enumerate(lines):
        match = re.match(r"^(?P<indent>[ ]*)block:\s*\|\s*$", line)
        if match:
            block_start = idx + 1
            block_key_indent = len(match.group("indent"))
            break
    if block_start is None:
        raise AssertionError("Could not find `block: |` in SSH config blockinfile task")

    raw_block_lines: list[str] = []
    for line in lines[block_start:]:
        if line.strip() == "":
            raw_block_lines.append("")
            continue
        leading_spaces = len(line) - len(line.lstrip(" "))
        if leading_spaces <= block_key_indent:
            break
        raw_block_lines.append(line)

    while raw_block_lines and raw_block_lines[-1] == "":
        raw_block_lines.pop()

    first_non_empty = next((line for line in raw_block_lines if line != ""), None)
    if first_non_empty is None:
        raise AssertionError("Extracted SSH config `block: |` template is empty")
    content_indent = len(first_non_empty) - len(first_non_empty.lstrip(" "))

    dedented: list[str] = []
    for line in raw_block_lines:
        if line == "":
            dedented.append("")
        else:
            if not line.startswith(" " * content_indent):
                raise AssertionError(
                    f"Unexpected indentation in `block: |` line: {line!r}",
                )
            dedented.append(line[content_indent:])
    return "\n".join(dedented) + "\n"


def _jinja_to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1", "on"}:
            return True
        if lowered in {"false", "no", "0", "off", ""}:
            return False
    return bool(value)


def _eval_jinja_ast(node: ast.AST, env: Mapping[str, Any]) -> Any:
    """Evaluate the restricted Jinja2 expression subset used in role templates."""
    if isinstance(node, ast.Expression):
        return _eval_jinja_ast(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise AssertionError(f"Undefined template variable: {node.id!r}")
        return env[node.id]
    if isinstance(node, ast.Attribute):
        target = _eval_jinja_ast(node.value, env)
        if not isinstance(target, Mapping) or node.attr not in target:
            raise AssertionError(
                f"Cannot access attribute {node.attr!r} on {target!r}",
            )
        return target[node.attr]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _jinja_to_bool(_eval_jinja_ast(node.operand, env))
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            result: Any = True
            for value_node in node.values:
                result = _eval_jinja_ast(value_node, env)
                if not _jinja_to_bool(result):
                    return result
            return result
        if isinstance(node.op, ast.Or):
            result = False
            for value_node in node.values:
                result = _eval_jinja_ast(value_node, env)
                if _jinja_to_bool(result):
                    return result
            return result
    if isinstance(node, ast.Compare):
        left = _eval_jinja_ast(node.left, env)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _eval_jinja_ast(comparator, env)
            if isinstance(op, ast.Eq):
                matched = left == right
            elif isinstance(op, ast.NotEq):
                matched = left != right
            elif isinstance(op, ast.Lt):
                matched = left < right
            elif isinstance(op, ast.LtE):
                matched = left <= right
            elif isinstance(op, ast.Gt):
                matched = left > right
            elif isinstance(op, ast.GtE):
                matched = left >= right
            elif isinstance(op, ast.In):
                matched = left in right
            else:
                raise TypeError(f"Unsupported comparison operator: {ast.dump(op)}")
            if not matched:
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        branch = (
            node.body
            if _jinja_to_bool(_eval_jinja_ast(node.test, env))
            else node.orelse
        )
        return _eval_jinja_ast(branch, env)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        lhs = _eval_jinja_ast(node.left, env)
        rhs = node.right
        if isinstance(rhs, ast.Name):
            if rhs.id == "length":
                return len(lhs)
            if rhs.id == "bool":
                return _jinja_to_bool(lhs)
        if (
            isinstance(rhs, ast.Call)
            and isinstance(rhs.func, ast.Name)
            and rhs.func.id == "join"
            and len(rhs.args) == 1
            and not rhs.keywords
        ):
            sep = _eval_jinja_ast(rhs.args[0], env)
            if not isinstance(sep, str):
                raise AssertionError(f"join separator must be str, got {sep!r}")
            return sep.join(str(item) for item in lhs)
        raise AssertionError(f"Unsupported Jinja filter: {ast.dump(rhs)}")
    raise AssertionError(f"Unsupported Jinja expression AST node: {ast.dump(node)}")


def _eval_jinja_expr(expr: str, env: Mapping[str, Any]) -> Any:
    return _eval_jinja_ast(ast.parse(expr.strip(), mode="eval"), env)


def _render_jinja_lines(
    lines: list[str],
    start: int,
    env: Mapping[str, Any],
    *,
    stop_tag: str | None = None,
) -> tuple[list[str], int]:
    """Render lines from an extracted Ansible Jinja2 block (trim_blocks=True)."""
    output: list[str] = []
    idx = start
    while idx < len(lines):
        line = lines[idx]
        tag_match = re.match(r"^\s*\{%\s*(.*?)\s*%\}\s*$", line)
        if tag_match:
            tag = tag_match.group(1)
            if stop_tag is not None and tag == stop_tag:
                return output, idx + 1
            for_match = re.match(r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)$", tag)
            if for_match:
                loop_var, iter_expr = for_match.group(1), for_match.group(2)
                iterable = _eval_jinja_expr(iter_expr, env)
                body_start = idx + 1
                body_end = _find_matching_end_tag(lines, body_start, "for", "endfor")
                for element in iterable:
                    loop_env = dict(env)
                    loop_env[loop_var] = element
                    rendered, _ = _render_jinja_lines(
                        lines,
                        body_start,
                        loop_env,
                        stop_tag="endfor",
                    )
                    output.extend(rendered)
                idx = body_end
                continue
            if_match = re.match(r"^if\s+(.+)$", tag)
            if if_match:
                cond = _jinja_to_bool(_eval_jinja_expr(if_match.group(1), env))
                body_start = idx + 1
                body_end = _find_matching_end_tag(lines, body_start, "if", "endif")
                if cond:
                    rendered, _ = _render_jinja_lines(
                        lines,
                        body_start,
                        env,
                        stop_tag="endif",
                    )
                    output.extend(rendered)
                idx = body_end
                continue
            raise AssertionError(f"Unsupported or unmatched Jinja tag: {tag!r}")

        if "{%" in line or "%}" in line:
            raise AssertionError(f"Inline Jinja block tag not supported: {line!r}")

        rendered_line = re.sub(
            r"\{\{\s*(.*?)\s*\}\}",
            lambda m: str(_eval_jinja_expr(m.group(1), env)),
            line,
        )
        if "{{" in rendered_line or "}}" in rendered_line:
            raise AssertionError(f"Unrendered Jinja expression in {rendered_line!r}")
        output.append(rendered_line)
        idx += 1

    if stop_tag is not None:
        raise AssertionError(f"Unclosed Jinja block: missing {{% {stop_tag} %}}")
    return output, idx


def _find_matching_end_tag(
    lines: list[str],
    start: int,
    open_kw: str,
    close_kw: str,
) -> int:
    depth = 1
    idx = start
    while idx < len(lines):
        tag_match = re.match(r"^\s*\{%\s*(.*?)\s*%\}\s*$", lines[idx])
        if tag_match:
            tag = tag_match.group(1)
            if re.match(rf"^{open_kw}\b", tag):
                depth += 1
            elif tag == close_kw:
                depth -= 1
                if depth == 0:
                    return idx + 1
        idx += 1
    raise AssertionError(f"Unclosed Jinja block: missing {{% {close_kw} %}}")


def _load_jinja2_optional() -> Any | None:
    """Import Jinja2 when installed; returns None in CI's stdlib-only pytest job."""
    try:
        return importlib.import_module("jinja2")
    except ModuleNotFoundError:
        return None


def _render_with_jinja2(
    template: str,
    context: Mapping[str, Any],
    jinja2_mod: Any,
) -> str:
    """Render an extracted Ansible template string with real Jinja2 (`trim_blocks=True`)."""
    env = jinja2_mod.Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2_mod.StrictUndefined,
    )
    # Ansible registers `bool` (`ansible.plugins.filter.core.to_bool`), which is
    # not a built-in stock Jinja2 filter.
    env.filters["bool"] = _jinja_to_bool
    return str(env.from_string(template).render(context))


def _render_with_stdlib(
    template: str,
    context: Mapping[str, Any],
) -> str:
    """Render the extracted `block: |` template using the stdlib AST fallback."""
    rendered_lines, _ = _render_jinja_lines(template.splitlines(), 0, context)
    return "\n".join(rendered_lines) + "\n"


def _render_extracted_ssh_config_template(
    template: str,
    context: Mapping[str, Any],
) -> str:
    """Render the extracted `block: |` template with real Jinja2 when importable.

    Falls back to the stdlib AST renderer in CI's template-managed `test-pytest`
    job, where `jinja2` is absent.
    """
    jinja2_mod = _load_jinja2_optional()
    if jinja2_mod is not None:
        return _render_with_jinja2(template, context, jinja2_mod)
    return _render_with_stdlib(template, context)


def _find_working_ansible_playbook() -> str | None:
    """Return an executable `ansible-playbook` path if present and non-interactive."""
    exe = shutil.which("ansible-playbook")
    if exe is None:
        return None
    try:
        probe = subprocess.run(
            [exe, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return exe if probe.returncode == 0 else None


class SshConfigHostOverridesTest(unittest.TestCase):
    """Verify per-host User overrides in accept_host_ca and OpenSSH first-match semantics."""

    @staticmethod
    def _ssh_resolve(config_path: Path, target: str) -> dict[str, list[str]]:
        """Run `ssh -F <config> -G <target>` and parse effective key/value lines."""
        proc = subprocess.run(
            ["ssh", "-F", str(config_path), "-G", "--", target],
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
        # Validate default user and override entries against SSH config/argument injection.
        self.assertIn(
            "ssh_config_default_user is match('^[A-Za-z0-9_][A-Za-z0-9._-]*$')",
            content,
        )
        self.assertIn("ssh_config_default_user is not regex('[\\r\\n]')", content)
        self.assertIn("difference(['hosts', 'user'])", content)
        self.assertIn("select('regex', '[\\r\\n]')", content)
        self.assertIn(
            "reject('match', '^!?[A-Za-z0-9._*?:][A-Za-z0-9._*?:-]*$')",
            content,
        )
        self.assertIn("select('match', '^[*]+$')", content)
        self.assertIn(
            "(item.hosts | reject('match', '^!') | list | length) > 0",
            content,
        )
        self.assertIn(
            "item.user is match('^[A-Za-z0-9_][A-Za-z0-9._-]*$')",
            content,
        )

        # Post-write read-only shadowing verification must be guarded and non-mutating.
        self.assertIn("not ansible_check_mode", content)
        self.assertIn("ssh_config_host_overrides | length > 0", content)
        self.assertIn("_ssh_literal_override_checks_json", content)
        self.assertIn("- -G", content)
        self.assertIn("changed_when: false", content)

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
            r"item\.hosts\s*\|\s*reject\('match',\s*'([^']+)'\)\s*\|\s*list\s*\|\s*length\)\s*==\s*0",
            content,
        )
        bare_star_match = re.search(
            r"item\.hosts\s*\|\s*select\('match',\s*'([^']+)'\)\s*\|\s*list\s*\|\s*length\)\s*==\s*0",
            content,
        )
        positive_host_match = re.search(
            r"item\.hosts\s*\|\s*reject\('match',\s*'([^']+)'\)\s*\|\s*list\s*\|\s*length\)\s*>\s*0",
            content,
        )
        default_user_match = re.search(
            r"ssh_config_default_user is match\('([^']+)'\)",
            content,
        )
        user_match = re.search(
            r"item\.user is match\('([^']+)'\)",
            content,
        )
        self.assertIsNotNone(host_match)
        self.assertIsNotNone(bare_star_match)
        self.assertIsNotNone(positive_host_match)
        self.assertIsNotNone(default_user_match)
        self.assertIsNotNone(user_match)
        assert (
            host_match is not None
            and bare_star_match is not None
            and positive_host_match is not None
            and default_user_match is not None
            and user_match is not None
        )
        self.assertEqual(default_user_match.group(1), user_match.group(1))

        host_re = re.compile(host_match.group(1))
        bare_star_re = re.compile(bare_star_match.group(1))
        negation_re = re.compile(positive_host_match.group(1))
        default_user_re = re.compile(default_user_match.group(1))
        user_re = re.compile(user_match.group(1))
        newline_re = re.compile(r"[\r\n]")

        def host_token_accepted(token: str) -> bool:
            return (
                newline_re.search(token) is None
                and host_re.match(token) is not None
                and bare_star_re.match(token) is None
            )

        def host_list_accepted(tokens: list[str]) -> bool:
            if not tokens or not all(host_token_accepted(tok) for tok in tokens):
                return False
            positive = [tok for tok in tokens if negation_re.match(tok) is None]
            return len(positive) > 0

        for valid_host in (
            "nas-prod-0.internal.klaus.geniroh.com",
            "frigate.internal.klaus.geniroh.com",
            "frigate-prod-0.internal.klaus.geniroh.com",
            "*.nix.internal.klaus.geniroh.com",
            "!excluded.internal.klaus.geniroh.com",
            "!*.staging.internal.klaus.geniroh.com",
            "host-?.internal.klaus.geniroh.com",
            "2001:db8::1",
            "::1",
        ):
            self.assertTrue(
                host_token_accepted(valid_host),
                f"Should accept host token {valid_host!r}",
            )

        for invalid_host in (
            "",
            "!",
            "!!nas-prod-0.internal.klaus.geniroh.com",
            "!!foo",
            "foo!bar",
            "*",
            "**",
            "-evil",
            "!-evil",
            "--tags",
            "host with spaces",
            "nas.example.com\nProxyCommand evil",
            "nas.example.com\rProxyCommand evil",
            "nas.example.com\n",
            "nas.example.com#comment",
            "User=evil",
            "nås.example.com",
        ):
            self.assertFalse(
                host_token_accepted(invalid_host),
                f"Should reject host token {invalid_host!r}",
            )

        # Negation-only host lists must be rejected even when individual tokens are well-formed.
        for invalid_host_list in (
            [],
            ["!watt.klaus.geniroh.com"],
            ["!a.example.com", "!b.example.com"],
            ["*"],
            ["nas.example.com", "*"],
        ):
            self.assertFalse(
                host_list_accepted(invalid_host_list),
                f"Should reject host list {invalid_host_list!r}",
            )

        self.assertTrue(
            host_list_accepted(
                ["*.internal.klaus.geniroh.com", "!watt.internal.klaus.geniroh.com"],
            ),
        )

        for valid_user in ("geniroh", "root", "deploy-user", "ops_1.0", "_apt"):
            self.assertIsNone(newline_re.search(valid_user))
            self.assertIsNotNone(
                default_user_re.match(valid_user),
                f"ssh_config_default_user should accept {valid_user!r}",
            )
            self.assertIsNotNone(
                user_re.match(valid_user),
                f"item.user should accept {valid_user!r}",
            )

        for invalid_user in (
            "",
            "-evil",
            "-oProxyCommand",
            "--tags",
            "-",
            ".",
            "..",
            ".hidden",
            "geniroh evil",
            "geniroh\nProxyCommand evil",
            "geniroh\n",
            "geniroh\tProxyCommand",
            "geniroh#comment",
            "üser",
        ):
            for label, regex in (
                ("ssh_config_default_user", default_user_re),
                ("item.user", user_re),
            ):
                accepted = (newline_re.search(invalid_user) is None) and (
                    regex.match(invalid_user) is not None
                )
                self.assertFalse(
                    accepted,
                    f"{label} should reject {invalid_user!r}",
                )

    def test_openssh_first_match_wins_and_inherits_wildcard_options(self) -> None:
        """Render the actual `block: |` from accept_host_ca.yml and verify via `ssh -G`."""
        if shutil.which("ssh") is None:
            self.skipTest("ssh not available")

        raw_task_file = (TASKS_DIR / "accept_host_ca.yml").read_text(encoding="utf-8")
        template = _extract_ssh_config_block_template(raw_task_file)

        base_context: dict[str, Any] = {
            "domain": "*klaus.geniroh.com",
            "ssh_config_default_user": "root",
            "user_ssh_key_filename": "geniroh-prod-klaus",
            "user_key_source": "generate",
            "pqc_kex_policy": "prefer",
            "ssh_supported_pqc_kex": [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512@openssh.com",
            ],
            "pqc_warn_weak_crypto": False,
            "ssh_supports_warn_weak_crypto": False,
            "pqc_auth_enabled": False,
            "pqc_auth_policy": "prefer",
            "pqc_cert_algorithm": "ssh-mldsa44-ed25519-cert",
            "pqc_key_algorithm": "ssh-mldsa44-ed25519",
            "ssh_config_host_overrides": [
                {
                    "hosts": [
                        "nas-prod-0.internal.klaus.geniroh.com",
                        "frigate.internal.klaus.geniroh.com",
                        "frigate-prod-0.internal.klaus.geniroh.com",
                    ],
                    "user": "geniroh",
                },
                {
                    "hosts": [
                        "*.internal.klaus.geniroh.com",
                        "!watt.internal.klaus.geniroh.com",
                    ],
                    "user": "ops",
                },
            ],
        }
        config_text = _render_extracted_ssh_config_template(template, base_context)
        self.assertIn(
            "Host nas-prod-0.internal.klaus.geniroh.com "
            "frigate.internal.klaus.geniroh.com "
            "frigate-prod-0.internal.klaus.geniroh.com\n"
            "  User geniroh\n\n"
            "Host *.internal.klaus.geniroh.com !watt.internal.klaus.geniroh.com\n"
            "  User ops\n\n"
            "Host *klaus.geniroh.com\n",
            config_text,
        )

        # Empty overrides must omit override stanzas without stray blank lines.
        empty_context = dict(base_context)
        empty_context["ssh_config_host_overrides"] = []
        empty_config_text = _render_extracted_ssh_config_template(
            template,
            empty_context,
        )
        self.assertIn(
            "# Configured via: ansible/setup_user_workstation.sh (accept_host_ca tag)\n"
            "Host *klaus.geniroh.com\n",
            empty_config_text,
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
                    self.assertTrue(
                        resolved["kexalgorithms"][0].startswith(
                            "mlkem768x25519-sha256",
                        ),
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

            # Negated host is excluded from the `ops` override and falls through to default_user=root.
            excluded_resolved = self._ssh_resolve(
                cfg_path,
                "watt.internal.klaus.geniroh.com",
            )
            self.assertEqual(excluded_resolved["user"], ["root"])
            self.assertIn(
                "~/.ssh/geniroh-prod-klaus-cert.pub",
                excluded_resolved["certificatefile"],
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

            # Earlier `Host *` setting `User` shadows the rendered managed block.
            shadowed_path = Path(tmp) / "config_shadowed"
            shadowed_path.write_text(
                "Host *\n  User shadowed_user\n\n" + config_text,
                encoding="utf-8",
            )
            shadowed_resolved = self._ssh_resolve(
                shadowed_path,
                "nas-prod-0.internal.klaus.geniroh.com",
            )
            self.assertEqual(shadowed_resolved["user"], ["shadowed_user"])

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

    def test_jinja2_and_stdlib_renderers_have_exact_parity(self) -> None:
        """Verify real Jinja2 (`trim_blocks=True`) matches the stdlib fallback byte-for-byte."""
        jinja2_mod = _load_jinja2_optional()
        if jinja2_mod is None:
            self.skipTest("jinja2 not installed")

        raw_task_file = (TASKS_DIR / "accept_host_ca.yml").read_text(encoding="utf-8")
        template = _extract_ssh_config_block_template(raw_task_file)

        base_context: dict[str, Any] = {
            "domain": "*klaus.geniroh.com",
            "ssh_config_default_user": "root",
            "user_ssh_key_filename": "geniroh-prod-klaus",
            "user_key_source": "generate",
            "pqc_kex_policy": "prefer",
            "ssh_supported_pqc_kex": [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512@openssh.com",
            ],
            "pqc_warn_weak_crypto": False,
            "ssh_supports_warn_weak_crypto": False,
            "pqc_auth_enabled": False,
            "pqc_auth_policy": "prefer",
            "pqc_cert_algorithm": "ssh-mldsa44-ed25519-cert",
            "pqc_key_algorithm": "ssh-mldsa44-ed25519",
            "ssh_config_host_overrides": [
                {
                    "hosts": [
                        "nas-prod-0.internal.klaus.geniroh.com",
                        "frigate.internal.klaus.geniroh.com",
                    ],
                    "user": "geniroh",
                },
                {
                    "hosts": [
                        "*.internal.klaus.geniroh.com",
                        "!watt.internal.klaus.geniroh.com",
                    ],
                    "user": "ops",
                },
            ],
        }

        cases: list[tuple[str, dict[str, Any]]] = [
            ("default-prefer-with-overrides", base_context),
            (
                "empty-overrides-agent-kex-disabled",
                {
                    **base_context,
                    "ssh_config_host_overrides": [],
                    "user_key_source": "agent",
                    "pqc_kex_policy": "disabled",
                },
            ),
            (
                "pqc-enforce-warn-weak-crypto-and-auth",
                {
                    **base_context,
                    "pqc_kex_policy": "enforce",
                    "pqc_warn_weak_crypto": True,
                    "ssh_supports_warn_weak_crypto": True,
                    "pqc_auth_enabled": True,
                    "pqc_auth_policy": "enforce",
                },
            ),
            (
                "pqc-prefer-string-truthy-bools-empty-kex",
                {
                    **base_context,
                    "ssh_supported_pqc_kex": [],
                    "pqc_warn_weak_crypto": "true",
                    "ssh_supports_warn_weak_crypto": "yes",
                    "pqc_auth_enabled": "true",
                    "pqc_auth_policy": "prefer",
                },
            ),
            (
                "string-falsy-bools",
                {
                    **base_context,
                    "pqc_warn_weak_crypto": "false",
                    "ssh_supports_warn_weak_crypto": "no",
                    "pqc_auth_enabled": "false",
                },
            ),
        ]

        for case_name, ctx in cases:
            with self.subTest(case=case_name):
                jinja2_rendered = _render_with_jinja2(template, ctx, jinja2_mod)
                stdlib_rendered = _render_with_stdlib(template, ctx)
                self.assertEqual(jinja2_rendered, stdlib_rendered)
                self.assertEqual(
                    _render_extracted_ssh_config_template(template, ctx),
                    jinja2_rendered,
                )

        # Prove `_render_extracted_ssh_config_template` uses real Jinja2 when
        # available (supporting native Jinja2 filters such as `default(...)`).
        self.assertEqual(
            _render_extracted_ssh_config_template(
                "User {{ missing_user | default('root') }}\n",
                {},
            ),
            "User root\n",
        )

        # Prove missing `jinja2` falls back cleanly to the stdlib AST renderer.
        expected = _render_with_jinja2(template, base_context, jinja2_mod)
        with mock.patch.object(
            sys.modules[__name__],
            "_load_jinja2_optional",
            return_value=None,
        ):
            self.assertEqual(
                _render_extracted_ssh_config_template(template, base_context),
                expected,
            )

    def test_ansible_playbook_accept_host_ca_e2e(self) -> None:
        """Exercise real `ansible-playbook` rendering, validation, and shadowing detection."""
        ansible_playbook = _find_working_ansible_playbook()
        if ansible_playbook is None or shutil.which("ssh") is None:
            self.skipTest("working ansible-playbook and ssh required for E2E test")

        with tempfile.TemporaryDirectory(prefix="ssh_certs_ansible_e2e_") as tmp:
            tmp_path = Path(tmp)
            roles_dir = tmp_path / "roles"
            roles_dir.mkdir()
            (roles_dir / "ssh_certificates").symlink_to(ROLE_ROOT)

            lookup_dir = (
                tmp_path
                / "collections"
                / "ansible_collections"
                / "community"
                / "general"
                / "plugins"
                / "lookup"
            )
            lookup_dir.mkdir(parents=True)
            (lookup_dir / "bitwarden_secrets_manager.py").write_text(
                "from ansible.plugins.lookup import LookupBase\n\n"
                "class LookupModule(LookupBase):\n"
                "    def run(self, terms, variables=None, **kwargs):\n"
                '        return [{"value": "ssh-ed25519 '
                "AAAAC3NzaC1lZDI1NTE5AAAAIDxg6A6cc9BDPKGZhxotwaXvkEigf2a6jLwiV4PeqbyN "
                'test-host-ca"}]\n',
                encoding="utf-8",
            )

            playbook = tmp_path / "playbook.yml"
            playbook.write_text(
                "---\n"
                "- name: Exercise accept_host_ca\n"
                "  hosts: localhost\n"
                "  connection: local\n"
                "  gather_facts: false\n"
                "  roles:\n"
                "    - role: ssh_certificates\n"
                "      vars:\n"
                "        accept_host_ca: true\n"
                '        env: "prod"\n'
                '        site: "klaus"\n'
                '        user: "geniroh"\n'
                '        domain: "*klaus.geniroh.com"\n'
                "        bws_secret_ids:\n"
                '          hostca-pubopenssh: "test-hostca-pub"\n',
                encoding="utf-8",
            )

            def run_play(
                home_dir: Path,
                extra_vars: dict[str, Any],
                *,
                check_mode: bool = False,
            ) -> subprocess.CompletedProcess[str]:
                home_dir.mkdir(parents=True, exist_ok=True)
                env = os.environ.copy()
                env.update(
                    {
                        "HOME": str(home_dir),
                        "ANSIBLE_ROLES_PATH": str(roles_dir),
                        "ANSIBLE_COLLECTIONS_PATH": str(tmp_path / "collections"),
                        "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible_tmp"),
                        "ANSIBLE_REMOTE_TEMP": str(tmp_path / "ansible_tmp"),
                        "ANSIBLE_RETRY_FILES_ENABLED": "false",
                        "ANSIBLE_DEPRECATION_WARNINGS": "false",
                    },
                )
                cmd = [
                    ansible_playbook,
                    "-i",
                    "localhost,",
                    str(playbook),
                    "--tags",
                    "accept_host_ca",
                    "-e",
                    json.dumps(extra_vars),
                ]
                if check_mode:
                    cmd.append("--check")
                return subprocess.run(
                    cmd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )

            # 1. Happy path + idempotency + real `ssh -G` verification.
            happy_home = tmp_path / "home_happy"
            happy_vars: dict[str, Any] = {
                "ssh_config_default_user": "root",
                "ssh_config_host_overrides": [
                    {
                        "hosts": [
                            "nas-prod-0.internal.klaus.geniroh.com",
                            "frigate.internal.klaus.geniroh.com",
                        ],
                        "user": "geniroh",
                    },
                    {
                        "hosts": [
                            "*.internal.klaus.geniroh.com",
                            "!watt.internal.klaus.geniroh.com",
                        ],
                        "user": "ops",
                    },
                ],
            }
            first = run_play(happy_home, happy_vars)
            self.assertEqual(
                first.returncode,
                0,
                f"Happy path failed:\n{first.stdout}\n{first.stderr}",
            )
            cfg_path = happy_home / ".ssh" / "config"
            self.assertTrue(cfg_path.is_file())
            self.assertEqual(
                self._ssh_resolve(cfg_path, "nas-prod-0.internal.klaus.geniroh.com")[
                    "user"
                ],
                ["geniroh"],
            )
            self.assertEqual(
                self._ssh_resolve(cfg_path, "other.internal.klaus.geniroh.com")["user"],
                ["ops"],
            )
            self.assertEqual(
                self._ssh_resolve(cfg_path, "watt.internal.klaus.geniroh.com")["user"],
                ["root"],
            )
            self.assertEqual(
                self._ssh_resolve(cfg_path, "curie.klaus.geniroh.com")["user"],
                ["root"],
            )

            second = run_play(happy_home, happy_vars)
            self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
            self.assertRegex(second.stdout, r"changed=0\b")

            # Removing overrides transitions back cleanly.
            cleared = run_play(
                happy_home,
                {"ssh_config_default_user": "root", "ssh_config_host_overrides": []},
            )
            self.assertEqual(cleared.returncode, 0, cleared.stdout + cleared.stderr)
            self.assertEqual(
                self._ssh_resolve(cfg_path, "nas-prod-0.internal.klaus.geniroh.com")[
                    "user"
                ],
                ["root"],
            )

            # 2. Check mode succeeds without writing ~/.ssh/config.
            check_home = tmp_path / "home_check"
            check_res = run_play(check_home, happy_vars, check_mode=True)
            self.assertEqual(
                check_res.returncode,
                0,
                check_res.stdout + check_res.stderr,
            )
            self.assertFalse((check_home / ".ssh" / "config").exists())

            # 3. Validation rejects malformed/negation-only/bare-* hosts and bad users.
            invalid_cases: list[tuple[str, dict[str, Any]]] = [
                (
                    "negation-only-hosts",
                    {
                        "ssh_config_host_overrides": [
                            {"hosts": ["!watt.klaus.geniroh.com"], "user": "geniroh"},
                        ],
                    },
                ),
                (
                    "bare-wildcard",
                    {
                        "ssh_config_host_overrides": [
                            {"hosts": ["*"], "user": "ops"},
                        ],
                    },
                ),
                (
                    "malformed-bang",
                    {
                        "ssh_config_host_overrides": [
                            {"hosts": ["!!nas.klaus.geniroh.com"], "user": "geniroh"},
                        ],
                    },
                ),
                (
                    "leading-dash-host",
                    {
                        "ssh_config_host_overrides": [
                            {"hosts": ["-evil.klaus.geniroh.com"], "user": "geniroh"},
                        ],
                    },
                ),
                (
                    "leading-dash-default-user",
                    {"ssh_config_default_user": "--tags"},
                ),
                (
                    "dotdot-override-user",
                    {
                        "ssh_config_host_overrides": [
                            {
                                "hosts": ["nas-prod-0.internal.klaus.geniroh.com"],
                                "user": "..",
                            },
                        ],
                    },
                ),
            ]
            invalid_home = tmp_path / "home_invalid"
            for label, bad_vars in invalid_cases:
                with self.subTest(invalid_case=label):
                    res = run_play(invalid_home, bad_vars)
                    self.assertNotEqual(
                        res.returncode,
                        0,
                        f"Expected validation failure for {label}:\n{res.stdout}",
                    )

            # 4. Shadowing by an earlier `Host *` stanza fails cleanly with actionable message.
            shadow_home = tmp_path / "home_shadow"
            (shadow_home / ".ssh").mkdir(parents=True, mode=0o700)
            (shadow_home / ".ssh" / "config").write_text(
                "Host *\n  User shadowed_user\n",
                encoding="utf-8",
            )
            shadow_res = run_play(
                shadow_home,
                {
                    "ssh_config_host_overrides": [
                        {
                            "hosts": ["nas-prod-0.internal.klaus.geniroh.com"],
                            "user": "geniroh",
                        },
                    ],
                },
            )
            self.assertNotEqual(
                shadow_res.returncode,
                0,
                f"Expected shadowing check to fail:\n{shadow_res.stdout}",
            )
            combined = shadow_res.stdout + shadow_res.stderr
            self.assertIn("shadowed_user", combined)
            self.assertIn("shadowing", combined)

            # 5. Additive prepended overrides (first-match-wins across overrides, as used by
            #    CLI --host_user prepended onto site defaults) succeed when not shadowed externally.
            additive_home = tmp_path / "home_additive"
            additive_res = run_play(
                additive_home,
                {
                    "ssh_config_host_overrides": [
                        {
                            "hosts": [
                                "*.internal.klaus.geniroh.com",
                                "!frigate.internal.klaus.geniroh.com",
                            ],
                            "user": "ops",
                        },
                        {
                            "hosts": [
                                "nas-prod-0.internal.klaus.geniroh.com",
                                "frigate.internal.klaus.geniroh.com",
                            ],
                            "user": "geniroh",
                        },
                    ],
                },
            )
            self.assertEqual(
                additive_res.returncode,
                0,
                f"Expected additive prepended overrides to pass:\n{additive_res.stdout}\n{additive_res.stderr}",
            )
            additive_cfg = additive_home / ".ssh" / "config"
            self.assertEqual(
                self._ssh_resolve(
                    additive_cfg,
                    "nas-prod-0.internal.klaus.geniroh.com",
                )["user"],
                ["ops"],
            )
            self.assertEqual(
                self._ssh_resolve(
                    additive_cfg,
                    "frigate.internal.klaus.geniroh.com",
                )["user"],
                ["geniroh"],
            )

            # 6. Self-negated override stanza fails post-write verification loudly.
            self_neg_home = tmp_path / "home_self_neg"
            self_neg_res = run_play(
                self_neg_home,
                {
                    "ssh_config_host_overrides": [
                        {
                            "hosts": [
                                "nas-prod-0.internal.klaus.geniroh.com",
                                "!nas-prod-0.internal.klaus.geniroh.com",
                            ],
                            "user": "geniroh",
                        },
                    ],
                },
            )
            self.assertNotEqual(
                self_neg_res.returncode,
                0,
                f"Expected self-negated literal override to fail:\n{self_neg_res.stdout}",
            )

            # 7. Missing `ssh` binary is handled gracefully when PQC KEX probing is disabled.
            no_ssh_home = tmp_path / "home_no_ssh"
            no_ssh_bin = tmp_path / "no_ssh_bin"
            no_ssh_bin.mkdir()
            for tool in ("sh", "mkdir", "rm", "chmod", "env", "python3"):
                resolved_tool = shutil.which(tool)
                if resolved_tool is not None:
                    (no_ssh_bin / tool).symlink_to(resolved_tool)
            self.assertIsNone(shutil.which("ssh", path=str(no_ssh_bin)))
            no_ssh_env = os.environ.copy()
            no_ssh_env.update(
                {
                    "HOME": str(no_ssh_home),
                    "PATH": str(no_ssh_bin),
                    "ANSIBLE_ROLES_PATH": str(roles_dir),
                    "ANSIBLE_COLLECTIONS_PATH": str(tmp_path / "collections"),
                    "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible_tmp"),
                    "ANSIBLE_REMOTE_TEMP": str(tmp_path / "ansible_tmp"),
                    "ANSIBLE_RETRY_FILES_ENABLED": "false",
                    "ANSIBLE_DEPRECATION_WARNINGS": "false",
                },
            )
            no_ssh_home.mkdir(parents=True, exist_ok=True)
            no_ssh_res = subprocess.run(
                [
                    ansible_playbook,
                    "-i",
                    "localhost,",
                    str(playbook),
                    "--tags",
                    "accept_host_ca",
                    "-e",
                    json.dumps(
                        {
                            "pqc_kex_policy": "disabled",
                            "ssh_config_host_overrides": [
                                {
                                    "hosts": ["nas-prod-0.internal.klaus.geniroh.com"],
                                    "user": "geniroh",
                                },
                            ],
                        },
                    ),
                ],
                env=no_ssh_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                no_ssh_res.returncode,
                0,
                f"Expected missing ssh binary to degrade gracefully:\n{no_ssh_res.stdout}\n{no_ssh_res.stderr}",
            )
