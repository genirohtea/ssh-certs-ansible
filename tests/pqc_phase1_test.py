"""Unit tests for Phase 1 PQC KEX hardening and algorithm parameterization."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

ROLE_ROOT = Path(__file__).resolve().parent.parent


def _read_text(rel_path: str) -> str:
    return (ROLE_ROOT / rel_path).read_text(encoding="utf-8")


def test_defaults_define_pqc_phase1_parameters() -> None:
    defaults_text = _read_text("defaults/main.yml")
    for expected in (
        'sshd_binary: "/usr/sbin/sshd"',
        'user_key_type: "ed25519"',
        'host_key_path: "/etc/ssh/ssh_host_ed25519_key"',
        'pqc_kex_policy: "prefer"',
        "pqc_kex_algorithms:",
        '- "mlkem768x25519-sha256"',
        '- "sntrup761x25519-sha512"',
        '- "sntrup761x25519-sha512@openssh.com"',
        "pqc_warn_weak_crypto: true",
    ):
        assert expected in defaults_text, f"Missing expected default: {expected}"


def test_no_silent_rescue_blocks_swallow_failures() -> None:
    for rel_path in (
        "tasks/main.yml",
        "tasks/sign_host_key.yml",
        "tasks/sign_user_key.yml",
        "tasks/accept_user_ca.yml",
        "tasks/accept_host_ca.yml",
    ):
        text = _read_text(rel_path)
        assert "task_failed: true" not in text, (
            f"Silent failure swallowing still present in {rel_path}"
        )


def test_sign_host_key_hardening_and_sshd_config_safety() -> None:
    text = _read_text("tasks/sign_host_key.yml")
    assert 'host_key_path: "/etc/ssh/ssh_host_ed25519_key"' not in text
    assert 'validate: "{{ sshd_binary }} -t -f %s"' in text
    assert "insertbefore: BOF" in text
    assert "HostKey {{ host_key_path }}" in text
    assert "HostCertificate {{ host_key_path }}-cert.pub" in text
    assert "else 'absent'" in text
    assert "no_log: true" in text
    assert "KexAlgorithms {{" in text
    assert "WarnWeakCrypto yes" in text
    assert "check_mode: false" in text
    assert "ansible.builtin.shell" not in text


def test_sign_user_key_parameterizes_key_type_and_keeps_controller_signing() -> None:
    text = _read_text("tasks/sign_user_key.yml")
    assert "user_key_type" in text
    assert 'type: "{{ effective_user_key_type }}"' in text
    assert "type: ed25519" not in text
    assert "no_log: true" in text
    assert "delegate_to: localhost" in text
    assert "_userca_tmpdir is defined and _userca_tmpdir.path is defined" in text


def test_accept_host_ca_probes_client_kex_and_sets_config() -> None:
    text = _read_text("tasks/accept_host_ca.yml")
    assert "- -Q" in text
    assert "- kex" in text
    assert "- -F" in text
    assert "- /dev/null" in text
    assert "check_mode: false" in text
    assert "KexAlgorithms {{" in text
    assert "WarnWeakCrypto yes" in text
    assert "_ca_private_key" not in text


def test_accept_user_ca_validates_sshd_config_at_bof() -> None:
    text = _read_text("tasks/accept_user_ca.yml")
    assert 'validate: "{{ sshd_binary }} -t -f %s"' in text
    assert "insertbefore: BOF" in text
    assert "_ca_private_key" not in text


def test_openssh_local_kex_and_sshd_match_block_bof_safety() -> None:
    ssh_bin = shutil.which("ssh")
    sshd_bin = shutil.which("sshd") or (
        "/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None
    )
    if ssh_bin is None:
        return

    kex_proc = subprocess.run(
        [ssh_bin, "-Q", "kex"],
        check=True,
        capture_output=True,
        text=True,
    )
    available = set(kex_proc.stdout.splitlines())
    candidates = [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    ]
    supported = [alg for alg in candidates if alg in available]
    if not supported:
        return

    for prefix in ("^", ""):
        kex_value = f"{prefix}{','.join(supported)}"
        probe = subprocess.run(
            [
                ssh_bin,
                "-F",
                "/dev/null",
                "-G",
                "-o",
                f"KexAlgorithms={kex_value}",
                "localhost",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert probe.returncode == 0, (
            f"ssh -G rejected KexAlgorithms={kex_value}: {probe.stderr}"
        )

    # Verify BOF placement keeps KexAlgorithms valid even when sshd_config ends with a Match block.
    if sshd_bin is not None:
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "host_key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True,
            )
            cfg = Path(tmp) / "sshd_config"
            cfg.write_text(
                f"KexAlgorithms ^{','.join(supported)}\n"
                f"HostKey {key}\n"
                "Match User sftpuser\n"
                "  ForceCommand internal-sftp\n",
                encoding="utf-8",
            )
            check = subprocess.run(
                [sshd_bin, "-t", "-f", str(cfg)],
                check=False,
                capture_output=True,
                text=True,
            )
            assert check.returncode == 0, (
                f"sshd -t rejected BOF KexAlgorithms before Match: {check.stderr}"
            )
