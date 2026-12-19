"""Unit tests for Phase 2 composite PQC authentication and certificate support."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

ROLE_ROOT = Path(__file__).resolve().parent.parent


def _read_text(rel_path: str) -> str:
    return (ROLE_ROOT / rel_path).read_text(encoding="utf-8")


def test_defaults_define_pqc_phase2_parameters() -> None:
    defaults_text = _read_text("defaults/main.yml")
    for expected in (
        "pqc_auth_enabled: false",
        'pqc_auth_policy: "prefer"',
        'pqc_key_type: "mldsa44-ed25519"',
        'pqc_key_algorithm: "ssh-mldsa44-ed25519"',
        'pqc_cert_algorithm: "ssh-mldsa44-ed25519-cert"',
        'pqc_host_key_path: "/etc/ssh/ssh_host_mldsa44_ed25519_key"',
        "pqc_generate_host_key: true",
        "pqc_dual_stack_host_cert: true",
        "pqc_ca_bws_secret_ids: {}",
    ):
        assert expected in defaults_text, (
            f"Missing expected Phase 2 default: {expected}"
        )


def test_sign_host_key_probes_sshd_and_controller_and_orders_rollback_safely() -> None:
    text = _read_text("tasks/sign_host_key.yml")
    for expected in (
        '"HostKeyAlgorithms={{ pqc_cert_algorithm }},{{ pqc_key_algorithm }}"',
        "sshd_pqc_hostkey_probe.rc == 0",
        "controller_ssh_available_keys.stdout_lines",
        "HostKey {{ host_key_path }}",
        "HostKey {{ pqc_host_key_path }}",
        "HostCertificate {{ pqc_host_key_path }}-cert.pub",
        "HostKeyAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_cert_algorithm }},{{ pqc_key_algorithm }}",
        "PubkeyAcceptedAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_cert_algorithm }},{{ pqc_key_algorithm }}",
        "pqc-host-cert.pub",
        "Delete controller-only host CA signing directory",
    ):
        assert expected in text, (
            f"Missing expected sign_host_key Phase 2 logic: {expected}"
        )
    # CASignatureAlgorithms must be owned solely by accept_user_ca.yml to avoid first-match-wins split-brain.
    assert "CASignatureAlgorithms {{" not in text

    # On rollback (pqc_auth_enabled: false), restrictive PQC Auth Algorithms must
    # be removed BEFORE removing the PQC HostKey/HostCertificate block.
    remove_alg_idx = text.index(
        "Remove sshd_config PQC Auth Algorithms block when PQC auth is disabled",
    )
    remove_pqc_host_idx = text.index(
        "Remove sshd_config PQC HostKey and HostCertificate block when PQC auth is disabled",
    )
    install_pqc_host_idx = text.index(
        "Install sshd_config PQC HostKey and HostCertificate block",
    )
    remove_classical_host_idx = text.index(
        "Remove sshd_config classical HostKey and HostCertificate block when PQC-only",
    )
    install_alg_idx = text.index(
        "Install sshd_config PQC HostKeyAlgorithms and PubkeyAcceptedAlgorithms block",
    )
    assert remove_alg_idx < remove_pqc_host_idx
    assert install_pqc_host_idx < remove_classical_host_idx < install_alg_idx


def test_sign_user_key_uses_opensshbin_backend_and_guards_agent_mode() -> None:
    text = _read_text("tasks/sign_user_key.yml")
    for expected in (
        "backend: \"{{ 'opensshbin' if (pqc_auth_enabled | bool) else 'auto' }}\"",
        "pqc_key_algorithm in local_ssh_available_keys.stdout_lines",
        "pqc_cert_algorithm in local_ssh_available_keys.stdout_lines",
        "pqc_key_algorithm in controller_ssh_available_keys.stdout_lines",
        "pqc_cert_algorithm in controller_ssh_available_keys.stdout_lines",
        "Bitwarden Desktop SSH Agent",
        "pqc_ca_bws_secret_ids",
    ):
        assert expected in text, (
            f"Missing expected sign_user_key Phase 2 logic: {expected}"
        )


def test_accept_user_ca_owns_ca_signature_algorithms_and_probes_sshd() -> None:
    text = _read_text("tasks/accept_user_ca.yml")
    for expected in (
        '"CASignatureAlgorithms={{ pqc_key_algorithm }}"',
        "sshd_pqc_ca_probe.rc == 0",
        "trusted_user_ca_keys",
        "state: \"{{ 'present' if (pqc_auth_enabled | bool) else 'absent' }}\"",
        "CASignatureAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_key_algorithm }}",
        "_sshd_pqc_ca_alg_cfg.changed",
    ):
        assert expected in text, (
            f"Missing expected accept_user_ca Phase 2 logic: {expected}"
        )


def test_accept_host_ca_guards_known_hosts_and_sets_client_pqc_auth() -> None:
    text = _read_text("tasks/accept_host_ca.yml")
    for expected in (
        "Refusing to write composite @cert-authority entries to known_hosts",
        "trusted_host_ca_keys",
        "HostKeyAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_cert_algorithm }},{{ pqc_key_algorithm }}",
        "PubkeyAcceptedAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_cert_algorithm }},{{ pqc_key_algorithm }}",
        "CASignatureAlgorithms {{ '^' if pqc_auth_policy == 'prefer' else '' }}{{ pqc_key_algorithm }}",
    ):
        assert expected in text, (
            f"Missing expected accept_host_ca Phase 2 logic: {expected}"
        )


def test_dual_stack_host_key_and_cert_pairing_passes_sshd_t() -> None:
    sshd_bin = shutil.which("sshd") or (
        "/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None
    )
    if sshd_bin is None or shutil.which("ssh-keygen") is None:
        return

    with tempfile.TemporaryDirectory() as tmp:
        ca = Path(tmp) / "ca"
        k1 = Path(tmp) / "host_ed25519"
        k2 = Path(tmp) / "host_rsa"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)],
            check=True,
        )
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k1)],
            check=True,
        )
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-f", str(k2)],
            check=True,
        )
        for key in (k1, k2):
            subprocess.run(
                [
                    "ssh-keygen",
                    "-q",
                    "-s",
                    str(ca),
                    "-I",
                    "test",
                    "-h",
                    "-n",
                    "localhost",
                    "-V",
                    "+1d",
                    f"{key}.pub",
                ],
                check=True,
            )

        cfg = Path(tmp) / "sshd_config"
        cfg.write_text(
            f"HostKey {k1}\n"
            f"HostCertificate {k1}-cert.pub\n"
            f"HostKey {k2}\n"
            f"HostCertificate {k2}-cert.pub\n",
            encoding="utf-8",
        )
        check = subprocess.run(
            [sshd_bin, "-t", "-f", str(cfg)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert check.returncode == 0, f"Dual-stack sshd -t failed: {check.stderr}"
