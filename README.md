# ssh_certificates

Sets up user workstations and host servers to use SSH certificates.

The role has four sub-tasks. Each is opt-in via a boolean variable, so the same role works on both ends of the trust relationship:

- `sign_host_key` — fetch the server's public host key, sign it strictly on the Ansible control node (`delegate_to: localhost`, `become: false`, `no_log: true`), install only the resulting `-cert.pub`, validate
  `sshd -t`, and restart sshd. The Host CA private key never touches the target host.
- `accept_user_ca` — install the user CA public key on a server atomically, validate `sshd -t`, and add `TrustedUserCAKeys` to `/etc/ssh/sshd_config`, so the server accepts user-cert-based logins.
- `sign_user_key` — generate (if missing) or read from `ssh-agent` an Ed25519 public key, sign it strictly on the control node with the user CA (`no_log: true`), and install `~/.ssh/<name>-cert.pub`.
- `accept_host_ca` — add a `@cert-authority` line to the workstation's `~/.ssh/known_hosts` and append a `Host` stanza to `~/.ssh/config`.

## Requirements

Ansible 2.14+ on the control node and the following collections (declared in `meta/main.yml` and `requirements.yml`):

```bash
ansible-galaxy collection install community.crypto community.general
```

The role needs CA keys stored in Bitwarden Secrets Manager: set the env var `BWS_ACCESS_TOKEN` on the control node and override `bws_secret_ids` with the IDs of your own secrets. The role uses
`community.general.bitwarden_secrets_manager`.

The Terraform configuration in this repo (`terraform/deployments/`) creates the matching BWS project and rotates the keys.

## Role Variables

### Sub-task toggles (default `false`)

| Variable         | Where it runs | What it does                           |
| ---------------- | ------------- | -------------------------------------- |
| `sign_host_key`  | host server   | Sign the host key, configure sshd      |
| `accept_user_ca` | host server   | Trust user certs signed by the user CA |
| `sign_user_key`  | workstation   | Generate + sign the user's SSH key     |
| `accept_host_ca` | workstation   | Trust host certs signed by the host CA |

### Required vars (no defaults — must be set by the consumer)

| Variable     | Used by                                                            | Example                   |
| ------------ | ------------------------------------------------------------------ | ------------------------- |
| `env`        | all sub-tasks                                                      | `prod`                    |
| `site`       | all sub-tasks                                                      | `homelab`                 |
| `user`       | `sign_user_key`, `accept_host_ca`                                  | `alice`                   |
| `domain`     | `accept_host_ca`                                                   | `*.example.com`           |
| `identity`   | `sign_host_key` (optional for `sign_user_key`, defaults to `user`) | `curie`                   |
| `principals` | `sign_host_key`, `sign_user_key`                                   | `curie,curie.example.com` |
| `expiry`     | `sign_host_key`, `sign_user_key`                                   | `+395d`                   |

### Optional vars (have defaults — override as needed)

| Variable                    | Default                                 | Notes                                                                                                             |
| --------------------------- | --------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `service_name`              | `sshcerts`                              | Namespacing prefix for vaults and markers                                                                         |
| `sshd_binary`               | `/usr/sbin/sshd`                        | Path to `sshd` used for `-t` validation and capability probing on target hosts                                    |
| `user_key_source`           | `agent`                                 | `agent` (pull from `ssh-agent`) or `generate` (create a local keypair)                                            |
| `user_key_type`             | `ed25519`                               | Key type for `user_key_source: generate`                                                                          |
| `host_key_path`             | `/etc/ssh/ssh_host_ed25519_key`         | Host private key path signed by `sign_host_key`                                                                   |
| `ssh_config_default_user`   | `root`                                  | Default `User` emitted in the primary `Host {{ domain }}` stanza in `~/.ssh/config`                               |
| `ssh_config_host_overrides` | `[]`                                    | Ordered list of `{hosts: [...], user: ...}` stanzas emitted before `Host {{ domain }}` (OpenSSH first-match-wins) |
| `pqc_kex_policy`            | `prefer`                                | Hybrid PQ KEX policy: `prefer` (`^` prefix), `enforce` (PQ-only), or `disabled`                                   |
| `pqc_kex_algorithms`        | `mlkem768x25519-sha256`, `sntrup761...` | Candidate hybrid PQ KEX list, dynamically filtered against target OpenSSH capabilities                            |
| `pqc_warn_weak_crypto`      | `true`                                  | Emit `WarnWeakCrypto yes` when supported by target OpenSSH (client >= 10.1, server >= 10.6)                       |
| `pqc_auth_enabled`          | `false`                                 | Enable composite PQC keys and certificates (requires OpenSSH >= 10.6p2 and `community.crypto >= 3.5.1`)           |
| `pqc_auth_policy`           | `prefer`                                | `prefer` (dual-stack with `^` prefix) or `enforce` (PQC-only algorithms and CA trust anchors)                     |
| `pqc_key_type`              | `mldsa44-ed25519`                       | Composite key type for `ssh-keygen -t` / `openssh_keypair` (ready for `mldsa87-p384` when released)               |
| `pqc_key_algorithm`         | `ssh-mldsa44-ed25519`                   | Composite public-key and CA signature algorithm name                                                              |
| `pqc_cert_algorithm`        | `ssh-mldsa44-ed25519-cert`              | Composite SSH certificate algorithm name                                                                          |
| `pqc_host_key_path`         | `/etc/ssh/ssh_host_mldsa44_ed25519_key` | Server PQC host private key path                                                                                  |
| `pqc_generate_host_key`     | `true`                                  | Auto-generate `pqc_host_key_path` when missing and `pqc_auth_enabled: true`                                       |
| `pqc_dual_stack_host_cert`  | `true`                                  | Keep classical host cert alongside PQC host cert in `prefer` mode for zero-lockout migration                      |
| `pqc_ca_bws_secret_ids`     | `{}`                                    | Optional BWS secret UUIDs for a parallel PQC CA (falls back to `bws_secret_ids` when empty)                       |
| `bws_secret_ids`            | (placeholders)                          | Replace with your own BWS secret UUIDs                                                                            |

> **Bitwarden Desktop SSH Agent note:** Bitwarden's SSH agent does not yet support composite PQC keys (`ssh-mldsa44-ed25519`). For end-to-end PQC user authentication, use `user_key_source: "generate"` or native
> OpenSSH >= 10.6 `ssh-agent`.

### SSH config precedence & override behavior

- **Earlier `Host` stanzas shadow managed entries:** `accept_host_ca` appends its managed block to `~/.ssh/config` (EOF by default). Because OpenSSH uses first-match-wins per option, any **earlier** `Host`
  stanza setting `User` (such as a top-level `Host *`) shadows both `ssh_config_host_overrides` and `ssh_config_default_user` — keep catch-all `Host *` stanzas at the bottom of `~/.ssh/config`. For literal
  (non-wildcard, non-negated) override hosts, `accept_host_ca` runs a read-only `ssh -F ~/.ssh/config -G <host>` verification check after writing and fails cleanly if the effective `User` is shadowed.
- **Case-sensitivity & ordering:** OpenSSH `Host` matching is case-sensitive, and entries in `ssh_config_host_overrides` are evaluated top-to-bottom (first-match-wins) immediately before `Host {{ domain }}`.
- **Option inheritance:** Only override hosts that also match `{{ domain }}` inherit the wildcard stanza's security and multiplexing options (`StrictHostKeyChecking`, `CertificateFile`, `IdentityFile`, KEX/PQC
  directives, `ControlMaster`, `ForwardAgent`).
- **Input validation:** Each override's `hosts` list must include at least one positive (non-negated) pattern and rejects bare `*`, leading `-`, and malformed `!` tokens (allowing only an optional single
  leading `!` for exclusions). Both `ssh_config_default_user` and override `user` must match `^[A-Za-z0-9_][A-Za-z0-9._-]*$`.

## Tags

Every sub-task is tagged on both its dynamic `include_tasks` entry in `tasks/main.yml` and its task block, so `--tags` / `--skip-tags` can target individual stages (each sub-task still requires its boolean
toggle to be `true`):

| Tag                | Scope                                                                                     |
| ------------------ | ----------------------------------------------------------------------------------------- |
| `ssh_certificates` | All enabled sub-tasks in the role                                                         |
| `sign_host_key`    | Sign the server host key and configure `sshd` (`sign_host_key: true`)                     |
| `accept_user_ca`   | Install the User CA public key and configure `TrustedUserCAKeys` (`accept_user_ca: true`) |
| `sign_user_key`    | Generate or read from `ssh-agent` and sign the user SSH key (`sign_user_key: true`)       |
| `accept_host_ca`   | Update `~/.ssh/known_hosts` and `~/.ssh/config` stanzas only (`accept_host_ca: true`)     |

## Dependencies

No role dependencies. Collection dependencies are declared in `meta/main.yml` and `requirements.yml`.

## Example Playbooks

### Host server

```yaml
- hosts: servers
  roles:
    - role: ssh_certificates
      vars:
        sign_host_key: true
        accept_user_ca: true
        env: prod
        site: homelab
        identity: "{{ inventory_hostname_short }}"
        principals: "{{ inventory_hostname }},{{ inventory_hostname_short }}"
        expiry: "+395d"
        bws_secret_ids:
          hostca-priopenssh: "your-bws-secret-uuid"
          hostca-pubopenssh: "your-bws-secret-uuid"
          userca-priopenssh: "your-bws-secret-uuid"
          userca-pubopenssh: "your-bws-secret-uuid"
```

### User workstation

```yaml
- hosts: localhost
  connection: local
  roles:
    - role: ssh_certificates
      vars:
        sign_user_key: true
        accept_host_ca: true
        env: prod
        site: homelab
        user: alice
        domain: "*.homelab.example.com"
        ssh_config_default_user: root
        ssh_config_host_overrides:
          - hosts:
              - "nas-prod-0.homelab.example.com"
              - "frigate.homelab.example.com"
            user: alice
        identity: alice
        principals: "alice"
        expiry: "+90d"
        bws_secret_ids:
          hostca-priopenssh: "your-bws-secret-uuid"
          hostca-pubopenssh: "your-bws-secret-uuid"
          userca-priopenssh: "your-bws-secret-uuid"
          userca-pubopenssh: "your-bws-secret-uuid"
```

### Consuming from another repo

If you install this role as part of the `geniroh.ssh_certs` collection:

```bash
ansible-galaxy collection install git+https://github.com/genirohtea/ssh-certs.git
```

Then reference it as `geniroh.ssh_certs.ssh_certificates` in your playbook:

```yaml
- hosts: servers
  roles:
    - role: geniroh.ssh_certs.ssh_certificates
      vars:
        sign_host_key: true
        ...
```

## License

BSD-3-Clause

## Author Information

Maintained at <https://github.com/genirohtea/ssh-certs>.
