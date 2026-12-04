# glpi-vault

[![CI](https://github.com/0xNath/glpi-vault/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/0xNath/glpi-vault/actions/workflows/ci.yml)
[![GLPI](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue.svg)](https://glpi-project.org/)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.2-777bb4.svg)](https://www.php.net/)
[![License: GPL v3+](https://img.shields.io/badge/License-GPLv3%2B-green.svg)](LICENSE)

Ephemeral, burn-after-reading secret exchange plugin for **GLPI 11 and 12**. Designed as the
direct companion to [`glpi-documentaliste`](https://github.com/0xNath/glpi-documentaliste) and
[`glpi-realtime`](https://github.com/0xNath/glpi-realtime).

When a technician or requester needs to share a temporary password, recovery key, or API token
on a ticket, `glpi-vault` encrypts it with authenticated encryption (AEAD), stores only the
ciphertext with a strict TTL, lets the intended recipient reveal it **once**, and permanently
destroys it on read while keeping a zero-plaintext audit trail.

## Features

- **Burn-after-reading**: Atomic single-read consumption (`GETDEL` in Valkey, or transactional
  `SELECT ... FOR UPDATE` + `DELETE` in MariaDB). A second read always fails.
- **AEAD encryption**: Every secret is encrypted with a per-secret random salt and nonce using
  `XChaCha20-Poly1305-IETF` (`ext-sodium`) or `AES-256-GCM` (`ext-openssl`), keyed via
  HKDF-SHA256 from GLPI's `GLPIKey` and bound via AAD to `(secret_id, tickets_id, recipient_ids)`.
- **Zero plaintext in MariaDB or logs**: Neither the audit table nor any log ever sees or stores
  plaintext secrets.
- **Strict access control**: Enforces authenticated GLPI session, CSRF token, plugin profile
  right, ticket `can(READ)`, and intended recipient authorization.
- **Zero-plaintext audit trail**: `glpi_plugin_vault_audit` tracks `pending`, `read`, `expired`,
  and `revoked` states with sender, recipient, timestamps, and reader identity.
- **Two-Person Break-Glass Approval (`v0.2.0`)**: Optional 2-of-2 dual-custody unlock
  (`require_second_approver = true`) for critical infrastructure secrets (root passwords, DR keys).
  The secret remains AEAD-sealed until a distinct authorized GLPI user approves within the TTL
  window (`creator_id !== approver_id`), issuing a single-use burn-after-reading unlock token and
  emitting zero-plaintext lifecycle events to `glpi-siem-bridge`.
- **Ephemeral Encrypted File / Certificate Drop (`v0.2.0`)**: AEAD-encrypted burn-after-download
  exchange for small binary payloads (`.pem`, `.p12`, `.ovpn`, `.kdbx`, SSH keys; configurable max
  size, default 256 KiB) with SHA-256 integrity verification and strict filename/MIME sanitization.
- **Secret Expiration & Rotation Policy Tracker (`v0.2.0`)**: Tracks non-sensitive lifecycle
  metadata (`active`, `burned`, `expired`, `rotation_overdue`) linked to GLPI Tickets/Assets (zero
  secret bytes stored) and generates rotation reminder payloads for GLPI notifications /
  `glpi-realtime`.
- **Native GLPI 11/12 Tabler Vault Workbench (`v0.2.0`)**: Strictly authenticated UI
  (`front/vault.php`, `public/css/vault.css`, `public/js/vault.js`) with strict CSP compliance
  (`script-src 'self'`, `style-src 'self'`, zero inline scripts/styles/handlers) and zero plaintext
  in URL query parameters. Because reveal/download endpoints are strictly session-authenticated,
  no unauthenticated GLPI 12 `Firewall` exemption is registered.
- **Companion integrations**:
  - `GlpiPlugin\Vault\VaultLink::urlForTicket($ticketId)` for `glpi-documentaliste` to suggest
    an ephemeral exchange whenever it blocks a password in a ticket followup.
  - Optional fail-open `glpi-realtime` live notifications for secret burns and rotation reminders.
  - Optional fail-open `glpi-siem-bridge` audit event emission for two-person break-glass workflows.

## Architecture

```mermaid
flowchart LR
    sender["Sender (GLPI Ticket)"] --> ajaxCreate["ajax/create.php<br/>(CSRF + Ticket READ)"]
    ajaxCreate --> service["VaultService"]
    service --> crypto["Crypto (AEAD + GLPIKey)"]
    crypto --> store["SecretStore<br/>(Valkey GETDEL or DB Tx)"]
    service --> audit["AuditLog<br/>(glpi_plugin_vault_audit,<br/>zero plaintext)"]
    recipient["Intended Recipient"] --> ajaxReveal["ajax/reveal.php<br/>(CSRF + Ticket READ + Recipient)"]
    ajaxReveal --> service
    service -. "fail-open burn event" .-> realtime["glpi-realtime"]
```

## Screenshots

Captured directly from a live GLPI 12.0.2 instance:

### Vault Workbench
![GLPI Vault Workbench](docs/img/vault-workbench.png)

### Vault Configuration
![GLPI Vault Configuration](docs/img/vault-config.png)

## Installation

1. Copy `plugin/` into your GLPI `plugins/vault/` directory.
2. In GLPI, go to **Setup > Plugins**, install and enable **Vault**.
3. Configure the storage backend (`auto`, `valkey`, or `db`), TTL bounds, and optional
   `glpi-realtime` notifications under **Setup > Plugins > Vault**.
4. Ensure PHP >= 8.2 is installed (`ext-sodium` recommended for XChaCha20-Poly1305-IETF;
   `ext-openssl` provides AES-256-GCM; `ext-redis` optional for Valkey backend).

## Running Tests

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for t in plugin/tests/*_test.php; do php "$t" || exit 1; done
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [Integrations (`glpi-documentaliste`, `glpi-realtime`)](docs/integrations.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)

## License

[GPL-3.0-or-later](LICENSE).
