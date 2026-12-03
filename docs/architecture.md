# Architecture

`glpi-vault` is a self-contained GLPI 11/12 plugin (`plugins/vault/`, namespace
`GlpiPlugin\Vault`) that adds ephemeral, burn-after-reading secret exchange to GLPI tickets.

## Component Overview

```mermaid
flowchart TD
    UI["Ticket UI / Companion Link"] --> Create["ajax/create.php"]
    UI --> Reveal["ajax/reveal.php"]
    UI --> Revoke["ajax/revoke.php"]

    Create --> Service["VaultService"]
    Reveal --> Service
    Revoke --> Service

    Service --> Access["Access<br/>(Profile, Ticket READ, Recipient, CSRF)"]
    Service --> Crypto["Crypto<br/>(AEAD + HKDF + GLPIKey)"]
    Service --> Store["SecretStore<br/>(Valkey GETDEL / MariaDB Tx)"]
    Service --> Audit["AuditLog<br/>(glpi_plugin_vault_audit)"]
    Service -. "fail-open" .-> Realtime["RealtimeNotifier<br/>(glpi-realtime)"]
```

## Modules (`plugin/src/`)

| Class | Responsibility |
| --- | --- |
| `Config` | Reads and validates plugin settings (`plugin:vault` context), TTL bounds, backend selection, and secured Valkey credentials. |
| `Crypto` | AEAD encryption/decryption (`XChaCha20-Poly1305-IETF` via `ext-sodium`, fallback `AES-256-GCM` via `ext-openssl`), HKDF-SHA256 key derivation from `GLPIKey`, and AAD binding. |
| `SecretStore` | Ephemeral ciphertext storage with strict TTL and atomic single-read burn (`GETDEL` in Valkey or transactional `SELECT ... FOR UPDATE` + `DELETE` in MariaDB). |
| `AuditLog` | Zero-plaintext audit log backed by `glpi_plugin_vault_audit` (`pending`, `read`, `expired`, `revoked`). |
| `Access` | Profile right checks (`plugin_vault`), GLPI `Ticket::can(READ)` checks, intended recipient authorization, sender/admin revoke checks, and CSRF validation. |
| `VaultService` | High-level orchestration for `createSecret()`, `revealSecret()`, `revokeSecret()`, `listTicketAudit()`, and `purgeExpired()`. |
| `VaultLink` | Builds deep links (`VaultLink::urlForTicket()`) for companion plugins such as `glpi-documentaliste`. |
| `RealtimeNotifier` | Optional fail-open publisher that notifies `glpi-realtime` when a secret is read and burned. |

## Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> pending: createSecret()
    pending --> read: revealSecret() [atomic burn]
    pending --> expired: TTL elapsed
    pending --> revoked: revokeSecret()
    read --> [*]
    expired --> [*]
    revoked --> [*]
```

## Storage Backends

1. **Valkey (recommended)**:
   - Stores the JSON-encoded AEAD envelope under `<prefix>secret:<secret_id>` using
     `SET key value EX <ttl>`.
   - Reveal uses atomic `GETDEL` so concurrent readers can never both receive the secret.
   - Revoke uses `DEL`.
   - Expiration is enforced natively by Valkey TTL and double-checked against `expires_at`
     inside the envelope.

2. **MariaDB ephemeral table (`glpi_plugin_vault_secrets`)**:
   - Used when `backend = db` or when `backend = auto` and Valkey is unavailable.
   - Stores **only** the AEAD ciphertext envelope (never plaintext) with `expires_at`.
   - Reveal executes `SELECT ... FOR UPDATE` followed by `DELETE` inside a single transaction,
     guaranteeing atomic burn-after-reading.
   - A scheduled `CronTask` (`vaultpurge`) removes any unconsumed expired rows.

## Fail-Open Initialization

`plugin_init_vault()` registers `Hooks::SECURED_CONFIGS` first, then wraps all remaining hook
registrations inside a `try { ... } catch (\Throwable)` block. A transient opcache mismatch
during upgrades or a backend outage never causes GLPI to permanently deactivate the plugin.
