# CLAUDE.md

Project rulebook for `glpi-vault` (ephemeral burn-after-reading secret exchange plugin for
GLPI 11 and 12).

## Language & Communication

- Answer the maintainer in **French**.
- Write all code, comments, documentation, issue templates, and commit messages in **English**.

## Target Platform & Standards

- **GLPI**: 11.0.0 – 12.0.99
- **PHP**: >= 8.2 (`declare(strict_types=1);` in all `plugin/src/` files)
- **Plugin key**: `vault`
- **Namespace**: `GlpiPlugin\Vault`
- **License**: `GPL-3.0-or-later`
- **Fail-open init**: `plugin_init_vault()` wraps hook registration in a `try { ... } catch (\Throwable)`
  block after registering `Hooks::SECURED_CONFIGS`, so a transient opcache mismatch or backend
  outage never causes GLPI to permanently deactivate the plugin.

## Non-Negotiable Security Invariants

1. **Zero plaintext persistence**: Plaintext secrets are NEVER stored in MariaDB, GLPI logs,
   PHP error logs, or `glpi_plugin_vault_audit`.
2. **Authenticated encryption (AEAD)**: Every secret is encrypted with a per-secret random salt
   and random nonce using a 256-bit subkey derived via HKDF-SHA256 from `GLPIKey` (or configured
   master key). Associated data (AAD) binds `secret_id`, `tickets_id`, and sorted `recipient_ids`.
   Preferred cipher: `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt`; fallback when
   `ext-sodium` is unavailable: `aes-256-gcm` via `ext-openssl`.
3. **Atomic burn-after-reading**: Reading a secret MUST atomically consume and delete the
   encrypted payload (`GETDEL` in Valkey, or `SELECT ... FOR UPDATE` + `DELETE` inside a DB
   transaction in MariaDB). A second read MUST always fail.
4. **Strict TTL expiration**: Every secret has a bounded TTL (default 3600s, configurable
   between 60s and 86400s). Expired payloads are unrecoverable and purged.
5. **Defense-in-depth access control**: Every create/reveal/revoke endpoint enforces:
   - Active authenticated GLPI session
   - CSRF token check
   - Profile right (`plugin_vault`)
   - Ticket `can(READ)` check
   - Strict intended recipient check for reveal (and sender-or-admin check for revoke)
6. **Zero-plaintext audit trail**: `glpi_plugin_vault_audit` records lifecycle metadata only
   (`secret_id`, `tickets_id`, `users_id_sender`, `users_id_recipient`, `created_at`,
   `expires_at`, `read_at`, `read_by`, `status` in `pending|read|expired|revoked`).
7. **Fail-open integrations**: Publishing burn notifications to `glpi-realtime` MUST never
   block or break secret creation or reveal if `glpi-realtime` or Valkey is unavailable.
8. **No caching on reveal**: `ajax/reveal.php` MUST emit `Cache-Control: no-store, no-cache,
   must-revalidate`, `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.

## Verification ("Verify, do not assume")

Run before committing or opening a PR:

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
for t in plugin/tests/*_test.php; do php "$t" || exit 1; done
```

Report actual command output. Never claim tests passed without running them.

## Git & CI Rules

- Pin every GitHub Actions `uses:` reference to a full commit SHA with a version comment.
- Never rewrite published history, force-push, create tags/releases, or touch secrets without
  explicit maintainer approval.
- Update `CHANGELOG.md` for user-visible changes, configuration changes, or security fixes.
