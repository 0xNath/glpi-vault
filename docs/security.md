# Security Model

`glpi-vault` is designed around **zero plaintext persistence**, **authenticated encryption**,
**atomic burn-after-reading**, and **defense-in-depth authorization**.

## Threat Model & Invariants

### 1. Zero Plaintext in MariaDB and Logs

- Plaintext secrets are **never** written to `glpi_plugin_vault_audit`, `glpi_plugin_vault_secrets`,
  GLPI ticket followups, PHP error logs, or `glpi-realtime` event payloads.
- `AuditLog` strictly accepts only lifecycle metadata (`secret_id`, `tickets_id`,
  `users_id_sender`, `users_id_recipient`, `created_at`, `expires_at`, `read_at`, `read_by`,
  `status`).
- Exception messages thrown by `Crypto`, `SecretStore`, and `VaultService` never include
  secret material or raw keys.

### 2. Authenticated Encryption (AEAD)

- **Key hierarchy**:
  - Master key is sourced from GLPI's `GLPIKey` (via `GLPIKey::get()`), never hardcoded.
  - Each secret generates a fresh 16-byte random salt (`random_bytes(16)`).
  - A unique 32-byte per-secret encryption key is derived via
    `hash_hkdf('sha256', $masterKey, 32, 'glpi-vault:secret:v1', $salt)`.
- **Ciphers**:
  - Primary: `XChaCha20-Poly1305-IETF` (`sodium_crypto_aead_xchacha20poly1305_ietf_encrypt`)
    with a 24-byte random nonce (`random_bytes(24)`).
  - Fallback (when `ext-sodium` is unavailable): `AES-256-GCM` (`openssl_encrypt`) with a
    12-byte random nonce and 16-byte authentication tag.
- **Associated Data (AAD)**:
  - Canonical JSON binding `{"secret_id": "...", "tickets_id": 123, "recipients": [7, 42]}`.
  - Prevents ciphertext transplantation across secrets, tickets, or recipients. Any bit flip
    in the ciphertext, tag, nonce, salt, or AAD causes immediate authentication failure.
- **Memory hygiene**:
  - Derived keys and plaintext buffers are wiped via `sodium_memzero()` when `ext-sodium`
    is loaded.

### 3. Atomic Burn-After-Reading

- **Valkey backend**: Uses atomic `GETDEL`. Under concurrent requests from the same recipient,
  at most one request receives the ciphertext; all others receive `null` (`410 Gone`).
- **MariaDB backend**: Uses `BEGIN`, `SELECT ... FOR UPDATE`, `DELETE`, `COMMIT`. The row
  lock serializes concurrent reveals so only the first succeeds.
- **Pre-burn authorization**: Authorization (`ticket can(READ)` and intended recipient check)
  is verified against the audit metadata **before** consuming the ciphertext, preventing an
  unauthorized user from burning someone else's secret (denial of service).

### 4. Authorization & CSRF Protection

Every AJAX endpoint (`ajax/create.php`, `ajax/reveal.php`, `ajax/revoke.php`) requires:

1. An authenticated GLPI session (`Session::checkLoginUser()`).
2. A valid CSRF token (`Session::checkCSRF()`).
3. The `plugin_vault` profile right.
4. `Ticket::can($ticketId, READ)` for the current user.
5. For `reveal`: the authenticated user MUST be in the secret's intended recipient list.
6. For `revoke`: the authenticated user MUST be the original sender or a plugin administrator.

### 5. HTTP Response Hardening

`ajax/reveal.php` sets strict no-cache headers:

```http
Cache-Control: no-store, no-cache, must-revalidate
Pragma: no-cache
X-Content-Type-Options: nosniff
Content-Type: application/json; charset=UTF-8
```

### 6. Secured Configuration

`plugin/setup.php` registers:

```php
$PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['vault'] = ['valkey_password'];
```

GLPI automatically encrypts `valkey_password` at rest using `GLPIKey` and re-encrypts it
during `php bin/console glpi:security:changekey`.
