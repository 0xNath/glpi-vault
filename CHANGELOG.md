# Changelog

All notable changes to `glpi-vault` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-04

### Added

- **Two-Person Break-Glass Approval** (`BreakGlassVault`, `ajax/breakglass.php`,
  `glpi_plugin_vault_breakglass`): optional 2-of-2 dual-custody unlock
  (`require_second_approver = true`) keeping critical infrastructure secrets AEAD-sealed until a
  distinct authorized GLPI user approves within the TTL window (`creator_id !== approver_id`),
  issuing a single-use burn-after-reading unlock token (stored only as a SHA-256 hash) and emitting
  zero-plaintext lifecycle events to `glpi-siem-bridge`.
- **Ephemeral Encrypted File / Certificate Drop** (`EncryptedBlob`, `ajax/blob.php`,
  `glpi_plugin_vault_blobs`): AEAD-encrypted burn-after-download for small binary files (`.pem`,
  `.p12`, `.ovpn`, `.kdbx`, SSH keys; default max 256 KiB via `max_blob_bytes`) with SHA-256
  integrity verification, path-traversal filename sanitization, forbidden executable extension
  blocking, and safe MIME downgrading.
- **Secret Expiration & Rotation Policy Tracker** (`RotationTracker`, `ajax/rotation.php`,
  `glpi_plugin_vault_rotations`): zero-plaintext metadata tracker (`active`, `burned`, `expired`,
  `rotation_overdue`) linked to GLPI Tickets and Assets, generating structured reminder payloads
  for GLPI notifications and fail-open `glpi-realtime` dispatch.
- **Native GLPI 11/12 Tabler Vault Workbench UI** (`front/vault.php`, `public/css/vault.css`,
  `public/js/vault.js`): strictly authenticated, strict-CSP workbench (`script-src 'self'`,
  `style-src 'self'`, zero inline scripts/styles/handlers) with one-time link clipboard copy (zero
  secret in URL query parameters), pending break-glass approval table, encrypted file drop, and
  zero-plaintext audit & rotation tables.
- Unit test suites `plugin/tests/break_glass_test.php`, `plugin/tests/encrypted_blob_test.php`, and
  `plugin/tests/rotation_tracker_test.php`.

### Fixed

- GLPI 12 CSRF compatibility in `Access::checkCsrf()` when `Session::validateCSRF()` is absent
  (GLPI 12 native `Sec-Fetch-Site` middleware).

## [0.1.0] - 2026-12-03

### Added

- Initial release of `glpi-vault` for GLPI 11 and 12 (PHP >= 8.2).
- Authenticated encryption (`Crypto`) using `XChaCha20-Poly1305-IETF` (`ext-sodium`) with
  `AES-256-GCM` (`ext-openssl`) fallback, HKDF-SHA256 per-secret subkey derivation from
  `GLPIKey`, and AAD binding `(secret_id, tickets_id, recipient_ids)`.
- Ephemeral burn-after-reading storage (`SecretStore`) supporting Valkey (`SET ... EX` +
  atomic `GETDEL`) and MariaDB ephemeral table (transactional `SELECT ... FOR UPDATE` +
  `DELETE`).
- Zero-plaintext audit log (`AuditLog` / `glpi_plugin_vault_audit`) tracking `pending`,
  `read`, `expired`, and `revoked` lifecycle events.
- Defense-in-depth authorization (`Access`) enforcing profile rights, ticket `can(READ)`,
  intended recipient checks, sender/admin revoke checks, and CSRF tokens.
- AJAX endpoints (`ajax/create.php`, `ajax/reveal.php`, `ajax/revoke.php`) and plugin
  configuration UI (`front/config.php`) with `Hooks::SECURED_CONFIGS` for `valkey_password`.
- Companion `VaultLink::urlForTicket()` helper for `glpi-documentaliste` and fail-open
  `RealtimeNotifier` integration for `glpi-realtime`.
- Standalone PHP unit test suite (`plugin/tests/*_test.php`) and GitHub Actions CI workflow.
