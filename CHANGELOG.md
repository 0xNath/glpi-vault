# Changelog

All notable changes to `glpi-vault` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
