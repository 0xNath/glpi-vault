# Roadmap

## v0.1.0 (Current)

- Core AEAD cryptography (`XChaCha20-Poly1305-IETF` + `AES-256-GCM` fallback, HKDF-SHA256,
  `GLPIKey` integration, AAD binding).
- Atomic burn-after-reading storage (`SecretStore`) with Valkey (`GETDEL`) and MariaDB
  ephemeral table (`SELECT ... FOR UPDATE` + `DELETE`).
- Zero-plaintext audit trail (`glpi_plugin_vault_audit`).
- Defense-in-depth authorization (`Access`) and AJAX endpoints (`create`, `reveal`, `revoke`).
- `VaultLink::urlForTicket()` helper for `glpi-documentaliste`.
- Fail-open `glpi-realtime` burn notifications.
- Unit test suite and GitHub Actions CI.

## v0.2.0 (Planned)

- Ticket tab UI (`front/exchange.php` + Twig templates) with one-click copy, countdown timer,
  and inline audit table.
- Group recipient expansion (restrict reveal to members of a GLPI Group assigned to the ticket).
- GLPI CLI diagnostics (`php bin/console plugins:vault:check`).
- PHPStan static analysis against GLPI 11 and GLPI 12 stubs in CI.

## v0.3.0 (Planned)

- End-to-end Playwright tests against live GLPI 11/12 + Valkey containers.
- Optional passphrase second factor (client-side PBKDF2/Argon2id wrapping before upload).
- Exportable compliance report (CSV/JSON) of zero-plaintext audit logs.
