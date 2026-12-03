# Companion Integrations

`glpi-vault` is designed to work cleanly alongside `glpi-documentaliste` and `glpi-realtime`,
with zero hard coupling: if either companion plugin is absent, `glpi-vault` works standalone.

## 1. `glpi-documentaliste` Integration

When `glpi-documentaliste` detects and blocks a password, private key, or API token in a
ticket followup, it can guide the user straight to an ephemeral secret exchange for that
ticket using `GlpiPlugin\Vault\VaultLink`:

```php
use GlpiPlugin\Vault\VaultLink;

if (class_exists(VaultLink::class)) {
    $url = VaultLink::urlForTicket($ticketId);
    // Optional: pre-select a recipient user ID
    $urlWithRecipient = VaultLink::urlForTicket($ticketId, $recipientUserId);
}
```

### Generated URL Format

```text
/plugins/vault/front/exchange.php?tickets_id=42
/plugins/vault/front/exchange.php?tickets_id=42&recipient_id=17
```

If GLPI is hosted under a subdirectory (`$CFG_GLPI['root_doc']`), `VaultLink::urlForTicket()`
automatically prepends `root_doc` (or the explicit `$baseUrl` argument when provided).

## 2. `glpi-realtime` Integration (Fail-Open)

When `realtime_notifications` is enabled in `glpi-vault` settings, `RealtimeNotifier`
publishes a live event immediately after a recipient reveals and burns a secret.

### Event Payload (Zero Plaintext)

```json
{
  "type": "vault.secret.burned",
  "secret_id": "vlt_...",
  "tickets_id": 42,
  "users_id_sender": 10,
  "read_by": 17,
  "read_at": "2026-12-03T23:45:00Z",
  "status": "read"
}
```

- **Zero secret content**: Only the lifecycle event metadata is published.
- **Fail-open guarantee**: Any failure (missing `glpi-realtime`, Valkey outage, exception in
  transport) is caught and swallowed so revealing a secret NEVER fails due to notification
  delivery.
