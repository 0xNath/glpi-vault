<?php

declare(strict_types=1);

/**
 * Optional fail-open integration with glpi-realtime.
 *
 * Publishes a zero-plaintext notification when a recipient reads and burns a secret.
 * Never throws: any error is swallowed so secret exchange keeps working standalone.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class RealtimeNotifier
{
    public const EVENT_SECRET_BURNED = 'vault.secret.burned';

    private const ALLOWED_KEYS = [
        'type',
        'secret_id',
        'tickets_id',
        'users_id_sender',
        'read_by',
        'read_at',
        'status',
    ];

    /** @var callable(array<string, mixed>): void|null */
    private $publisher;
    private bool $enabled;

    /**
     * @param bool                                       $enabled
     * @param callable(array<string, mixed>): void|null  $publisher Optional custom publisher for tests/integrations.
     */
    public function __construct(bool $enabled = true, ?callable $publisher = null)
    {
        $this->enabled = $enabled;
        $this->publisher = $publisher;
    }

    /**
     * Notify glpi-realtime that a secret has been read and burned.
     * Always fails open: returns true if published, false if disabled or failed.
     *
     * @param array<string, mixed> $payload
     */
    public function notifyBurned(array $payload): bool
    {
        if (!$this->enabled) {
            return false;
        }

        $sanitized = ['type' => self::EVENT_SECRET_BURNED, 'status' => AuditLog::STATUS_READ];
        foreach (self::ALLOWED_KEYS as $key) {
            if (array_key_exists($key, $payload)) {
                $sanitized[$key] = $payload[$key];
            }
        }

        try {
            if ($this->publisher !== null) {
                ($this->publisher)($sanitized);
                return true;
            }

            return $this->publishToGlpiRealtime($sanitized);
        } catch (\Throwable) {
            // Fail open: never break secret reveal if glpi-realtime or Valkey is down.
            return false;
        }
    }

    /**
     * Best-effort dispatch to glpi-realtime when installed and active.
     *
     * @param array<string, mixed> $event
     */
    private function publishToGlpiRealtime(array $event): bool
    {
        if (!class_exists('GlpiPlugin\\Realtime\\Events')) {
            return false;
        }

        if (method_exists('GlpiPlugin\\Realtime\\Events', 'publishCustom')) {
            \GlpiPlugin\Realtime\Events::publishCustom('Ticket', (int) ($event['tickets_id'] ?? 0), $event);
            return true;
        }

        return false;
    }
}
