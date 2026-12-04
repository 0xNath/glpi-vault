<?php

declare(strict_types=1);

/**
 * Plugin configuration for glpi-vault.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class Config
{
    public const CONTEXT = 'plugin:vault';

    /** @var list<string> Keys encrypted at rest by GLPI via Hooks::SECURED_CONFIGS */
    public const SECURED_KEYS = ['valkey_password'];

    public const BACKEND_AUTO   = 'auto';
    public const BACKEND_VALKEY = 'valkey';
    public const BACKEND_DB     = 'db';

    public const ALLOWED_BACKENDS = [
        self::BACKEND_AUTO,
        self::BACKEND_VALKEY,
        self::BACKEND_DB,
    ];

    public const HARD_MIN_TTL = 60;
    public const HARD_MAX_TTL = 86400;

    /** @var array<string, int|string> */
    public const DEFAULTS = [
        'backend'                => self::BACKEND_AUTO,
        'valkey_host'            => '127.0.0.1',
        'valkey_port'            => 6379,
        'valkey_db'              => 0,
        'valkey_password'        => '',
        'valkey_prefix'          => 'glpi:vault:',
        'valkey_tls'             => 0,
        'default_ttl'            => 3600,
        'min_ttl'                => 60,
        'max_ttl'                => 86400,
        'max_secret_bytes'       => 65536,
        'max_blob_bytes'         => 262144,
        'default_rotation_days'  => 90,
        'realtime_notifications' => 1,
        'siem_bridge_enabled'    => 1,
        'audit_retention_days'   => 90,
    ];

    /** @var array<string, int|string> */
    private array $values;

    /**
     * @param array<string, mixed>|null $overrides Optional overrides (useful for tests).
     */
    public function __construct(?array $overrides = null)
    {
        $stored = [];
        if ($overrides === null && class_exists(\Config::class)) {
            $raw = \Config::getConfigurationValues(self::CONTEXT);
            if (is_array($raw)) {
                $stored = $raw;
                if (class_exists(\GLPIKey::class)) {
                    $glpiKey = new \GLPIKey();
                    if (method_exists($glpiKey, 'decrypt')) {
                        foreach (self::SECURED_KEYS as $securedKey) {
                            if (!isset($stored[$securedKey]) || !is_string($stored[$securedKey]) || $stored[$securedKey] === '') {
                                continue;
                            }
                            try {
                                $decrypted = @$glpiKey->decrypt($stored[$securedKey]);
                                if (is_string($decrypted) && $decrypted !== '') {
                                    $stored[$securedKey] = $decrypted;
                                }
                            } catch (\Throwable) {
                                // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                            }
                        }
                    }
                }
            }
        } elseif ($overrides !== null) {
            $stored = $overrides;
        }

        $merged = self::DEFAULTS;
        foreach (self::DEFAULTS as $key => $default) {
            if (!array_key_exists($key, $stored)) {
                continue;
            }
            $val = $stored[$key];
            if (is_int($default)) {
                $merged[$key] = (int) $val;
            } else {
                $merged[$key] = (string) $val;
            }
        }

        if (!in_array($merged['backend'], self::ALLOWED_BACKENDS, true)) {
            $merged['backend'] = self::BACKEND_AUTO;
        }

        $merged['min_ttl'] = max(self::HARD_MIN_TTL, (int) $merged['min_ttl']);
        $merged['max_ttl'] = min(self::HARD_MAX_TTL, max($merged['min_ttl'], (int) $merged['max_ttl']));
        $merged['default_ttl'] = min($merged['max_ttl'], max($merged['min_ttl'], (int) $merged['default_ttl']));
        $merged['max_secret_bytes'] = max(256, min(1048576, (int) $merged['max_secret_bytes']));
        $merged['max_blob_bytes'] = max(1024, min(1048576, (int) $merged['max_blob_bytes']));
        $merged['default_rotation_days'] = max(1, min(3650, (int) $merged['default_rotation_days']));

        $this->values = $merged;
    }

    /**
     * @return array<string, int|string>
     */
    public function all(): array
    {
        return $this->values;
    }

    public function get(string $key): int|string
    {
        if (!array_key_exists($key, $this->values)) {
            throw new \InvalidArgumentException("Unknown vault config key: {$key}");
        }

        return $this->values[$key];
    }

    public function getBackend(): string
    {
        return (string) $this->values['backend'];
    }

    public function getDefaultTtl(): int
    {
        return (int) $this->values['default_ttl'];
    }

    public function getMinTtl(): int
    {
        return (int) $this->values['min_ttl'];
    }

    public function getMaxTtl(): int
    {
        return (int) $this->values['max_ttl'];
    }

    public function getMaxSecretBytes(): int
    {
        return (int) $this->values['max_secret_bytes'];
    }

    public function getMaxBlobBytes(): int
    {
        return (int) $this->values['max_blob_bytes'];
    }

    public function getDefaultRotationDays(): int
    {
        return (int) $this->values['default_rotation_days'];
    }

    public function isRealtimeEnabled(): bool
    {
        return (int) $this->values['realtime_notifications'] === 1;
    }

    public function isSiemBridgeEnabled(): bool
    {
        return (int) $this->values['siem_bridge_enabled'] === 1;
    }

    public function clampTtl(?int $requestedTtl): int
    {
        $ttl = $requestedTtl ?? $this->getDefaultTtl();
        if ($ttl < $this->getMinTtl()) {
            return $this->getMinTtl();
        }
        if ($ttl > $this->getMaxTtl()) {
            return $this->getMaxTtl();
        }
        return $ttl;
    }

    /**
     * Persist validated settings to GLPI's configuration store.
     *
     * @param array<string, mixed> $input
     * @return array<string, int|string>
     */
    public static function save(array $input): array
    {
        $filtered = [];
        foreach (self::DEFAULTS as $key => $default) {
            if (!array_key_exists($key, $input)) {
                continue;
            }
            // Keep existing secured password if the form left it blank.
            if ($key === 'valkey_password' && trim((string) $input[$key]) === '') {
                continue;
            }
            $filtered[$key] = is_int($default) ? (int) $input[$key] : trim((string) $input[$key]);
        }

        $validated = (new self($filtered))->all();
        if (!array_key_exists('valkey_password', $filtered)) {
            unset($validated['valkey_password']);
        }

        if (class_exists(\Config::class)) {
            \Config::setConfigurationValues(self::CONTEXT, $validated);
        }

        return $validated;
    }
}
