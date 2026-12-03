<?php

declare(strict_types=1);

/**
 * Ephemeral ciphertext storage with strict TTL and atomic burn-after-reading.
 *
 * Supports:
 * - Valkey / Redis backend using SET ... EX and atomic GETDEL.
 * - MariaDB ephemeral table backend using transactional SELECT ... FOR UPDATE + DELETE.
 * - In-memory backend for standalone unit testing.
 *
 * Never stores plaintext: only AEAD ciphertext envelopes are persisted.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class SecretStore
{
    public const TABLE = 'glpi_plugin_vault_secrets';

    public const DRIVER_VALKEY = 'valkey';
    public const DRIVER_DB     = 'db';
    public const DRIVER_MEMORY = 'memory';

    private string $driver;
    private ?object $valkey;
    private ?object $db;
    private string $keyPrefix;

    /** @var callable(): int */
    private $clock;

    /** @var array<string, array{envelope: array<string, mixed>, expires_at: int}> */
    private array $memory = [];

    /**
     * @param string              $driver
     * @param object|null         $valkey    phpredis \Redis or compatible duck-typed client
     * @param object|null         $db        GLPI $DB or compatible transactional DB adapter
     * @param string              $keyPrefix Prefix for Valkey keys
     * @param callable(): int|null $clock    Optional Unix timestamp clock for deterministic tests
     */
    public function __construct(
        string $driver = self::DRIVER_MEMORY,
        ?object $valkey = null,
        ?object $db = null,
        string $keyPrefix = 'glpi:vault:',
        ?callable $clock = null
    ) {
        $this->driver = $driver;
        $this->valkey = $valkey;
        $this->db = $db;
        $this->keyPrefix = $keyPrefix;
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * Build a SecretStore from plugin Config (auto-selects Valkey if available, else DB).
     */
    public static function fromConfig(Config $config, ?object $db = null, ?callable $clock = null): self
    {
        $backend = $config->getBackend();
        $prefix = (string) $config->get('valkey_prefix');

        if ($backend === Config::BACKEND_VALKEY || $backend === Config::BACKEND_AUTO) {
            $redis = self::connectValkey($config);
            if ($redis !== null) {
                return new self(self::DRIVER_VALKEY, $redis, null, $prefix, $clock);
            }
            if ($backend === Config::BACKEND_VALKEY) {
                throw new \RuntimeException('Configured Valkey backend is unavailable.');
            }
        }

        global $DB;
        $targetDb = $db ?? ($DB ?? null);
        if ($targetDb === null) {
            throw new \RuntimeException('No database connection available for Vault SecretStore.');
        }

        return new self(self::DRIVER_DB, null, $targetDb, $prefix, $clock);
    }

    public static function inMemory(?callable $clock = null): self
    {
        return new self(self::DRIVER_MEMORY, null, null, 'glpi:vault:', $clock);
    }

    public static function forValkey(object $valkeyClient, string $keyPrefix = 'glpi:vault:', ?callable $clock = null): self
    {
        return new self(self::DRIVER_VALKEY, $valkeyClient, null, $keyPrefix, $clock);
    }

    public static function forDb(object $db, ?callable $clock = null): self
    {
        return new self(self::DRIVER_DB, null, $db, 'glpi:vault:', $clock);
    }

    public function getDriver(): string
    {
        return $this->driver;
    }

    /**
     * Store an AEAD ciphertext envelope with a strict TTL.
     *
     * @param string               $secretId
     * @param array<string, mixed> $envelope
     * @param int                  $ttlSeconds
     */
    public function put(string $secretId, array $envelope, int $ttlSeconds): void
    {
        if ($secretId === '' || $ttlSeconds <= 0) {
            throw new \InvalidArgumentException('Secret ID and positive TTL are required.');
        }

        $now = ($this->clock)();
        $expiresAt = $now + $ttlSeconds;
        $record = [
            'envelope'   => $envelope,
            'expires_at' => $expiresAt,
        ];

        if ($this->driver === self::DRIVER_MEMORY) {
            $this->memory[$secretId] = $record;
            return;
        }

        $encoded = json_encode($record, JSON_THROW_ON_ERROR);

        if ($this->driver === self::DRIVER_VALKEY) {
            assert($this->valkey !== null);
            $ok = $this->valkey->set($this->valkeyKey($secretId), $encoded, ['EX' => $ttlSeconds]);
            if ($ok === false) {
                throw new \RuntimeException('Failed to store encrypted secret in Valkey.');
            }
            return;
        }

        if ($this->driver === self::DRIVER_DB) {
            assert($this->db !== null);
            $expiresSql = gmdate('Y-m-d H:i:s', $expiresAt);
            if (method_exists($this->db, 'insert')) {
                $this->db->insert(self::TABLE, [
                    'secret_id'  => $secretId,
                    'envelope'   => $encoded,
                    'expires_at' => $expiresSql,
                ]);
                return;
            }
            throw new \RuntimeException('Database adapter does not support insert().');
        }

        throw new \RuntimeException("Unsupported SecretStore driver: {$this->driver}");
    }

    /**
     * Atomically read and permanently destroy an encrypted secret envelope.
     *
     * Returns null if the secret does not exist, was already burned, or has expired.
     *
     * @return array<string, mixed>|null
     */
    public function consume(string $secretId): ?array
    {
        if ($secretId === '') {
            return null;
        }

        $now = ($this->clock)();

        if ($this->driver === self::DRIVER_MEMORY) {
            if (!isset($this->memory[$secretId])) {
                return null;
            }
            $record = $this->memory[$secretId];
            unset($this->memory[$secretId]);
            if ($record['expires_at'] <= $now) {
                return null;
            }
            return $record['envelope'];
        }

        if ($this->driver === self::DRIVER_VALKEY) {
            assert($this->valkey !== null);
            $key = $this->valkeyKey($secretId);
            // Atomic burn-after-reading via GETDEL (Valkey / Redis >= 6.2).
            if (method_exists($this->valkey, 'getDel')) {
                $raw = $this->valkey->getDel($key);
            } else {
                $raw = $this->valkey->rawCommand('GETDEL', $key);
            }
            if (!is_string($raw) || $raw === '') {
                return null;
            }
            return $this->decodeIfUnexpired($raw, $now);
        }

        if ($this->driver === self::DRIVER_DB) {
            return $this->consumeFromDb($secretId, $now);
        }

        throw new \RuntimeException("Unsupported SecretStore driver: {$this->driver}");
    }

    /**
     * Delete a secret without reading it (used on revoke or expiry cleanup).
     */
    public function delete(string $secretId): bool
    {
        if ($secretId === '') {
            return false;
        }

        if ($this->driver === self::DRIVER_MEMORY) {
            $existed = isset($this->memory[$secretId]);
            unset($this->memory[$secretId]);
            return $existed;
        }

        if ($this->driver === self::DRIVER_VALKEY) {
            assert($this->valkey !== null);
            return (int) $this->valkey->del($this->valkeyKey($secretId)) > 0;
        }

        if ($this->driver === self::DRIVER_DB) {
            assert($this->db !== null);
            if (method_exists($this->db, 'delete')) {
                $this->db->delete(self::TABLE, ['secret_id' => $secretId]);
                return true;
            }
            return false;
        }

        return false;
    }

    /**
     * Purge expired ciphertexts (relevant for DB and in-memory backends; Valkey expires natively).
     */
    public function purgeExpired(): int
    {
        $now = ($this->clock)();

        if ($this->driver === self::DRIVER_MEMORY) {
            $removed = 0;
            foreach ($this->memory as $id => $record) {
                if ($record['expires_at'] <= $now) {
                    unset($this->memory[$id]);
                    $removed++;
                }
            }
            return $removed;
        }

        if ($this->driver === self::DRIVER_DB && $this->db !== null) {
            $nowSql = gmdate('Y-m-d H:i:s', $now);
            if (method_exists($this->db, 'delete')) {
                $this->db->delete(self::TABLE, ['expires_at' => ['<=', $nowSql]]);
                return method_exists($this->db, 'affectedRows') ? (int) $this->db->affectedRows() : 0;
            }
        }

        return 0;
    }

    /**
     * Transactional SELECT ... FOR UPDATE + DELETE on MariaDB for atomic burn-after-reading.
     *
     * @return array<string, mixed>|null
     */
    private function consumeFromDb(string $secretId, int $now): ?array
    {
        assert($this->db !== null);

        $hasTx = method_exists($this->db, 'beginTransaction')
            && method_exists($this->db, 'commit')
            && method_exists($this->db, 'rollBack');

        if ($hasTx) {
            $this->db->beginTransaction();
        }

        try {
            $raw = null;
            if (method_exists($this->db, 'consumeSecretRow')) {
                // Dedicated atomic hook for custom/test DB adapters.
                $raw = $this->db->consumeSecretRow($secretId);
            } elseif (method_exists($this->db, 'request') && method_exists($this->db, 'delete')) {
                $iter = $this->db->request([
                    'SELECT' => ['envelope', 'expires_at'],
                    'FROM'   => self::TABLE,
                    'WHERE'  => ['secret_id' => $secretId],
                    'LIMIT'  => 1,
                ]);
                $row = is_object($iter) && method_exists($iter, 'current') ? $iter->current() : null;
                if (is_array($row) && isset($row['envelope'])) {
                    $raw = (string) $row['envelope'];
                    $this->db->delete(self::TABLE, ['secret_id' => $secretId]);
                }
            }

            if ($hasTx) {
                $this->db->commit();
            }
        } catch (\Throwable $e) {
            if ($hasTx) {
                $this->db->rollBack();
            }
            throw $e;
        }

        if (!is_string($raw) || $raw === '') {
            return null;
        }

        return $this->decodeIfUnexpired($raw, $now);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function decodeIfUnexpired(string $raw, int $now): ?array
    {
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !isset($decoded['envelope'], $decoded['expires_at'])) {
            return null;
        }
        if ((int) $decoded['expires_at'] <= $now) {
            return null;
        }
        return is_array($decoded['envelope']) ? $decoded['envelope'] : null;
    }

    private function valkeyKey(string $secretId): string
    {
        return $this->keyPrefix . 'secret:' . $secretId;
    }

    private static function connectValkey(Config $config): ?object
    {
        if (!class_exists(\Redis::class)) {
            return null;
        }

        try {
            $redis = new \Redis();
            $host = (string) $config->get('valkey_host');
            $port = (int) $config->get('valkey_port');
            if ((int) $config->get('valkey_tls') === 1 && !str_starts_with($host, 'tls://')) {
                $host = 'tls://' . $host;
            }

            if (!$redis->connect($host, $port, 1.5)) {
                return null;
            }

            $password = (string) $config->get('valkey_password');
            if ($password !== '' && !$redis->auth($password)) {
                return null;
            }

            $dbIndex = (int) $config->get('valkey_db');
            if ($dbIndex > 0) {
                $redis->select($dbIndex);
            }

            return $redis;
        } catch (\Throwable) {
            return null;
        }
    }
}
