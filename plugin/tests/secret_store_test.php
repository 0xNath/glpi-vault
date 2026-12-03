<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\SecretStore:
 * - Atomic single-read burn (second read MUST fail)
 * - TTL expiration
 * - Valkey GETDEL semantics
 * - MariaDB transactional delete-on-read semantics
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\SecretStore;

echo "Running secret_store_test.php\n";

vault_test('InMemory: single-read burn deletes secret on first consume', static function (): void {
    $now = 1700000000;
    $store = SecretStore::inMemory(static function () use (&$now): int {
        return $now;
    });

    $envelope = ['v' => 1, 'alg' => 'aes-256-gcm', 'ct' => 'abc'];
    $store->put('vlt_burn_1', $envelope, 300);

    assert_same($envelope, $store->consume('vlt_burn_1'), 'First consume must return envelope');
    assert_same(null, $store->consume('vlt_burn_1'), 'Second consume MUST fail (return null)');
});

vault_test('InMemory: TTL expiration prevents reveal', static function (): void {
    $now = 1700000000;
    $store = SecretStore::inMemory(static function () use (&$now): int {
        return $now;
    });

    $store->put('vlt_ttl_1', ['ct' => 'xyz'], 60);
    $now += 60;

    assert_same(null, $store->consume('vlt_ttl_1'), 'Expired secret must return null');
});

vault_test('InMemory: purgeExpired removes only expired entries', static function (): void {
    $now = 1700000000;
    $store = SecretStore::inMemory(static function () use (&$now): int {
        return $now;
    });

    $store->put('vlt_old', ['ct' => 'old'], 60);
    $store->put('vlt_fresh', ['ct' => 'fresh'], 600);
    $now += 120;

    assert_same(1, $store->purgeExpired());
    assert_same(null, $store->consume('vlt_old'));
    assert_same(['ct' => 'fresh'], $store->consume('vlt_fresh'));
});

vault_test('Valkey driver: uses SET EX and atomic GETDEL (second read fails)', static function (): void {
    $now = 1700000000;
    $fakeValkey = new class($now) {
        /** @var array<string, array{val: string, exp: int}> */
        public array $data = [];
        public int $getDelCalls = 0;
        private int $clockRef;

        public function __construct(int &$clock)
        {
            $this->clockRef = &$clock;
        }

        /** @param array<string, mixed> $opts */
        public function set(string $key, string $val, array $opts = []): bool
        {
            $ttl = (int) ($opts['EX'] ?? 0);
            $this->data[$key] = ['val' => $val, 'exp' => $this->clockRef + $ttl];
            return true;
        }

        public function getDel(string $key): string|false
        {
            $this->getDelCalls++;
            if (!isset($this->data[$key])) {
                return false;
            }
            $entry = $this->data[$key];
            unset($this->data[$key]);
            if ($entry['exp'] <= $this->clockRef) {
                return false;
            }
            return $entry['val'];
        }

        public function del(string $key): int
        {
            if (!isset($this->data[$key])) {
                return 0;
            }
            unset($this->data[$key]);
            return 1;
        }
    };

    $store = SecretStore::forValkey($fakeValkey, 'glpi:vault:', static function () use (&$now): int {
        return $now;
    });

    $envelope = ['v' => 1, 'alg' => 'xchacha20poly1305-ietf', 'ct' => 'valkey-ct'];
    $store->put('vlt_vk_1', $envelope, 120);

    assert_true(isset($fakeValkey->data['glpi:vault:secret:vlt_vk_1']));
    assert_same($envelope, $store->consume('vlt_vk_1'));
    assert_same(null, $store->consume('vlt_vk_1'), 'Second GETDEL must return null');
    assert_same(2, $fakeValkey->getDelCalls);
});

vault_test('DB driver: uses transaction + atomic delete-on-read', static function (): void {
    $now = 1700000000;
    $fakeDb = new class {
        /** @var array<string, array<string, mixed>> */
        public array $rows = [];
        public int $txBegins = 0;
        public int $txCommits = 0;

        public function beginTransaction(): void
        {
            $this->txBegins++;
        }

        public function commit(): void
        {
            $this->txCommits++;
        }

        public function rollBack(): void
        {
        }

        /** @param array<string, mixed> $values */
        public function insert(string $table, array $values): bool
        {
            $this->rows[(string) $values['secret_id']] = $values;
            return true;
        }

        public function consumeSecretRow(string $secretId): ?string
        {
            if (!isset($this->rows[$secretId])) {
                return null;
            }
            $raw = (string) $this->rows[$secretId]['envelope'];
            unset($this->rows[$secretId]);
            return $raw;
        }

        /** @param array<string, mixed> $where */
        public function delete(string $table, array $where): bool
        {
            if (isset($where['secret_id'])) {
                unset($this->rows[(string) $where['secret_id']]);
            }
            return true;
        }
    };

    $store = SecretStore::forDb($fakeDb, static function () use (&$now): int {
        return $now;
    });

    $envelope = ['v' => 1, 'alg' => 'aes-256-gcm', 'ct' => 'db-ct'];
    $store->put('vlt_db_1', $envelope, 120);

    assert_same($envelope, $store->consume('vlt_db_1'));
    assert_same(null, $store->consume('vlt_db_1'), 'Second DB consume must fail');
    assert_same(2, $fakeDb->txBegins);
    assert_same(2, $fakeDb->txCommits);
    assert_same([], $fakeDb->rows);
});

vault_test_summary('secret_store_test');
