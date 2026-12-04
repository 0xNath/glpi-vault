<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\EncryptedBlob (ephemeral encrypted file/cert drop).
 *
 * Covers:
 * - Binary AEAD roundtrip (.pem, .p12, .ovpn, .kdbx, SSH keys) + SHA-256 verification
 * - Strict burn-after-download (second download fails 410)
 * - AEAD tamper detection on stored ciphertext
 * - Configurable size cap enforcement (413)
 * - Filename path-traversal sanitization & forbidden executable extension rejection
 * - Unsafe MIME type downgrade to application/octet-stream
 * - Recipient authorization enforced BEFORE burning
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\Config;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\EncryptedBlob;
use GlpiPlugin\Vault\SecretStore;

echo "Running encrypted_blob_test.php\n";

vault_test('Binary certificate/key drop roundtrip + SHA-256 + burn-after-download', static function (): void {
    $now = 1700000000;
    $clock = static function () use (&$now): int {
        return $now;
    };
    $config = new Config(['default_ttl' => 600, 'max_blob_bytes' => 262144]);
    $crypto = new Crypto(random_bytes(32));
    $store = SecretStore::inMemory($clock);
    $blobs = new EncryptedBlob($config, $crypto, $store, null, null, $clock);

    // Binary payload containing NUL bytes and arbitrary high bytes (like .p12 / .kdbx).
    $binary = "\x00\x01\x02\xFF\xFE" . random_bytes(2048) . "-----END PRIVATE KEY-----\n";
    $expectedSha = hash('sha256', $binary);

    $stored = $blobs->store(42, 10, [20], 'client-vpn.p12', $binary, 'application/x-pkcs12', 600);
    assert_same(EncryptedBlob::STATUS_PENDING, $stored['status']);
    assert_same('client-vpn.p12', $stored['filename']);
    assert_same('application/x-pkcs12', $stored['mime_type']);
    assert_same(strlen($binary), $stored['size_bytes']);
    assert_same($expectedSha, $stored['sha256']);
    assert_false(isset($stored['payload']), 'Store response must never echo raw payload');

    // Unauthorized user (99) cannot download and does NOT burn the blob.
    assert_throws(\RuntimeException::class, static fn () => $blobs->download($stored['blob_id'], 99), 403);

    // Intended recipient (20) downloads & burns.
    $downloaded = $blobs->download($stored['blob_id'], 20);
    assert_same($binary, $downloaded['payload']);
    assert_same($expectedSha, $downloaded['sha256']);
    assert_same(EncryptedBlob::STATUS_BURNED, $downloaded['status']);
    assert_same(20, $downloaded['downloaded_by']);

    // Second download MUST fail with 410 Gone.
    assert_throws(\RuntimeException::class, static fn () => $blobs->download($stored['blob_id'], 20), 410);
});

vault_test('AEAD tamper detection rejects modified ciphertext envelope', static function (): void {
    $now = 1700000000;
    $clock = static function () use (&$now): int {
        return $now;
    };
    $config = new Config();
    $crypto = new Crypto(random_bytes(32));

    // Custom tamperable store using Valkey driver interface.
    $tamperValkey = new class {
        /** @var array<string, string> */
        public array $kv = [];

        public function set(string $key, string $val, array $opts = []): bool
        {
            $this->kv[$key] = $val;
            return true;
        }

        public function getDel(string $key): string|false
        {
            if (!isset($this->kv[$key])) {
                return false;
            }
            $v = $this->kv[$key];
            unset($this->kv[$key]);
            return $v;
        }

        public function del(string $key): int
        {
            unset($this->kv[$key]);
            return 1;
        }
    };

    $store = SecretStore::forValkey($tamperValkey, 'glpi:vault:', $clock);
    $blobs = new EncryptedBlob($config, $crypto, $store, null, null, $clock);

    $stored = $blobs->store(42, 10, [20], 'server.pem', "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n");

    // Flip 1 bit in the stored AEAD ciphertext.
    $key = 'glpi:vault:secret:' . $stored['blob_id'];
    $record = json_decode($tamperValkey->kv[$key], true, 512, JSON_THROW_ON_ERROR);
    $ct = base64_decode((string) $record['envelope']['ct'], true);
    assert_true(is_string($ct) && $ct !== '');
    $ct[0] = $ct[0] ^ "\x01";
    $record['envelope']['ct'] = base64_encode($ct);
    $tamperValkey->kv[$key] = json_encode($record, JSON_THROW_ON_ERROR);

    assert_throws(\RuntimeException::class, static fn () => $blobs->download($stored['blob_id'], 20));
});

vault_test('Size cap enforcement rejects oversized blobs (413) and empty payloads (400)', static function (): void {
    $config = new Config(['max_blob_bytes' => 4096]);
    $crypto = new Crypto(random_bytes(32));
    $store = SecretStore::inMemory();
    $blobs = new EncryptedBlob($config, $crypto, $store, null, 4096);

    assert_same(4096, $blobs->getMaxBlobBytes());
    assert_throws(\InvalidArgumentException::class, static fn () => $blobs->store(42, 10, [20], 'empty.pem', ''), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => $blobs->store(42, 10, [20], 'huge.kdbx', str_repeat('A', 4097)), 413);

    // Exact boundary (4096 bytes) succeeds.
    $ok = $blobs->store(42, 10, [20], 'exact.kdbx', str_repeat('B', 4096));
    assert_same(4096, $ok['size_bytes']);
});

vault_test('Filename path traversal sanitization and forbidden extension blocking', static function (): void {
    assert_same('passwd', EncryptedBlob::sanitizeFilename('../../../etc/passwd'));
    assert_same('vpn-prod.ovpn', EncryptedBlob::sanitizeFilename('C:\\Users\\admin\\..\\..\\vpn-prod.ovpn'));
    assert_same('id_ed25519', EncryptedBlob::sanitizeFilename("  ../.ssh/id_ed25519\x00  "));
    assert_same('hidden.cert.pem', EncryptedBlob::sanitizeFilename('...hidden..cert.pem'));
    assert_same('secret.bin', EncryptedBlob::sanitizeFilename('../../../..'));

    // Executable / script extensions MUST be rejected.
    assert_throws(\InvalidArgumentException::class, static fn () => EncryptedBlob::sanitizeFilename('webshell.php'), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => EncryptedBlob::sanitizeFilename('../../payload.sh'), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => EncryptedBlob::sanitizeFilename('xss.svg'), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => EncryptedBlob::sanitizeFilename('dropper.exe'), 400);

    // Unsafe MIME types downgraded to application/octet-stream.
    assert_same('application/octet-stream', EncryptedBlob::sanitizeMimeType('text/html; charset=utf-8'));
    assert_same('application/octet-stream', EncryptedBlob::sanitizeMimeType('image/svg+xml'));
    assert_same('application/octet-stream', EncryptedBlob::sanitizeMimeType('invalid mime!'));
    assert_same('application/x-pem-file', EncryptedBlob::sanitizeMimeType('Application/X-PEM-File; name=a.pem'));
});

vault_test('Expired blob fails download with 410 and marks metadata expired', static function (): void {
    $now = 1700000000;
    $clock = static function () use (&$now): int {
        return $now;
    };
    $config = new Config();
    $blobs = new EncryptedBlob($config, new Crypto(random_bytes(32)), SecretStore::inMemory($clock), null, null, $clock);

    $stored = $blobs->store(42, 10, [20], 'temp.ovpn', 'client-config-bytes', 'text/plain', 60);
    $now += 61;

    assert_throws(\RuntimeException::class, static fn () => $blobs->download($stored['blob_id'], 20), 410);
    $meta = $blobs->findByBlobId($stored['blob_id']);
    assert_same(EncryptedBlob::STATUS_EXPIRED, $meta['status']);
});

vault_test_summary('encrypted_blob_test');
