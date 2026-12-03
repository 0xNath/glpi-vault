<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\Crypto (AEAD encryption & tamper rejection).
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\Crypto;

echo "Running crypto_test.php\n";

$masterKey = random_bytes(32);
$algorithms = [];
if (extension_loaded('openssl')) {
    $algorithms[] = Crypto::ALG_AES_256_GCM;
}
if (extension_loaded('sodium')) {
    $algorithms[] = Crypto::ALG_XCHACHA20;
}

assert_true($algorithms !== [], 'At least one AEAD extension (openssl or sodium) must be available');

foreach ($algorithms as $alg) {
    vault_test("AEAD roundtrip ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto = new Crypto($masterKey, $alg);
        $aad = Crypto::buildAad('vlt_test_1', 42, [10, 7]);
        $plaintext = 'S3cr3t!P@ssw0rd#2026-éàü';

        $envelope = $crypto->encrypt($plaintext, $aad);
        assert_same(Crypto::VERSION, $envelope['v']);
        assert_same($alg, $envelope['alg']);
        assert_false(str_contains(json_encode($envelope, JSON_THROW_ON_ERROR), $plaintext), 'Plaintext must not appear in envelope');

        // AAD canonicalization: recipient order should not matter.
        $aadReordered = Crypto::buildAad('vlt_test_1', 42, [7, 10, 7]);
        assert_same($plaintext, $crypto->decrypt($envelope, $aadReordered));
    });

    vault_test("Unique random nonce & salt per encryption ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto = new Crypto($masterKey, $alg);
        $aad = Crypto::buildAad('vlt_test_nonce', 1, [5]);

        $e1 = $crypto->encrypt('same-secret', $aad);
        $e2 = $crypto->encrypt('same-secret', $aad);

        assert_not_same($e1['salt'], $e2['salt'], 'Salt must be unique');
        assert_not_same($e1['nonce'], $e2['nonce'], 'Nonce must be unique');
        assert_not_same($e1['ct'], $e2['ct'], 'Ciphertext must be unique');
    });

    vault_test("Tampered ciphertext is rejected ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto = new Crypto($masterKey, $alg);
        $aad = Crypto::buildAad('vlt_test_tamper', 99, [2]);
        $envelope = $crypto->encrypt('top-secret-token', $aad);

        $rawCt = base64_decode((string) $envelope['ct'], true);
        assert_true(is_string($rawCt) && $rawCt !== '');
        $rawCt[0] = $rawCt[0] ^ "\x01";
        $envelope['ct'] = base64_encode($rawCt);

        assert_throws(\RuntimeException::class, static fn () => $crypto->decrypt($envelope, $aad));
    });

    vault_test("Tampered nonce is rejected ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto = new Crypto($masterKey, $alg);
        $aad = Crypto::buildAad('vlt_test_nonce_tamper', 99, [2]);
        $envelope = $crypto->encrypt('top-secret-token', $aad);

        $rawNonce = base64_decode((string) $envelope['nonce'], true);
        assert_true(is_string($rawNonce) && $rawNonce !== '');
        $rawNonce[0] = $rawNonce[0] ^ "\x80";
        $envelope['nonce'] = base64_encode($rawNonce);

        assert_throws(\RuntimeException::class, static fn () => $crypto->decrypt($envelope, $aad));
    });

    vault_test("AAD mismatch (wrong ticket/recipient/secret_id) is rejected ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto = new Crypto($masterKey, $alg);
        $aad = Crypto::buildAad('vlt_test_aad', 100, [11]);
        $envelope = $crypto->encrypt('bound-secret', $aad);

        assert_throws(\RuntimeException::class, static fn () => $crypto->decrypt($envelope, Crypto::buildAad('vlt_test_aad', 101, [11])));
        assert_throws(\RuntimeException::class, static fn () => $crypto->decrypt($envelope, Crypto::buildAad('vlt_test_aad', 100, [12])));
        assert_throws(\RuntimeException::class, static fn () => $crypto->decrypt($envelope, Crypto::buildAad('vlt_other', 100, [11])));
    });

    vault_test("Wrong master key is rejected ({$alg})", static function () use ($masterKey, $alg): void {
        $crypto1 = new Crypto($masterKey, $alg);
        $crypto2 = new Crypto(random_bytes(32), $alg);
        $aad = Crypto::buildAad('vlt_test_key', 10, [3]);
        $envelope = $crypto1->encrypt('key-bound-secret', $aad);

        assert_throws(\RuntimeException::class, static fn () => $crypto2->decrypt($envelope, $aad));
    });
}

vault_test('Short master key is rejected', static function (): void {
    assert_throws(\RuntimeException::class, static fn () => new Crypto('too-short'));
});

vault_test('generateSecretId produces high-entropy prefixed IDs', static function (): void {
    $id1 = Crypto::generateSecretId();
    $id2 = Crypto::generateSecretId();
    assert_true(str_starts_with($id1, 'vlt_'));
    assert_same(52, strlen($id1));
    assert_not_same($id1, $id2);
});

vault_test_summary('crypto_test');
