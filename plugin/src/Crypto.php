<?php

declare(strict_types=1);

/**
 * Authenticated encryption (AEAD) for ephemeral secrets.
 *
 * Uses XChaCha20-Poly1305-IETF via ext-sodium when available, with AES-256-GCM via
 * ext-openssl as a fallback. Each secret derives a unique 256-bit subkey via HKDF-SHA256
 * from GLPIKey (or an injected master key) with a fresh random salt and random nonce,
 * binding secret_id, tickets_id, and intended recipients via Associated Data (AAD).
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class Crypto
{
    public const VERSION = 1;
    public const ALG_XCHACHA20 = 'xchacha20poly1305-ietf';
    public const ALG_AES_256_GCM = 'aes-256-gcm';

    private const HKDF_INFO = 'glpi-vault:secret:v1';
    private const SALT_BYTES = 16;
    private const AES_GCM_NONCE_BYTES = 12;
    private const AES_GCM_TAG_BYTES = 16;

    private string $masterKey;
    private string $preferredAlg;

    /**
     * @param string|null $masterKey    Raw master key bytes (>= 16 bytes). Defaults to GLPIKey::get().
     * @param string|null $preferredAlg Optional explicit AEAD algorithm override.
     */
    public function __construct(?string $masterKey = null, ?string $preferredAlg = null)
    {
        $resolvedKey = $masterKey ?? self::resolveGlpiKey();
        if (strlen($resolvedKey) < 16) {
            throw new \RuntimeException('Vault master key is missing or too short.');
        }

        $this->masterKey = $resolvedKey;
        $this->preferredAlg = $preferredAlg ?? self::detectDefaultAlgorithm();

        if (!in_array($this->preferredAlg, [self::ALG_XCHACHA20, self::ALG_AES_256_GCM], true)) {
            throw new \InvalidArgumentException('Unsupported AEAD algorithm.');
        }
    }

    public static function detectDefaultAlgorithm(): string
    {
        if (extension_loaded('sodium') && function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            return self::ALG_XCHACHA20;
        }
        if (extension_loaded('openssl')) {
            return self::ALG_AES_256_GCM;
        }

        throw new \RuntimeException('No supported AEAD crypto extension (sodium or openssl) is loaded.');
    }

    public static function generateSecretId(): string
    {
        return 'vlt_' . bin2hex(random_bytes(24));
    }

    /**
     * Build canonical Associated Data (AAD) binding the ciphertext to its secret, ticket,
     * and intended recipients.
     *
     * @param string $secretId
     * @param int    $ticketId
     * @param int[]  $recipientIds
     */
    public static function buildAad(string $secretId, int $ticketId, array $recipientIds): string
    {
        $normalized = array_values(array_unique(array_map('intval', $recipientIds)));
        sort($normalized, SORT_NUMERIC);

        $json = json_encode([
            'v'          => self::VERSION,
            'secret_id'  => $secretId,
            'tickets_id' => $ticketId,
            'recipients' => $normalized,
        ], JSON_THROW_ON_ERROR);

        return $json;
    }

    /**
     * Encrypt a plaintext secret into an authenticated envelope.
     *
     * @param string $plaintext
     * @param string $aad       Canonical AAD built via self::buildAad().
     * @return array<string, mixed>
     */
    public function encrypt(string $plaintext, string $aad): array
    {
        if ($plaintext === '') {
            throw new \InvalidArgumentException('Secret plaintext must not be empty.');
        }

        $salt = random_bytes(self::SALT_BYTES);
        $subkey = $this->deriveSubkey($salt);

        try {
            if ($this->preferredAlg === self::ALG_XCHACHA20) {
                if (!extension_loaded('sodium')) {
                    throw new \RuntimeException('PHP sodium extension is required for xchacha20poly1305-ietf.');
                }
                $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
                $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                    $plaintext,
                    $aad,
                    $nonce,
                    $subkey
                );

                return [
                    'v'     => self::VERSION,
                    'alg'   => self::ALG_XCHACHA20,
                    'salt'  => base64_encode($salt),
                    'nonce' => base64_encode($nonce),
                    'ct'    => base64_encode($ciphertext),
                ];
            }

            if (!extension_loaded('openssl')) {
                throw new \RuntimeException('PHP openssl extension is required for aes-256-gcm.');
            }
            $nonce = random_bytes(self::AES_GCM_NONCE_BYTES);
            $tag = '';
            $ciphertext = openssl_encrypt(
                $plaintext,
                'aes-256-gcm',
                $subkey,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                $aad,
                self::AES_GCM_TAG_BYTES
            );

            if ($ciphertext === false || strlen($tag) !== self::AES_GCM_TAG_BYTES) {
                throw new \RuntimeException('Secret encryption failed.');
            }

            return [
                'v'     => self::VERSION,
                'alg'   => self::ALG_AES_256_GCM,
                'salt'  => base64_encode($salt),
                'nonce' => base64_encode($nonce),
                'ct'    => base64_encode($ciphertext),
                'tag'   => base64_encode($tag),
            ];
        } finally {
            self::wipe($subkey);
        }
    }

    /**
     * Decrypt and authenticate an envelope. Throws on any tampering, wrong key, or AAD mismatch.
     *
     * @param array<string, mixed> $envelope
     * @param string               $aad
     */
    public function decrypt(array $envelope, string $aad): string
    {
        if (($envelope['v'] ?? null) !== self::VERSION) {
            throw new \RuntimeException('Unsupported vault envelope version.');
        }

        $alg = $envelope['alg'] ?? '';
        $salt = self::strictBase64Decode($envelope['salt'] ?? null);
        $nonce = self::strictBase64Decode($envelope['nonce'] ?? null);
        $ct = self::strictBase64Decode($envelope['ct'] ?? null);

        if (strlen($salt) !== self::SALT_BYTES) {
            throw new \RuntimeException('Invalid vault envelope salt.');
        }

        $subkey = $this->deriveSubkey($salt);

        try {
            if ($alg === self::ALG_XCHACHA20) {
                if (!extension_loaded('sodium')) {
                    throw new \RuntimeException('PHP sodium extension is required to decrypt this secret.');
                }
                if (strlen($nonce) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES) {
                    throw new \RuntimeException('Invalid vault envelope nonce.');
                }
                $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ct, $aad, $nonce, $subkey);
                if (!is_string($plaintext)) {
                    throw new \RuntimeException('Secret decryption or authentication failed.');
                }
                return $plaintext;
            }

            if ($alg === self::ALG_AES_256_GCM) {
                if (!extension_loaded('openssl')) {
                    throw new \RuntimeException('PHP openssl extension is required to decrypt this secret.');
                }
                $tag = self::strictBase64Decode($envelope['tag'] ?? null);
                if (strlen($nonce) !== self::AES_GCM_NONCE_BYTES || strlen($tag) !== self::AES_GCM_TAG_BYTES) {
                    throw new \RuntimeException('Invalid vault envelope parameters.');
                }
                $plaintext = openssl_decrypt(
                    $ct,
                    'aes-256-gcm',
                    $subkey,
                    OPENSSL_RAW_DATA,
                    $nonce,
                    $tag,
                    $aad
                );
                if (!is_string($plaintext)) {
                    throw new \RuntimeException('Secret decryption or authentication failed.');
                }
                return $plaintext;
            }

            throw new \RuntimeException('Unsupported vault envelope algorithm.');
        } finally {
            self::wipe($subkey);
        }
    }

    public function getPreferredAlgorithm(): string
    {
        return $this->preferredAlg;
    }

    private function deriveSubkey(string $salt): string
    {
        return hash_hkdf('sha256', $this->masterKey, 32, self::HKDF_INFO, $salt);
    }

    private static function strictBase64Decode(mixed $value): string
    {
        if (!is_string($value) || $value === '') {
            throw new \RuntimeException('Malformed vault envelope field.');
        }
        $decoded = base64_decode($value, true);
        if (!is_string($decoded)) {
            throw new \RuntimeException('Malformed vault envelope encoding.');
        }
        return $decoded;
    }

    private static function resolveGlpiKey(): string
    {
        if (class_exists(\GLPIKey::class)) {
            $glpiKey = new \GLPIKey();
            if (method_exists($glpiKey, 'get')) {
                $key = $glpiKey->get();
                if (is_string($key) && $key !== '') {
                    return $key;
                }
            }
        }

        throw new \RuntimeException('GLPIKey is not available to derive vault encryption keys.');
    }

    private static function wipe(string &$buffer): void
    {
        if (function_exists('sodium_memzero')) {
            sodium_memzero($buffer);
        } else {
            $buffer = str_repeat("\0", strlen($buffer));
        }
    }
}
