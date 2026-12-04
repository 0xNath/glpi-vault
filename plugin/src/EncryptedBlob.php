<?php

declare(strict_types=1);

/**
 * Ephemeral encrypted file & certificate drop (burn-after-download).
 *
 * Extends AEAD (XChaCha20-Poly1305-IETF / AES-256-GCM + HKDF-SHA256 per-item key
 * derivation) to small binary payloads (.pem, .p12, .ovpn, .kdbx, SSH keys, etc.)
 * with SHA-256 integrity verification, strict filename/MIME sanitization, bounded
 * payload size, and atomic burn-after-download semantics.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class EncryptedBlob
{
    public const TABLE = 'glpi_plugin_vault_blobs';

    public const DEFAULT_MAX_BYTES = 262144; // 256 KiB

    public const STATUS_PENDING = 'pending';
    public const STATUS_BURNED  = 'burned';
    public const STATUS_EXPIRED = 'expired';
    public const STATUS_REVOKED = 'revoked';

    /** @var string[] Executable / active web extensions that are always rejected. */
    public const FORBIDDEN_EXTENSIONS = [
        'php', 'phtml', 'phar', 'php5', 'php7', 'php8',
        'exe', 'dll', 'bat', 'cmd', 'com', 'msi', 'scr',
        'sh', 'bash', 'zsh', 'csh', 'ps1', 'vbs',
        'js', 'mjs', 'cjs', 'html', 'htm', 'xhtml', 'svg',
        'jsp', 'asp', 'aspx', 'cgi', 'pl',
    ];

    /** @var string[] Active MIME types downgraded to application/octet-stream. */
    private const UNSAFE_MIME_TYPES = [
        'text/html',
        'application/xhtml+xml',
        'image/svg+xml',
        'application/javascript',
        'text/javascript',
        'application/x-javascript',
        'application/x-httpd-php',
        'text/x-php',
    ];

    private Config $config;
    private Crypto $crypto;
    private SecretStore $store;
    private ?object $db;
    private int $maxBlobBytes;

    /** @var callable(): int */
    private $clock;

    /** @var array<string, array<string, mixed>> */
    private array $memory = [];

    /**
     * @param Config               $config
     * @param Crypto               $crypto
     * @param SecretStore          $store
     * @param object|null          $db           GLPI $DB or null for in-memory mode
     * @param int|null             $maxBlobBytes Maximum binary payload size in bytes (default 256 KiB)
     * @param callable(): int|null $clock
     */
    public function __construct(
        Config $config,
        Crypto $crypto,
        SecretStore $store,
        ?object $db = null,
        ?int $maxBlobBytes = null,
        ?callable $clock = null
    ) {
        $this->config = $config;
        $this->crypto = $crypto;
        $this->store = $store;
        $this->db = $db;
        $configuredMax = $maxBlobBytes ?? $config->getMaxBlobBytes();
        $this->maxBlobBytes = max(1024, min(1048576, $configuredMax));
        $this->clock = $clock ?? static fn (): int => time();
    }

    public function getMaxBlobBytes(): int
    {
        return $this->maxBlobBytes;
    }

    public static function generateBlobId(): string
    {
        return 'blb_' . bin2hex(random_bytes(24));
    }

    /**
     * Sanitize an uploaded filename to eliminate path traversal, null bytes,
     * control characters, leading dots, and dangerous executable extensions.
     */
    public static function sanitizeFilename(string $rawFilename): string
    {
        // Strip null bytes and ASCII control characters.
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $rawFilename) ?? '';

        // Normalize Windows and POSIX path separators and extract basename only.
        $clean = str_replace('\\', '/', $clean);
        $clean = basename($clean);

        // Whitelist safe filename characters.
        $clean = preg_replace('/[^A-Za-z0-9._-]+/', '_', $clean) ?? '';

        // Collapse multiple dots and strip leading dots to prevent dotfiles / "..".
        $clean = preg_replace('/\.{2,}/', '.', $clean) ?? '';
        $clean = ltrim($clean, '.');
        $clean = trim($clean, '_-');

        if ($clean === '' || $clean === '.') {
            return 'secret.bin';
        }

        // Enforce 128-char cap while preserving extension if present.
        if (strlen($clean) > 128) {
            $ext = pathinfo($clean, PATHINFO_EXTENSION);
            $stem = pathinfo($clean, PATHINFO_FILENAME);
            if ($ext !== '' && strlen($ext) <= 16) {
                $clean = substr($stem, 0, 127 - strlen($ext)) . '.' . $ext;
            } else {
                $clean = substr($clean, 0, 128);
            }
        }

        // Reject forbidden executable/script extensions (including double extensions like foo.php.txt -> check final ext).
        $ext = strtolower((string) pathinfo($clean, PATHINFO_EXTENSION));
        if ($ext !== '' && in_array($ext, self::FORBIDDEN_EXTENSIONS, true)) {
            throw new \InvalidArgumentException("Forbidden file extension: .{$ext}", 400);
        }

        return $clean;
    }

    /**
     * Sanitize a MIME type string; downgrades malformed or active web MIME types
     * to application/octet-stream so browsers never execute downloaded payloads.
     */
    public static function sanitizeMimeType(string $rawMime): string
    {
        $mime = strtolower(trim(explode(';', $rawMime, 2)[0]));
        if ($mime === '' || strlen($mime) > 127) {
            return 'application/octet-stream';
        }
        if (!preg_match('/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/', $mime)) {
            return 'application/octet-stream';
        }
        if (in_array($mime, self::UNSAFE_MIME_TYPES, true)) {
            return 'application/octet-stream';
        }

        return $mime;
    }

    /**
     * Build canonical Associated Data (AAD) binding the ciphertext to its blob ID,
     * ticket, recipients, sanitized filename, MIME type, SHA-256 digest, and size.
     *
     * @param int[] $recipientIds
     */
    public static function buildAad(
        string $blobId,
        int $ticketId,
        array $recipientIds,
        string $filename,
        string $mimeType,
        string $sha256,
        int $sizeBytes
    ): string {
        $recipients = self::normalizeIds($recipientIds);

        return json_encode([
            'v'          => Crypto::VERSION,
            'kind'       => 'blob',
            'blob_id'    => $blobId,
            'tickets_id' => $ticketId,
            'recipients' => $recipients,
            'filename'   => $filename,
            'mime_type'  => $mimeType,
            'sha256'     => $sha256,
            'size_bytes' => $sizeBytes,
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Encrypt and store an ephemeral binary payload with burn-after-download semantics.
     *
     * Returns metadata only (never the binary payload).
     *
     * @param int      $ticketId
     * @param int      $senderId
     * @param int[]    $recipientIds
     * @param string   $filename
     * @param string   $binaryPayload Raw binary bytes
     * @param string   $mimeType
     * @param int|null $ttlSeconds
     * @return array<string, mixed>
     */
    public function store(
        int $ticketId,
        int $senderId,
        array $recipientIds,
        string $filename,
        string $binaryPayload,
        string $mimeType = 'application/octet-stream',
        ?int $ttlSeconds = null
    ): array {
        if ($senderId <= 0) {
            throw new \InvalidArgumentException('Valid sender user ID is required.', 400);
        }

        $sizeBytes = strlen($binaryPayload);
        if ($sizeBytes === 0) {
            throw new \InvalidArgumentException('Encrypted blob payload must not be empty.', 400);
        }
        if ($sizeBytes > $this->maxBlobBytes) {
            throw new \InvalidArgumentException(
                "Encrypted blob exceeds maximum allowed size ({$this->maxBlobBytes} bytes).",
                413
            );
        }

        $normalizedRecipients = self::normalizeIds($recipientIds);
        if ($normalizedRecipients === []) {
            throw new \InvalidArgumentException('At least one intended recipient is required.', 400);
        }

        $safeFilename = self::sanitizeFilename($filename);
        $safeMime = self::sanitizeMimeType($mimeType);
        $sha256 = hash('sha256', $binaryPayload);

        $ttl = $this->config->clampTtl($ttlSeconds);
        $now = ($this->clock)();
        $expiresAt = $now + $ttl;
        $blobId = self::generateBlobId();

        $aad = self::buildAad($blobId, $ticketId, $normalizedRecipients, $safeFilename, $safeMime, $sha256, $sizeBytes);
        $envelope = $this->crypto->encrypt($binaryPayload, $aad);
        $this->store->put($blobId, $envelope, $ttl);

        $record = [
            'blob_id'         => $blobId,
            'tickets_id'      => $ticketId,
            'users_id_sender' => $senderId,
            'recipient_ids'   => $normalizedRecipients,
            'filename'        => $safeFilename,
            'mime_type'       => $safeMime,
            'size_bytes'      => $sizeBytes,
            'sha256'          => $sha256,
            'created_at'      => gmdate('Y-m-d H:i:s', $now),
            'expires_at'      => gmdate('Y-m-d H:i:s', $expiresAt),
            'created_at_ts'   => $now,
            'expires_at_ts'   => $expiresAt,
            'downloaded_by'   => null,
            'downloaded_at'   => null,
            'status'          => self::STATUS_PENDING,
        ];

        $this->saveRecord($record);

        $response = $record;
        $response['ttl'] = $ttl;
        return $response;
    }

    /**
     * Download and atomically burn an encrypted blob.
     *
     * Authorization is strictly checked BEFORE consuming the ciphertext.
     * AEAD authentication AND SHA-256 digest are verified before returning bytes.
     *
     * @return array<string, mixed>
     */
    public function download(string $blobId, int $userId): array
    {
        $record = $this->findByBlobId($blobId);
        if ($record === null) {
            throw new \RuntimeException('Encrypted blob not found.', 404);
        }

        $recipients = array_map('intval', (array) $record['recipient_ids']);
        if (!in_array($userId, $recipients, true)) {
            throw new \RuntimeException('Only an intended recipient may download this encrypted blob.', 403);
        }

        if ($record['status'] !== self::STATUS_PENDING) {
            throw new \RuntimeException('Encrypted blob is no longer available.', 410);
        }

        $now = ($this->clock)();
        if ((int) $record['expires_at_ts'] <= $now) {
            $this->store->delete($blobId);
            $this->updateRecord($blobId, ['status' => self::STATUS_EXPIRED]);
            throw new \RuntimeException('Encrypted blob has expired.', 410);
        }

        // Atomic burn-after-download consumption.
        $envelope = $this->store->consume($blobId);
        if ($envelope === null) {
            $this->updateRecord($blobId, ['status' => self::STATUS_EXPIRED]);
            throw new \RuntimeException('Encrypted blob has already been downloaded or expired.', 410);
        }

        $aad = self::buildAad(
            $blobId,
            (int) $record['tickets_id'],
            $recipients,
            (string) $record['filename'],
            (string) $record['mime_type'],
            (string) $record['sha256'],
            (int) $record['size_bytes']
        );

        $binaryPayload = $this->crypto->decrypt($envelope, $aad);

        if (!hash_equals((string) $record['sha256'], hash('sha256', $binaryPayload))) {
            throw new \RuntimeException('Encrypted blob SHA-256 integrity check failed.', 500);
        }

        $downloadedAt = ($this->clock)();
        $downloadedAtSql = gmdate('Y-m-d H:i:s', $downloadedAt);

        $this->updateRecord($blobId, [
            'status'        => self::STATUS_BURNED,
            'downloaded_by' => $userId,
            'downloaded_at' => $downloadedAtSql,
        ]);

        return [
            'blob_id'       => $blobId,
            'tickets_id'    => (int) $record['tickets_id'],
            'filename'      => (string) $record['filename'],
            'mime_type'     => (string) $record['mime_type'],
            'size_bytes'    => (int) $record['size_bytes'],
            'sha256'        => (string) $record['sha256'],
            'payload'       => $binaryPayload,
            'downloaded_by' => $userId,
            'downloaded_at' => $downloadedAtSql,
            'status'        => self::STATUS_BURNED,
        ];
    }

    /**
     * Revoke a pending blob before it is downloaded (sender only).
     *
     * @return array<string, mixed>
     */
    public function revoke(string $blobId, int $actorId): array
    {
        $record = $this->findByBlobId($blobId);
        if ($record === null) {
            throw new \RuntimeException('Encrypted blob not found.', 404);
        }
        if ($actorId <= 0 || $actorId !== (int) $record['users_id_sender']) {
            throw new \RuntimeException('Only the sender may revoke this encrypted blob.', 403);
        }
        if ($record['status'] !== self::STATUS_PENDING) {
            throw new \RuntimeException('Encrypted blob cannot be revoked in its current state.', 409);
        }

        $this->store->delete($blobId);
        $this->updateRecord($blobId, ['status' => self::STATUS_REVOKED]);
        $record['status'] = self::STATUS_REVOKED;

        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByBlobId(string $blobId): ?array
    {
        if ($this->db === null) {
            return $this->memory[$blobId] ?? null;
        }

        $iter = $this->db->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['blob_id' => $blobId],
            'LIMIT' => 1,
        ]);
        $row = is_object($iter) && method_exists($iter, 'current') ? $iter->current() : null;
        if (!is_array($row)) {
            return null;
        }

        return $this->hydrateRow($row);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listRecent(int $limit = 50): array
    {
        if ($this->db === null) {
            $rows = array_values($this->memory);
            usort($rows, static fn (array $a, array $b): int => ((int) $b['created_at_ts']) <=> ((int) $a['created_at_ts']));
            return array_slice($rows, 0, $limit);
        }

        $iter = $this->db->request([
            'FROM'  => self::TABLE,
            'ORDER' => ['created_at DESC', 'id DESC'],
            'LIMIT' => $limit,
        ]);

        $out = [];
        foreach ($iter as $row) {
            if (is_array($row)) {
                $out[] = $this->hydrateRow($row);
            }
        }
        return $out;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function allMemoryRecords(): array
    {
        return array_values($this->memory);
    }

    /**
     * @param array<string, mixed> $record
     */
    private function saveRecord(array $record): void
    {
        if ($this->db === null) {
            $this->memory[(string) $record['blob_id']] = $record;
            return;
        }

        $this->db->insert(self::TABLE, [
            'blob_id'         => $record['blob_id'],
            'tickets_id'      => $record['tickets_id'],
            'users_id_sender' => $record['users_id_sender'],
            'recipient_ids'   => json_encode($record['recipient_ids'], JSON_THROW_ON_ERROR),
            'filename'        => $record['filename'],
            'mime_type'       => $record['mime_type'],
            'size_bytes'      => $record['size_bytes'],
            'sha256'          => $record['sha256'],
            'created_at'      => $record['created_at'],
            'expires_at'      => $record['expires_at'],
            'downloaded_by'   => $record['downloaded_by'],
            'downloaded_at'   => $record['downloaded_at'],
            'status'          => $record['status'],
        ]);
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function updateRecord(string $blobId, array $fields): void
    {
        if ($this->db === null) {
            if (isset($this->memory[$blobId])) {
                foreach ($fields as $k => $v) {
                    $this->memory[$blobId][$k] = $v;
                }
            }
            return;
        }

        $this->db->update(self::TABLE, $fields, ['blob_id' => $blobId]);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateRow(array $row): array
    {
        $recipients = [];
        if (isset($row['recipient_ids']) && is_string($row['recipient_ids']) && $row['recipient_ids'] !== '') {
            $decoded = json_decode($row['recipient_ids'], true);
            if (is_array($decoded)) {
                $recipients = self::normalizeIds($decoded);
            }
        }

        $createdTs = isset($row['created_at']) ? (int) strtotime((string) $row['created_at'] . ' UTC') : 0;
        $expiresTs = isset($row['expires_at']) ? (int) strtotime((string) $row['expires_at'] . ' UTC') : 0;

        return [
            'blob_id'         => (string) $row['blob_id'],
            'tickets_id'      => (int) $row['tickets_id'],
            'users_id_sender' => (int) $row['users_id_sender'],
            'recipient_ids'   => $recipients,
            'filename'        => (string) $row['filename'],
            'mime_type'       => (string) $row['mime_type'],
            'size_bytes'      => (int) $row['size_bytes'],
            'sha256'          => (string) $row['sha256'],
            'created_at'      => (string) $row['created_at'],
            'expires_at'      => (string) $row['expires_at'],
            'created_at_ts'   => $createdTs,
            'expires_at_ts'   => $expiresTs,
            'downloaded_by'   => $row['downloaded_by'] !== null ? (int) $row['downloaded_by'] : null,
            'downloaded_at'   => $row['downloaded_at'] !== null ? (string) $row['downloaded_at'] : null,
            'status'          => (string) $row['status'],
        ];
    }

    /**
     * @param mixed[] $ids
     * @return int[]
     */
    private static function normalizeIds(array $ids): array
    {
        $normalized = array_values(array_unique(array_filter(
            array_map('intval', $ids),
            static fn (int $id): bool => $id > 0
        )));
        sort($normalized, SORT_NUMERIC);
        return $normalized;
    }
}
