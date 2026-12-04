<?php

declare(strict_types=1);

/**
 * Zero-plaintext audit log for ephemeral secrets (glpi_plugin_vault_audit).
 *
 * Records lifecycle metadata only: secret_id, tickets_id, users_id_sender,
 * users_id_recipient, recipient_ids, created_at, expires_at, read_at, read_by, status.
 * NEVER accepts or stores secret plaintext or ciphertext.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class AuditLog
{
    public const TABLE = 'glpi_plugin_vault_audit';

    public const STATUS_PENDING = 'pending';
    public const STATUS_READ    = 'read';
    public const STATUS_EXPIRED = 'expired';
    public const STATUS_REVOKED = 'revoked';

    private ?object $db;

    /** @var array<string, array<string, mixed>> */
    private array $memory = [];

    public function __construct(?object $db = null)
    {
        $this->db = $db;
    }

    public static function inMemory(): self
    {
        return new self(null);
    }

    public static function forDb(object $db): self
    {
        return new self($db);
    }

    /**
     * Record a newly created ephemeral secret (metadata only, zero plaintext).
     *
     * @param string $secretId
     * @param int    $ticketId
     * @param int    $senderId
     * @param int[]  $recipientIds
     * @param int    $createdAt    Unix timestamp
     * @param int    $expiresAt    Unix timestamp
     * @return array<string, mixed>
     */
    public function recordCreated(
        string $secretId,
        int $ticketId,
        int $senderId,
        array $recipientIds,
        int $createdAt,
        int $expiresAt
    ): array {
        $normalizedRecipients = array_values(array_unique(array_filter(
            array_map('intval', $recipientIds),
            static fn (int $id): bool => $id > 0
        )));
        sort($normalizedRecipients, SORT_NUMERIC);

        if ($normalizedRecipients === []) {
            throw new \InvalidArgumentException('At least one valid recipient user ID is required.');
        }

        $record = [
            'secret_id'          => $secretId,
            'tickets_id'         => $ticketId,
            'users_id_sender'    => $senderId,
            'users_id_recipient' => $normalizedRecipients[0],
            'recipient_ids'      => $normalizedRecipients,
            'created_at'         => gmdate('Y-m-d H:i:s', $createdAt),
            'expires_at'         => gmdate('Y-m-d H:i:s', $expiresAt),
            'created_at_ts'      => $createdAt,
            'expires_at_ts'      => $expiresAt,
            'read_at'            => null,
            'read_by'            => null,
            'status'             => self::STATUS_PENDING,
        ];

        if ($this->db === null) {
            $this->memory[$secretId] = $record;
            return $record;
        }

        $this->db->insert(self::TABLE, [
            'secret_id'          => $record['secret_id'],
            'tickets_id'         => $record['tickets_id'],
            'users_id_sender'    => $record['users_id_sender'],
            'users_id_recipient' => $record['users_id_recipient'],
            'recipient_ids'      => json_encode($normalizedRecipients, JSON_THROW_ON_ERROR),
            'created_at'         => $record['created_at'],
            'expires_at'         => $record['expires_at'],
            'read_at'            => null,
            'read_by'            => null,
            'status'             => self::STATUS_PENDING,
        ]);

        return $record;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findBySecretId(string $secretId): ?array
    {
        if ($this->db === null) {
            return $this->memory[$secretId] ?? null;
        }

        $iter = $this->db->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['secret_id' => $secretId],
            'LIMIT' => 1,
        ]);
        $row = is_object($iter) && method_exists($iter, 'current') ? $iter->current() : null;
        if (!is_array($row)) {
            return null;
        }

        return $this->hydrateRow($row);
    }

    public function markRead(string $secretId, int $readBy, int $readAt): void
    {
        $readAtSql = gmdate('Y-m-d H:i:s', $readAt);

        if ($this->db === null) {
            if (isset($this->memory[$secretId])) {
                $this->memory[$secretId]['status'] = self::STATUS_READ;
                $this->memory[$secretId]['read_by'] = $readBy;
                $this->memory[$secretId]['read_at'] = $readAtSql;
            }
            return;
        }

        $this->db->update(
            self::TABLE,
            [
                'status'  => self::STATUS_READ,
                'read_by' => $readBy,
                'read_at' => $readAtSql,
            ],
            ['secret_id' => $secretId]
        );
    }

    public function markExpired(string $secretId): void
    {
        if ($this->db === null) {
            if (isset($this->memory[$secretId]) && $this->memory[$secretId]['status'] === self::STATUS_PENDING) {
                $this->memory[$secretId]['status'] = self::STATUS_EXPIRED;
            }
            return;
        }

        $this->db->update(
            self::TABLE,
            ['status' => self::STATUS_EXPIRED],
            [
                'secret_id' => $secretId,
                'status'    => self::STATUS_PENDING,
            ]
        );
    }

    public function markRevoked(string $secretId, int $revokedBy, int $revokedAt): void
    {
        $revokedAtSql = gmdate('Y-m-d H:i:s', $revokedAt);

        if ($this->db === null) {
            if (isset($this->memory[$secretId]) && $this->memory[$secretId]['status'] === self::STATUS_PENDING) {
                $this->memory[$secretId]['status'] = self::STATUS_REVOKED;
                $this->memory[$secretId]['read_by'] = $revokedBy;
                $this->memory[$secretId]['read_at'] = $revokedAtSql;
            }
            return;
        }

        $this->db->update(
            self::TABLE,
            [
                'status'  => self::STATUS_REVOKED,
                'read_by' => $revokedBy,
                'read_at' => $revokedAtSql,
            ],
            [
                'secret_id' => $secretId,
                'status'    => self::STATUS_PENDING,
            ]
        );
    }

    /**
     * Mark all pending entries whose expires_at <= $now as expired.
     */
    public function expirePending(int $now): int
    {
        if ($this->db === null) {
            $count = 0;
            foreach ($this->memory as $id => $row) {
                if ($row['status'] === self::STATUS_PENDING && (int) $row['expires_at_ts'] <= $now) {
                    $this->memory[$id]['status'] = self::STATUS_EXPIRED;
                    $count++;
                }
            }
            return $count;
        }

        $nowSql = gmdate('Y-m-d H:i:s', $now);
        $this->db->update(
            self::TABLE,
            ['status' => self::STATUS_EXPIRED],
            [
                'status'     => self::STATUS_PENDING,
                'expires_at' => ['<=', $nowSql],
            ]
        );

        return method_exists($this->db, 'affectedRows') ? (int) $this->db->affectedRows() : 0;
    }

    /**
     * List zero-plaintext audit entries for a ticket (newest first).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listForTicket(int $ticketId, int $limit = 50): array
    {
        if ($this->db === null) {
            $rows = array_values(array_filter(
                $this->memory,
                static fn (array $r): bool => (int) $r['tickets_id'] === $ticketId
            ));
            usort($rows, static fn (array $a, array $b): int => ((int) $b['created_at_ts']) <=> ((int) $a['created_at_ts']));
            return array_slice($rows, 0, $limit);
        }

        $iter = $this->db->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['tickets_id' => $ticketId],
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
     * List recent zero-plaintext audit entries across all tickets (newest first).
     *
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
     * Return all stored records (primarily for testing zero-plaintext invariants).
     *
     * @return array<int, array<string, mixed>>
     */
    public function allMemoryRecords(): array
    {
        return array_values($this->memory);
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
                $recipients = array_values(array_map('intval', $decoded));
            }
        }
        if ($recipients === [] && isset($row['users_id_recipient'])) {
            $recipients = [(int) $row['users_id_recipient']];
        }

        $createdTs = isset($row['created_at']) ? (int) strtotime((string) $row['created_at'] . ' UTC') : 0;
        $expiresTs = isset($row['expires_at']) ? (int) strtotime((string) $row['expires_at'] . ' UTC') : 0;

        return [
            'secret_id'          => (string) $row['secret_id'],
            'tickets_id'         => (int) $row['tickets_id'],
            'users_id_sender'    => (int) $row['users_id_sender'],
            'users_id_recipient' => (int) $row['users_id_recipient'],
            'recipient_ids'      => $recipients,
            'created_at'         => (string) $row['created_at'],
            'expires_at'         => (string) $row['expires_at'],
            'created_at_ts'      => $createdTs,
            'expires_at_ts'      => $expiresTs,
            'read_at'            => $row['read_at'] !== null ? (string) $row['read_at'] : null,
            'read_by'            => $row['read_by'] !== null ? (int) $row['read_by'] : null,
            'status'             => (string) $row['status'],
        ];
    }
}
