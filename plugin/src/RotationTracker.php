<?php

declare(strict_types=1);

/**
 * Secret expiration & rotation policy tracker (zero-plaintext metadata only).
 *
 * Tracks non-sensitive lifecycle metadata (secret label, linked GLPI Ticket/Asset
 * itemtype + ID, owner, created_at, rotation_due_at, status) — ZERO secret bytes
 * are ever accepted or stored. Generates structured reminder payloads for GLPI
 * notifications and glpi-realtime.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class RotationTracker
{
    public const TABLE = 'glpi_plugin_vault_rotations';

    public const STATUS_ACTIVE           = 'active';
    public const STATUS_BURNED           = 'burned';
    public const STATUS_EXPIRED          = 'expired';
    public const STATUS_ROTATION_OVERDUE = 'rotation_overdue';

    public const EVENT_ROTATION_REMINDER = 'vault.rotation.reminder';

    public const MIN_INTERVAL_DAYS = 1;
    public const MAX_INTERVAL_DAYS = 3650;

    private ?object $db;

    /** @var callable(): int */
    private $clock;

    /** @var array<string, array<string, mixed>> */
    private array $memory = [];

    /**
     * @param object|null          $db    GLPI $DB or null for in-memory mode
     * @param callable(): int|null $clock Optional Unix timestamp clock for deterministic tests
     */
    public function __construct(?object $db = null, ?callable $clock = null)
    {
        $this->db = $db;
        $this->clock = $clock ?? static fn (): int => time();
    }

    public static function inMemory(?callable $clock = null): self
    {
        return new self(null, $clock);
    }

    public static function forDb(object $db, ?callable $clock = null): self
    {
        return new self($db, $clock);
    }

    public static function generatePolicyId(): string
    {
        return 'rot_' . bin2hex(random_bytes(16));
    }

    /**
     * Register a new secret rotation policy (metadata only — zero secret bytes).
     *
     * @param string      $label                Human-readable non-sensitive label
     * @param string      $itemtype             Linked GLPI itemtype (e.g. 'Ticket', 'Computer', 'NetworkEquipment')
     * @param int         $itemsId              Linked GLPI item ID
     * @param int         $ownerId              GLPI user ID responsible for rotation
     * @param int         $rotationIntervalDays Days between mandatory rotations
     * @param int|null    $expiresAt            Optional hard expiration Unix timestamp
     * @param string|null $secretId             Optional opaque Vault secret/blob ID reference
     * @return array<string, mixed>
     */
    public function register(
        string $label,
        string $itemtype,
        int $itemsId,
        int $ownerId,
        int $rotationIntervalDays = 90,
        ?int $expiresAt = null,
        ?string $secretId = null
    ): array {
        $cleanLabel = self::sanitizeLabel($label);
        if ($cleanLabel === '') {
            throw new \InvalidArgumentException('A non-empty secret label is required.', 400);
        }

        $cleanItemtype = self::sanitizeItemtype($itemtype);
        if ($itemsId <= 0) {
            throw new \InvalidArgumentException('Linked GLPI item ID must be a positive integer.', 400);
        }
        if ($ownerId <= 0) {
            throw new \InvalidArgumentException('Owner user ID must be a positive integer.', 400);
        }

        $interval = max(self::MIN_INTERVAL_DAYS, min(self::MAX_INTERVAL_DAYS, $rotationIntervalDays));
        $now = ($this->clock)();
        $rotationDueAt = $now + ($interval * 86400);
        $policyId = self::generatePolicyId();

        $record = [
            'policy_id'              => $policyId,
            'secret_id'              => $secretId !== null && $secretId !== '' ? substr($secretId, 0, 64) : null,
            'label'                  => $cleanLabel,
            'itemtype'               => $cleanItemtype,
            'items_id'               => $itemsId,
            'owner_id'               => $ownerId,
            'rotation_interval_days' => $interval,
            'created_at'             => gmdate('Y-m-d H:i:s', $now),
            'created_at_ts'          => $now,
            'rotation_due_at'        => gmdate('Y-m-d H:i:s', $rotationDueAt),
            'rotation_due_at_ts'     => $rotationDueAt,
            'expires_at'             => $expiresAt !== null ? gmdate('Y-m-d H:i:s', $expiresAt) : null,
            'expires_at_ts'          => $expiresAt,
            'last_rotated_at'        => null,
            'status'                 => self::STATUS_ACTIVE,
        ];

        $this->saveRecord($record);
        return $record;
    }

    /**
     * Mark a tracked secret policy as burned (e.g. one-time secret consumed).
     *
     * @return array<string, mixed>
     */
    public function markBurned(string $policyId): array
    {
        $record = $this->findById($policyId);
        if ($record === null) {
            throw new \RuntimeException('Rotation policy not found.', 404);
        }

        $record['status'] = self::STATUS_BURNED;
        $this->updateRecord($policyId, ['status' => self::STATUS_BURNED]);

        return $record;
    }

    /**
     * Record a completed rotation and schedule the next rotation_due_at window.
     *
     * @return array<string, mixed>
     */
    public function markRotated(string $policyId, ?int $newIntervalDays = null, ?int $newExpiresAt = null): array
    {
        $record = $this->findById($policyId);
        if ($record === null) {
            throw new \RuntimeException('Rotation policy not found.', 404);
        }

        $now = ($this->clock)();
        $interval = $newIntervalDays !== null
            ? max(self::MIN_INTERVAL_DAYS, min(self::MAX_INTERVAL_DAYS, $newIntervalDays))
            : (int) $record['rotation_interval_days'];

        $nextDue = $now + ($interval * 86400);
        $rotatedAtSql = gmdate('Y-m-d H:i:s', $now);
        $nextDueSql = gmdate('Y-m-d H:i:s', $nextDue);
        $expiresSql = $newExpiresAt !== null ? gmdate('Y-m-d H:i:s', $newExpiresAt) : $record['expires_at'];
        $expiresTs = $newExpiresAt ?? $record['expires_at_ts'];

        $record['rotation_interval_days'] = $interval;
        $record['last_rotated_at'] = $rotatedAtSql;
        $record['rotation_due_at'] = $nextDueSql;
        $record['rotation_due_at_ts'] = $nextDue;
        $record['expires_at'] = $expiresSql;
        $record['expires_at_ts'] = $expiresTs;
        $record['status'] = self::STATUS_ACTIVE;

        $this->updateRecord($policyId, [
            'rotation_interval_days' => $interval,
            'last_rotated_at'        => $rotatedAtSql,
            'rotation_due_at'        => $nextDueSql,
            'rotation_due_at_ts'     => $nextDue,
            'expires_at'             => $expiresSql,
            'expires_at_ts'          => $expiresTs,
            'status'                 => self::STATUS_ACTIVE,
        ]);

        return $record;
    }

    /**
     * Evaluate all active policies against $now and transition expired / overdue statuses.
     *
     * @return array{expired: int, rotation_overdue: int}
     */
    public function evaluateStatuses(?int $now = null): array
    {
        $ts = $now ?? ($this->clock)();
        $expiredCount = 0;
        $overdueCount = 0;

        foreach ($this->listPolicies(null, 500) as $record) {
            if (!in_array($record['status'], [self::STATUS_ACTIVE, self::STATUS_ROTATION_OVERDUE], true)) {
                continue;
            }

            $policyId = (string) $record['policy_id'];
            if ($record['expires_at_ts'] !== null && (int) $record['expires_at_ts'] <= $ts) {
                $this->updateRecord($policyId, ['status' => self::STATUS_EXPIRED]);
                $expiredCount++;
                continue;
            }

            if ($record['status'] === self::STATUS_ACTIVE && (int) $record['rotation_due_at_ts'] <= $ts) {
                $this->updateRecord($policyId, ['status' => self::STATUS_ROTATION_OVERDUE]);
                $overdueCount++;
            }
        }

        return [
            'expired'          => $expiredCount,
            'rotation_overdue' => $overdueCount,
        ];
    }

    /**
     * Generate zero-plaintext rotation reminder payloads for GLPI notifications / glpi-realtime.
     *
     * Includes policies that are expired, rotation_overdue, or due within $warnBeforeDays.
     *
     * @return array<int, array<string, mixed>>
     */
    public function buildReminderPayloads(int $warnBeforeDays = 7, ?int $now = null): array
    {
        $ts = $now ?? ($this->clock)();
        $this->evaluateStatuses($ts);

        $warnWindowSeconds = max(0, $warnBeforeDays) * 86400;
        $reminders = [];

        foreach ($this->listPolicies(null, 500) as $record) {
            $status = (string) $record['status'];
            if ($status === self::STATUS_BURNED) {
                continue;
            }

            $dueTs = (int) $record['rotation_due_at_ts'];
            $remainingSeconds = $dueTs - $ts;
            $daysRemaining = (int) floor($remainingSeconds / 86400);

            $needsReminder = false;
            $severity = 'warning';

            if ($status === self::STATUS_EXPIRED || $status === self::STATUS_ROTATION_OVERDUE) {
                $needsReminder = true;
                $severity = 'critical';
            } elseif ($status === self::STATUS_ACTIVE && $remainingSeconds <= $warnWindowSeconds) {
                $needsReminder = true;
                $severity = $daysRemaining <= 1 ? 'critical' : 'warning';
            }

            if (!$needsReminder) {
                continue;
            }

            $reminders[] = [
                'type'            => self::EVENT_ROTATION_REMINDER,
                'severity'        => $severity,
                'policy_id'       => (string) $record['policy_id'],
                'label'           => (string) $record['label'],
                'itemtype'        => (string) $record['itemtype'],
                'items_id'        => (int) $record['items_id'],
                'owner_id'        => (int) $record['owner_id'],
                'status'          => $status,
                'rotation_due_at' => (string) $record['rotation_due_at'],
                'expires_at'      => $record['expires_at'],
                'days_remaining'  => $daysRemaining,
                'generated_at'    => gmdate('Y-m-d\TH:i:s\Z', $ts),
            ];
        }

        return $reminders;
    }

    /**
     * Dispatch rotation reminders via RealtimeNotifier (fail-open).
     *
     * @return array{total: int, notified: int, payloads: array<int, array<string, mixed>>}
     */
    public function dispatchReminders(?RealtimeNotifier $notifier = null, int $warnBeforeDays = 7, ?int $now = null): array
    {
        $payloads = $this->buildReminderPayloads($warnBeforeDays, $now);
        $target = $notifier ?? new RealtimeNotifier(true);
        $notified = 0;

        foreach ($payloads as $payload) {
            if ($target->notifyRotationReminder($payload)) {
                $notified++;
            }
        }

        return [
            'total'    => count($payloads),
            'notified' => $notified,
            'payloads' => $payloads,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $policyId): ?array
    {
        if ($this->db === null) {
            return $this->memory[$policyId] ?? null;
        }

        $iter = $this->db->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['policy_id' => $policyId],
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
    public function listPolicies(?string $statusFilter = null, int $limit = 100): array
    {
        if ($this->db === null) {
            $rows = array_values($this->memory);
            if ($statusFilter !== null && $statusFilter !== '') {
                $rows = array_values(array_filter(
                    $rows,
                    static fn (array $r): bool => $r['status'] === $statusFilter
                ));
            }
            usort($rows, static fn (array $a, array $b): int => ((int) $a['rotation_due_at_ts']) <=> ((int) $b['rotation_due_at_ts']));
            return array_slice($rows, 0, $limit);
        }

        $criteria = [
            'FROM'  => self::TABLE,
            'ORDER' => ['rotation_due_at ASC', 'id DESC'],
            'LIMIT' => $limit,
        ];
        if ($statusFilter !== null && $statusFilter !== '') {
            $criteria['WHERE'] = ['status' => $statusFilter];
        }

        $iter = $this->db->request($criteria);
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
            $this->memory[(string) $record['policy_id']] = $record;
            return;
        }

        $this->db->insert(self::TABLE, [
            'policy_id'              => $record['policy_id'],
            'secret_id'              => $record['secret_id'],
            'label'                  => $record['label'],
            'itemtype'               => $record['itemtype'],
            'items_id'               => $record['items_id'],
            'owner_id'               => $record['owner_id'],
            'rotation_interval_days' => $record['rotation_interval_days'],
            'created_at'             => $record['created_at'],
            'rotation_due_at'        => $record['rotation_due_at'],
            'expires_at'             => $record['expires_at'],
            'last_rotated_at'        => $record['last_rotated_at'],
            'status'                 => $record['status'],
        ]);
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function updateRecord(string $policyId, array $fields): void
    {
        if ($this->db === null) {
            if (isset($this->memory[$policyId])) {
                foreach ($fields as $k => $v) {
                    $this->memory[$policyId][$k] = $v;
                }
            }
            return;
        }

        $dbFields = $fields;
        unset($dbFields['rotation_due_at_ts'], $dbFields['expires_at_ts']);
        $this->db->update(self::TABLE, $dbFields, ['policy_id' => $policyId]);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateRow(array $row): array
    {
        $createdTs = isset($row['created_at']) ? (int) strtotime((string) $row['created_at'] . ' UTC') : 0;
        $dueTs = isset($row['rotation_due_at']) ? (int) strtotime((string) $row['rotation_due_at'] . ' UTC') : 0;
        $expiresTs = isset($row['expires_at']) && $row['expires_at'] !== null
            ? (int) strtotime((string) $row['expires_at'] . ' UTC')
            : null;

        return [
            'policy_id'              => (string) $row['policy_id'],
            'secret_id'              => $row['secret_id'] !== null ? (string) $row['secret_id'] : null,
            'label'                  => (string) $row['label'],
            'itemtype'               => (string) $row['itemtype'],
            'items_id'               => (int) $row['items_id'],
            'owner_id'               => (int) $row['owner_id'],
            'rotation_interval_days' => (int) $row['rotation_interval_days'],
            'created_at'             => (string) $row['created_at'],
            'created_at_ts'          => $createdTs,
            'rotation_due_at'        => (string) $row['rotation_due_at'],
            'rotation_due_at_ts'     => $dueTs,
            'expires_at'             => $row['expires_at'] !== null ? (string) $row['expires_at'] : null,
            'expires_at_ts'          => $expiresTs,
            'last_rotated_at'        => $row['last_rotated_at'] !== null ? (string) $row['last_rotated_at'] : null,
            'status'                 => (string) $row['status'],
        ];
    }

    private static function sanitizeLabel(string $label): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', trim($label)) ?? '';
        if (strlen($clean) > 120) {
            $clean = substr($clean, 0, 120);
        }
        return $clean;
    }

    private static function sanitizeItemtype(string $itemtype): string
    {
        $clean = trim($itemtype);
        if (!preg_match('/^[A-Za-z][A-Za-z0-9_\\\\]{1,63}$/', $clean)) {
            throw new \InvalidArgumentException('Invalid GLPI itemtype.', 400);
        }
        return $clean;
    }
}
