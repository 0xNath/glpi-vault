<?php

declare(strict_types=1);

/**
 * Two-person break-glass dual-custody approval vault (2-of-2 unlock).
 *
 * Critical infrastructure secrets (root passwords, DR keys) remain AEAD-sealed in
 * SecretStore until a distinct authorized second GLPI user approves within the TTL
 * window, unlocking a single-use burn-after-reading token.
 *
 * Security invariants:
 * - Self-approval is strictly forbidden (creator_id !== approver_id).
 * - Plaintext secrets are NEVER stored in metadata tables or emitted to SIEM/logs.
 * - Single-use unlock tokens are stored only as SHA-256 hashes and verified in constant time.
 * - Every lifecycle step is emitted fail-open to glpi-siem-bridge with zero plaintext.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class BreakGlassVault
{
    public const TABLE = 'glpi_plugin_vault_breakglass';

    public const STATUS_AWAITING_APPROVAL = 'awaiting_approval';
    public const STATUS_UNLOCKED          = 'unlocked';
    public const STATUS_BURNED            = 'burned';
    public const STATUS_EXPIRED           = 'expired';
    public const STATUS_REVOKED           = 'revoked';
    public const STATUS_REJECTED          = 'rejected';

    public const SIEM_EVENT_CREATED              = 'vault.breakglass.created';
    public const SIEM_EVENT_APPROVED             = 'vault.breakglass.approved';
    public const SIEM_EVENT_REJECTED             = 'vault.breakglass.rejected';
    public const SIEM_EVENT_BURNED               = 'vault.breakglass.burned';
    public const SIEM_EVENT_EXPIRED              = 'vault.breakglass.expired';
    public const SIEM_EVENT_REVOKED              = 'vault.breakglass.revoked';
    public const SIEM_EVENT_SELF_APPROVAL_DENIED = 'vault.breakglass.self_approval_denied';
    public const SIEM_EVENT_UNAUTHORIZED_ATTEMPT = 'vault.breakglass.unauthorized_attempt';

    private const SIEM_ALLOWED_KEYS = [
        'event',
        'secret_id',
        'tickets_id',
        'label',
        'creator_id',
        'recipient_ids',
        'approver_ids',
        'require_second_approver',
        'actor_id',
        'approved_by',
        'burned_by',
        'status',
        'timestamp',
        'reason',
    ];

    private Config $config;
    private Crypto $crypto;
    private SecretStore $store;
    private ?object $db;

    /** @var callable(int, int): bool|null */
    private $approverChecker;

    /** @var callable(string, array<string, mixed>): void|null */
    private $siemLogger;

    private RealtimeNotifier $notifier;

    /** @var callable(): int */
    private $clock;

    /** @var array<string, array<string, mixed>> */
    private array $memory = [];

    /**
     * @param Config                                             $config
     * @param Crypto                                             $crypto
     * @param SecretStore                                        $store
     * @param object|null                                        $db              GLPI $DB or null for in-memory mode
     * @param callable(int, int): bool|null                      $approverChecker fn(int $approverId, int $ticketId): bool
     * @param callable(string, array<string, mixed>): void|null  $siemLogger      fn(string $event, array $payload): void
     * @param RealtimeNotifier|null                              $notifier
     * @param callable(): int|null                               $clock
     */
    public function __construct(
        Config $config,
        Crypto $crypto,
        SecretStore $store,
        ?object $db = null,
        ?callable $approverChecker = null,
        ?callable $siemLogger = null,
        ?RealtimeNotifier $notifier = null,
        ?callable $clock = null
    ) {
        $this->config = $config;
        $this->crypto = $crypto;
        $this->store = $store;
        $this->db = $db;
        $this->approverChecker = $approverChecker;
        $this->siemLogger = $siemLogger;
        $this->notifier = $notifier ?? new RealtimeNotifier($config->isRealtimeEnabled());
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * Build canonical Associated Data (AAD) binding the AEAD ciphertext to its
     * dual-custody parameters so metadata tampering is cryptographically rejected.
     *
     * @param int[] $recipientIds
     * @param int[] $approverIds
     */
    public static function buildAad(
        string $secretId,
        int $ticketId,
        int $creatorId,
        array $recipientIds,
        array $approverIds,
        bool $requireSecondApprover
    ): string {
        $recipients = self::normalizeIds($recipientIds);
        $approvers = self::normalizeIds($approverIds);

        return json_encode([
            'v'                       => Crypto::VERSION,
            'kind'                    => 'breakglass',
            'secret_id'               => $secretId,
            'tickets_id'              => $ticketId,
            'creator_id'              => $creatorId,
            'recipients'              => $recipients,
            'approvers'               => $approvers,
            'require_second_approver' => $requireSecondApprover,
        ], JSON_THROW_ON_ERROR);
    }

    /**
     * Create a new break-glass secret.
     *
     * When $requireSecondApprover is true (default), the secret stays AEAD-sealed in
     * awaiting_approval state until a distinct authorized approver calls approve().
     * When false, a single-use unlock_token is returned immediately.
     *
     * @param int      $ticketId
     * @param int      $creatorId
     * @param int[]    $recipientIds
     * @param int[]    $approverIds           Optional explicit allowlist of authorized second approvers
     * @param string   $plaintext
     * @param bool     $requireSecondApprover Enable 2-of-2 dual-custody approval
     * @param int|null $ttlSeconds
     * @param string   $label                 Non-sensitive label (e.g. "DR Root Break-Glass")
     * @return array<string, mixed>
     */
    public function create(
        int $ticketId,
        int $creatorId,
        array $recipientIds,
        array $approverIds,
        string $plaintext,
        bool $requireSecondApprover = true,
        ?int $ttlSeconds = null,
        string $label = ''
    ): array {
        if ($creatorId <= 0) {
            throw new \InvalidArgumentException('Valid creator user ID is required.', 400);
        }
        if ($plaintext === '') {
            throw new \InvalidArgumentException('Secret must not be empty.', 400);
        }
        if (strlen($plaintext) > $this->config->getMaxSecretBytes()) {
            throw new \InvalidArgumentException('Secret exceeds maximum allowed size.', 413);
        }

        $normalizedRecipients = self::normalizeIds($recipientIds);
        if ($normalizedRecipients === []) {
            throw new \InvalidArgumentException('At least one intended recipient is required.', 400);
        }

        $normalizedApprovers = self::normalizeIds($approverIds);
        if ($requireSecondApprover && $normalizedApprovers !== []) {
            $distinctApprovers = array_values(array_filter(
                $normalizedApprovers,
                static fn (int $id): bool => $id !== $creatorId
            ));
            if ($distinctApprovers === []) {
                throw new \InvalidArgumentException(
                    'Designated approver list must include at least one user distinct from the creator.',
                    400
                );
            }
        }

        $cleanLabel = self::sanitizeLabel($label);
        $ttl = $this->config->clampTtl($ttlSeconds);
        $now = ($this->clock)();
        $expiresAt = $now + $ttl;
        $secretId = Crypto::generateSecretId();

        $aad = self::buildAad(
            $secretId,
            $ticketId,
            $creatorId,
            $normalizedRecipients,
            $normalizedApprovers,
            $requireSecondApprover
        );
        $envelope = $this->crypto->encrypt($plaintext, $aad);
        $this->store->put($secretId, $envelope, $ttl);

        $unlockToken = null;
        $unlockTokenHash = null;
        $status = self::STATUS_AWAITING_APPROVAL;

        if (!$requireSecondApprover) {
            $unlockToken = self::generateUnlockToken();
            $unlockTokenHash = hash('sha256', $unlockToken);
            $status = self::STATUS_UNLOCKED;
        }

        $record = [
            'secret_id'               => $secretId,
            'tickets_id'              => $ticketId,
            'label'                   => $cleanLabel,
            'creator_id'              => $creatorId,
            'recipient_ids'           => $normalizedRecipients,
            'approver_ids'            => $normalizedApprovers,
            'require_second_approver' => $requireSecondApprover,
            'approved_by'             => null,
            'approved_at'             => null,
            'approved_at_ts'          => null,
            'burned_by'               => null,
            'burned_at'               => null,
            'created_at'              => gmdate('Y-m-d H:i:s', $now),
            'expires_at'              => gmdate('Y-m-d H:i:s', $expiresAt),
            'created_at_ts'           => $now,
            'expires_at_ts'           => $expiresAt,
            'unlock_token_hash'       => $unlockTokenHash,
            'status'                  => $status,
        ];

        $this->saveRecord($record);

        $this->emitSiem(self::SIEM_EVENT_CREATED, [
            'secret_id'               => $secretId,
            'tickets_id'              => $ticketId,
            'label'                   => $cleanLabel,
            'creator_id'              => $creatorId,
            'recipient_ids'           => $normalizedRecipients,
            'approver_ids'            => $normalizedApprovers,
            'require_second_approver' => $requireSecondApprover,
            'actor_id'                => $creatorId,
            'status'                  => $status,
            'timestamp'               => gmdate('Y-m-d\TH:i:s\Z', $now),
        ]);

        $response = $this->publicMetadata($record);
        $response['ttl'] = $ttl;
        if ($unlockToken !== null) {
            $response['unlock_token'] = $unlockToken;
        }

        return $response;
    }

    /**
     * Second-person approval: validates distinct authorized approver within TTL window
     * and returns a single-use burn-after-reading unlock token.
     *
     * @return array<string, mixed>
     */
    public function approve(string $secretId, int $approverId): array
    {
        $record = $this->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Break-glass secret not found.', 404);
        }

        $now = ($this->clock)();
        $ticketId = (int) $record['tickets_id'];

        if ($record['status'] !== self::STATUS_AWAITING_APPROVAL) {
            throw new \RuntimeException('Break-glass secret is not awaiting approval.', 409);
        }

        if ((int) $record['expires_at_ts'] <= $now) {
            $this->expireRecord($record, $now);
            throw new \RuntimeException('Break-glass approval window has expired.', 410);
        }

        // Strict self-approval prevention: creator_id !== approver_id.
        if ($approverId <= 0 || $approverId === (int) $record['creator_id']) {
            $this->emitSiem(self::SIEM_EVENT_SELF_APPROVAL_DENIED, [
                'secret_id'  => $secretId,
                'tickets_id' => $ticketId,
                'creator_id' => (int) $record['creator_id'],
                'actor_id'   => $approverId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'self_approval_forbidden',
            ]);
            throw new \RuntimeException(
                'Self-approval is forbidden: the second approver must be distinct from the creator.',
                403
            );
        }

        if (!$this->isAuthorizedApprover($record, $approverId)) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => $ticketId,
                'creator_id' => (int) $record['creator_id'],
                'actor_id'   => $approverId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'unauthorized_approver',
            ]);
            throw new \RuntimeException('User is not an authorized second approver for this break-glass secret.', 403);
        }

        $unlockToken = self::generateUnlockToken();
        $unlockTokenHash = hash('sha256', $unlockToken);

        $record['status'] = self::STATUS_UNLOCKED;
        $record['approved_by'] = $approverId;
        $record['approved_at'] = gmdate('Y-m-d H:i:s', $now);
        $record['approved_at_ts'] = $now;
        $record['unlock_token_hash'] = $unlockTokenHash;

        $this->updateRecord($secretId, [
            'status'            => self::STATUS_UNLOCKED,
            'approved_by'       => $approverId,
            'approved_at'       => $record['approved_at'],
            'approved_at_ts'    => $now,
            'unlock_token_hash' => $unlockTokenHash,
        ]);

        $this->emitSiem(self::SIEM_EVENT_APPROVED, [
            'secret_id'   => $secretId,
            'tickets_id'  => $ticketId,
            'label'       => $record['label'],
            'creator_id'  => (int) $record['creator_id'],
            'actor_id'    => $approverId,
            'approved_by' => $approverId,
            'status'      => self::STATUS_UNLOCKED,
            'timestamp'   => gmdate('Y-m-d\TH:i:s\Z', $now),
        ]);

        $response = $this->publicMetadata($record);
        $response['unlock_token'] = $unlockToken;

        return $response;
    }

    /**
     * Reject a pending break-glass request and immediately destroy the sealed ciphertext.
     *
     * @return array<string, mixed>
     */
    public function reject(string $secretId, int $approverId, string $reason = ''): array
    {
        $record = $this->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Break-glass secret not found.', 404);
        }

        if ($record['status'] !== self::STATUS_AWAITING_APPROVAL) {
            throw new \RuntimeException('Break-glass secret is not awaiting approval.', 409);
        }

        $now = ($this->clock)();
        if ($approverId <= 0 || $approverId === (int) $record['creator_id'] || !$this->isAuthorizedApprover($record, $approverId)) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => (int) $record['tickets_id'],
                'actor_id'   => $approverId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'unauthorized_reject',
            ]);
            throw new \RuntimeException('User is not authorized to reject this break-glass secret.', 403);
        }

        $this->store->delete($secretId);

        $record['status'] = self::STATUS_REJECTED;
        $record['approved_by'] = $approverId;
        $record['approved_at'] = gmdate('Y-m-d H:i:s', $now);
        $record['unlock_token_hash'] = null;

        $this->updateRecord($secretId, [
            'status'            => self::STATUS_REJECTED,
            'approved_by'       => $approverId,
            'approved_at'       => $record['approved_at'],
            'unlock_token_hash' => null,
        ]);

        $this->emitSiem(self::SIEM_EVENT_REJECTED, [
            'secret_id'  => $secretId,
            'tickets_id' => (int) $record['tickets_id'],
            'label'      => $record['label'],
            'creator_id' => (int) $record['creator_id'],
            'actor_id'   => $approverId,
            'status'     => self::STATUS_REJECTED,
            'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
            'reason'     => self::sanitizeLabel($reason),
        ]);

        return $this->publicMetadata($record);
    }

    /**
     * Revoke an unburned break-glass secret (creator only).
     *
     * @return array<string, mixed>
     */
    public function revoke(string $secretId, int $actorId): array
    {
        $record = $this->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Break-glass secret not found.', 404);
        }

        if (!in_array($record['status'], [self::STATUS_AWAITING_APPROVAL, self::STATUS_UNLOCKED], true)) {
            throw new \RuntimeException('Break-glass secret cannot be revoked in its current state.', 409);
        }

        $now = ($this->clock)();
        if ($actorId <= 0 || $actorId !== (int) $record['creator_id']) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => (int) $record['tickets_id'],
                'actor_id'   => $actorId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'unauthorized_revoke',
            ]);
            throw new \RuntimeException('Only the creator may revoke this break-glass secret.', 403);
        }

        $this->store->delete($secretId);
        $record['status'] = self::STATUS_REVOKED;
        $record['unlock_token_hash'] = null;

        $this->updateRecord($secretId, [
            'status'            => self::STATUS_REVOKED,
            'unlock_token_hash' => null,
        ]);

        $this->emitSiem(self::SIEM_EVENT_REVOKED, [
            'secret_id'  => $secretId,
            'tickets_id' => (int) $record['tickets_id'],
            'label'      => $record['label'],
            'creator_id' => (int) $record['creator_id'],
            'actor_id'   => $actorId,
            'status'     => self::STATUS_REVOKED,
            'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
        ]);

        return $this->publicMetadata($record);
    }

    /**
     * Reveal and atomically burn an unlocked break-glass secret using its single-use unlock token.
     *
     * Authorization and token verification happen BEFORE consuming ciphertext so invalid
     * attempts cannot burn the secret.
     *
     * @return array<string, mixed>
     */
    public function reveal(string $secretId, int $userId, string $unlockToken): array
    {
        $record = $this->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Break-glass secret not found.', 404);
        }

        $now = ($this->clock)();
        $ticketId = (int) $record['tickets_id'];

        if ($record['status'] === self::STATUS_AWAITING_APPROVAL) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => $ticketId,
                'actor_id'   => $userId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'awaiting_second_approval',
            ]);
            throw new \RuntimeException('Break-glass secret requires second-person approval before reveal.', 403);
        }

        if ($record['status'] !== self::STATUS_UNLOCKED) {
            throw new \RuntimeException('Break-glass secret is no longer available.', 410);
        }

        if ((int) $record['expires_at_ts'] <= $now) {
            $this->expireRecord($record, $now);
            throw new \RuntimeException('Break-glass secret has expired.', 410);
        }

        $recipients = array_map('intval', (array) $record['recipient_ids']);
        if (!in_array($userId, $recipients, true)) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => $ticketId,
                'actor_id'   => $userId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'not_intended_recipient',
            ]);
            throw new \RuntimeException('Only an intended recipient may reveal this break-glass secret.', 403);
        }

        $expectedHash = (string) ($record['unlock_token_hash'] ?? '');
        if ($unlockToken === '' || $expectedHash === '' || !hash_equals($expectedHash, hash('sha256', $unlockToken))) {
            $this->emitSiem(self::SIEM_EVENT_UNAUTHORIZED_ATTEMPT, [
                'secret_id'  => $secretId,
                'tickets_id' => $ticketId,
                'actor_id'   => $userId,
                'status'     => $record['status'],
                'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
                'reason'     => 'invalid_unlock_token',
            ]);
            throw new \RuntimeException('Invalid break-glass unlock token.', 403);
        }

        // Atomic burn-after-reading consumption.
        $envelope = $this->store->consume($secretId);
        if ($envelope === null) {
            $this->expireRecord($record, $now);
            throw new \RuntimeException('Break-glass secret has already been burned or expired.', 410);
        }

        $aad = self::buildAad(
            $secretId,
            $ticketId,
            (int) $record['creator_id'],
            $recipients,
            array_map('intval', (array) $record['approver_ids']),
            (bool) $record['require_second_approver']
        );

        $plaintext = $this->crypto->decrypt($envelope, $aad);

        $burnedAt = ($this->clock)();
        $burnedAtSql = gmdate('Y-m-d H:i:s', $burnedAt);

        $record['status'] = self::STATUS_BURNED;
        $record['burned_by'] = $userId;
        $record['burned_at'] = $burnedAtSql;
        $record['unlock_token_hash'] = null;

        $this->updateRecord($secretId, [
            'status'            => self::STATUS_BURNED,
            'burned_by'         => $userId,
            'burned_at'         => $burnedAtSql,
            'unlock_token_hash' => null,
        ]);

        $this->emitSiem(self::SIEM_EVENT_BURNED, [
            'secret_id'   => $secretId,
            'tickets_id'  => $ticketId,
            'label'       => $record['label'],
            'creator_id'  => (int) $record['creator_id'],
            'approved_by' => $record['approved_by'],
            'actor_id'    => $userId,
            'burned_by'   => $userId,
            'status'      => self::STATUS_BURNED,
            'timestamp'   => gmdate('Y-m-d\TH:i:s\Z', $burnedAt),
        ]);

        $notified = $this->notifier->notifyBurned([
            'secret_id'       => $secretId,
            'tickets_id'      => $ticketId,
            'users_id_sender' => (int) $record['creator_id'],
            'read_by'         => $userId,
            'read_at'         => gmdate('Y-m-d\TH:i:s\Z', $burnedAt),
            'status'          => self::STATUS_BURNED,
        ]);

        $response = $this->publicMetadata($record);
        $response['secret'] = $plaintext;
        $response['notified'] = $notified;

        return $response;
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

    /**
     * List pending break-glass requests awaiting second-person approval.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listPending(?int $approverId = null, int $limit = 50): array
    {
        $all = $this->listAll($limit * 2);
        $now = ($this->clock)();
        $pending = [];

        foreach ($all as $row) {
            if ($row['status'] !== self::STATUS_AWAITING_APPROVAL) {
                continue;
            }
            if ((int) $row['expires_at_ts'] <= $now) {
                continue;
            }
            if ($approverId !== null) {
                if ((int) $row['creator_id'] === $approverId) {
                    continue;
                }
                if (!$this->isAuthorizedApprover($row, $approverId)) {
                    continue;
                }
            }
            $pending[] = $this->publicMetadata($row);
            if (count($pending) >= $limit) {
                break;
            }
        }

        return $pending;
    }

    /**
     * List recent break-glass metadata records (never returns unlock_token_hash or plaintext).
     *
     * @return array<int, array<string, mixed>>
     */
    public function listAll(int $limit = 100): array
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
    private function isAuthorizedApprover(array $record, int $approverId): bool
    {
        $approvers = array_map('intval', (array) ($record['approver_ids'] ?? []));
        if ($approvers !== [] && !in_array($approverId, $approvers, true)) {
            return false;
        }

        if ($this->approverChecker !== null) {
            return (bool) ($this->approverChecker)($approverId, (int) $record['tickets_id']);
        }

        return true;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function expireRecord(array $record, int $now): void
    {
        $secretId = (string) $record['secret_id'];
        $this->store->delete($secretId);
        $this->updateRecord($secretId, [
            'status'            => self::STATUS_EXPIRED,
            'unlock_token_hash' => null,
        ]);

        $this->emitSiem(self::SIEM_EVENT_EXPIRED, [
            'secret_id'  => $secretId,
            'tickets_id' => (int) $record['tickets_id'],
            'label'      => $record['label'] ?? '',
            'creator_id' => (int) $record['creator_id'],
            'status'     => self::STATUS_EXPIRED,
            'timestamp'  => gmdate('Y-m-d\TH:i:s\Z', $now),
        ]);
    }

    /**
     * @param array<string, mixed> $record
     */
    private function saveRecord(array $record): void
    {
        if ($this->db === null) {
            $this->memory[(string) $record['secret_id']] = $record;
            return;
        }

        $this->db->insert(self::TABLE, [
            'secret_id'               => $record['secret_id'],
            'tickets_id'              => $record['tickets_id'],
            'label'                   => $record['label'],
            'creator_id'              => $record['creator_id'],
            'recipient_ids'           => json_encode($record['recipient_ids'], JSON_THROW_ON_ERROR),
            'approver_ids'            => json_encode($record['approver_ids'], JSON_THROW_ON_ERROR),
            'require_second_approver' => $record['require_second_approver'] ? 1 : 0,
            'approved_by'             => $record['approved_by'],
            'approved_at'             => $record['approved_at'],
            'burned_by'               => $record['burned_by'],
            'burned_at'               => $record['burned_at'],
            'created_at'              => $record['created_at'],
            'expires_at'              => $record['expires_at'],
            'unlock_token_hash'       => $record['unlock_token_hash'],
            'status'                  => $record['status'],
        ]);
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function updateRecord(string $secretId, array $fields): void
    {
        if ($this->db === null) {
            if (isset($this->memory[$secretId])) {
                foreach ($fields as $k => $v) {
                    $this->memory[$secretId][$k] = $v;
                }
            }
            return;
        }

        $dbFields = $fields;
        unset($dbFields['approved_at_ts']);
        $this->db->update(self::TABLE, $dbFields, ['secret_id' => $secretId]);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateRow(array $row): array
    {
        $recipients = self::decodeIntArray($row['recipient_ids'] ?? '[]');
        $approvers = self::decodeIntArray($row['approver_ids'] ?? '[]');
        $createdTs = isset($row['created_at']) ? (int) strtotime((string) $row['created_at'] . ' UTC') : 0;
        $expiresTs = isset($row['expires_at']) ? (int) strtotime((string) $row['expires_at'] . ' UTC') : 0;
        $approvedTs = isset($row['approved_at']) && $row['approved_at'] !== null
            ? (int) strtotime((string) $row['approved_at'] . ' UTC')
            : null;

        return [
            'secret_id'               => (string) $row['secret_id'],
            'tickets_id'              => (int) $row['tickets_id'],
            'label'                   => (string) ($row['label'] ?? ''),
            'creator_id'              => (int) $row['creator_id'],
            'recipient_ids'           => $recipients,
            'approver_ids'            => $approvers,
            'require_second_approver' => (bool) ((int) ($row['require_second_approver'] ?? 1)),
            'approved_by'             => $row['approved_by'] !== null ? (int) $row['approved_by'] : null,
            'approved_at'             => $row['approved_at'] !== null ? (string) $row['approved_at'] : null,
            'approved_at_ts'          => $approvedTs,
            'burned_by'               => $row['burned_by'] !== null ? (int) $row['burned_by'] : null,
            'burned_at'               => $row['burned_at'] !== null ? (string) $row['burned_at'] : null,
            'created_at'              => (string) $row['created_at'],
            'expires_at'              => (string) $row['expires_at'],
            'created_at_ts'           => $createdTs,
            'expires_at_ts'           => $expiresTs,
            'unlock_token_hash'       => $row['unlock_token_hash'] !== null ? (string) $row['unlock_token_hash'] : null,
            'status'                  => (string) $row['status'],
        ];
    }

    /**
     * Strip internal fields (unlock_token_hash) before returning metadata to callers.
     *
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function publicMetadata(array $record): array
    {
        return [
            'secret_id'               => $record['secret_id'],
            'tickets_id'              => $record['tickets_id'],
            'label'                   => $record['label'],
            'creator_id'              => $record['creator_id'],
            'recipient_ids'           => $record['recipient_ids'],
            'approver_ids'            => $record['approver_ids'],
            'require_second_approver' => $record['require_second_approver'],
            'approved_by'             => $record['approved_by'],
            'approved_at'             => $record['approved_at'],
            'burned_by'               => $record['burned_by'],
            'burned_at'               => $record['burned_at'],
            'created_at'              => $record['created_at'],
            'expires_at'              => $record['expires_at'],
            'status'                  => $record['status'],
        ];
    }

    /**
     * Emit a zero-plaintext event to glpi-siem-bridge (fail-open).
     *
     * @param array<string, mixed> $payload
     */
    private function emitSiem(string $event, array $payload): void
    {
        $sanitized = ['event' => $event];
        foreach (self::SIEM_ALLOWED_KEYS as $key) {
            if (array_key_exists($key, $payload)) {
                $sanitized[$key] = $payload[$key];
            }
        }

        try {
            if ($this->siemLogger !== null) {
                ($this->siemLogger)($event, $sanitized);
                return;
            }

            if (class_exists('GlpiPlugin\\SiemBridge\\Emitter') && method_exists('GlpiPlugin\\SiemBridge\\Emitter', 'emit')) {
                \GlpiPlugin\SiemBridge\Emitter::emit($event, $sanitized);
            } elseif (class_exists('GlpiPlugin\\SiemBridge\\SiemBridge') && method_exists('GlpiPlugin\\SiemBridge\\SiemBridge', 'emit')) {
                \GlpiPlugin\SiemBridge\SiemBridge::emit($event, $sanitized);
            }
        } catch (\Throwable) {
            // Fail open: SIEM outage must never block break-glass operations.
        }
    }

    private static function generateUnlockToken(): string
    {
        return 'bgt_' . bin2hex(random_bytes(24));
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

    /**
     * @return int[]
     */
    private static function decodeIntArray(mixed $raw): array
    {
        if (is_array($raw)) {
            return self::normalizeIds($raw);
        }
        if (!is_string($raw) || $raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? self::normalizeIds($decoded) : [];
    }

    private static function sanitizeLabel(string $label): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', trim($label)) ?? '';
        if (strlen($clean) > 120) {
            $clean = substr($clean, 0, 120);
        }
        return $clean;
    }
}
