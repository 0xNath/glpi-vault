<?php

declare(strict_types=1);

/**
 * Core orchestration service for glpi-vault.
 *
 * Coordinates authorization (Access), AEAD encryption (Crypto), atomic burn-after-reading
 * storage (SecretStore), zero-plaintext audit logging (AuditLog), and optional fail-open
 * live notifications (RealtimeNotifier).
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class VaultService
{
    private Config $config;
    private Crypto $crypto;
    private SecretStore $store;
    private AuditLog $audit;
    private Access $access;
    private RealtimeNotifier $notifier;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock Optional Unix timestamp clock for deterministic tests.
     */
    public function __construct(
        Config $config,
        Crypto $crypto,
        SecretStore $store,
        AuditLog $audit,
        Access $access,
        ?RealtimeNotifier $notifier = null,
        ?callable $clock = null
    ) {
        $this->config = $config;
        $this->crypto = $crypto;
        $this->store = $store;
        $this->audit = $audit;
        $this->access = $access;
        $this->notifier = $notifier ?? new RealtimeNotifier($config->isRealtimeEnabled());
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * Create a new ephemeral burn-after-reading secret for a ticket.
     *
     * Returns only metadata and the companion URL — NEVER the plaintext secret.
     *
     * @param int      $ticketId
     * @param int      $senderId
     * @param int[]    $recipientIds
     * @param string   $plaintext
     * @param int|null $ttlSeconds
     * @return array<string, mixed>
     */
    public function createSecret(
        int $ticketId,
        int $senderId,
        array $recipientIds,
        string $plaintext,
        ?int $ttlSeconds = null
    ): array {
        if (!$this->access->userCanUse($senderId)) {
            throw new \RuntimeException('User is not authorized to use Vault.', 403);
        }
        if (!$this->access->canAccessTicket($ticketId, $senderId)) {
            throw new \RuntimeException('Access denied to the specified ticket.', 403);
        }

        if ($plaintext === '') {
            throw new \InvalidArgumentException('Secret must not be empty.', 400);
        }
        if (strlen($plaintext) > $this->config->getMaxSecretBytes()) {
            throw new \InvalidArgumentException('Secret exceeds maximum allowed size.', 413);
        }

        $normalizedRecipients = array_values(array_unique(array_filter(
            array_map('intval', $recipientIds),
            static fn (int $id): bool => $id > 0
        )));
        sort($normalizedRecipients, SORT_NUMERIC);
        if ($normalizedRecipients === []) {
            throw new \InvalidArgumentException('At least one intended recipient is required.', 400);
        }

        $ttl = $this->config->clampTtl($ttlSeconds);
        $now = ($this->clock)();
        $expiresAt = $now + $ttl;
        $secretId = Crypto::generateSecretId();

        $aad = Crypto::buildAad($secretId, $ticketId, $normalizedRecipients);
        $envelope = $this->crypto->encrypt($plaintext, $aad);

        $this->store->put($secretId, $envelope, $ttl);
        $auditRecord = $this->audit->recordCreated(
            $secretId,
            $ticketId,
            $senderId,
            $normalizedRecipients,
            $now,
            $expiresAt
        );

        return [
            'secret_id'          => $secretId,
            'tickets_id'         => $ticketId,
            'users_id_sender'    => $senderId,
            'users_id_recipient' => $auditRecord['users_id_recipient'],
            'recipient_ids'      => $normalizedRecipients,
            'created_at'         => $auditRecord['created_at'],
            'expires_at'         => $auditRecord['expires_at'],
            'ttl'                => $ttl,
            'status'             => AuditLog::STATUS_PENDING,
            'url'                => VaultLink::urlForTicket($ticketId, $auditRecord['users_id_recipient']),
        ];
    }

    /**
     * Reveal and atomically burn an ephemeral secret.
     *
     * Authorization is strictly enforced BEFORE consuming the ciphertext so an unauthorized
     * caller cannot burn someone else's secret.
     *
     * @return array<string, mixed>
     */
    public function revealSecret(string $secretId, int $userId): array
    {
        if (!$this->access->userCanUse($userId)) {
            throw new \RuntimeException('User is not authorized to use Vault.', 403);
        }

        $record = $this->audit->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Secret not found.', 404);
        }

        $ticketId = (int) $record['tickets_id'];
        if (!$this->access->canAccessTicket($ticketId, $userId)) {
            throw new \RuntimeException('Access denied to the specified ticket.', 403);
        }

        if (!$this->access->isIntendedRecipient($record, $userId)) {
            throw new \RuntimeException('Only the intended recipient may reveal this secret.', 403);
        }

        $now = ($this->clock)();

        if ($record['status'] !== AuditLog::STATUS_PENDING) {
            throw new \RuntimeException('Secret is no longer available.', 410);
        }

        if ((int) $record['expires_at_ts'] <= $now) {
            $this->store->delete($secretId);
            $this->audit->markExpired($secretId);
            throw new \RuntimeException('Secret has expired.', 410);
        }

        // Atomic burn-after-reading: once consumed, a second read MUST fail.
        $envelope = $this->store->consume($secretId);
        if ($envelope === null) {
            if ((int) $record['expires_at_ts'] <= ($this->clock)()) {
                $this->audit->markExpired($secretId);
            }
            throw new \RuntimeException('Secret has already been read or expired.', 410);
        }

        $aad = Crypto::buildAad($secretId, $ticketId, (array) $record['recipient_ids']);
        $plaintext = $this->crypto->decrypt($envelope, $aad);

        $readAt = ($this->clock)();
        $this->audit->markRead($secretId, $userId, $readAt);

        // Optional fail-open glpi-realtime burn notification (zero plaintext).
        $notified = $this->notifier->notifyBurned([
            'secret_id'       => $secretId,
            'tickets_id'      => $ticketId,
            'users_id_sender' => (int) $record['users_id_sender'],
            'read_by'         => $userId,
            'read_at'         => gmdate('Y-m-d\TH:i:s\Z', $readAt),
            'status'          => AuditLog::STATUS_READ,
        ]);

        return [
            'secret_id'  => $secretId,
            'tickets_id' => $ticketId,
            'secret'     => $plaintext,
            'read_at'    => gmdate('Y-m-d H:i:s', $readAt),
            'read_by'    => $userId,
            'status'     => AuditLog::STATUS_READ,
            'notified'   => $notified,
        ];
    }

    /**
     * Revoke a pending secret before it is read.
     *
     * @return array<string, mixed>
     */
    public function revokeSecret(string $secretId, int $userId): array
    {
        if (!$this->access->userCanUse($userId)) {
            throw new \RuntimeException('User is not authorized to use Vault.', 403);
        }

        $record = $this->audit->findBySecretId($secretId);
        if ($record === null) {
            throw new \RuntimeException('Secret not found.', 404);
        }

        $ticketId = (int) $record['tickets_id'];
        if (!$this->access->canAccessTicket($ticketId, $userId)) {
            throw new \RuntimeException('Access denied to the specified ticket.', 403);
        }

        if (!$this->access->canRevoke($record, $userId)) {
            throw new \RuntimeException('Only the sender or an administrator may revoke this secret.', 403);
        }

        if ($record['status'] !== AuditLog::STATUS_PENDING) {
            throw new \RuntimeException('Secret cannot be revoked in its current state.', 409);
        }

        $this->store->delete($secretId);
        $now = ($this->clock)();
        $this->audit->markRevoked($secretId, $userId, $now);

        return [
            'secret_id'  => $secretId,
            'tickets_id' => $ticketId,
            'status'     => AuditLog::STATUS_REVOKED,
            'revoked_by' => $userId,
            'revoked_at' => gmdate('Y-m-d H:i:s', $now),
        ];
    }

    /**
     * List zero-plaintext audit records for a ticket.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listTicketAudit(int $ticketId, int $userId, int $limit = 50): array
    {
        if (!$this->access->userCanUse($userId) || !$this->access->canAccessTicket($ticketId, $userId)) {
            throw new \RuntimeException('Access denied to ticket audit log.', 403);
        }

        return $this->audit->listForTicket($ticketId, $limit);
    }

    /**
     * Purge expired ciphertexts and transition overdue pending audit entries to expired.
     *
     * @return array{purged_secrets: int, expired_audits: int}
     */
    public function purgeExpired(): array
    {
        $now = ($this->clock)();
        $purged = $this->store->purgeExpired();
        $expired = $this->audit->expirePending($now);

        return [
            'purged_secrets' => $purged,
            'expired_audits' => $expired,
        ];
    }

    /**
     * GLPI CronTask entry point: VaultService::cronVaultpurge().
     */
    public static function cronVaultpurge(object $task): int
    {
        global $DB;

        $config = new Config();
        $store = SecretStore::fromConfig($config, $DB);
        $audit = AuditLog::forDb($DB);

        $now = time();
        $purged = $store->purgeExpired();
        $expired = $audit->expirePending($now);
        $total = $purged + $expired;

        if ($total > 0 && method_exists($task, 'addVolume')) {
            $task->addVolume($total);
        }

        return $total > 0 ? 1 : 0;
    }
}
