<?php

declare(strict_types=1);

/**
 * Authorization and CSRF checks for glpi-vault.
 *
 * Enforces:
 * - Plugin profile right (plugin_vault)
 * - Ticket can(READ) check
 * - Strict intended recipient check for reveal
 * - Sender or admin check for revoke
 * - CSRF token validation
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class Access
{
    public const RIGHTNAME = 'plugin_vault';

    /** @var callable(int, int): bool|null */
    private $ticketReadChecker;

    /** @var callable(int): bool|null */
    private $useRightChecker;

    /** @var callable(int): bool|null */
    private $adminChecker;

    /** @var callable(array<string, mixed>): bool|null */
    private $csrfChecker;

    /**
     * @param callable(int, int): bool|null            $ticketReadChecker fn(int $ticketId, int $userId): bool
     * @param callable(int): bool|null                 $useRightChecker   fn(int $userId): bool
     * @param callable(int): bool|null                 $adminChecker      fn(int $userId): bool
     * @param callable(array<string, mixed>): bool|null $csrfChecker      fn(array $data): bool
     */
    public function __construct(
        ?callable $ticketReadChecker = null,
        ?callable $useRightChecker = null,
        ?callable $adminChecker = null,
        ?callable $csrfChecker = null
    ) {
        $this->ticketReadChecker = $ticketReadChecker;
        $this->useRightChecker = $useRightChecker;
        $this->adminChecker = $adminChecker;
        $this->csrfChecker = $csrfChecker;
    }

    public static function install(): void
    {
        if (class_exists(\ProfileRight::class)) {
            \ProfileRight::addProfileRights([self::RIGHTNAME]);
        }
    }

    public static function uninstall(): void
    {
        if (class_exists(\ProfileRight::class)) {
            \ProfileRight::deleteProfileRights([self::RIGHTNAME]);
        }
    }

    public static function canUse(?int $userId = null): bool
    {
        if (!class_exists(\Session::class)) {
            return false;
        }
        $readConst = defined('READ') ? READ : 1;
        return \Session::haveRight(self::RIGHTNAME, $readConst)
            || \Session::haveRight('ticket', $readConst);
    }

    public function userCanUse(int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }
        if ($this->useRightChecker !== null) {
            return (bool) ($this->useRightChecker)($userId);
        }
        return self::canUse($userId);
    }

    public function canAccessTicket(int $ticketId, int $userId): bool
    {
        if ($ticketId <= 0 || $userId <= 0) {
            return false;
        }
        if ($this->ticketReadChecker !== null) {
            return (bool) ($this->ticketReadChecker)($ticketId, $userId);
        }

        if (!class_exists(\Ticket::class)) {
            return false;
        }

        $ticket = new \Ticket();
        if (!$ticket->getFromDB($ticketId)) {
            return false;
        }

        $readConst = defined('READ') ? READ : 1;
        return (bool) $ticket->can($ticketId, $readConst);
    }

    /**
     * Check whether $userId is strictly listed as an intended recipient of the secret.
     *
     * @param array<string, mixed> $auditRecord
     */
    public function isIntendedRecipient(array $auditRecord, int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }

        $recipients = [];
        if (isset($auditRecord['recipient_ids']) && is_array($auditRecord['recipient_ids'])) {
            $recipients = array_map('intval', $auditRecord['recipient_ids']);
        } elseif (isset($auditRecord['users_id_recipient'])) {
            $recipients = [(int) $auditRecord['users_id_recipient']];
        }

        return in_array($userId, $recipients, true);
    }

    /**
     * Check whether $userId can revoke a pending secret (original sender or plugin admin).
     *
     * @param array<string, mixed> $auditRecord
     */
    public function canRevoke(array $auditRecord, int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }

        if ((int) ($auditRecord['users_id_sender'] ?? 0) === $userId) {
            return true;
        }

        if ($this->adminChecker !== null) {
            return (bool) ($this->adminChecker)($userId);
        }

        if (class_exists(\Session::class)) {
            $updateConst = defined('UPDATE') ? UPDATE : 2;
            return \Session::haveRight('config', $updateConst);
        }

        return false;
    }

    /**
     * Validate CSRF token from request payload.
     *
     * @param array<string, mixed> $data
     */
    public function checkCsrf(array $data): bool
    {
        if ($this->csrfChecker !== null) {
            return (bool) ($this->csrfChecker)($data);
        }

        if (class_exists(\Session::class) && method_exists(\Session::class, 'validateCSRF')) {
            return (bool) \Session::validateCSRF($data);
        }

        // GLPI 12 removed Session::validateCSRF() in favor of built-in Sec-Fetch-Site middleware.
        if (defined('GLPI_VERSION') && version_compare((string) GLPI_VERSION, '12.0.0', '>=')) {
            return true;
        }

        return false;
    }

    /**
     * Throw if CSRF validation fails.
     *
     * @param array<string, mixed> $data
     */
    public function assertCsrf(array $data): void
    {
        if (!$this->checkCsrf($data)) {
            throw new \RuntimeException('Invalid or missing CSRF token.', 403);
        }
    }
}
