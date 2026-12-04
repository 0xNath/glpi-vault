<?php

declare(strict_types=1);

/**
 * AJAX endpoint for Two-Person Break-Glass Approval Vault operations.
 *
 * Actions (POST only, authenticated GLPI session + CSRF):
 * - create:  seal a secret (with optional require_second_approver=1)
 * - approve: distinct second user approves within TTL, returns single-use unlock_token
 * - reject:  distinct second user rejects and destroys ciphertext
 * - reveal:  intended recipient reveals & atomically burns using unlock_token
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\BreakGlassVault;
use GlpiPlugin\Vault\Config as VaultConfig;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\RealtimeNotifier;
use GlpiPlugin\Vault\SecretStore;

include '../../../inc/includes.php';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

\Session::checkLoginUser();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed.']);
    exit;
}

try {
    $access = new Access();
    $access->assertCsrf($_POST);

    $userId = (int) \Session::getLoginUserID();
    if (!$access->userCanUse($userId)) {
        throw new \RuntimeException('User is not authorized to use Vault.', 403);
    }

    global $DB;
    $config = new VaultConfig();
    $vault = new BreakGlassVault(
        $config,
        new Crypto(),
        SecretStore::fromConfig($config, $DB),
        $DB,
        approverChecker: static fn (int $approverId, int $ticketId): bool => $access->userCanUse($approverId)
            && ($ticketId <= 0 || $access->canAccessTicket($ticketId, $approverId)),
        notifier: new RealtimeNotifier($config->isRealtimeEnabled())
    );

    $action = trim((string) ($_POST['action'] ?? ''));

    if ($action === 'create') {
        $ticketId = (int) ($_POST['tickets_id'] ?? 0);
        if (!$access->canAccessTicket($ticketId, $userId)) {
            throw new \RuntimeException('Access denied to the specified ticket.', 403);
        }
        $rawRecipients = $_POST['recipient_ids'] ?? [];
        $recipientIds = is_array($rawRecipients) ? array_map('intval', $rawRecipients) : [(int) $rawRecipients];
        $rawApprovers = $_POST['approver_ids'] ?? [];
        $approverIds = is_array($rawApprovers) ? array_map('intval', $rawApprovers) : ($rawApprovers !== '' ? [(int) $rawApprovers] : []);
        $plaintext = (string) ($_POST['secret'] ?? '');
        $requireSecond = ((int) ($_POST['require_second_approver'] ?? 1)) === 1;
        $ttl = isset($_POST['ttl']) && $_POST['ttl'] !== '' ? (int) $_POST['ttl'] : null;
        $label = (string) ($_POST['label'] ?? '');

        $result = $vault->create($ticketId, $userId, $recipientIds, $approverIds, $plaintext, $requireSecond, $ttl, $label);
        http_response_code(201);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    $secretId = trim((string) ($_POST['secret_id'] ?? ''));
    if ($secretId === '') {
        throw new \InvalidArgumentException('Missing secret_id.', 400);
    }

    if ($action === 'approve') {
        $result = $vault->approve($secretId, $userId);
        http_response_code(200);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    if ($action === 'reject') {
        $reason = (string) ($_POST['reason'] ?? '');
        $result = $vault->reject($secretId, $userId, $reason);
        http_response_code(200);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    if ($action === 'reveal') {
        $unlockToken = trim((string) ($_POST['unlock_token'] ?? ''));
        $result = $vault->reveal($secretId, $userId, $unlockToken);
        http_response_code(200);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    throw new \InvalidArgumentException('Unsupported break-glass action.', 400);
} catch (\Throwable $e) {
    $code = (int) $e->getCode();
    if ($code < 400 || $code > 599) {
        $code = 500;
    }
    http_response_code($code);
    echo json_encode([
        'error' => $code >= 500 ? 'Break-glass operation failed.' : $e->getMessage(),
    ]);
}
