<?php

declare(strict_types=1);

/**
 * AJAX endpoint: create an ephemeral burn-after-reading secret for a ticket.
 *
 * Expects POST with CSRF token, tickets_id, recipient_ids (int or array), secret, optional ttl.
 * Returns JSON metadata + VaultLink URL (never echoes plaintext).
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\AuditLog;
use GlpiPlugin\Vault\Config as VaultConfig;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\RealtimeNotifier;
use GlpiPlugin\Vault\SecretStore;
use GlpiPlugin\Vault\VaultService;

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

    $ticketId = isset($_POST['tickets_id']) ? (int) $_POST['tickets_id'] : 0;
    $rawRecipients = $_POST['recipient_ids'] ?? ($_POST['users_id_recipient'] ?? []);
    $recipientIds = is_array($rawRecipients) ? array_map('intval', $rawRecipients) : [(int) $rawRecipients];
    $plaintext = isset($_POST['secret']) ? (string) $_POST['secret'] : '';
    $ttl = isset($_POST['ttl']) && $_POST['ttl'] !== '' ? (int) $_POST['ttl'] : null;

    global $DB;
    $config = new VaultConfig();
    $service = new VaultService(
        $config,
        new Crypto(),
        SecretStore::fromConfig($config, $DB),
        AuditLog::forDb($DB),
        $access,
        new RealtimeNotifier($config->isRealtimeEnabled())
    );

    $result = $service->createSecret(
        $ticketId,
        (int) \Session::getLoginUserID(),
        $recipientIds,
        $plaintext,
        $ttl
    );

    http_response_code(201);
    echo json_encode($result, JSON_THROW_ON_ERROR);
} catch (\Throwable $e) {
    $code = (int) $e->getCode();
    if ($code < 400 || $code > 599) {
        $code = 500;
    }
    http_response_code($code);
    echo json_encode([
        'error' => $code >= 500 ? 'Unable to create secret.' : $e->getMessage(),
    ]);
}
