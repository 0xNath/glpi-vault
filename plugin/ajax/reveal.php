<?php

declare(strict_types=1);

/**
 * AJAX endpoint: reveal and atomically burn an ephemeral secret.
 *
 * Expects POST with CSRF token and secret_id.
 * Enforces login, CSRF, ticket can(READ), and strict intended recipient check.
 * Sets strict no-store/no-cache headers. Second reveal always returns 410 Gone.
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

    $secretId = isset($_POST['secret_id']) ? trim((string) $_POST['secret_id']) : '';
    if ($secretId === '') {
        throw new \InvalidArgumentException('Missing secret_id.', 400);
    }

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

    $result = $service->revealSecret($secretId, (int) \Session::getLoginUserID());

    http_response_code(200);
    echo json_encode($result, JSON_THROW_ON_ERROR);
} catch (\Throwable $e) {
    $code = (int) $e->getCode();
    if ($code < 400 || $code > 599) {
        $code = 500;
    }
    http_response_code($code);
    echo json_encode([
        'error' => $code >= 500 ? 'Unable to reveal secret.' : $e->getMessage(),
    ]);
}
