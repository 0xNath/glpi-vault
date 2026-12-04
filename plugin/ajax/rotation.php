<?php

declare(strict_types=1);

/**
 * AJAX endpoint for Secret Expiration & Rotation Policy Tracker (zero-plaintext metadata only).
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\RotationTracker;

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
    $tracker = RotationTracker::forDb($DB);
    $action = trim((string) ($_POST['action'] ?? ''));

    if ($action === 'register') {
        $label = (string) ($_POST['label'] ?? '');
        $itemtype = (string) ($_POST['itemtype'] ?? 'Ticket');
        $itemsId = (int) ($_POST['items_id'] ?? 0);
        $interval = (int) ($_POST['rotation_interval_days'] ?? 90);
        $expiresAt = isset($_POST['expires_at']) && $_POST['expires_at'] !== '' ? (int) $_POST['expires_at'] : null;

        $result = $tracker->register($label, $itemtype, $itemsId, $userId, $interval, $expiresAt);
        http_response_code(201);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    if ($action === 'rotate') {
        $policyId = trim((string) ($_POST['policy_id'] ?? ''));
        if ($policyId === '') {
            throw new \InvalidArgumentException('Missing policy_id.', 400);
        }
        $result = $tracker->markRotated($policyId);
        http_response_code(200);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    if ($action === 'list') {
        $tracker->evaluateStatuses();
        $statusFilter = isset($_POST['status']) ? trim((string) $_POST['status']) : null;
        $rows = $tracker->listPolicies($statusFilter !== '' ? $statusFilter : null);
        http_response_code(200);
        echo json_encode(['policies' => $rows], JSON_THROW_ON_ERROR);
        exit;
    }

    throw new \InvalidArgumentException('Unsupported rotation tracker action.', 400);
} catch (\Throwable $e) {
    $code = (int) $e->getCode();
    if ($code < 400 || $code > 599) {
        $code = 500;
    }
    http_response_code($code);
    echo json_encode([
        'error' => $code >= 500 ? 'Rotation tracker operation failed.' : $e->getMessage(),
    ]);
}
