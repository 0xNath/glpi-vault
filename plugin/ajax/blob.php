<?php

declare(strict_types=1);

/**
 * AJAX endpoint for Ephemeral Encrypted File / Certificate Drop (burn-after-download).
 *
 * Actions (POST only, authenticated GLPI session + CSRF):
 * - upload:   AEAD-encrypt uploaded small binary file (.pem, .p12, .ovpn, .kdbx, SSH keys)
 * - download: atomically burn and stream decrypted binary payload to intended recipient
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\Config as VaultConfig;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\EncryptedBlob;
use GlpiPlugin\Vault\SecretStore;

include '../../../inc/includes.php';

header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

\Session::checkLoginUser();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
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
    $blobs = new EncryptedBlob($config, new Crypto(), SecretStore::fromConfig($config, $DB), $DB);

    $action = trim((string) ($_POST['action'] ?? ''));

    if ($action === 'upload') {
        header('Content-Type: application/json; charset=UTF-8');
        $ticketId = (int) ($_POST['tickets_id'] ?? 0);
        if (!$access->canAccessTicket($ticketId, $userId)) {
            throw new \RuntimeException('Access denied to the specified ticket.', 403);
        }

        $rawRecipients = $_POST['recipient_ids'] ?? [];
        $recipientIds = is_array($rawRecipients) ? array_map('intval', $rawRecipients) : [(int) $rawRecipients];

        if (!isset($_FILES['blob_file']) || !is_array($_FILES['blob_file']) || (int) ($_FILES['blob_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            throw new \InvalidArgumentException('Valid file upload is required.', 400);
        }

        $tmpPath = (string) $_FILES['blob_file']['tmp_name'];
        $rawBytes = @file_get_contents($tmpPath);
        if (!is_string($rawBytes)) {
            throw new \RuntimeException('Unable to read uploaded file.', 500);
        }

        $filename = (string) ($_FILES['blob_file']['name'] ?? 'secret.bin');
        $mimeType = (string) ($_FILES['blob_file']['type'] ?? 'application/octet-stream');
        $ttl = isset($_POST['ttl']) && $_POST['ttl'] !== '' ? (int) $_POST['ttl'] : null;

        $result = $blobs->store($ticketId, $userId, $recipientIds, $filename, $rawBytes, $mimeType, $ttl);
        http_response_code(201);
        echo json_encode($result, JSON_THROW_ON_ERROR);
        exit;
    }

    if ($action === 'download') {
        $blobId = trim((string) ($_POST['blob_id'] ?? ''));
        if ($blobId === '') {
            throw new \InvalidArgumentException('Missing blob_id.', 400);
        }

        $downloaded = $blobs->download($blobId, $userId);
        header('Content-Type: ' . $downloaded['mime_type']);
        header('Content-Disposition: attachment; filename="' . $downloaded['filename'] . '"');
        header('Content-Length: ' . strlen((string) $downloaded['payload']));
        header('X-Vault-SHA256: ' . $downloaded['sha256']);
        http_response_code(200);
        echo $downloaded['payload'];
        exit;
    }

    throw new \InvalidArgumentException('Unsupported encrypted blob action.', 400);
} catch (\Throwable $e) {
    header('Content-Type: application/json; charset=UTF-8');
    $code = (int) $e->getCode();
    if ($code < 400 || $code > 599) {
        $code = 500;
    }
    http_response_code($code);
    echo json_encode([
        'error' => $code >= 500 ? 'Encrypted blob operation failed.' : $e->getMessage(),
    ]);
}
