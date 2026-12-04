<?php

declare(strict_types=1);

/**
 * Native GLPI 11/12 Tabler Vault Workbench UI.
 *
 * Strictly authenticated (active GLPI session + Access::canUse()). Because all reveal
 * and download actions are strictly internal and session-authenticated, no unauthenticated
 * GLPI 12 Firewall::STRATEGY_NO_CHECK exemption is registered.
 *
 * Strict CSP compliant: zero inline scripts, zero inline styles, zero inline event handlers.
 * Zero plaintext in URL query parameters: share links carry only the opaque secret_id/blob_id.
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\AuditLog;
use GlpiPlugin\Vault\BreakGlassVault;
use GlpiPlugin\Vault\Config as VaultConfig;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\EncryptedBlob;
use GlpiPlugin\Vault\RotationTracker;
use GlpiPlugin\Vault\SecretStore;

include '../../../inc/includes.php';

\Session::checkLoginUser();

if (!Access::canUse()) {
    \Html::displayRightError();
}

global $DB, $CFG_GLPI;

$rootDoc = is_array($CFG_GLPI ?? null) && isset($CFG_GLPI['root_doc'])
    ? rtrim((string) $CFG_GLPI['root_doc'], '/')
    : '';

$config = new VaultConfig();
$currentUserId = (int) \Session::getLoginUserID();

// Guarded GLPI 11 CSRF token helper (Session::getNewCSRFToken was removed in GLPI 12).
$csrfToken = '';
if ((!defined('GLPI_VERSION') || version_compare((string) GLPI_VERSION, '12.0.0', '<'))
    && method_exists(\Session::class, 'getNewCSRFToken')) {
    $csrfToken = (string) \Session::getNewCSRFToken();
}

$auditRows = [];
$pendingBreakGlass = [];
$allBreakGlass = [];
$recentBlobs = [];
$rotationRows = [];

try {
    $audit = AuditLog::forDb($DB);
    $auditRows = $audit->listRecent(30);
} catch (\Throwable) {
    $auditRows = [];
}

try {
    $bgVault = new BreakGlassVault($config, new Crypto(), SecretStore::fromConfig($config, $DB), $DB);
    $pendingBreakGlass = $bgVault->listPending(null, 30);
    $allBreakGlass = $bgVault->listAll(30);
} catch (\Throwable) {
    $pendingBreakGlass = [];
    $allBreakGlass = [];
}

try {
    $blobs = new EncryptedBlob($config, new Crypto(), SecretStore::fromConfig($config, $DB), $DB);
    $recentBlobs = $blobs->listRecent(25);
} catch (\Throwable) {
    $recentBlobs = [];
}

try {
    $tracker = RotationTracker::forDb($DB);
    $tracker->evaluateStatuses();
    $rotationRows = $tracker->listPolicies(null, 50);
} catch (\Throwable) {
    $rotationRows = [];
}

$prefillTicket = isset($_GET['tickets_id']) ? max(0, (int) $_GET['tickets_id']) : 0;
$prefillRecipient = isset($_GET['recipient_id']) ? max(0, (int) $_GET['recipient_id']) : 0;
$prefillSecretId = isset($_GET['secret_id']) ? preg_replace('/[^A-Za-z0-9_-]/', '', (string) $_GET['secret_id']) : '';

$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

$statusBadge = static function (string $status): string {
    return match ($status) {
        'pending', 'active', 'unlocked' => 'bg-green-lt text-green',
        'awaiting_approval'             => 'bg-yellow-lt text-yellow',
        'read', 'burned'                => 'bg-blue-lt text-blue',
        'rotation_overdue'              => 'bg-orange-lt text-orange',
        'expired', 'revoked', 'rejected' => 'bg-red-lt text-red',
        default                         => 'bg-secondary-lt text-secondary',
    };
};

\Html::header('GLPI Vault Workbench', $_SERVER['PHP_SELF'], 'tools', 'plugins');

echo '<link rel="stylesheet" href="' . $esc($rootDoc . '/plugins/vault/public/css/vault.css') . '">';
echo '<script defer src="' . $esc($rootDoc . '/plugins/vault/public/js/vault.js') . '"></script>';

echo '<div class="container-xl py-3 vault-workbench" id="vault-workbench"'
    . ' data-root-doc="' . $esc($rootDoc) . '"'
    . ' data-csrf-token="' . $esc($csrfToken) . '"'
    . ' data-user-id="' . $esc($currentUserId) . '"'
    . ' data-max-blob-bytes="' . $esc($config->getMaxBlobBytes()) . '">';

// Header bar
echo '<div class="page-header d-print-none mb-3">';
echo '<div class="row align-items-center">';
echo '<div class="col">';
echo '<div class="page-pretitle">Zero-Plaintext Ephemeral Secret Exchange</div>';
echo '<h2 class="page-title"><i class="ti ti-shield-lock me-2"></i>GLPI Vault Workbench</h2>';
echo '</div>';
echo '<div class="col-auto ms-auto d-print-none">';
echo '<div class="btn-list">';
echo '<span class="badge bg-azure-lt text-azure"><i class="ti ti-lock me-1"></i>AEAD + Burn-After-Reading</span>';
echo '<a href="' . $esc($rootDoc . '/plugins/vault/front/config.php') . '" class="btn btn-outline-secondary btn-sm">'
    . '<i class="ti ti-settings me-1"></i>Configuration</a>';
echo '</div></div></div></div>';

// Live alert region
echo '<div id="vault-alert-region" class="mb-3" role="status" aria-live="polite"></div>';

// Navigation tabs
echo '<ul class="nav nav-tabs mb-3" id="vault-tabs" role="tablist">';
echo '<li class="nav-item" role="presentation">'
    . '<button class="nav-link active" type="button" data-vault-tab="share" role="tab">'
    . '<i class="ti ti-key me-1"></i>Create &amp; Reveal Secret</button></li>';
echo '<li class="nav-item" role="presentation">'
    . '<button class="nav-link" type="button" data-vault-tab="breakglass" role="tab">'
    . '<i class="ti ti-users me-1"></i>Break-Glass Approvals '
    . '<span class="badge bg-yellow-lt text-yellow ms-1">' . count($pendingBreakGlass) . '</span></button></li>';
echo '<li class="nav-item" role="presentation">'
    . '<button class="nav-link" type="button" data-vault-tab="blob" role="tab">'
    . '<i class="ti ti-file-certificate me-1"></i>Encrypted File Drop</button></li>';
echo '<li class="nav-item" role="presentation">'
    . '<button class="nav-link" type="button" data-vault-tab="audit" role="tab">'
    . '<i class="ti ti-history me-1"></i>Audit &amp; Rotation Tracker</button></li>';
echo '</ul>';

// =========================================================================
// TAB 1: Create & Reveal Secret (standard burn-after-read or 2-person break-glass)
// =========================================================================
echo '<div class="vault-tab-panel" data-vault-panel="share">';
echo '<div class="row row-cards">';

// Left: Create Secret / Break-Glass Share
echo '<div class="col-lg-7">';
echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-send me-2"></i>Create Ephemeral Secret</h3></div>';
echo '<div class="card-body">';
echo '<form id="vault-create-form" autocomplete="off">';

echo '<div class="row mb-3">';
echo '<div class="col-md-4"><label class="form-label" for="vault-ticket-id">GLPI Ticket ID</label>';
echo '<input class="form-control" id="vault-ticket-id" name="tickets_id" type="number" min="1" required value="' . ($prefillTicket > 0 ? $esc($prefillTicket) : '') . '" placeholder="e.g. 42"></div>';
echo '<div class="col-md-4"><label class="form-label" for="vault-recipients">Recipient User ID(s)</label>';
echo '<input class="form-control" id="vault-recipients" name="recipient_ids" type="text" required value="' . ($prefillRecipient > 0 ? $esc($prefillRecipient) : '') . '" placeholder="e.g. 12, 18"></div>';
echo '<div class="col-md-4"><label class="form-label" for="vault-ttl">TTL Expiration</label>';
echo '<select class="form-select" id="vault-ttl" name="ttl">';
foreach ([300 => '5 minutes', 900 => '15 minutes', 3600 => '1 hour', 14400 => '4 hours', 86400 => '24 hours'] as $sec => $lbl) {
    $sel = $sec === $config->getDefaultTtl() ? ' selected' : '';
    echo '<option value="' . $esc($sec) . '"' . $sel . '>' . $esc($lbl) . '</option>';
}
echo '</select></div>';
echo '</div>';

echo '<div class="mb-3">';
echo '<label class="form-label" for="vault-secret-input">Secret Plaintext (encrypted immediately, never logged)</label>';
echo '<textarea class="form-control vault-mono" id="vault-secret-input" name="secret" rows="4" required placeholder="Paste temporary password, API token, or recovery key..."></textarea>';
echo '</div>';

echo '<div class="mb-3">';
echo '<label class="form-check form-switch">';
echo '<input class="form-check-input" type="checkbox" id="vault-require-second" name="require_second_approver" value="1">';
echo '<span class="form-check-label">Require Two-Person Break-Glass Approval (2-of-2 dual custody)</span>';
echo '</label>';
echo '</div>';

echo '<div id="vault-breakglass-fields" class="vault-hidden border rounded p-3 mb-3">';
echo '<div class="row">';
echo '<div class="col-md-6"><label class="form-label" for="vault-bg-label">Break-Glass Label (non-sensitive)</label>';
echo '<input class="form-control" id="vault-bg-label" name="label" type="text" maxlength="120" placeholder="e.g. Prod DB Root Break-Glass"></div>';
echo '<div class="col-md-6"><label class="form-label" for="vault-bg-approvers">Authorized Second Approver ID(s)</label>';
echo '<input class="form-control" id="vault-bg-approvers" name="approver_ids" type="text" placeholder="e.g. 5, 9 (blank = any distinct user)"></div>';
echo '</div></div>';

echo '<div class="d-flex justify-content-end">';
echo '<button class="btn btn-primary" type="submit"><i class="ti ti-lock-plus me-1"></i>Seal Secret</button>';
echo '</div>';
echo '</form>';

// One-time share link result card (zero secret in URL!)
echo '<div id="vault-share-result" class="vault-hidden mt-3 alert alert-success">';
echo '<div class="d-flex align-items-center justify-content-between flex-wrap gap-2">';
echo '<div><strong><i class="ti ti-check me-1"></i>Secret sealed.</strong> Share this authenticated one-time link (contains only the opaque ID, never the secret):</div>';
echo '<button type="button" class="btn btn-sm btn-outline-success" id="vault-copy-link-btn"><i class="ti ti-copy me-1"></i>Copy One-Time Link</button>';
echo '</div>';
echo '<input type="text" readonly class="form-control form-control-sm mt-2 vault-mono" id="vault-share-link-output" value="">';
echo '</div>';

echo '</div></div></div>';

// Right: Reveal Burn-After-Reading Secret
echo '<div class="col-lg-5">';
echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-flame me-2"></i>Reveal &amp; Burn Secret</h3></div>';
echo '<div class="card-body">';
echo '<p class="text-secondary small">Revealing a secret atomically destroys its ciphertext. A second attempt will always fail.</p>';
echo '<form id="vault-reveal-form" autocomplete="off">';
echo '<div class="mb-3"><label class="form-label" for="vault-reveal-id">Secret ID</label>';
echo '<input class="form-control vault-mono" id="vault-reveal-id" name="secret_id" type="text" required value="' . $esc($prefillSecretId) . '" placeholder="vlt_..."></div>';
echo '<div class="mb-3"><label class="form-label" for="vault-reveal-token">Break-Glass Unlock Token (if 2-of-2)</label>';
echo '<input class="form-control vault-mono" id="vault-reveal-token" name="unlock_token" type="text" placeholder="Optional: bgt_..."></div>';
echo '<button class="btn btn-warning w-100" type="submit"><i class="ti ti-eye me-1"></i>Reveal Once &amp; Burn</button>';
echo '</form>';

echo '<div id="vault-reveal-output" class="vault-hidden mt-3">';
echo '<label class="form-label">Decrypted Secret (burned on server)</label>';
echo '<textarea readonly class="form-control vault-mono" id="vault-revealed-secret" rows="3"></textarea>';
echo '<button type="button" class="btn btn-sm btn-outline-primary mt-2" id="vault-copy-secret-btn"><i class="ti ti-copy me-1"></i>Copy Secret</button>';
echo '</div>';

echo '</div></div></div>';
echo '</div></div>';

// =========================================================================
// TAB 2: Pending Two-Person Break-Glass Approvals
// =========================================================================
echo '<div class="vault-tab-panel vault-hidden" data-vault-panel="breakglass">';
echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-shield-check me-2"></i>Pending Break-Glass Requests</h3></div>';
echo '<div class="table-responsive">';
echo '<table class="table table-vcenter card-table">';
echo '<thead><tr><th>Secret ID</th><th>Label</th><th>Ticket</th><th>Creator</th><th>Expires (UTC)</th><th>Status</th><th class="text-end">Action</th></tr></thead>';
echo '<tbody id="vault-breakglass-tbody">';
if ($allBreakGlass === []) {
    echo '<tr><td colspan="7" class="text-secondary text-center py-4">No break-glass requests recorded.</td></tr>';
} else {
    foreach ($allBreakGlass as $bg) {
        $isPending = ($bg['status'] ?? '') === BreakGlassVault::STATUS_AWAITING_APPROVAL;
        $isSelf = (int) ($bg['creator_id'] ?? 0) === $currentUserId;
        echo '<tr>';
        echo '<td class="vault-mono small">' . $esc($bg['secret_id']) . '</td>';
        echo '<td>' . $esc($bg['label'] !== '' ? $bg['label'] : '—') . '</td>';
        echo '<td>#' . $esc($bg['tickets_id']) . '</td>';
        echo '<td>User #' . $esc($bg['creator_id']) . '</td>';
        echo '<td class="small">' . $esc($bg['expires_at']) . '</td>';
        echo '<td><span class="badge ' . $esc($statusBadge((string) $bg['status'])) . '">' . $esc($bg['status']) . '</span></td>';
        echo '<td class="text-end">';
        if ($isPending && !$isSelf) {
            echo '<div class="btn-list justify-content-end">';
            echo '<button type="button" class="btn btn-sm btn-success" data-bg-action="approve" data-secret-id="' . $esc($bg['secret_id']) . '"><i class="ti ti-check me-1"></i>Approve</button>';
            echo '<button type="button" class="btn btn-sm btn-outline-danger" data-bg-action="reject" data-secret-id="' . $esc($bg['secret_id']) . '"><i class="ti ti-x me-1"></i>Reject</button>';
            echo '</div>';
        } elseif ($isPending && $isSelf) {
            echo '<span class="text-secondary small">Awaiting 2nd user</span>';
        } else {
            echo '<span class="text-secondary small">—</span>';
        }
        echo '</td></tr>';
    }
}
echo '</tbody></table></div></div>';

echo '<div id="vault-bg-unlock-box" class="vault-hidden mt-3 alert alert-info">';
echo '<div class="d-flex align-items-center justify-content-between flex-wrap gap-2">';
echo '<div><strong>Break-Glass Approved.</strong> Single-use unlock token (share with intended recipient):</div>';
echo '<button type="button" class="btn btn-sm btn-outline-info" id="vault-copy-bg-token-btn"><i class="ti ti-copy me-1"></i>Copy Token</button>';
echo '</div>';
echo '<input type="text" readonly class="form-control form-control-sm mt-2 vault-mono" id="vault-bg-token-output" value="">';
echo '</div>';
echo '</div>';

// =========================================================================
// TAB 3: Ephemeral Encrypted File / Certificate Drop
// =========================================================================
echo '<div class="vault-tab-panel vault-hidden" data-vault-panel="blob">';
echo '<div class="row row-cards">';
echo '<div class="col-lg-6">';
echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-upload me-2"></i>Upload Encrypted File / Certificate</h3></div>';
echo '<div class="card-body">';
echo '<p class="text-secondary small">Supports .pem, .p12, .ovpn, .kdbx, SSH keys up to ' . $esc((int) ($config->getMaxBlobBytes() / 1024)) . ' KiB. AEAD-encrypted with SHA-256 integrity verification and burn-after-download.</p>';
echo '<form id="vault-blob-form" enctype="multipart/form-data">';
echo '<div class="row mb-3">';
echo '<div class="col-md-6"><label class="form-label" for="vault-blob-ticket">Ticket ID</label>';
echo '<input class="form-control" id="vault-blob-ticket" name="tickets_id" type="number" min="1" required value="' . ($prefillTicket > 0 ? $esc($prefillTicket) : '') . '"></div>';
echo '<div class="col-md-6"><label class="form-label" for="vault-blob-recipients">Recipient User ID(s)</label>';
echo '<input class="form-control" id="vault-blob-recipients" name="recipient_ids" type="text" required value="' . ($prefillRecipient > 0 ? $esc($prefillRecipient) : '') . '" placeholder="e.g. 12"></div>';
echo '</div>';
echo '<div class="mb-3"><label class="form-label" for="vault-blob-file">Certificate / Key File</label>';
echo '<input class="form-control" id="vault-blob-file" name="blob_file" type="file" required></div>';
echo '<button class="btn btn-primary" type="submit"><i class="ti ti-lock-up me-1"></i>Encrypt &amp; Upload</button>';
echo '</form>';
echo '<div id="vault-blob-result" class="vault-hidden mt-3 alert alert-success"></div>';
echo '</div></div></div>';

echo '<div class="col-lg-6">';
echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-files me-2"></i>Recent Encrypted Drops (Metadata Only)</h3></div>';
echo '<div class="table-responsive">';
echo '<table class="table table-vcenter card-table">';
echo '<thead><tr><th>File</th><th>Size</th><th>Status</th><th class="text-end">Action</th></tr></thead>';
echo '<tbody>';
if ($recentBlobs === []) {
    echo '<tr><td colspan="4" class="text-secondary text-center py-4">No encrypted drops yet.</td></tr>';
} else {
    foreach ($recentBlobs as $blob) {
        echo '<tr>';
        echo '<td><div class="fw-medium">' . $esc($blob['filename']) . '</div><div class="text-secondary vault-mono small">' . $esc($blob['blob_id']) . '</div></td>';
        echo '<td class="small">' . $esc($blob['size_bytes']) . ' B</td>';
        echo '<td><span class="badge ' . $esc($statusBadge((string) $blob['status'])) . '">' . $esc($blob['status']) . '</span></td>';
        echo '<td class="text-end">';
        if (($blob['status'] ?? '') === EncryptedBlob::STATUS_PENDING) {
            echo '<button type="button" class="btn btn-sm btn-outline-primary" data-blob-download="' . $esc($blob['blob_id']) . '"><i class="ti ti-download me-1"></i>Burn &amp; Download</button>';
        } else {
            echo '<span class="text-secondary small">—</span>';
        }
        echo '</td></tr>';
    }
}
echo '</tbody></table></div></div></div>';
echo '</div></div>';

// =========================================================================
// TAB 4: Zero-Plaintext Audit & Rotation Policy Tracker
// =========================================================================
echo '<div class="vault-tab-panel vault-hidden" data-vault-panel="audit">';
echo '<div class="card mb-3">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-refresh-alert me-2"></i>Secret Rotation Policies (Zero-Plaintext Metadata)</h3></div>';
echo '<div class="table-responsive">';
echo '<table class="table table-vcenter card-table">';
echo '<thead><tr><th>Label</th><th>Linked Asset</th><th>Owner</th><th>Rotation Due (UTC)</th><th>Status</th><th class="text-end">Action</th></tr></thead>';
echo '<tbody>';
if ($rotationRows === []) {
    echo '<tr><td colspan="6" class="text-secondary text-center py-4">No rotation policies tracked yet.</td></tr>';
} else {
    foreach ($rotationRows as $rot) {
        echo '<tr>';
        echo '<td class="fw-medium">' . $esc($rot['label']) . '</td>';
        echo '<td>' . $esc($rot['itemtype']) . ' #' . $esc($rot['items_id']) . '</td>';
        echo '<td>User #' . $esc($rot['owner_id']) . '</td>';
        echo '<td class="small">' . $esc($rot['rotation_due_at']) . '</td>';
        echo '<td><span class="badge ' . $esc($statusBadge((string) $rot['status'])) . '">' . $esc($rot['status']) . '</span></td>';
        echo '<td class="text-end">';
        echo '<button type="button" class="btn btn-sm btn-outline-success" data-rotation-action="rotate" data-policy-id="' . $esc($rot['policy_id']) . '"><i class="ti ti-rotate me-1"></i>Mark Rotated</button>';
        echo '</td></tr>';
    }
}
echo '</tbody></table></div></div>';

echo '<div class="card">';
echo '<div class="card-header"><h3 class="card-title"><i class="ti ti-list-details me-2"></i>Recent Ephemeral Secret Audit (Zero Plaintext)</h3></div>';
echo '<div class="table-responsive">';
echo '<table class="table table-vcenter card-table">';
echo '<thead><tr><th>Secret ID</th><th>Ticket</th><th>Sender</th><th>Created (UTC)</th><th>Expires (UTC)</th><th>Status</th></tr></thead>';
echo '<tbody>';
if ($auditRows === []) {
    echo '<tr><td colspan="6" class="text-secondary text-center py-4">No secret exchanges logged yet.</td></tr>';
} else {
    foreach ($auditRows as $row) {
        echo '<tr>';
        echo '<td class="vault-mono small">' . $esc($row['secret_id']) . '</td>';
        echo '<td>#' . $esc($row['tickets_id']) . '</td>';
        echo '<td>User #' . $esc($row['users_id_sender']) . '</td>';
        echo '<td class="small">' . $esc($row['created_at']) . '</td>';
        echo '<td class="small">' . $esc($row['expires_at']) . '</td>';
        echo '<td><span class="badge ' . $esc($statusBadge((string) $row['status'])) . '">' . $esc($row['status']) . '</span></td>';
        echo '</tr>';
    }
}
echo '</tbody></table></div></div>';
echo '</div>';

echo '</div>'; // .vault-workbench

\Html::footer();
