<?php

declare(strict_types=1);

/**
 * Configuration page for glpi-vault (Setup > Plugins > Vault).
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Config as VaultConfig;

include '../../../inc/includes.php';

\Session::checkRight('config', UPDATE);

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['save_vault_config'])) {
    if ((!defined('GLPI_VERSION') || version_compare((string) GLPI_VERSION, '12.0.0', '<')) && method_exists(\Session::class, 'checkCSRF')) {
        \Session::checkCSRF($_POST);
    }
    VaultConfig::save($_POST);
    \Session::addMessageAfterRedirect('Vault configuration saved.', false, INFO);
    \Html::back();
}

$settings = (new VaultConfig())->all();

\Html::header('Vault', $_SERVER['PHP_SELF'], 'config', 'plugins');

$esc = static fn (mixed $v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

echo '<div class="container-xl py-3">';
echo '<form method="post" action="' . $esc($_SERVER['PHP_SELF']) . '">';
if ((!defined('GLPI_VERSION') || version_compare((string) GLPI_VERSION, '12.0.0', '<')) && method_exists(\Session::class, 'getNewCSRFToken')) {
    echo \Html::hidden('_glpi_csrf_token', ['value' => \Session::getNewCSRFToken()]);
}
echo '<div class="card">';
echo '<div class="card-header d-flex justify-content-between align-items-center">';
echo '<h3 class="card-title mb-0">GLPI Vault Configuration</h3>';
echo '<a class="btn btn-outline-primary btn-sm" href="vault.php"><i class="ti ti-shield-lock me-1"></i>Open Vault Workbench</a>';
echo '</div>';
echo '<div class="card-body">';

echo '<div class="mb-3"><label class="form-label">Storage backend</label>';
echo '<select class="form-select" name="backend">';
foreach (VaultConfig::ALLOWED_BACKENDS as $backend) {
    $sel = $settings['backend'] === $backend ? ' selected' : '';
    echo '<option value="' . $esc($backend) . '"' . $sel . '>' . $esc(strtoupper($backend)) . '</option>';
}
echo '</select></div>';

echo '<div class="row mb-3">';
echo '<div class="col-md-6"><label class="form-label">Valkey host</label>';
echo '<input class="form-control" type="text" name="valkey_host" value="' . $esc($settings['valkey_host']) . '"></div>';
echo '<div class="col-md-3"><label class="form-label">Valkey port</label>';
echo '<input class="form-control" type="number" name="valkey_port" value="' . $esc($settings['valkey_port']) . '"></div>';
echo '<div class="col-md-3"><label class="form-label">Valkey DB</label>';
echo '<input class="form-control" type="number" name="valkey_db" value="' . $esc($settings['valkey_db']) . '"></div>';
echo '</div>';

echo '<div class="row mb-3">';
echo '<div class="col-md-6"><label class="form-label">Valkey password (leave blank to keep current)</label>';
echo '<input class="form-control" type="password" name="valkey_password" value="" autocomplete="new-password"></div>';
echo '<div class="col-md-6"><label class="form-label">Valkey key prefix</label>';
echo '<input class="form-control" type="text" name="valkey_prefix" value="' . $esc($settings['valkey_prefix']) . '"></div>';
echo '</div>';

echo '<div class="row mb-3">';
echo '<div class="col-md-4"><label class="form-label">Default TTL (seconds)</label>';
echo '<input class="form-control" type="number" min="60" max="86400" name="default_ttl" value="' . $esc($settings['default_ttl']) . '"></div>';
echo '<div class="col-md-4"><label class="form-label">Min TTL (seconds)</label>';
echo '<input class="form-control" type="number" min="60" max="86400" name="min_ttl" value="' . $esc($settings['min_ttl']) . '"></div>';
echo '<div class="col-md-4"><label class="form-label">Max TTL (seconds)</label>';
echo '<input class="form-control" type="number" min="60" max="86400" name="max_ttl" value="' . $esc($settings['max_ttl']) . '"></div>';
echo '</div>';

echo '<div class="row mb-3">';
echo '<div class="col-md-6"><label class="form-label">Max encrypted file drop size (bytes, default 262144 = 256 KiB)</label>';
echo '<input class="form-control" type="number" min="1024" max="1048576" name="max_blob_bytes" value="' . $esc($settings['max_blob_bytes']) . '"></div>';
echo '<div class="col-md-6"><label class="form-label">Default rotation interval (days)</label>';
echo '<input class="form-control" type="number" min="1" max="3650" name="default_rotation_days" value="' . $esc($settings['default_rotation_days']) . '"></div>';
echo '</div>';

$rtChecked = ((int) $settings['realtime_notifications'] === 1) ? ' checked' : '';
echo '<div class="form-check mb-2">';
echo '<input type="hidden" name="realtime_notifications" value="0">';
echo '<input class="form-check-input" type="checkbox" id="vault_rt" name="realtime_notifications" value="1"' . $rtChecked . '>';
echo '<label class="form-check-label" for="vault_rt">Publish burn &amp; rotation notifications to glpi-realtime (fail-open)</label>';
echo '</div>';

$siemChecked = ((int) $settings['siem_bridge_enabled'] === 1) ? ' checked' : '';
echo '<div class="form-check mb-3">';
echo '<input type="hidden" name="siem_bridge_enabled" value="0">';
echo '<input class="form-check-input" type="checkbox" id="vault_siem" name="siem_bridge_enabled" value="1"' . $siemChecked . '>';
echo '<label class="form-check-label" for="vault_siem">Emit zero-plaintext break-glass audit events to glpi-siem-bridge (fail-open)</label>';
echo '</div>';

echo '</div>';
echo '<div class="card-footer text-end">';
echo '<button class="btn btn-primary" type="submit" name="save_vault_config" value="1">Save</button>';
echo '</div></div></form></div>';

\Html::footer();
