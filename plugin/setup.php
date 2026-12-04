<?php

/**
 * glpi-vault: ephemeral burn-after-reading secret exchange plugin for GLPI 11 and 12.
 *
 * Companion to glpi-documentaliste and glpi-realtime. Plaintext secrets are never stored
 * in MariaDB or written to logs: every secret is AEAD-encrypted with a per-secret key
 * derived from GLPIKey and atomically burned on first read.
 *
 * @license GPL-3.0-or-later
 */

use Glpi\Plugin\Hooks;
use GlpiPlugin\Vault\Access;

define('PLUGIN_VAULT_VERSION', '0.2.0');
define('PLUGIN_VAULT_MIN_GLPI', '11.0.0');
define('PLUGIN_VAULT_MAX_GLPI', '12.0.99');

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Vault\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $file = __DIR__ . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

/**
 * @return array<string, mixed>
 */
function plugin_version_vault(): array
{
    return [
        'name'         => 'Vault',
        'version'      => PLUGIN_VAULT_VERSION,
        'author'       => 'glpi-vault contributors',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => 'https://github.com/0xNath/glpi-vault',
        'requirements' => [
            'glpi' => ['min' => PLUGIN_VAULT_MIN_GLPI, 'max' => PLUGIN_VAULT_MAX_GLPI],
            'php'  => ['min' => '8.2'],
        ],
    ];
}

function plugin_vault_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, '8.2.0', '<')) {
        echo 'PHP 8.2 or higher is required for glpi-vault.';
        return false;
    }

    if (!extension_loaded('sodium') && !extension_loaded('openssl')) {
        echo 'Either the PHP "sodium" or "openssl" extension is required for AEAD encryption.';
        return false;
    }

    return true;
}

/**
 * @param bool $verbose
 */
function plugin_vault_check_config($verbose = false): bool
{
    return true;
}

function plugin_init_vault(): void
{
    global $PLUGIN_HOOKS;

    // CSRF compliance for GLPI 11 (constant removed in GLPI 12 where Sec-Fetch-Site is built-in).
    if (defined(Hooks::class . '::CSRF_COMPLIANT')) {
        $PLUGIN_HOOKS[Hooks::CSRF_COMPLIANT]['vault'] = true;
    }

    // Valkey password encrypted with GLPI's key (and re-encrypted by glpi:security:changekey).
    // Registered before the try wrapper so it can never be skipped.
    $PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['vault'] = ['valkey_password'];

    // Fail-open initialization: never allow a transient opcache mismatch or backend error
    // during init to cause GLPI to permanently deactivate the plugin.
    try {
        if (class_exists('Session') && Session::haveRight('config', UPDATE)) {
            $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['vault'] = 'front/config.php';
        }

        if (class_exists('Plugin') && Plugin::isPluginActive('vault') && Access::canUse()) {
            $PLUGIN_HOOKS[Hooks::POST_INIT]['vault'] = static function (): void {
                // Reserved for lightweight per-request initialization.
            };
        }
    } catch (\Throwable) {
        // Fail open: GLPI continues unaffected.
    }
}
