<?php

declare(strict_types=1);

/**
 * GLPI 12 runtime compatibility regression test for glpi-vault.
 *
 * Simulates GLPI 12.0.2 where Glpi\Plugin\Hooks::CSRF_COMPLIANT was removed.
 */

namespace Glpi\Plugin {
    if (!class_exists(Hooks::class)) {
        class Hooks
        {
            public const SECURED_CONFIGS = 'secured_configs';
            public const CONFIG_PAGE     = 'config_page';
            public const POST_INIT       = 'post_init';
        }
    }
}

namespace {
    if (!class_exists('Config', false)) {
        final class Config
        {
            /** @var array<string, array<string, mixed>> */
            public static array $store = [];

            /** @return array<string, mixed> */
            public static function getConfigurationValues(string $context): array
            {
                return self::$store[$context] ?? [];
            }

            /** @param array<string, mixed> $values */
            public static function setConfigurationValues(string $context, array $values): void
            {
                self::$store[$context] = array_merge(self::$store[$context] ?? [], $values);
            }
        }
    }

    if (!class_exists('GLPIKey', false)) {
        final class GLPIKey
        {
            public function decrypt(?string $value): ?string
            {
                if ($value === null || $value === '') {
                    return $value;
                }
                return str_starts_with($value, 'ENC:') ? substr($value, 4) : '';
            }
        }
    }

    require_once __DIR__ . '/bootstrap.php';
    require_once dirname(__DIR__) . '/setup.php';

    assert(!defined(\Glpi\Plugin\Hooks::class . '::CSRF_COMPLIANT'), 'Test must simulate GLPI 12 without CSRF_COMPLIANT');

    global $PLUGIN_HOOKS;
    $PLUGIN_HOOKS = [];

    plugin_init_vault();

    if (($PLUGIN_HOOKS['secured_configs']['vault'] ?? null) !== ['valkey_password']) {
        fwrite(STDERR, "FAIL: secured_configs not registered on GLPI 12\n");
        exit(1);
    }
    if (isset($PLUGIN_HOOKS['csrf_compliant']['vault'])) {
        fwrite(STDERR, "FAIL: csrf_compliant should not be registered when Hooks::CSRF_COMPLIANT is undefined\n");
        exit(1);
    }

    $meta = plugin_version_vault();
    if (($meta['requirements']['glpi']['min'] ?? '') !== '11.0.0' || version_compare((string) ($meta['requirements']['glpi']['max'] ?? '0'), '12.0.99', '<')) {
        fwrite(STDERR, "FAIL: invalid GLPI version requirements\n");
        exit(1);
    }

    // SECURED_CONFIGS values encrypted at rest by GLPIKey must be decrypted on Config load,
    // while plaintext values fall back gracefully.
    \Config::setConfigurationValues(\GlpiPlugin\Vault\Config::CONTEXT, [
        'valkey_password' => 'ENC:valkey-super-secret',
        'valkey_host'     => 'valkey.internal',
    ]);
    $cfg = new \GlpiPlugin\Vault\Config();
    if ($cfg->get('valkey_password') !== 'valkey-super-secret') {
        fwrite(STDERR, "FAIL: valkey_password was not decrypted via GLPIKey\n");
        exit(1);
    }
    if ($cfg->get('valkey_host') !== 'valkey.internal') {
        fwrite(STDERR, "FAIL: non-secured config value altered\n");
        exit(1);
    }
    \Config::setConfigurationValues(\GlpiPlugin\Vault\Config::CONTEXT, [
        'valkey_password' => 'plaintext-valkey-pass',
    ]);
    $cfgPlain = new \GlpiPlugin\Vault\Config();
    if ($cfgPlain->get('valkey_password') !== 'plaintext-valkey-pass') {
        fwrite(STDERR, "FAIL: plaintext fallback failed for valkey_password\n");
        exit(1);
    }

    echo "OK: glpi12_compat_test (vault)\n";
}
