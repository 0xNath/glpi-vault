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

    echo "OK: glpi12_compat_test (vault)\n";
}
