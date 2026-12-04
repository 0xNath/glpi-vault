<?php

/**
 * Install and uninstall hooks for glpi-vault.
 *
 * @license GPL-3.0-or-later
 */

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\AuditLog;
use GlpiPlugin\Vault\BreakGlassVault;
use GlpiPlugin\Vault\Config as VaultConfig;
use GlpiPlugin\Vault\EncryptedBlob;
use GlpiPlugin\Vault\RotationTracker;
use GlpiPlugin\Vault\SecretStore;
use GlpiPlugin\Vault\VaultService;

function plugin_vault_install(): bool
{
    global $DB;

    // Store default configuration values once; keep existing values on upgrade.
    if (class_exists('Config')) {
        $current = \Config::getConfigurationValues(VaultConfig::CONTEXT);
        $missing = array_diff_key(VaultConfig::DEFAULTS, $current);
        if ($missing !== []) {
            \Config::setConfigurationValues(VaultConfig::CONTEXT, $missing);
        }
    }

    Access::install();

    $charset   = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();
    $sign      = DBConnection::getDefaultPrimaryKeySignOption();

    // Zero-plaintext audit log: never stores secret plaintext or ciphertext.
    if (!$DB->tableExists(AuditLog::TABLE)) {
        $DB->doQuery(
            "CREATE TABLE `" . AuditLog::TABLE . "` (
                `id`                 INT {$sign} NOT NULL AUTO_INCREMENT,
                `secret_id`          VARCHAR(64) NOT NULL,
                `tickets_id`         INT {$sign} NOT NULL DEFAULT 0,
                `users_id_sender`    INT {$sign} NOT NULL DEFAULT 0,
                `users_id_recipient` INT {$sign} NOT NULL DEFAULT 0,
                `recipient_ids`      TEXT NULL DEFAULT NULL COMMENT 'JSON array of intended recipient user IDs',
                `created_at`         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `expires_at`         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `read_at`            TIMESTAMP NULL DEFAULT NULL,
                `read_by`            INT {$sign} NULL DEFAULT NULL,
                `status`             VARCHAR(16) NOT NULL DEFAULT 'pending' COMMENT 'pending | read | expired | revoked',
                PRIMARY KEY (`id`),
                UNIQUE KEY `secret_id` (`secret_id`),
                KEY `ticket_created` (`tickets_id`, `created_at`),
                KEY `status_expires` (`status`, `expires_at`),
                KEY `recipient_status` (`users_id_recipient`, `status`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC"
        );
    }

    // Ephemeral AEAD-encrypted secret store (used when backend=db or auto fallback).
    // Rows are atomically deleted on first read or purged upon TTL expiration.
    if (!$DB->tableExists(SecretStore::TABLE)) {
        $DB->doQuery(
            "CREATE TABLE `" . SecretStore::TABLE . "` (
                `secret_id`  VARCHAR(64) NOT NULL,
                `envelope`   MEDIUMTEXT NOT NULL COMMENT 'AEAD ciphertext JSON envelope (never plaintext)',
                `expires_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (`secret_id`),
                KEY `expires_at` (`expires_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC"
        );
    }

    // Two-person break-glass dual-custody metadata (zero plaintext, zero ciphertext).
    if (!$DB->tableExists(BreakGlassVault::TABLE)) {
        $DB->doQuery(
            "CREATE TABLE `" . BreakGlassVault::TABLE . "` (
                `id`                      INT {$sign} NOT NULL AUTO_INCREMENT,
                `secret_id`               VARCHAR(64) NOT NULL,
                `tickets_id`              INT {$sign} NOT NULL DEFAULT 0,
                `label`                   VARCHAR(128) NOT NULL DEFAULT '',
                `creator_id`              INT {$sign} NOT NULL DEFAULT 0,
                `recipient_ids`           TEXT NOT NULL COMMENT 'JSON array of intended recipient user IDs',
                `approver_ids`            TEXT NOT NULL COMMENT 'JSON array of authorized second approver user IDs',
                `require_second_approver` TINYINT(1) NOT NULL DEFAULT 1,
                `approved_by`             INT {$sign} NULL DEFAULT NULL,
                `approved_at`             TIMESTAMP NULL DEFAULT NULL,
                `burned_by`               INT {$sign} NULL DEFAULT NULL,
                `burned_at`               TIMESTAMP NULL DEFAULT NULL,
                `created_at`              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `expires_at`              TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `unlock_token_hash`       CHAR(64) NULL DEFAULT NULL COMMENT 'SHA-256 hash of single-use unlock token',
                `status`                  VARCHAR(24) NOT NULL DEFAULT 'awaiting_approval',
                PRIMARY KEY (`id`),
                UNIQUE KEY `secret_id` (`secret_id`),
                KEY `status_expires` (`status`, `expires_at`),
                KEY `ticket_status` (`tickets_id`, `status`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC"
        );
    }

    // Ephemeral encrypted file/certificate drop metadata (zero plaintext, zero payload bytes).
    if (!$DB->tableExists(EncryptedBlob::TABLE)) {
        $DB->doQuery(
            "CREATE TABLE `" . EncryptedBlob::TABLE . "` (
                `id`              INT {$sign} NOT NULL AUTO_INCREMENT,
                `blob_id`         VARCHAR(64) NOT NULL,
                `tickets_id`      INT {$sign} NOT NULL DEFAULT 0,
                `users_id_sender` INT {$sign} NOT NULL DEFAULT 0,
                `recipient_ids`   TEXT NOT NULL COMMENT 'JSON array of intended recipient user IDs',
                `filename`        VARCHAR(128) NOT NULL,
                `mime_type`       VARCHAR(128) NOT NULL DEFAULT 'application/octet-stream',
                `size_bytes`      INT UNSIGNED NOT NULL DEFAULT 0,
                `sha256`          CHAR(64) NOT NULL,
                `created_at`      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `expires_at`      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `downloaded_by`   INT {$sign} NULL DEFAULT NULL,
                `downloaded_at`   TIMESTAMP NULL DEFAULT NULL,
                `status`          VARCHAR(16) NOT NULL DEFAULT 'pending',
                PRIMARY KEY (`id`),
                UNIQUE KEY `blob_id` (`blob_id`),
                KEY `status_expires` (`status`, `expires_at`),
                KEY `ticket_created` (`tickets_id`, `created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC"
        );
    }

    // Secret expiration & rotation policy metadata tracker (zero secret bytes).
    if (!$DB->tableExists(RotationTracker::TABLE)) {
        $DB->doQuery(
            "CREATE TABLE `" . RotationTracker::TABLE . "` (
                `id`                     INT {$sign} NOT NULL AUTO_INCREMENT,
                `policy_id`              VARCHAR(64) NOT NULL,
                `secret_id`              VARCHAR(64) NULL DEFAULT NULL,
                `label`                  VARCHAR(128) NOT NULL,
                `itemtype`               VARCHAR(64) NOT NULL DEFAULT 'Ticket',
                `items_id`               INT {$sign} NOT NULL DEFAULT 0,
                `owner_id`               INT {$sign} NOT NULL DEFAULT 0,
                `rotation_interval_days` INT UNSIGNED NOT NULL DEFAULT 90,
                `created_at`             TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `rotation_due_at`        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                `expires_at`             TIMESTAMP NULL DEFAULT NULL,
                `last_rotated_at`        TIMESTAMP NULL DEFAULT NULL,
                `status`                 VARCHAR(24) NOT NULL DEFAULT 'active',
                PRIMARY KEY (`id`),
                UNIQUE KEY `policy_id` (`policy_id`),
                KEY `status_due` (`status`, `rotation_due_at`),
                KEY `item_ref` (`itemtype`, `items_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation} ROW_FORMAT=DYNAMIC"
        );
    }

    if (class_exists('CronTask')) {
        \CronTask::register(VaultService::class, 'vaultpurge', 5 * MINUTE_TIMESTAMP, [
            'comment' => 'Vault: purge expired ephemeral ciphertexts and mark expired audit entries',
            'mode'    => \CronTask::MODE_EXTERNAL,
            'param'   => 90,
        ]);
    }

    return true;
}

function plugin_vault_uninstall(): bool
{
    global $DB;

    foreach ([
        SecretStore::TABLE,
        AuditLog::TABLE,
        BreakGlassVault::TABLE,
        EncryptedBlob::TABLE,
        RotationTracker::TABLE,
    ] as $table) {
        if ($DB->tableExists($table)) {
            $DB->doQuery("DROP TABLE `{$table}`");
        }
    }

    if (class_exists('Config')) {
        \Config::deleteConfigurationValues(VaultConfig::CONTEXT, array_keys(VaultConfig::DEFAULTS));
    }

    Access::uninstall();

    if (class_exists('CronTask')) {
        \CronTask::unregister('vault');
    }

    return true;
}
