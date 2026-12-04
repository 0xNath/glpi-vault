<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\BreakGlassVault (2-of-2 dual-custody unlock).
 *
 * Covers:
 * - Full 2-of-2 lifecycle (sealed -> approve -> single-use unlock token -> burn-after-read)
 * - Self-approval rejection (creator_id === approver_id)
 * - Unauthorized / wrong approver rejection
 * - Expired approval window
 * - Wrong recipient / invalid unlock token does NOT burn ciphertext
 * - Approver rejection destroys ciphertext
 * - Zero-plaintext invariant across metadata and glpi-siem-bridge events
 * - Optional single-custody mode (require_second_approver = false)
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\BreakGlassVault;
use GlpiPlugin\Vault\Config;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\RealtimeNotifier;
use GlpiPlugin\Vault\SecretStore;

echo "Running break_glass_test.php\n";

function make_breakglass(int &$clock, array &$siemEvents, ?callable $approverChecker = null): array
{
    $clockFn = static function () use (&$clock): int {
        return $clock;
    };
    $config = new Config(['default_ttl' => 600, 'min_ttl' => 60, 'max_ttl' => 3600]);
    $crypto = new Crypto(random_bytes(32));
    $store = SecretStore::inMemory($clockFn);
    $siemLogger = static function (string $event, array $payload) use (&$siemEvents): void {
        $siemEvents[] = ['event' => $event, 'payload' => $payload];
    };
    $notifier = new RealtimeNotifier(true, static function (array $e): void {
    });

    $vault = new BreakGlassVault(
        $config,
        $crypto,
        $store,
        null,
        $approverChecker,
        $siemLogger,
        $notifier,
        $clockFn
    );

    return [$vault, $store];
}

vault_test('2-of-2 lifecycle: sealed until approved, single-use token, burn-after-read, zero plaintext in SIEM', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault] = make_breakglass($now, $siem);

    $secret = 'DR-Root-BreakGlass!#2026-Key';
    $created = $vault->create(42, 10, [30], [20, 21], $secret, true, 600, 'Prod DR Root');

    assert_same(BreakGlassVault::STATUS_AWAITING_APPROVAL, $created['status']);
    assert_false(isset($created['unlock_token']), 'Unlock token must not be issued before second approval');
    assert_false(str_contains(json_encode($created, JSON_THROW_ON_ERROR), $secret), 'Create response must never contain plaintext');

    // Reveal before approval MUST fail with 403.
    assert_throws(\RuntimeException::class, static fn () => $vault->reveal($created['secret_id'], 30, 'bgt_fake'), 403);

    // Distinct authorized approver (20) approves within TTL.
    $now += 30;
    $approved = $vault->approve($created['secret_id'], 20);
    assert_same(BreakGlassVault::STATUS_UNLOCKED, $approved['status']);
    assert_same(20, $approved['approved_by']);
    assert_true(is_string($approved['unlock_token']) && str_starts_with($approved['unlock_token'], 'bgt_'));

    // Intended recipient (30) reveals and burns using single-use unlock token.
    $now += 10;
    $revealed = $vault->reveal($created['secret_id'], 30, $approved['unlock_token']);
    assert_same($secret, $revealed['secret']);
    assert_same(BreakGlassVault::STATUS_BURNED, $revealed['status']);
    assert_same(30, $revealed['burned_by']);

    // Second reveal MUST fail with 410 Gone (burn-after-reading).
    assert_throws(\RuntimeException::class, static fn () => $vault->reveal($created['secret_id'], 30, $approved['unlock_token']), 410);

    // Zero-plaintext invariant across all metadata and SIEM events.
    assert_false(str_contains(json_encode($vault->allMemoryRecords(), JSON_THROW_ON_ERROR), $secret), 'Metadata MUST NEVER contain plaintext');
    assert_false(str_contains(json_encode($siem, JSON_THROW_ON_ERROR), $secret), 'SIEM events MUST NEVER contain plaintext');

    $eventNames = array_map(static fn (array $e): string => $e['event'], $siem);
    assert_true(in_array(BreakGlassVault::SIEM_EVENT_CREATED, $eventNames, true));
    assert_true(in_array(BreakGlassVault::SIEM_EVENT_APPROVED, $eventNames, true));
    assert_true(in_array(BreakGlassVault::SIEM_EVENT_BURNED, $eventNames, true));
});

vault_test('Self-approval (creator_id === approver_id) is strictly rejected and logged to SIEM', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault] = make_breakglass($now, $siem);

    // Creator (10) cannot be the sole designated approver.
    assert_throws(\InvalidArgumentException::class, static fn () => $vault->create(42, 10, [30], [10], 'SecretA', true, 600), 400);

    // Even when approver list is open ([]), creator (10) cannot self-approve!
    $created = $vault->create(42, 10, [30], [], 'SecretB', true, 600, 'DB Root');
    assert_throws(\RuntimeException::class, static fn () => $vault->approve($created['secret_id'], 10), 403);

    $lastEvent = end($siem);
    assert_same(BreakGlassVault::SIEM_EVENT_SELF_APPROVAL_DENIED, $lastEvent['event']);
    assert_same(10, $lastEvent['payload']['actor_id']);
});

vault_test('Wrong / unauthorized approver is rejected without unlocking', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault] = make_breakglass($now, $siem, static fn (int $uid, int $tid): bool => $uid !== 99);

    $created = $vault->create(42, 10, [30], [20], 'SecretOnlyFor20', true, 600);

    // User 25 is not in designated approver_ids [20] -> 403.
    assert_throws(\RuntimeException::class, static fn () => $vault->approve($created['secret_id'], 25), 403);

    // Record stays awaiting_approval; user 20 can still approve.
    $approved = $vault->approve($created['secret_id'], 20);
    assert_same(BreakGlassVault::STATUS_UNLOCKED, $approved['status']);
});

vault_test('Expired approval window rejects approval (410) and burns ciphertext', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault, $store] = make_breakglass($now, $siem);

    $created = $vault->create(42, 10, [30], [20], 'ExpiringBreakGlass', true, 120);
    $now += 121;

    assert_throws(\RuntimeException::class, static fn () => $vault->approve($created['secret_id'], 20), 410);

    $record = $vault->findBySecretId($created['secret_id']);
    assert_same(BreakGlassVault::STATUS_EXPIRED, $record['status']);
    assert_same(null, $store->consume($created['secret_id']), 'Expired ciphertext must be removed from store');
});

vault_test('Wrong recipient or bad unlock token fails (403) without burning secret', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault] = make_breakglass($now, $siem);

    $created = $vault->create(42, 10, [30], [20], 'SafeUntilValidToken', true, 600);
    $approved = $vault->approve($created['secret_id'], 20);

    // Wrong recipient (20 is approver, not recipient 30) -> 403.
    assert_throws(\RuntimeException::class, static fn () => $vault->reveal($created['secret_id'], 20, $approved['unlock_token']), 403);

    // Wrong unlock token -> 403.
    assert_throws(\RuntimeException::class, static fn () => $vault->reveal($created['secret_id'], 30, 'bgt_wrong_token'), 403);

    // Legitimate recipient with valid token STILL succeeds because invalid attempts did not burn it.
    $revealed = $vault->reveal($created['secret_id'], 30, $approved['unlock_token']);
    assert_same('SafeUntilValidToken', $revealed['secret']);
});

vault_test('Approver rejection destroys sealed ciphertext immediately', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault, $store] = make_breakglass($now, $siem);

    $created = $vault->create(42, 10, [30], [20], 'RejectedSecret', true, 600);
    $rejected = $vault->reject($created['secret_id'], 20, 'Unscheduled change');

    assert_same(BreakGlassVault::STATUS_REJECTED, $rejected['status']);
    assert_same(null, $store->consume($created['secret_id']));
    assert_throws(\RuntimeException::class, static fn () => $vault->approve($created['secret_id'], 20), 409);
});

vault_test('Single-custody mode (require_second_approver = false) issues immediate unlock token', static function (): void {
    $now = 1700000000;
    $siem = [];
    [$vault] = make_breakglass($now, $siem);

    $created = $vault->create(42, 10, [30], [], 'ImmediateUnlockSecret', false, 300);
    assert_same(BreakGlassVault::STATUS_UNLOCKED, $created['status']);
    assert_true(isset($created['unlock_token']) && str_starts_with((string) $created['unlock_token'], 'bgt_'));

    $revealed = $vault->reveal($created['secret_id'], 30, (string) $created['unlock_token']);
    assert_same('ImmediateUnlockSecret', $revealed['secret']);
});

vault_test_summary('break_glass_test');
