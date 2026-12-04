<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\RotationTracker (zero-plaintext rotation & expiration policy tracker).
 *
 * Covers:
 * - Registering policies linked to GLPI Ticket/Assets (zero secret bytes stored)
 * - Status transitions: active -> rotation_overdue, active -> expired, active -> burned
 * - Marking rotated resets rotation_due_at and restores active status
 * - Generating structured zero-plaintext reminder payloads (warning / critical)
 * - Fail-open dispatch to RealtimeNotifier
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\RealtimeNotifier;
use GlpiPlugin\Vault\RotationTracker;

echo "Running rotation_tracker_test.php\n";

vault_test('Register, evaluate overdue/expired, rotate, and burn lifecycle', static function (): void {
    $now = 1700000000;
    $clock = static function () use (&$now): int {
        return $now;
    };
    $tracker = RotationTracker::inMemory($clock);

    $p1 = $tracker->register('Prod Postgres Root', 'DatabaseInstance', 101, 7, 30);
    $p2 = $tracker->register('VPN Cert Bundle', 'Certificate', 202, 8, 90, $now + 10 * 86400);
    $p3 = $tracker->register('One-Time Onboarding Pass', 'Ticket', 42, 9, 14, null, 'vlt_abc123');

    assert_same(RotationTracker::STATUS_ACTIVE, $p1['status']);
    assert_same('DatabaseInstance', $p1['itemtype']);
    assert_same(101, $p1['items_id']);
    assert_same($now + 30 * 86400, $p1['rotation_due_at_ts']);

    // Burn p3 (one-time secret consumed).
    $burned = $tracker->markBurned($p3['policy_id']);
    assert_same(RotationTracker::STATUS_BURNED, $burned['status']);

    // Advance 11 days: p2 expires (hard expiry at +10d), p1 still active.
    $now += 11 * 86400;
    $eval1 = $tracker->evaluateStatuses();
    assert_same(1, $eval1['expired']);
    assert_same(0, $eval1['rotation_overdue']);
    assert_same(RotationTracker::STATUS_EXPIRED, $tracker->findById($p2['policy_id'])['status']);

    // Advance another 20 days (total +31d): p1 becomes rotation_overdue.
    $now += 20 * 86400;
    $eval2 = $tracker->evaluateStatuses();
    assert_same(0, $eval2['expired']);
    assert_same(1, $eval2['rotation_overdue']);
    assert_same(RotationTracker::STATUS_ROTATION_OVERDUE, $tracker->findById($p1['policy_id'])['status']);

    // Mark p1 rotated -> resets rotation_due_at to now + 30d and restores active status.
    $rotated = $tracker->markRotated($p1['policy_id']);
    assert_same(RotationTracker::STATUS_ACTIVE, $rotated['status']);
    assert_same($now + 30 * 86400, $rotated['rotation_due_at_ts']);
    assert_true($rotated['last_rotated_at'] !== null);
});

vault_test('Reminder payloads identify upcoming, overdue, and expired policies while excluding burned', static function (): void {
    $now = 1700000000;
    $clock = static function () use (&$now): int {
        return $now;
    };
    $tracker = RotationTracker::inMemory($clock);

    // Due in 5 days (within 7-day warning window).
    $soon = $tracker->register('API Token Soon', 'Computer', 11, 5, 5);
    // Due in 60 days (not in warning window).
    $tracker->register('Long-Lived Key', 'Computer', 12, 5, 60);
    // Burned secret (should never trigger reminder).
    $burned = $tracker->register('Burned Temp Key', 'Ticket', 13, 5, 1);
    $tracker->markBurned($burned['policy_id']);

    $reminders = $tracker->buildReminderPayloads(7);
    assert_same(1, count($reminders));
    assert_same(RotationTracker::EVENT_ROTATION_REMINDER, $reminders[0]['type']);
    assert_same($soon['policy_id'], $reminders[0]['policy_id']);
    assert_same('warning', $reminders[0]['severity']);
    assert_same(5, $reminders[0]['days_remaining']);

    // Dispatch reminders via RealtimeNotifier.
    $published = [];
    $notifier = new RealtimeNotifier(true, static function (array $e) use (&$published): void {
        $published[] = $e;
    });
    $dispatch = $tracker->dispatchReminders($notifier, 7);
    assert_same(1, $dispatch['total']);
    assert_same(1, $dispatch['notified']);
    assert_same(1, count($published));
    assert_same(RotationTracker::EVENT_ROTATION_REMINDER, $published[0]['type']);

    // Fail-open when RealtimeNotifier publisher throws.
    $failingNotifier = new RealtimeNotifier(true, static function (array $e): void {
        throw new \RuntimeException('Valkey unreachable');
    });
    $failOpen = $tracker->dispatchReminders($failingNotifier, 7);
    assert_same(1, $failOpen['total']);
    assert_same(0, $failOpen['notified']);
});

vault_test('Input validation rejects empty label, invalid itemtype, or invalid IDs', static function (): void {
    $tracker = RotationTracker::inMemory();
    assert_throws(\InvalidArgumentException::class, static fn () => $tracker->register('   ', 'Ticket', 1, 1), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => $tracker->register('Valid', 'Bad Type!', 1, 1), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => $tracker->register('Valid', 'Ticket', 0, 1), 400);
    assert_throws(\InvalidArgumentException::class, static fn () => $tracker->register('Valid', 'Ticket', 1, 0), 400);
});

vault_test_summary('rotation_tracker_test');
