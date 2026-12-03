<?php

declare(strict_types=1);

/**
 * End-to-end unit tests for GlpiPlugin\Vault\VaultService:
 * - Create, reveal-and-burn, second read MUST fail
 * - Recipient authorization enforced BEFORE burning
 * - TTL expiration transitions audit to expired
 * - Revocation destroys ciphertext and updates audit
 * - Audit log zero-plaintext guarantee
 * - Fail-open glpi-realtime burn notification
 * - Companion VaultLink::urlForTicket()
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\Access;
use GlpiPlugin\Vault\AuditLog;
use GlpiPlugin\Vault\Config;
use GlpiPlugin\Vault\Crypto;
use GlpiPlugin\Vault\RealtimeNotifier;
use GlpiPlugin\Vault\SecretStore;
use GlpiPlugin\Vault\VaultLink;
use GlpiPlugin\Vault\VaultService;

echo "Running vault_service_test.php\n";

function make_service(int &$clock, ?callable $publisher = null, ?Access $access = null): array
{
    $clockFn = static function () use (&$clock): int {
        return $clock;
    };
    $config = new Config(['default_ttl' => 300, 'min_ttl' => 60, 'max_ttl' => 3600]);
    $crypto = new Crypto(random_bytes(32));
    $store = SecretStore::inMemory($clockFn);
    $audit = AuditLog::inMemory();
    $acc = $access ?? new Access(
        ticketReadChecker: static fn (int $tid, int $uid): bool => $tid === 42 && in_array($uid, [10, 20, 30], true),
        useRightChecker: static fn (int $uid): bool => $uid > 0,
        adminChecker: static fn (int $uid): bool => $uid === 1
    );
    $notifier = new RealtimeNotifier(true, $publisher);
    $service = new VaultService($config, $crypto, $store, $audit, $acc, $notifier, $clockFn);

    return [$service, $audit, $store];
}

vault_test('Full lifecycle: create -> reveal burns -> second reveal fails (410)', static function (): void {
    $now = 1700000000;
    $events = [];
    [$service, $audit] = make_service($now, static function (array $e) use (&$events): void {
        $events[] = $e;
    });

    $secretText = 'UltraSecret!AdminPass#98765';
    $created = $service->createSecret(42, 10, [20], $secretText, 300);

    assert_same(AuditLog::STATUS_PENDING, $created['status']);
    assert_false(str_contains(json_encode($created, JSON_THROW_ON_ERROR), $secretText), 'Create response must never contain plaintext');

    $now += 15;
    $revealed = $service->revealSecret($created['secret_id'], 20);
    assert_same($secretText, $revealed['secret']);
    assert_same(AuditLog::STATUS_READ, $revealed['status']);
    assert_same(20, $revealed['read_by']);
    assert_true($revealed['notified']);

    // Second reveal MUST fail with 410 Gone.
    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 20), 410);

    // Audit record reflects read state and NEVER contains plaintext.
    $auditRow = $audit->findBySecretId($created['secret_id']);
    assert_true(is_array($auditRow));
    assert_same(AuditLog::STATUS_READ, $auditRow['status']);
    assert_same(20, $auditRow['read_by']);
    assert_false(str_contains(json_encode($audit->allMemoryRecords(), JSON_THROW_ON_ERROR), $secretText), 'Audit log MUST NEVER contain plaintext');

    // Realtime notification fired once and contains ZERO plaintext.
    assert_same(1, count($events));
    assert_same(RealtimeNotifier::EVENT_SECRET_BURNED, $events[0]['type']);
    assert_same($created['secret_id'], $events[0]['secret_id']);
    assert_false(str_contains(json_encode($events, JSON_THROW_ON_ERROR), $secretText), 'Realtime event MUST NEVER contain plaintext');
});

vault_test('Unauthorized user cannot reveal and does NOT burn secret for intended recipient', static function (): void {
    $now = 1700000000;
    [$service] = make_service($now);

    $created = $service->createSecret(42, 10, [20], 'RecipientOnlySecret', 300);

    // User 30 has ticket READ, but is NOT the intended recipient -> 403.
    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 30), 403);

    // Sender (10) is NOT the intended recipient -> 403.
    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 10), 403);

    // User 99 lacks ticket READ -> 403.
    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 99), 403);

    // Intended recipient (20) can STILL reveal because unauthorized attempts did not burn it!
    $revealed = $service->revealSecret($created['secret_id'], 20);
    assert_same('RecipientOnlySecret', $revealed['secret']);
});

vault_test('TTL expiration blocks reveal and transitions audit to expired', static function (): void {
    $now = 1700000000;
    [$service, $audit] = make_service($now);

    $created = $service->createSecret(42, 10, [20], 'ShortLivedSecret', 60);
    $now += 61;

    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 20), 410);

    $auditRow = $audit->findBySecretId($created['secret_id']);
    assert_same(AuditLog::STATUS_EXPIRED, $auditRow['status']);
});

vault_test('Revocation by sender destroys secret and prevents later reveal', static function (): void {
    $now = 1700000000;
    [$service, $audit] = make_service($now);

    $created = $service->createSecret(42, 10, [20], 'RevocableSecret', 300);

    // Recipient cannot revoke -> 403.
    assert_throws(\RuntimeException::class, static fn () => $service->revokeSecret($created['secret_id'], 20), 403);

    // Sender revokes -> succeeds.
    $revoked = $service->revokeSecret($created['secret_id'], 10);
    assert_same(AuditLog::STATUS_REVOKED, $revoked['status']);

    // Recipient can no longer reveal -> 410.
    assert_throws(\RuntimeException::class, static fn () => $service->revealSecret($created['secret_id'], 20), 410);

    $auditRow = $audit->findBySecretId($created['secret_id']);
    assert_same(AuditLog::STATUS_REVOKED, $auditRow['status']);
});

vault_test('Realtime notification fails open when publisher throws', static function (): void {
    $now = 1700000000;
    [$service] = make_service($now, static function (array $event): void {
        throw new \RuntimeException('Valkey connection refused');
    });

    $created = $service->createSecret(42, 10, [20], 'FailOpenSecret', 300);
    $revealed = $service->revealSecret($created['secret_id'], 20);

    assert_same('FailOpenSecret', $revealed['secret'], 'Reveal must succeed even when realtime publisher fails');
    assert_false($revealed['notified'], 'notified flag should be false on fail-open');
});

vault_test('VaultLink::urlForTicket builds companion URLs for glpi-documentaliste', static function (): void {
    assert_same('/plugins/vault/front/exchange.php?tickets_id=42', VaultLink::urlForTicket(42, null, ''));
    assert_same('/glpi/plugins/vault/front/exchange.php?tickets_id=42&recipient_id=17', VaultLink::urlForTicket(42, 17, '/glpi/'));
    assert_throws(\InvalidArgumentException::class, static fn () => VaultLink::urlForTicket(0));
});

vault_test_summary('vault_service_test');
