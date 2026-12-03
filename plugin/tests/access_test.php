<?php

declare(strict_types=1);

/**
 * Unit tests for GlpiPlugin\Vault\Access (recipient authorization, ticket READ, CSRF).
 *
 * @license GPL-3.0-or-later
 */

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Vault\Access;

echo "Running access_test.php\n";

vault_test('Intended recipient check allows listed recipients and rejects others', static function (): void {
    $access = new Access();
    $audit = [
        'users_id_sender'    => 10,
        'users_id_recipient' => 20,
        'recipient_ids'      => [20, 30],
    ];

    assert_true($access->isIntendedRecipient($audit, 20));
    assert_true($access->isIntendedRecipient($audit, 30));
    assert_false($access->isIntendedRecipient($audit, 10), 'Sender is not automatically a recipient');
    assert_false($access->isIntendedRecipient($audit, 99), 'Unrelated user must be rejected');
    assert_false($access->isIntendedRecipient($audit, 0));
});

vault_test('Revoke authorization allows sender and admins, rejects others', static function (): void {
    $access = new Access(
        adminChecker: static fn (int $uid): bool => $uid === 1
    );
    $audit = [
        'users_id_sender'    => 10,
        'users_id_recipient' => 20,
    ];

    assert_true($access->canRevoke($audit, 10), 'Sender can revoke');
    assert_true($access->canRevoke($audit, 1), 'Admin can revoke');
    assert_false($access->canRevoke($audit, 20), 'Recipient cannot revoke');
    assert_false($access->canRevoke($audit, 99), 'Unrelated user cannot revoke');
});

vault_test('Ticket READ check enforces per-ticket authorization', static function (): void {
    $access = new Access(
        ticketReadChecker: static fn (int $tid, int $uid): bool => $tid === 42 && in_array($uid, [10, 20], true)
    );

    assert_true($access->canAccessTicket(42, 10));
    assert_true($access->canAccessTicket(42, 20));
    assert_false($access->canAccessTicket(42, 99));
    assert_false($access->canAccessTicket(999, 10));
});

vault_test('CSRF assertion rejects invalid tokens and accepts valid tokens', static function (): void {
    $access = new Access(
        csrfChecker: static fn (array $data): bool => ($data['_glpi_csrf_token'] ?? '') === 'valid-token'
    );

    $access->assertCsrf(['_glpi_csrf_token' => 'valid-token']);
    assert_throws(\RuntimeException::class, static fn () => $access->assertCsrf(['_glpi_csrf_token' => 'bad']), 403);
    assert_throws(\RuntimeException::class, static fn () => $access->assertCsrf([]), 403);
});

vault_test_summary('access_test');
