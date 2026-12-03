<?php

declare(strict_types=1);

/**
 * Companion deep-link helper for glpi-documentaliste and other GLPI plugins.
 *
 * @license GPL-3.0-or-later
 */

namespace GlpiPlugin\Vault;

final class VaultLink
{
    /**
     * Build a GLPI Vault secret-exchange URL for a given ticket.
     *
     * Used by glpi-documentaliste when blocking a password or token in a followup so the
     * user can immediately switch to an ephemeral burn-after-reading exchange.
     */
    public static function urlForTicket(int $ticketId, ?int $recipientId = null, ?string $baseUrl = null): string
    {
        if ($ticketId <= 0) {
            throw new \InvalidArgumentException('Ticket ID must be a positive integer.');
        }

        $root = $baseUrl;
        if ($root === null) {
            global $CFG_GLPI;
            $root = is_array($CFG_GLPI ?? null) && isset($CFG_GLPI['root_doc'])
                ? (string) $CFG_GLPI['root_doc']
                : '';
        }

        $root = rtrim($root, '/');
        $params = ['tickets_id' => $ticketId];
        if ($recipientId !== null && $recipientId > 0) {
            $params['recipient_id'] = $recipientId;
        }

        return $root . '/plugins/vault/front/exchange.php?' . http_build_query($params);
    }
}
