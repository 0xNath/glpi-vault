# glpi-vault: notes for coding agents

Ephemeral burn-after-reading secret exchange plugin for GLPI 11 and 12 (`plugin/`, PHP >= 8.2),
designed as the direct companion to `glpi-documentaliste` and `glpi-realtime`.

**`CLAUDE.md` is the project's rulebook.** Read it in full before changing anything.

## The essentials (details in CLAUDE.md)

- Answer the maintainer in **French**; code, comments, docs and commit messages in **English**.
- Never push directly to `master` once the repository is live: work on a branch, open a pull
  request, and let CI pass before merging.
- Never without the maintainer: tags and releases, secrets, repository settings, deleting
  unmerged branches, rewriting published history, force pushes, deploying to their server
  (`sudo`), spending money, speaking publicly for the project.
- Security invariants are non-negotiable:
  - Plaintext secrets are **never** stored in MariaDB or written to any log or audit table.
  - Every secret is encrypted with AEAD (`xchacha20poly1305-ietf` via `ext-sodium`, or
    `aes-256-gcm` via `ext-openssl` fallback) with a per-secret random nonce and key derived
    from GLPI's encryption key (`GLPIKey`), bound to `secret_id`, `tickets_id`, and recipients
    via AAD.
  - Burn-after-reading MUST be atomic (`GETDEL` in Valkey, or transactional delete-on-read in
    MariaDB). A second read MUST always fail.
  - Access requires intended recipient authorization, ticket `can(READ)`, and CSRF validation.
  - Optional `glpi-realtime` integration MUST fail open.
- A bug fix comes with a test that fails without it.
- Verify by running `php -l` on all PHP files and executing all `plugin/tests/*_test.php`,
  reporting the actual output.
- Dependencies and CI actions: exact pinned commit SHAs / versions.
