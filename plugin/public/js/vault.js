/**
 * Native GLPI 11/12 Vault Workbench controller.
 *
 * Strictly CSP compliant (script-src 'self', zero inline scripts or event handlers).
 * Zero plaintext in URL query strings: share links carry only opaque secret_id values.
 *
 * @license GPL-3.0-or-later
 */

(function () {
    'use strict';

    const root = document.getElementById('vault-workbench');
    if (!root) {
        return;
    }

    const rootDoc = (root.dataset.rootDoc || '').replace(/\/+$/, '');
    const csrfToken = root.dataset.csrfToken || '';
    const alertRegion = document.getElementById('vault-alert-region');

    function showAlert(kind, message) {
        if (!alertRegion) {
            return;
        }
        alertRegion.textContent = '';
        const box = document.createElement('div');
        box.className = 'alert alert-' + kind + ' alert-dismissible';
        box.textContent = message;
        alertRegion.appendChild(box);
    }

    function parseIdList(raw) {
        return String(raw || '')
            .split(/[\s,;]+/)
            .map((part) => parseInt(part, 10))
            .filter((num) => Number.isFinite(num) && num > 0);
    }

    async function copyToClipboard(text, button, defaultLabel) {
        if (!text) {
            return;
        }
        try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(text);
                if (button) {
                    button.textContent = 'Copied!';
                    window.setTimeout(() => {
                        button.textContent = defaultLabel;
                    }, 2000);
                }
            }
        } catch (_err) {
            showAlert('warning', 'Clipboard access was denied by the browser. Please copy manually.');
        }
    }

    // Tab switching
    const tabButtons = root.querySelectorAll('[data-vault-tab]');
    const tabPanels = root.querySelectorAll('[data-vault-panel]');
    tabButtons.forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = btn.dataset.vaultTab;
            tabButtons.forEach((b) => b.classList.toggle('active', b === btn));
            tabPanels.forEach((panel) => {
                panel.classList.toggle('vault-hidden', panel.dataset.vaultPanel !== target);
            });
        });
    });

    // Toggle two-person break-glass fields
    const secondApproverCheckbox = document.getElementById('vault-require-second');
    const breakGlassFields = document.getElementById('vault-breakglass-fields');
    if (secondApproverCheckbox && breakGlassFields) {
        secondApproverCheckbox.addEventListener('change', () => {
            breakGlassFields.classList.toggle('vault-hidden', !secondApproverCheckbox.checked);
        });
    }

    // Create secret (standard or break-glass)
    const createForm = document.getElementById('vault-create-form');
    const shareResult = document.getElementById('vault-share-result');
    const shareLinkOutput = document.getElementById('vault-share-link-output');
    const copyLinkBtn = document.getElementById('vault-copy-link-btn');

    if (copyLinkBtn && shareLinkOutput) {
        copyLinkBtn.addEventListener('click', () => {
            copyToClipboard(shareLinkOutput.value, copyLinkBtn, 'Copy One-Time Link');
        });
    }

    if (createForm) {
        createForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const ticketId = parseInt(document.getElementById('vault-ticket-id').value, 10);
            const recipients = parseIdList(document.getElementById('vault-recipients').value);
            const ttl = parseInt(document.getElementById('vault-ttl').value, 10);
            const secretInput = document.getElementById('vault-secret-input');
            const secret = secretInput.value;
            const requireSecond = Boolean(secondApproverCheckbox && secondApproverCheckbox.checked);

            if (!ticketId || recipients.length === 0 || !secret) {
                showAlert('danger', 'Ticket ID, at least one recipient ID, and a non-empty secret are required.');
                return;
            }

            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('tickets_id', String(ticketId));
            recipients.forEach((id) => body.append('recipient_ids[]', String(id)));
            body.append('ttl', String(ttl));
            body.append('secret', secret);

            let endpoint = rootDoc + '/plugins/vault/ajax/create.php';
            if (requireSecond) {
                endpoint = rootDoc + '/plugins/vault/ajax/breakglass.php';
                body.append('action', 'create');
                body.append('require_second_approver', '1');
                body.append('label', (document.getElementById('vault-bg-label') || {}).value || '');
                const approvers = parseIdList((document.getElementById('vault-bg-approvers') || {}).value || '');
                approvers.forEach((id) => body.append('approver_ids[]', String(id)));
            }

            try {
                const resp = await fetch(endpoint, {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showAlert('danger', data.error || 'Failed to seal secret.');
                    return;
                }

                // Immediately wipe plaintext textarea from DOM.
                secretInput.value = '';

                // Build authenticated one-time link carrying ONLY the opaque secret_id (never plaintext).
                const shareUrl = window.location.origin + rootDoc + '/plugins/vault/front/vault.php?secret_id=' + encodeURIComponent(data.secret_id);
                if (shareLinkOutput && shareResult) {
                    shareLinkOutput.value = shareUrl;
                    shareResult.classList.remove('vault-hidden');
                }
                showAlert('success', requireSecond
                    ? 'Break-glass secret sealed. Awaiting second-person approval.'
                    : 'Secret sealed with AEAD encryption.');
            } catch (_err) {
                showAlert('danger', 'Network error while sealing secret.');
            }
        });
    }

    // Reveal & burn secret
    const revealForm = document.getElementById('vault-reveal-form');
    const revealOutput = document.getElementById('vault-reveal-output');
    const revealedSecretField = document.getElementById('vault-revealed-secret');
    const copySecretBtn = document.getElementById('vault-copy-secret-btn');

    if (copySecretBtn && revealedSecretField) {
        copySecretBtn.addEventListener('click', () => {
            copyToClipboard(revealedSecretField.value, copySecretBtn, 'Copy Secret');
        });
    }

    if (revealForm) {
        revealForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const secretId = (document.getElementById('vault-reveal-id').value || '').trim();
            const unlockToken = (document.getElementById('vault-reveal-token').value || '').trim();
            if (!secretId) {
                showAlert('danger', 'Secret ID is required.');
                return;
            }

            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('secret_id', secretId);

            let endpoint = rootDoc + '/plugins/vault/ajax/reveal.php';
            if (unlockToken !== '') {
                endpoint = rootDoc + '/plugins/vault/ajax/breakglass.php';
                body.append('action', 'reveal');
                body.append('unlock_token', unlockToken);
            }

            try {
                const resp = await fetch(endpoint, {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showAlert('danger', data.error || 'Unable to reveal secret.');
                    return;
                }
                if (revealedSecretField && revealOutput) {
                    revealedSecretField.value = data.secret || '';
                    revealOutput.classList.remove('vault-hidden');
                }
                showAlert('warning', 'Secret revealed and permanently burned on the server.');
            } catch (_err) {
                showAlert('danger', 'Network error while revealing secret.');
            }
        });
    }

    // Break-glass Approve / Reject buttons
    const bgUnlockBox = document.getElementById('vault-bg-unlock-box');
    const bgTokenOutput = document.getElementById('vault-bg-token-output');
    const copyBgTokenBtn = document.getElementById('vault-copy-bg-token-btn');

    if (copyBgTokenBtn && bgTokenOutput) {
        copyBgTokenBtn.addEventListener('click', () => {
            copyToClipboard(bgTokenOutput.value, copyBgTokenBtn, 'Copy Token');
        });
    }

    root.querySelectorAll('[data-bg-action]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const action = btn.dataset.bgAction;
            const secretId = btn.dataset.secretId;
            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('action', action);
            body.append('secret_id', secretId);

            try {
                const resp = await fetch(rootDoc + '/plugins/vault/ajax/breakglass.php', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showAlert('danger', data.error || 'Break-glass action failed.');
                    return;
                }
                if (action === 'approve' && data.unlock_token && bgUnlockBox && bgTokenOutput) {
                    bgTokenOutput.value = data.unlock_token;
                    bgUnlockBox.classList.remove('vault-hidden');
                    showAlert('success', 'Break-glass secret approved. Copy the single-use unlock token below.');
                } else {
                    showAlert('info', 'Break-glass request rejected and sealed ciphertext destroyed.');
                }
            } catch (_err) {
                showAlert('danger', 'Network error during break-glass action.');
            }
        });
    });

    // Encrypted file / certificate drop upload
    const blobForm = document.getElementById('vault-blob-form');
    const blobResult = document.getElementById('vault-blob-result');
    if (blobForm) {
        blobForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const fileInput = document.getElementById('vault-blob-file');
            const file = fileInput && fileInput.files ? fileInput.files[0] : null;
            const ticketId = parseInt(document.getElementById('vault-blob-ticket').value, 10);
            const recipients = parseIdList(document.getElementById('vault-blob-recipients').value);
            const maxBytes = parseInt(root.dataset.maxBlobBytes || '262144', 10);

            if (!file || !ticketId || recipients.length === 0) {
                showAlert('danger', 'Ticket ID, recipient ID(s), and file are required.');
                return;
            }
            if (file.size > maxBytes) {
                showAlert('danger', 'Selected file exceeds maximum allowed size (' + Math.floor(maxBytes / 1024) + ' KiB).');
                return;
            }

            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('action', 'upload');
            body.append('tickets_id', String(ticketId));
            recipients.forEach((id) => body.append('recipient_ids[]', String(id)));
            body.append('blob_file', file);

            try {
                const resp = await fetch(rootDoc + '/plugins/vault/ajax/blob.php', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showAlert('danger', data.error || 'Encrypted upload failed.');
                    return;
                }
                fileInput.value = '';
                if (blobResult) {
                    blobResult.textContent = 'Encrypted drop sealed: ' + data.filename + ' (ID: ' + data.blob_id + ', SHA-256: ' + data.sha256 + ')';
                    blobResult.classList.remove('vault-hidden');
                }
                showAlert('success', 'Encrypted file drop created.');
            } catch (_err) {
                showAlert('danger', 'Network error while uploading encrypted file.');
            }
        });
    }

    // Encrypted blob burn-after-download
    root.querySelectorAll('[data-blob-download]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const blobId = btn.dataset.blobDownload;
            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('action', 'download');
            body.append('blob_id', blobId);

            try {
                const resp = await fetch(rootDoc + '/plugins/vault/ajax/blob.php', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                if (!resp.ok) {
                    const err = await resp.json().catch(() => ({}));
                    showAlert('danger', err.error || 'Download failed.');
                    return;
                }
                const blobData = await resp.blob();
                const disposition = resp.headers.get('Content-Disposition') || '';
                const match = disposition.match(/filename="([^"]+)"/);
                const filename = match ? match[1] : 'secret.bin';

                const url = URL.createObjectURL(blobData);
                const anchor = document.createElement('a');
                anchor.href = url;
                anchor.download = filename;
                document.body.appendChild(anchor);
                anchor.click();
                anchor.remove();
                URL.revokeObjectURL(url);
                btn.disabled = true;
                showAlert('warning', 'File downloaded and permanently burned on the server.');
            } catch (_err) {
                showAlert('danger', 'Network error during encrypted download.');
            }
        });
    });

    // Rotation policy mark rotated
    root.querySelectorAll('[data-rotation-action="rotate"]').forEach((btn) => {
        btn.addEventListener('click', async () => {
            const policyId = btn.dataset.policyId;
            const body = new FormData();
            if (csrfToken) {
                body.append('_glpi_csrf_token', csrfToken);
            }
            body.append('action', 'rotate');
            body.append('policy_id', policyId);

            try {
                const resp = await fetch(rootDoc + '/plugins/vault/ajax/rotation.php', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body,
                });
                const data = await resp.json();
                if (!resp.ok) {
                    showAlert('danger', data.error || 'Unable to mark policy rotated.');
                    return;
                }
                showAlert('success', 'Rotation recorded. Next due date: ' + (data.rotation_due_at || ''));
            } catch (_err) {
                showAlert('danger', 'Network error while updating rotation policy.');
            }
        });
    });
})();
