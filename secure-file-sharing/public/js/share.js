'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'share',
    pageTitle: 'Share File & Manage Access'
  });
  if (!user) return;

  const fileSelect = document.getElementById('share-file-select');
  const userSearch = document.getElementById('recipient-search');
  const recipientList = document.getElementById('recipient-list');
  const selectedRecipientBox = document.getElementById('selected-recipient-box');
  const shareForm = document.getElementById('share-form');
  const shareError = document.getElementById('share-error');
  const shareSubmit = document.getElementById('share-submit');
  const sharesBody = document.getElementById('shares-manage-body');

  let selectedRecipient = null;
  let searchDebounce = null;

  const urlParams = new URLSearchParams(window.location.search);
  const preselectFileId = urlParams.get('fileId') || '';

  async function loadMyFiles() {
    try {
      const data = await CV.api('/api/files/my');
      const files = data.files || [];
      if (!files.length) {
        fileSelect.innerHTML = `<option value="">No uploaded files available — upload one first</option>`;
        fileSelect.disabled = true;
        return;
      }
      fileSelect.disabled = false;
      fileSelect.innerHTML = `<option value="">— Select an encrypted file —</option>` +
        files.map((f) => `
          <option value="${CV.escapeHtml(f.id)}" ${f.id === preselectFileId ? 'selected' : ''}>
            ${CV.escapeHtml(f.originalFilename)} (${CV.formatBytes(f.fileSize)})
          </option>
        `).join('');
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  async function searchUsers(q = '') {
    try {
      const data = await CV.api(`/api/users/search?q=${encodeURIComponent(q)}`);
      const users = data.users || [];
      if (!users.length) {
        recipientList.innerHTML = `
          <div class="p-3 text-center text-muted small">
            No registered recipients found. Register a second account to test sharing.
          </div>
        `;
        return;
      }

      recipientList.innerHTML = users.map((u) => {
        const isSel = selectedRecipient && selectedRecipient.id === u.id;
        return `
          <div class="cv-recipient-item ${isSel ? 'selected' : ''}" data-user='${CV.escapeHtml(JSON.stringify(u))}'>
            <div class="d-flex align-items-center gap-2 text-truncate">
              <div class="cv-avatar" style="width:30px;height:30px;font-size:0.75rem;">${CV.escapeHtml(CV.initials(u.fullName))}</div>
              <div class="text-truncate">
                <div class="fw-semibold small text-truncate">${CV.escapeHtml(u.fullName)} <span class="text-muted fw-normal">@${CV.escapeHtml(u.username)}</span></div>
                <div class="text-muted" style="font-size:0.74rem;">${CV.escapeHtml(u.email)}</div>
              </div>
            </div>
            <span class="cv-badge ${isSel ? 'emerald' : 'slate'}">
              <i class="bi ${isSel ? 'bi-check-lg' : 'bi-key'}"></i>${isSel ? 'Selected' : 'Select'}
            </span>
          </div>
        `;
      }).join('');
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  recipientList.addEventListener('click', (e) => {
    const item = e.target.closest('.cv-recipient-item');
    if (!item) return;
    try {
      selectedRecipient = JSON.parse(item.dataset.user);
      recipientList.querySelectorAll('.cv-recipient-item').forEach((el) => el.classList.remove('selected'));
      item.classList.add('selected');
      item.querySelectorAll('.cv-badge').forEach((b) => {
        b.className = 'cv-badge emerald';
        b.innerHTML = '<i class="bi bi-check-lg"></i>Selected';
      });
      // Reset unselected badges
      recipientList.querySelectorAll('.cv-recipient-item:not(.selected) .cv-badge').forEach((b) => {
        b.className = 'cv-badge slate';
        b.innerHTML = '<i class="bi bi-key"></i>Select';
      });

      selectedRecipientBox.classList.remove('d-none');
      document.getElementById('sel-recip-name').textContent = `${selectedRecipient.fullName} (@${selectedRecipient.username})`;
      document.getElementById('sel-recip-email').textContent = selectedRecipient.email;
      document.getElementById('sel-recip-fp').textContent = selectedRecipient.publicKeyFingerprint;
    } catch {}
  });

  userSearch.addEventListener('input', () => {
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => searchUsers(userSearch.value.trim()), 200);
  });

  async function loadShares() {
    try {
      const data = await CV.api('/api/shares/by-me');
      const shares = data.shares || [];
      document.getElementById('shares-total-count').textContent = shares.filter((s) => !s.isRevoked).length;

      if (!shares.length) {
        sharesBody.innerHTML = `
          <tr>
            <td colspan="6">
              <div class="cv-empty">
                <div class="cv-empty-icon"><i class="bi bi-share"></i></div>
                <div class="fw-semibold mb-1">No files shared yet</div>
                <div class="small text-muted">Use the Share a File panel to wrap an AES file key for a recipient.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      sharesBody.innerHTML = shares.map((s) => {
        let statusBadge = '<span class="cv-badge emerald"><i class="bi bi-check-circle"></i>Active</span>';
        if (s.isRevoked) {
          statusBadge = '<span class="cv-badge danger"><i class="bi bi-slash-circle"></i>Revoked</span>';
        } else if (s.expired) {
          statusBadge = '<span class="cv-badge warning"><i class="bi bi-clock-history"></i>Expired</span>';
        }

        return `
          <tr>
            <td>
              <div class="fw-semibold">${CV.escapeHtml(s.originalFilename)}</div>
              <div class="small text-muted">${CV.formatBytes(s.fileSize)}</div>
            </td>
            <td>
              <div class="fw-semibold small">${CV.escapeHtml(s.recipient.fullName)}</div>
              <div class="text-muted" style="font-size:0.75rem;">@${CV.escapeHtml(s.recipient.username)}</div>
            </td>
            <td>${statusBadge}</td>
            <td class="small text-muted text-nowrap">${CV.escapeHtml(CV.formatDate(s.sharedAt))}</td>
            <td class="small text-muted text-nowrap">${s.expiresAt ? CV.escapeHtml(CV.formatDate(s.expiresAt)) : 'No expiry'}</td>
            <td class="text-end text-nowrap">
              ${s.isRevoked
                ? `<span class="small text-muted">Revoked ${CV.escapeHtml(CV.formatDate(s.revokedAt))}</span>`
                : `<button type="button" class="btn btn-soft-danger btn-sm" data-revoke-id="${s.shareId}" data-file="${CV.escapeHtml(s.originalFilename)}" data-user="@${CV.escapeHtml(s.recipient.username)}">
                    <i class="bi bi-slash-circle me-1"></i>Revoke Access
                  </button>`}
            </td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  sharesBody.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-revoke-id]');
    if (!btn) return;
    const shareId = btn.dataset.revokeId;
    const file = btn.dataset.file;
    const targetUser = btn.dataset.user;

    const ok = await CV.confirmModal({
      title: 'Revoke Recipient Access?',
      body: `Revoke <strong>${CV.escapeHtml(targetUser)}</strong>'s access to <strong>${CV.escapeHtml(file)}</strong>? Their wrapped AES key will be deleted immediately and future downloads will be blocked.`,
      confirmText: 'Revoke Access',
      confirmClass: 'btn-warning'
    });
    if (!ok) return;

    try {
      const res = await CV.api(`/api/shares/${encodeURIComponent(shareId)}/revoke`, { method: 'POST' });
      CV.toast(res.message, 'success');
      await loadShares();
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  });

  shareForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    shareError.classList.add('d-none');

    const fileId = fileSelect.value;
    const password = document.getElementById('share-password').value;
    const notes = document.getElementById('share-notes').value.trim();
    const expiresRaw = document.getElementById('share-expires').value;

    if (!fileId) {
      shareError.textContent = 'Please select a file to share.';
      shareError.classList.remove('d-none');
      return;
    }
    if (!selectedRecipient) {
      shareError.textContent = 'Please select a registered recipient from the list.';
      shareError.classList.remove('d-none');
      return;
    }
    if (!password) {
      shareError.textContent = 'Enter your password to unlock your RSA private key and re-wrap the AES file key.';
      shareError.classList.remove('d-none');
      return;
    }

    shareSubmit.disabled = true;
    shareSubmit.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Wrapping AES Key...';

    try {
      const payload = {
        fileId,
        recipientId: selectedRecipient.id,
        password,
        notes
      };
      if (expiresRaw) {
        payload.expiresAt = new Date(expiresRaw).toISOString();
      }
      const res = await CV.api('/api/shares', { method: 'POST', body: payload });
      CV.toast(res.message, 'success', 5000);
      document.getElementById('share-password').value = '';
      document.getElementById('share-notes').value = '';
      document.getElementById('share-expires').value = '';
      await loadShares();

      // Switch to Manage Shares tab so user sees the active share immediately
      const manageTabBtn = document.getElementById('manage-tab');
      if (manageTabBtn) bootstrap.Tab.getOrCreateInstance(manageTabBtn).show();
    } catch (err) {
      shareError.textContent = err.message;
      shareError.classList.remove('d-none');
    } finally {
      shareSubmit.disabled = false;
      shareSubmit.innerHTML = '<i class="bi bi-shield-lock-fill me-1"></i>Share Encrypted File';
    }
  });

  await Promise.all([loadMyFiles(), searchUsers(''), loadShares()]);
});
