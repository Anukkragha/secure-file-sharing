'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'shared-with-me',
    pageTitle: 'Shared With Me'
  });
  if (!user) return;

  const tbody = document.getElementById('shared-me-body');
  const countEl = document.getElementById('shared-me-count');

  async function loadSharedFiles() {
    try {
      const data = await CV.api('/api/files/shared-with-me');
      const files = data.files || [];
      countEl.textContent = `${files.length} file${files.length === 1 ? '' : 's'}`;

      if (!files.length) {
        tbody.innerHTML = `
          <tr>
            <td colspan="6">
              <div class="cv-empty">
                <div class="cv-empty-icon"><i class="bi bi-inbox"></i></div>
                <div class="fw-semibold mb-1">Nothing shared with you yet</div>
                <div class="small text-muted">When another user shares an encrypted file with you, its RSA-wrapped AES key will appear here.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = files.map((f) => `
        <tr>
          <td>
            <div class="d-flex align-items-center gap-2">
              <i class="bi ${CV.getFileIcon(f.originalFilename)} fs-5 text-info-cv"></i>
              <div>
                <div class="fw-semibold">${CV.escapeHtml(f.originalFilename)}</div>
                ${f.notes ? `<div class="small text-muted">${CV.escapeHtml(f.notes)}</div>` : `<div class="small text-muted font-mono">SHA-256: ${CV.escapeHtml(CV.shortHash(f.sha256Hash, 14))}</div>`}
              </div>
            </div>
          </td>
          <td>
            <div class="fw-semibold small">${CV.escapeHtml(f.owner.fullName)}</div>
            <div class="text-muted" style="font-size:0.74rem;">@${CV.escapeHtml(f.owner.username)}</div>
          </td>
          <td class="font-mono small">${CV.escapeHtml(CV.formatBytes(f.fileSize))}</td>
          <td>
            ${f.expired
              ? '<span class="cv-badge warning"><i class="bi bi-clock-history"></i>Expired</span>'
              : '<span class="cv-badge emerald"><i class="bi bi-check2-circle"></i>Authorized</span>'}
          </td>
          <td class="small text-muted text-nowrap">${CV.escapeHtml(CV.formatDate(f.sharedAt))}</td>
          <td class="text-end text-nowrap">
            <div class="btn-group btn-group-sm">
              <button type="button" class="btn btn-soft-info" data-action="info" data-id="${CV.escapeHtml(f.fileId)}" title="Crypto Details" ${f.expired ? 'disabled' : ''}>
                <i class="bi bi-info-circle"></i>
              </button>
              <button type="button" class="btn btn-emerald" data-action="download" data-id="${CV.escapeHtml(f.fileId)}" data-name="${CV.escapeHtml(f.originalFilename)}" ${f.expired ? 'disabled' : ''}>
                <i class="bi bi-unlock2 me-1"></i>Decrypt
              </button>
            </div>
          </td>
        </tr>
      `).join('');
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  tbody.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn || btn.disabled) return;
    if (btn.dataset.action === 'info') {
      CV.openFileInfoModal(btn.dataset.id);
    } else if (btn.dataset.action === 'download') {
      CV.openDecryptDownloadModal(btn.dataset.id, btn.dataset.name);
    }
  });

  await loadSharedFiles();
});
