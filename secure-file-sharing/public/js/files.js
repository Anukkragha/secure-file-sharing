'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'files',
    pageTitle: 'My Encrypted Files'
  });
  if (!user) return;

  const tbody = document.getElementById('my-files-body');
  const searchInput = document.getElementById('files-search');
  const countEl = document.getElementById('files-count');
  let allFiles = [];

  async function loadFiles() {
    try {
      const data = await CV.api('/api/files/my');
      allFiles = data.files || [];
      renderFiles();
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  function renderFiles() {
    const q = (searchInput.value || '').trim().toLowerCase();
    const filtered = allFiles.filter((f) =>
      f.originalFilename.toLowerCase().includes(q) ||
      f.sha256Hash.toLowerCase().includes(q)
    );
    countEl.textContent = `${filtered.length} file${filtered.length === 1 ? '' : 's'}`;

    if (!filtered.length) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6">
            <div class="cv-empty">
              <div class="cv-empty-icon"><i class="bi bi-folder2-open"></i></div>
              <div class="fw-semibold mb-1">${allFiles.length ? 'No matching files found' : 'Your vault is empty'}</div>
              <div class="small text-muted mb-3">${allFiles.length ? 'Try adjusting your search query.' : 'Upload a file to encrypt it with AES-256-GCM and store it securely.'}</div>
              ${allFiles.length ? '' : '<a href="/upload.html" class="btn btn-emerald btn-sm"><i class="bi bi-cloud-arrow-up me-1"></i>Upload First File</a>'}
            </div>
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map((f) => `
      <tr>
        <td>
          <div class="d-flex align-items-center gap-2">
            <i class="bi ${CV.getFileIcon(f.originalFilename)} fs-5 text-emerald"></i>
            <div>
              <div class="fw-semibold">${CV.escapeHtml(f.originalFilename)}</div>
              <div class="small text-muted font-mono">SHA-256: ${CV.escapeHtml(CV.shortHash(f.sha256Hash, 14))}</div>
            </div>
          </div>
        </td>
        <td class="font-mono small">${CV.escapeHtml(CV.formatBytes(f.fileSize))}</td>
        <td><span class="cv-badge emerald"><i class="bi bi-lock-fill"></i>${CV.escapeHtml(f.algorithm)}</span></td>
        <td>
          ${f.activeShareCount > 0
            ? `<span class="cv-badge info"><i class="bi bi-people"></i>${f.activeShareCount} user${f.activeShareCount === 1 ? '' : 's'}</span>`
            : `<span class="cv-badge slate">Private</span>`}
        </td>
        <td class="small text-muted text-nowrap">${CV.escapeHtml(CV.formatDate(f.createdAt))}</td>
        <td class="text-end text-nowrap">
          <div class="btn-group btn-group-sm">
            <button type="button" class="btn btn-soft-info" data-action="info" data-id="${CV.escapeHtml(f.id)}" title="Crypto Details">
              <i class="bi bi-info-circle"></i>
            </button>
            <button type="button" class="btn btn-soft-emerald" data-action="download" data-id="${CV.escapeHtml(f.id)}" data-name="${CV.escapeHtml(f.originalFilename)}" title="Decrypt & Download">
              <i class="bi bi-download"></i>
            </button>
            <a href="/share.html?fileId=${encodeURIComponent(f.id)}" class="btn btn-outline-slate" title="Share File">
              <i class="bi bi-share"></i>
            </a>
            <button type="button" class="btn btn-soft-danger" data-action="delete" data-id="${CV.escapeHtml(f.id)}" data-name="${CV.escapeHtml(f.originalFilename)}" title="Delete Permanently">
              <i class="bi bi-trash3"></i>
            </button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  tbody.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;
    const name = btn.dataset.name;

    if (action === 'info') {
      CV.openFileInfoModal(id);
    } else if (action === 'download') {
      CV.openDecryptDownloadModal(id, name);
    } else if (action === 'delete') {
      const ok = await CV.confirmModal({
        title: 'Delete Encrypted File?',
        body: `This will permanently delete <strong>${CV.escapeHtml(name)}</strong>, its encrypted blob on disk, all wrapped keys, and revoke all recipients.`,
        confirmText: 'Delete Permanently',
        confirmClass: 'btn-danger'
      });
      if (!ok) return;

      try {
        await CV.api(`/api/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
        CV.toast(`Deleted "${name}".`, 'success');
        await loadFiles();
      } catch (err) {
        CV.toast(err.message, 'error');
      }
    }
  });

  searchInput.addEventListener('input', renderFiles);
  await loadFiles();
});
