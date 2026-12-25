'use strict';

window.CV = (function () {
  let csrfToken = null;
  let currentUser = null;
  let uploadLimits = { maxFileSizeMb: 10, allowedExtensions: [] };

  function setCsrfToken(token) {
    csrfToken = token || null;
  }

  function getCsrfToken() {
    return csrfToken;
  }

  function setCurrentUser(user, limits) {
    currentUser = user || null;
    if (limits) uploadLimits = limits;
  }

  function getCurrentUser() {
    return currentUser;
  }

  function getLimits() {
    return uploadLimits;
  }

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    const val = n / Math.pow(1024, i);
    return `${val < 10 && i > 0 ? val.toFixed(2) : val.toFixed(1)} ${units[i]}`;
  }

  function formatDate(dateStr) {
    if (!dateStr) return '—';
    const normalized = String(dateStr).includes('T') ? dateStr : `${dateStr.replace(' ', 'T')}Z`;
    const d = new Date(normalized);
    if (Number.isNaN(d.getTime())) return String(dateStr);
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function shortHash(hash, len = 16) {
    if (!hash) return '—';
    const s = String(hash);
    return s.length > len ? `${s.slice(0, len)}...` : s;
  }

  function initials(name) {
    if (!name) return 'U';
    return name
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((p) => p[0]?.toUpperCase() || '')
      .join('') || 'U';
  }

  function getFileIcon(filename) {
    const ext = (filename || '').split('.').pop().toLowerCase();
    const map = {
      pdf: 'bi-file-earmark-pdf',
      doc: 'bi-file-earmark-word',
      docx: 'bi-file-earmark-word',
      xls: 'bi-file-earmark-excel',
      xlsx: 'bi-file-earmark-excel',
      csv: 'bi-file-earmark-spreadsheet',
      ppt: 'bi-file-earmark-ppt',
      pptx: 'bi-file-earmark-ppt',
      png: 'bi-file-earmark-image',
      jpg: 'bi-file-earmark-image',
      jpeg: 'bi-file-earmark-image',
      gif: 'bi-file-earmark-image',
      webp: 'bi-file-earmark-image',
      svg: 'bi-file-earmark-image',
      zip: 'bi-file-earmark-zip',
      tar: 'bi-file-earmark-zip',
      gz: 'bi-file-earmark-zip',
      '7z': 'bi-file-earmark-zip',
      txt: 'bi-file-earmark-text',
      md: 'bi-file-earmark-text',
      json: 'bi-file-earmark-code',
      js: 'bi-file-earmark-code',
      ts: 'bi-file-earmark-code',
      html: 'bi-file-earmark-code',
      css: 'bi-file-earmark-code',
      sql: 'bi-file-earmark-code',
      c: 'bi-file-earmark-code',
      cpp: 'bi-file-earmark-code',
      java: 'bi-file-earmark-code',
      py: 'bi-file-earmark-code',
      mp3: 'bi-file-earmark-music',
      wav: 'bi-file-earmark-music',
      mp4: 'bi-file-earmark-play'
    };
    return map[ext] || 'bi-file-earmark-lock2';
  }

  function actionBadge(action) {
    const map = {
      REGISTER: { cls: 'info', icon: 'bi-person-plus', label: 'Register' },
      LOGIN: { cls: 'emerald', icon: 'bi-box-arrow-in-right', label: 'Login' },
      LOGOUT: { cls: 'slate', icon: 'bi-box-arrow-left', label: 'Logout' },
      LOGIN_FAILED: { cls: 'danger', icon: 'bi-shield-exclamation', label: 'Login Failed' },
      UPLOAD: { cls: 'emerald', icon: 'bi-cloud-arrow-up', label: 'Upload' },
      SHARE: { cls: 'info', icon: 'bi-share', label: 'Share' },
      DOWNLOAD: { cls: 'emerald', icon: 'bi-download', label: 'Download' },
      REVOKE: { cls: 'warning', icon: 'bi-slash-circle', label: 'Revoke' },
      DELETE: { cls: 'danger', icon: 'bi-trash3', label: 'Delete' },
      PASSWORD_CHANGE: { cls: 'warning', icon: 'bi-key', label: 'Password Change' },
      ACCESS_DENIED: { cls: 'danger', icon: 'bi-shield-x', label: 'Access Denied' },
      INTEGRITY_CHECK_FAILED: { cls: 'danger', icon: 'bi-bug', label: 'Integrity Failed' }
    };
    const meta = map[action] || { cls: 'slate', icon: 'bi-activity', label: action };
    return `<span class="cv-badge ${meta.cls}"><i class="bi ${meta.icon}"></i>${escapeHtml(meta.label)}</span>`;
  }

  // Toast Notifications
  function ensureToastContainer() {
    let el = document.getElementById('cv-toast-container');
    if (!el) {
      el = document.createElement('div');
      el.id = 'cv-toast-container';
      el.className = 'cv-toast-container';
      document.body.appendChild(el);
    }
    return el;
  }

  function toast(message, type = 'info', durationMs = 4200) {
    const container = ensureToastContainer();
    const icons = {
      success: 'bi-check-circle-fill',
      error: 'bi-exclamation-octagon-fill',
      warning: 'bi-exclamation-triangle-fill',
      info: 'bi-info-circle-fill'
    };
    const div = document.createElement('div');
    div.className = `cv-toast ${type}`;
    div.innerHTML = `
      <i class="bi ${icons[type] || icons.info} mt-1"></i>
      <div class="flex-grow-1">${escapeHtml(message)}</div>
      <button type="button" class="btn-close btn-close-sm ms-1" aria-label="Close"></button>
    `;
    div.querySelector('button').addEventListener('click', () => div.remove());
    container.appendChild(div);
    setTimeout(() => {
      if (div.parentNode) div.remove();
    }, durationMs);
  }

  // JSON API wrapper with automatic CSRF header
  async function api(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const method = (options.method || 'GET').toUpperCase();
    const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);

    if (isMutating && csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }

    let body = options.body;
    if (body && typeof body === 'object' && !(body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(body);
    }

    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      method,
      headers,
      body
    });

    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : null;

    if (!res.ok) {
      const msg = (data && data.error) || `Request failed (${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // Reusable confirmation modal
  function confirmModal({ title, body, confirmText = 'Confirm', confirmClass = 'btn-danger' }) {
    return new Promise((resolve) => {
      const id = 'cv-confirm-modal';
      let existing = document.getElementById(id);
      if (existing) existing.remove();

      const wrapper = document.createElement('div');
      wrapper.innerHTML = `
        <div class="modal fade" id="${id}" tabindex="-1" aria-hidden="true">
          <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content">
              <div class="modal-header">
                <h5 class="modal-title font-display">${escapeHtml(title)}</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
              </div>
              <div class="modal-body text-secondary">${body}</div>
              <div class="modal-footer">
                <button type="button" class="btn btn-outline-slate" data-bs-dismiss="modal">Cancel</button>
                <button type="button" class="btn ${confirmClass}" id="${id}-ok">${escapeHtml(confirmText)}</button>
              </div>
            </div>
          </div>
        </div>
      `;
      document.body.appendChild(wrapper);
      const modalEl = document.getElementById(id);
      const modal = new bootstrap.Modal(modalEl);
      let resolved = false;

      modalEl.querySelector(`#${id}-ok`).addEventListener('click', () => {
        resolved = true;
        modal.hide();
        resolve(true);
      });
      modalEl.addEventListener('hidden.bs.modal', () => {
        modal.dispose();
        wrapper.remove();
        if (!resolved) resolve(false);
      });
      modal.show();
    });
  }

  // Reusable password-unlock & encrypted file download modal
  function openDecryptDownloadModal(fileId, filename) {
    const id = 'cv-decrypt-modal';
    let existing = document.getElementById(id);
    if (existing) existing.remove();

    const wrapper = document.createElement('div');
    wrapper.innerHTML = `
      <div class="modal fade" id="${id}" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
          <form class="modal-content" id="${id}-form">
            <div class="modal-header">
              <h5 class="modal-title font-display"><i class="bi bi-unlock2 text-emerald me-2"></i>Unlock &amp; Decrypt File</h5>
              <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
              <div class="d-flex align-items-center gap-2 p-2 rounded mb-3" style="background:#0b1118;border:1px solid var(--cv-border);">
                <i class="bi ${getFileIcon(filename)} fs-4 text-emerald"></i>
                <div class="text-truncate">
                  <div class="fw-semibold text-truncate">${escapeHtml(filename)}</div>
                  <div class="small text-muted">AES-256-GCM &bull; RSA-OAEP-3072-SHA256</div>
                </div>
              </div>
              <div class="cv-notice mb-3">
                <i class="bi bi-shield-lock me-1"></i>
                Enter your account password to temporarily unlock your RSA-3072 private key, unwrap the file's AES-256 key, and verify the GCM authentication tag before downloading.
              </div>
              <label for="${id}-password" class="form-label">Account Password</label>
              <input type="password" class="form-control" id="${id}-password" required placeholder="Enter your password" autocomplete="current-password">
              <div id="${id}-error" class="text-danger small mt-2 d-none"></div>
            </div>
            <div class="modal-footer">
              <button type="button" class="btn btn-outline-slate" data-bs-dismiss="modal">Cancel</button>
              <button type="submit" class="btn btn-emerald" id="${id}-submit">
                <i class="bi bi-download me-1"></i>Decrypt &amp; Download
              </button>
            </div>
          </form>
        </div>
      </div>
    `;
    document.body.appendChild(wrapper);
    const modalEl = document.getElementById(id);
    const modal = new bootstrap.Modal(modalEl);
    const form = document.getElementById(`${id}-form`);
    const pwInput = document.getElementById(`${id}-password`);
    const errEl = document.getElementById(`${id}-error`);
    const submitBtn = document.getElementById(`${id}-submit`);

    modalEl.addEventListener('shown.bs.modal', () => pwInput.focus());
    modalEl.addEventListener('hidden.bs.modal', () => {
      modal.dispose();
      wrapper.remove();
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errEl.classList.add('d-none');
      submitBtn.disabled = true;
      submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Decrypting...';

      try {
        const res = await fetch(`/api/files/${encodeURIComponent(fileId)}/download`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken || ''
          },
          body: JSON.stringify({ password: pwInput.value })
        });

        if (!res.ok) {
          let errMsg = `Download failed (${res.status})`;
          try {
            const payload = await res.json();
            if (payload.error) errMsg = payload.error;
          } catch {}
          throw new Error(errMsg);
        }

        const integrityHeader = res.headers.get('X-File-Integrity') || 'VERIFIED';
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 3000);

        modal.hide();
        toast(`Decrypted & downloaded "${filename}" (${integrityHeader}).`, 'success', 5000);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('d-none');
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-download me-1"></i>Decrypt &amp; Download';
      }
    });

    modal.show();
  }

  // Reusable file metadata modal
  async function openFileInfoModal(fileId) {
    try {
      const { file } = await api(`/api/files/${encodeURIComponent(fileId)}`);
      const id = 'cv-fileinfo-modal';
      let existing = document.getElementById(id);
      if (existing) existing.remove();

      const wrapper = document.createElement('div');
      wrapper.innerHTML = `
        <div class="modal fade" id="${id}" tabindex="-1" aria-hidden="true">
          <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content">
              <div class="modal-header">
                <h5 class="modal-title font-display"><i class="bi bi-shield-check text-emerald me-2"></i>Cryptographic File Details</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
              </div>
              <div class="modal-body">
                <div class="row g-3">
                  <div class="col-md-6">
                    <div class="small text-muted">Original Filename</div>
                    <div class="fw-semibold">${escapeHtml(file.originalFilename)}</div>
                  </div>
                  <div class="col-md-6">
                    <div class="small text-muted">Owner</div>
                    <div>${escapeHtml(file.owner.fullName)} <span class="text-muted">(@${escapeHtml(file.owner.username)})</span></div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">Plaintext Size</div>
                    <div class="font-mono">${formatBytes(file.fileSize)}</div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">Ciphertext Size</div>
                    <div class="font-mono">${formatBytes(file.encryptedSize)}</div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">Uploaded</div>
                    <div>${formatDate(file.createdAt)}</div>
                  </div>
                  <div class="col-md-6">
                    <div class="small text-muted">File Encryption Cipher</div>
                    <div><span class="cv-badge emerald">${escapeHtml(file.algorithm)}</span></div>
                  </div>
                  <div class="col-md-6">
                    <div class="small text-muted">Key Wrapping Algorithm</div>
                    <div><span class="cv-badge info">${escapeHtml(file.keyAlgorithm)}</span></div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">GCM Nonce (IV) Length</div>
                    <div class="font-mono">${escapeHtml(file.ivBytes)} bytes (96-bit)</div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">GCM Auth Tag Length</div>
                    <div class="font-mono">${escapeHtml(file.authTagBytes)} bytes (128-bit)</div>
                  </div>
                  <div class="col-md-4">
                    <div class="small text-muted">AAD Metadata Binding</div>
                    <div><span class="cv-badge emerald"><i class="bi bi-check2"></i>File ID Bound</span></div>
                  </div>
                  <div class="col-12">
                    <div class="small text-muted mb-1">Plaintext SHA-256 Integrity Digest</div>
                    <div class="cv-code-box py-2">${escapeHtml(file.sha256Hash)}</div>
                  </div>
                  <div class="col-12">
                    <div class="small text-muted mb-1">Owner Public Key Fingerprint</div>
                    <div class="cv-code-box py-2">${escapeHtml(file.owner.publicKeyFingerprint)}</div>
                  </div>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-outline-slate" data-bs-dismiss="modal">Close</button>
                <button type="button" class="btn btn-emerald" id="${id}-dl"><i class="bi bi-download me-1"></i>Decrypt &amp; Download</button>
              </div>
            </div>
          </div>
        </div>
      `;
      document.body.appendChild(wrapper);
      const modalEl = document.getElementById(id);
      const modal = new bootstrap.Modal(modalEl);
      modalEl.querySelector(`#${id}-dl`).addEventListener('click', () => {
        modal.hide();
        openDecryptDownloadModal(file.id, file.originalFilename);
      });
      modalEl.addEventListener('hidden.bs.modal', () => {
        modal.dispose();
        wrapper.remove();
      });
      modal.show();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  return {
    setCsrfToken,
    getCsrfToken,
    setCurrentUser,
    getCurrentUser,
    getLimits,
    escapeHtml,
    formatBytes,
    formatDate,
    shortHash,
    initials,
    getFileIcon,
    actionBadge,
    toast,
    api,
    confirmModal,
    openDecryptDownloadModal,
    openFileInfoModal
  };
})();
