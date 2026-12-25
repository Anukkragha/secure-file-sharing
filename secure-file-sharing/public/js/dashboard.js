'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'dashboard',
    pageTitle: 'Dashboard'
  });
  if (!user) return;

  const greetingEl = document.getElementById('dash-greeting');
  if (greetingEl) {
    greetingEl.textContent = `Welcome back, ${user.fullName.split(' ')[0]}`;
  }

  try {
    const data = await CV.api('/api/dashboard/summary');
    const { stats, cryptoProfile, recentActivities } = data;

    document.getElementById('stat-uploaded').textContent = stats.totalUploaded;
    document.getElementById('stat-storage-sub').textContent = `${CV.formatBytes(stats.totalBytes)} plaintext encrypted`;
    document.getElementById('stat-shared-by-me').textContent = stats.sharedByMe;
    document.getElementById('stat-revoked-sub').textContent = `${stats.revokedShares} revoked share(s)`;
    document.getElementById('stat-shared-with-me').textContent = stats.sharedWithMe;
    document.getElementById('stat-encrypted-bytes').textContent = CV.formatBytes(stats.totalEncryptedBytes);

    document.getElementById('crypto-cipher').textContent = cryptoProfile.fileCipher;
    document.getElementById('crypto-keywrap').textContent = cryptoProfile.keyWrapping;
    document.getElementById('crypto-kdf').textContent = cryptoProfile.passwordKdf;
    document.getElementById('crypto-integrity').textContent = cryptoProfile.integrity;
    document.getElementById('crypto-arch').textContent = cryptoProfile.architecture;

    const activityBody = document.getElementById('recent-activity-body');
    if (!recentActivities.length) {
      activityBody.innerHTML = `
        <tr>
          <td colspan="4">
            <div class="cv-empty py-4">
              <div class="cv-empty-icon"><i class="bi bi-activity"></i></div>
              <div class="fw-semibold">No activity recorded yet</div>
              <div class="small text-muted">Upload or share a file to see audit events here.</div>
            </div>
          </td>
        </tr>
      `;
    } else {
      activityBody.innerHTML = recentActivities.map((a) => `
        <tr>
          <td>${CV.actionBadge(a.action)}</td>
          <td class="text-secondary">${CV.escapeHtml(a.details || '—')}</td>
          <td class="small text-muted text-nowrap">${CV.escapeHtml(CV.formatDate(a.createdAt))}</td>
          <td>
            <span class="cv-badge ${a.status === 'SUCCESS' ? 'emerald' : 'danger'}">
              ${CV.escapeHtml(a.status)}
            </span>
          </td>
        </tr>
      `).join('');
    }
  } catch (err) {
    CV.toast(err.message, 'error');
  }
});
