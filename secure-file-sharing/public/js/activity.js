'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'activity',
    pageTitle: 'Activity & Audit Logs'
  });
  if (!user) return;

  const actionFilter = document.getElementById('activity-action-filter');
  const searchInput = document.getElementById('activity-search');
  const tbody = document.getElementById('activity-body');
  const countEl = document.getElementById('activity-count');
  let timer = null;

  async function loadLogs() {
    try {
      const params = new URLSearchParams({
        action: actionFilter.value,
        q: searchInput.value.trim(),
        limit: '100'
      });
      const data = await CV.api(`/api/activity?${params.toString()}`);
      const logs = data.logs || [];
      countEl.textContent = `${data.total} event${data.total === 1 ? '' : 's'}`;

      if (!logs.length) {
        tbody.innerHTML = `
          <tr>
            <td colspan="5">
              <div class="cv-empty">
                <div class="cv-empty-icon"><i class="bi bi-journal-text"></i></div>
                <div class="fw-semibold mb-1">No matching activity logs</div>
                <div class="small text-muted">Try changing the event filter or search keyword.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = logs.map((a) => `
        <tr>
          <td>${CV.actionBadge(a.action)}</td>
          <td class="text-secondary">${CV.escapeHtml(a.details || '—')}</td>
          <td class="small text-muted font-mono">${CV.escapeHtml(a.ipAddress || '—')}</td>
          <td>
            <span class="cv-badge ${a.status === 'SUCCESS' ? 'emerald' : 'danger'}">
              ${CV.escapeHtml(a.status)}
            </span>
          </td>
          <td class="small text-muted text-nowrap">${CV.escapeHtml(CV.formatDate(a.createdAt))}</td>
        </tr>
      `).join('');
    } catch (err) {
      CV.toast(err.message, 'error');
    }
  }

  actionFilter.addEventListener('change', loadLogs);
  searchInput.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(loadLogs, 220);
  });
  document.getElementById('activity-refresh').addEventListener('click', loadLogs);

  await loadLogs();
});
