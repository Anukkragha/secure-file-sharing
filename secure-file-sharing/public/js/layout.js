'use strict';

window.CVLayout = (function () {
  const NAV_ITEMS = [
    { group: 'Workspace', items: [
      { id: 'dashboard', href: '/dashboard.html', icon: 'bi-grid-1x2', label: 'Dashboard' },
      { id: 'upload', href: '/upload.html', icon: 'bi-cloud-arrow-up', label: 'Upload File' },
      { id: 'files', href: '/files.html', icon: 'bi-folder2-open', label: 'My Files' }
    ]},
    { group: 'Sharing', items: [
      { id: 'share', href: '/share.html', icon: 'bi-share', label: 'Share & Manage' },
      { id: 'shared-with-me', href: '/shared-with-me.html', icon: 'bi-inbox', label: 'Shared With Me' }
    ]},
    { group: 'Security', items: [
      { id: 'activity', href: '/activity.html', icon: 'bi-journal-text', label: 'Activity Logs' },
      { id: 'profile', href: '/profile.html', icon: 'bi-person-gear', label: 'Profile & Keys' }
    ]}
  ];

  async function initProtectedPage({ activeNav, pageTitle }) {
    try {
      const data = await CV.api('/api/auth/me');
      CV.setCsrfToken(data.csrfToken);
      CV.setCurrentUser(data.user, data.limits);
      renderShell(activeNav, pageTitle, data.user);
      return data.user;
    } catch {
      window.location.href = '/login.html';
      return null;
    }
  }

  function renderShell(activeNav, pageTitle, user) {
    const appEl = document.getElementById('cv-app');
    const contentEl = document.getElementById('cv-page-content');
    if (!appEl || !contentEl) return;

    const navHtml = NAV_ITEMS.map((section) => `
      <div class="cv-nav-section-label">${CV.escapeHtml(section.group)}</div>
      ${section.items.map((item) => `
        <a href="${item.href}" class="cv-nav-link ${item.id === activeNav ? 'active' : ''}">
          <i class="bi ${item.icon}"></i>
          <span>${CV.escapeHtml(item.label)}</span>
        </a>
      `).join('')}
    `).join('');

    const sidebar = document.createElement('aside');
    sidebar.className = 'cv-sidebar';
    sidebar.id = 'cv-sidebar';
    sidebar.innerHTML = `
      <div class="cv-sidebar-header">
        <a href="/dashboard.html" class="cv-brand">
          <span class="cv-brand-icon"><i class="bi bi-shield-lock-fill"></i></span>
          <span>CipherVault</span>
        </a>
        <button class="btn btn-sm btn-outline-slate d-lg-none" id="cv-sidebar-close" aria-label="Close navigation">
          <i class="bi bi-x-lg"></i>
        </button>
      </div>
      <nav class="cv-sidebar-nav" aria-label="Main navigation">
        ${navHtml}
      </nav>
      <div class="cv-sidebar-footer">
        <div class="cv-user-chip mb-2">
          <div class="cv-avatar">${CV.escapeHtml(CV.initials(user.fullName))}</div>
          <div class="flex-grow-1 text-truncate">
            <div class="fw-semibold small text-truncate">${CV.escapeHtml(user.fullName)}</div>
            <div class="text-muted text-truncate" style="font-size:0.75rem;">@${CV.escapeHtml(user.username)}</div>
          </div>
        </div>
        <button class="btn btn-outline-slate btn-sm w-100" id="cv-logout-btn">
          <i class="bi bi-box-arrow-left me-1"></i>Sign Out
        </button>
      </div>
    `;

    const backdrop = document.createElement('div');
    backdrop.className = 'cv-sidebar-backdrop';
    backdrop.id = 'cv-sidebar-backdrop';

    const mainWrap = document.createElement('div');
    mainWrap.className = 'cv-main-wrap';

    const topbar = document.createElement('header');
    topbar.className = 'cv-topbar';
    topbar.innerHTML = `
      <div class="d-flex align-items-center gap-3">
        <button class="btn btn-sm btn-outline-slate d-lg-none" id="cv-sidebar-open" aria-label="Open navigation">
          <i class="bi bi-list fs-5"></i>
        </button>
        <h1 class="h5 mb-0 font-display fw-semibold">${CV.escapeHtml(pageTitle)}</h1>
      </div>
      <div class="d-flex align-items-center gap-2">
        <span class="cv-badge emerald d-none d-sm-inline-flex" title="Hybrid AES-256-GCM + RSA-3072-OAEP-SHA256">
          <i class="bi bi-shield-check"></i>AES-256-GCM + RSA-3072
        </span>
        <a href="/upload.html" class="btn btn-emerald btn-sm">
          <i class="bi bi-plus-lg me-1"></i><span class="d-none d-sm-inline">Encrypt &amp; Upload</span>
        </a>
      </div>
    `;

    contentEl.classList.add('cv-content');
    mainWrap.appendChild(topbar);
    mainWrap.appendChild(contentEl);

    appEl.prepend(backdrop);
    appEl.prepend(sidebar);
    appEl.appendChild(mainWrap);

    const openBtn = document.getElementById('cv-sidebar-open');
    const closeBtn = document.getElementById('cv-sidebar-close');
    const toggleSidebar = (show) => {
      sidebar.classList.toggle('open', show);
      backdrop.classList.toggle('show', show);
    };
    if (openBtn) openBtn.addEventListener('click', () => toggleSidebar(true));
    if (closeBtn) closeBtn.addEventListener('click', () => toggleSidebar(false));
    backdrop.addEventListener('click', () => toggleSidebar(false));

    document.getElementById('cv-logout-btn').addEventListener('click', async () => {
      try {
        await CV.api('/api/auth/logout', { method: 'POST' });
        window.location.href = '/login.html';
      } catch (err) {
        CV.toast(err.message, 'error');
      }
    });
  }

  return { initProtectedPage };
})();
