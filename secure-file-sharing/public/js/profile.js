'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const user = await CVLayout.initProtectedPage({
    activeNav: 'profile',
    pageTitle: 'Profile & Cryptographic Keys'
  });
  if (!user) return;

  document.getElementById('prof-avatar').textContent = CV.initials(user.fullName);
  document.getElementById('prof-fullname').textContent = user.fullName;
  document.getElementById('prof-username').textContent = `@${user.username}`;
  document.getElementById('prof-email').textContent = user.email;
  document.getElementById('prof-created').textContent = CV.formatDate(user.createdAt);
  document.getElementById('prof-fingerprint').textContent = user.publicKeyFingerprint;
  document.getElementById('prof-pubkey-pem').textContent = user.publicKeyPem;

  document.getElementById('copy-fp-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(user.publicKeyFingerprint);
      CV.toast('Public key fingerprint copied to clipboard.', 'success');
    } catch {
      CV.toast('Could not copy automatically. Please select and copy manually.', 'warning');
    }
  });

  document.getElementById('copy-pem-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(user.publicKeyPem);
      CV.toast('RSA-3072 public key PEM copied to clipboard.', 'success');
    } catch {
      CV.toast('Could not copy automatically. Please select and copy manually.', 'warning');
    }
  });

  document.getElementById('download-pem-btn').addEventListener('click', () => {
    const blob = new Blob([user.publicKeyPem], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${user.username}_rsa3072_public.pem`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    CV.toast('Downloaded public key (.pem).', 'info');
  });

  // Change Password Form (re-encrypts RSA private key)
  const form = document.getElementById('change-password-form');
  const errBox = document.getElementById('cp-error');
  const btn = document.getElementById('cp-submit');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errBox.classList.add('d-none');

    const currentPassword = document.getElementById('cp-current').value;
    const newPassword = document.getElementById('cp-new').value;
    const confirmPassword = document.getElementById('cp-confirm').value;

    if (newPassword !== confirmPassword) {
      errBox.textContent = 'New passwords do not match.';
      errBox.classList.remove('d-none');
      return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Re-encrypting Private Key...';

    try {
      const res = await CV.api('/api/auth/change-password', {
        method: 'POST',
        body: { currentPassword, newPassword, confirmPassword }
      });
      if (res.csrfToken) CV.setCsrfToken(res.csrfToken);
      form.reset();
      CV.toast(res.message, 'success', 5000);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('d-none');
    } finally {
      btn.disabled = false;
      btn.innerHTML = '<i class="bi bi-key-fill me-1"></i>Update Password &amp; Re-encrypt Key';
    }
  });
});
