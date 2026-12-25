'use strict';

document.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;

  // Redirect already authenticated users on landing / auth pages
  async function checkSessionRedirect() {
    try {
      const res = await fetch('/api/auth/session', { credentials: 'same-origin' });
      if (res.ok) {
        const data = await res.json();
        if (data.authenticated) {
          if (page === 'login' || page === 'register') {
            window.location.href = '/dashboard.html';
          } else if (page === 'landing') {
            const cta = document.getElementById('landing-auth-cta');
            if (cta) {
              cta.innerHTML = `<a href="/dashboard.html" class="btn btn-emerald">Open Dashboard <i class="bi bi-arrow-right ms-1"></i></a>`;
            }
          }
        }
      }
    } catch {
      // Guest user
    }
  }
  checkSessionRedirect();

  // Password visibility toggles
  document.querySelectorAll('[data-toggle-password]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.togglePassword);
      if (!target) return;
      const showing = target.type === 'text';
      target.type = showing ? 'password' : 'text';
      const icon = btn.querySelector('i');
      if (icon) icon.className = showing ? 'bi bi-eye' : 'bi bi-eye-slash';
    });
  });

  // Password strength meter (register page)
  function evaluateStrength(pw) {
    let score = 0;
    if (pw.length >= 8) score += 25;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 25;
    if (/\d/.test(pw)) score += 25;
    if (/[^A-Za-z0-9]/.test(pw)) score += 25;
    if (pw.length >= 12 && score === 100) return { score: 100, label: 'Strong', color: '#10b981' };
    if (score >= 75) return { score, label: 'Good', color: '#38bdf8' };
    if (score >= 50) return { score, label: 'Fair', color: '#f59e0b' };
    return { score: pw.length ? Math.max(20, score) : 0, label: pw.length ? 'Weak' : '', color: '#ef4444' };
  }

  const regPw = document.getElementById('reg-password');
  const strengthFill = document.getElementById('pw-strength-fill');
  const strengthText = document.getElementById('pw-strength-text');
  if (regPw && strengthFill && strengthText) {
    regPw.addEventListener('input', () => {
      const res = evaluateStrength(regPw.value);
      strengthFill.style.width = `${res.score}%`;
      strengthFill.style.backgroundColor = res.color;
      strengthText.textContent = res.label ? `Strength: ${res.label}` : 'Min 8 chars: uppercase, lowercase, number, and symbol';
      strengthText.style.color = res.label ? res.color : 'var(--cv-text-muted)';
    });
  }

  // Login Form
  const loginForm = document.getElementById('login-form');
  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('login-error');
      const submitBtn = document.getElementById('login-submit');
      errBox.classList.add('d-none');
      submitBtn.disabled = true;
      submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Signing In...';

      try {
        const payload = {
          identifier: document.getElementById('login-identifier').value.trim(),
          password: document.getElementById('login-password').value
        };
        const data = await CV.api('/api/auth/login', { method: 'POST', body: payload });
        CV.setCsrfToken(data.csrfToken);
        CV.toast('Welcome back! Redirecting to dashboard...', 'success', 2000);
        setTimeout(() => { window.location.href = '/dashboard.html'; }, 350);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('d-none');
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-box-arrow-in-right me-1"></i>Sign In';
      }
    });
  }

  // Register Form
  const registerForm = document.getElementById('register-form');
  if (registerForm) {
    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errBox = document.getElementById('register-error');
      const submitBtn = document.getElementById('register-submit');
      const statusBox = document.getElementById('register-status');
      errBox.classList.add('d-none');

      const password = document.getElementById('reg-password').value;
      const confirmPassword = document.getElementById('reg-confirm-password').value;
      if (password !== confirmPassword) {
        errBox.textContent = 'Passwords do not match.';
        errBox.classList.remove('d-none');
        return;
      }

      submitBtn.disabled = true;
      statusBox.classList.remove('d-none');
      submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Generating RSA-3072 Keys...';

      try {
        const payload = {
          fullName: document.getElementById('reg-fullname').value.trim(),
          username: document.getElementById('reg-username').value.trim(),
          email: document.getElementById('reg-email').value.trim(),
          password,
          confirmPassword
        };
        const data = await CV.api('/api/auth/register', { method: 'POST', body: payload });
        CV.setCsrfToken(data.csrfToken);
        CV.toast('Account created with RSA-3072 key pair!', 'success', 2500);
        setTimeout(() => { window.location.href = '/dashboard.html'; }, 500);
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove('d-none');
        statusBox.classList.add('d-none');
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="bi bi-shield-plus me-1"></i>Create Account &amp; Generate Keys';
      }
    });
  }
});
