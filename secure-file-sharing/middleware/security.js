'use strict';

const path = require('path');
const crypto = require('crypto');
const config = require('../config/env');
const { generateCsrfToken } = require('../services/cryptoService');

// In-memory brute-force tracker keyed by IP and account identifier
const loginAttempts = new Map();

function pruneExpiredAttempts() {
  const now = Date.now();
  for (const [key, entry] of loginAttempts.entries()) {
    if (entry.resetAt <= now) {
      loginAttempts.delete(key);
    }
  }
}

const cleanupTimer = setInterval(pruneExpiredAttempts, 5 * 60 * 1000);
if (typeof cleanupTimer.unref === 'function') {
  cleanupTimer.unref();
}

function getAttemptKeys(req, identifier) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const keys = [`ip:${ip}`];
  if (identifier) {
    keys.push(`acct:${String(identifier).trim().toLowerCase()}`);
  }
  return keys;
}

function checkLoginRateLimit(req, res, next) {
  const now = Date.now();
  const identifier = req.body?.identifier || req.body?.email || req.body?.username || '';
  const keys = getAttemptKeys(req, identifier);

  for (const key of keys) {
    const entry = loginAttempts.get(key);
    if (entry && entry.resetAt > now && entry.count >= config.LOGIN_MAX_ATTEMPTS) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: `Too many failed login attempts. Please try again in ${Math.ceil(retryAfterSec / 60)} minute(s).`
      });
    }
  }
  next();
}

function recordLoginFailure(req, identifier) {
  const now = Date.now();
  const keys = getAttemptKeys(req, identifier);
  for (const key of keys) {
    const entry = loginAttempts.get(key);
    if (!entry || entry.resetAt <= now) {
      loginAttempts.set(key, { count: 1, resetAt: now + config.LOGIN_WINDOW_MS });
    } else {
      entry.count += 1;
    }
  }
}

function clearLoginFailures(req, identifier) {
  const keys = getAttemptKeys(req, identifier);
  for (const key of keys) {
    loginAttempts.delete(key);
  }
}

/**
 * Applies defensive HTTP security headers on all responses.
 */
function securityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ].join('; ')
  );
  next();
}

/**
 * Ensures every session has a CSRF synchronizer token.
 */
function ensureCsrfToken(req, res, next) {
  if (req.session && !req.session.csrfToken) {
    req.session.csrfToken = generateCsrfToken();
  }
  next();
}

/**
 * Validates the X-CSRF-Token header using constant-time comparison.
 */
function requireCsrf(req, res, next) {
  const sessionToken = req.session?.csrfToken;
  const headerToken = req.get('X-CSRF-Token');
  if (!sessionToken || !headerToken) {
    return res.status(403).json({ error: 'Missing or invalid security token (CSRF). Please refresh the page.' });
  }
  const a = Buffer.from(String(sessionToken), 'utf8');
  const b = Buffer.from(String(headerToken), 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: 'Security token mismatch (CSRF). Please refresh the page.' });
  }
  next();
}

/**
 * Checks that unauthenticated state-changing auth requests come from same origin when Origin is set.
 */
function sameOriginCheck(req, res, next) {
  const origin = req.get('Origin');
  if (!origin) return next();
  try {
    const originHost = new URL(origin).host;
    const reqHost = req.get('Host');
    if (originHost !== reqHost) {
      return res.status(403).json({ error: 'Cross-origin request rejected.' });
    }
  } catch {
    return res.status(403).json({ error: 'Invalid request origin.' });
  }
  next();
}

/**
 * Enforces an authenticated user session.
 */
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Authentication required. Please log in.' });
  }
  next();
}

/**
 * Sanitizes an uploaded filename to strip directory paths and unsafe control characters.
 */
function sanitizeFilename(filename) {
  const base = path.basename(String(filename || 'file'));
  const cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, '_')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'unnamed_file';
  }
  return cleaned.slice(0, 180);
}

/**
 * Ensures the resolved path of a stored encrypted file stays strictly inside UPLOAD_DIR.
 */
function safeResolveUploadPath(storedFilename) {
  const baseName = path.basename(String(storedFilename || ''));
  if (!baseName || !/^[a-f0-9-]+\.enc$/i.test(baseName)) {
    throw new Error('INVALID_STORED_FILENAME');
  }
  const resolvedRoot = path.resolve(config.UPLOAD_DIR);
  const resolvedTarget = path.resolve(resolvedRoot, baseName);
  if (!resolvedTarget.startsWith(resolvedRoot + path.sep)) {
    throw new Error('PATH_TRAVERSAL_BLOCKED');
  }
  return resolvedTarget;
}

/**
 * Validates file extension against explicit blocklist and allowlist.
 */
function isValidFileExtension(filename) {
  const ext = path.extname(String(filename || '')).toLowerCase();
  if (!ext) return false;
  if (config.BLOCKED_EXTENSIONS.has(ext)) return false;
  return config.ALLOWED_EXTENSIONS.has(ext);
}

function validateUsername(username) {
  if (typeof username !== 'string') return false;
  return /^[a-zA-Z0-9_.-]{3,32}$/.test(username.trim());
}

function validateEmail(email) {
  if (typeof email !== 'string') return false;
  const trimmed = email.trim();
  return trimmed.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

function validatePasswordStrength(password) {
  if (typeof password !== 'string') {
    return { valid: false, message: 'Password is required.' };
  }
  if (password.length < 8) {
    return { valid: false, message: 'Password must be at least 8 characters long.' };
  }
  if (password.length > 128) {
    return { valid: false, message: 'Password must not exceed 128 characters.' };
  }
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  if (!hasUpper || !hasLower || !hasDigit || !hasSymbol) {
    return {
      valid: false,
      message: 'Password must include uppercase, lowercase, a number, and a special character.'
    };
  }
  return { valid: true };
}

/**
 * Produces a safe Content-Disposition header value without header injection.
 */
function buildContentDisposition(filename) {
  const safe = sanitizeFilename(filename).replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(safe);
  return `attachment; filename="${safe}"; filename*=UTF-8''${encoded}`;
}

module.exports = {
  checkLoginRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  securityHeaders,
  ensureCsrfToken,
  requireCsrf,
  sameOriginCheck,
  requireAuth,
  sanitizeFilename,
  safeResolveUploadPath,
  isValidFileExtension,
  validateUsername,
  validateEmail,
  validatePasswordStrength,
  buildContentDisposition
};
