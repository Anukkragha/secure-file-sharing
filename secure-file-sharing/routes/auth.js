'use strict';

const express = require('express');
const crypto = require('crypto');
const { getDb } = require('../db/database');
const config = require('../config/env');
const {
  hashPassword,
  verifyPassword,
  generateRsaKeyPair,
  encryptPrivateKey,
  decryptPrivateKey,
  zeroBuffer,
  generateCsrfToken
} = require('../services/cryptoService');
const { logActivity } = require('../services/activityService');
const {
  checkLoginRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  requireAuth,
  requireCsrf,
  sameOriginCheck,
  validateUsername,
  validateEmail,
  validatePasswordStrength
} = require('../middleware/security');

const router = express.Router();

function serializeSafeUser(row) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    fullName: row.full_name,
    publicKeyPem: row.public_key_pem,
    publicKeyFingerprint: row.public_key_fingerprint,
    role: row.role,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((err) => {
      if (err) return reject(err);
      resolve();
    });
  });
}

// GET /api/auth/session - Lightweight non-401 check for guest pages
router.get('/session', (req, res) => {
  res.json({ authenticated: Boolean(req.session && req.session.userId) });
});

// GET /api/auth/csrf - Provide session CSRF token
router.get('/csrf', (req, res) => {
  if (!req.session.csrfToken) {
    req.session.csrfToken = generateCsrfToken();
  }
  res.json({ csrfToken: req.session.csrfToken });
});

// POST /api/auth/register
router.post('/register', sameOriginCheck, async (req, res, next) => {
  let privateKeyBuffer = null;
  try {
    const fullName = String(req.body?.fullName || '').trim();
    const username = String(req.body?.username || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const confirmPassword = req.body?.confirmPassword !== undefined ? String(req.body.confirmPassword) : password;

    if (fullName.length < 2 || fullName.length > 80) {
      return res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
    }
    if (!validateUsername(username)) {
      return res.status(400).json({
        error: 'Username must be 3–32 characters using only letters, numbers, underscores, dots, or hyphens.'
      });
    }
    if (!validateEmail(email)) {
      return res.status(400).json({ error: 'Please provide a valid email address.' });
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.valid) {
      return res.status(400).json({ error: pwCheck.message });
    }
    if (password !== confirmPassword) {
      return res.status(400).json({ error: 'Passwords do not match.' });
    }

    const db = getDb();
    const existing = db.prepare('SELECT id, username, email FROM Users WHERE username = ? OR email = ?').get(username, email);
    if (existing) {
      const field = existing.username.toLowerCase() === username.toLowerCase() ? 'Username' : 'Email';
      return res.status(409).json({ error: `${field} is already registered.` });
    }

    // 1. Hash password using Argon2id
    const passwordHash = await hashPassword(password);

    // 2. Generate user's RSA-3072 key pair
    const { publicKeyPem, privateKeyPem, fingerprint } = await generateRsaKeyPair();

    // 3. Encrypt private key with Argon2id-derived KEK + AES-256-GCM
    const aadContext = `ciphervault-pk:${username.toLowerCase()}`;
    const wrappedPrivKey = await encryptPrivateKey(privateKeyPem, password, null, aadContext);
    privateKeyBuffer = Buffer.from(privateKeyPem, 'utf8');

    const insert = db.prepare(`
      INSERT INTO Users (
        username, email, full_name, password_hash,
        public_key_pem, public_key_fingerprint,
        encrypted_private_key, private_key_iv, private_key_tag, kek_salt
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const info = insert.run(
      username,
      email,
      fullName,
      passwordHash,
      publicKeyPem,
      fingerprint,
      wrappedPrivKey.encryptedPrivateKey,
      wrappedPrivKey.iv,
      wrappedPrivKey.authTag,
      wrappedPrivKey.kekSalt
    );

    const newUserId = Number(info.lastInsertRowid);
    logActivity({
      userId: newUserId,
      action: 'REGISTER',
      resourceType: 'user',
      resourceId: String(newUserId),
      req,
      status: 'SUCCESS',
      details: `Account created with RSA-3072 key pair (fingerprint ${fingerprint.slice(0, 19)}...)`
    });

    await regenerateSession(req);
    req.session.userId = newUserId;
    req.session.csrfToken = generateCsrfToken();
    await saveSession(req);

    const createdUser = db.prepare(`
      SELECT id, username, email, full_name, public_key_pem, public_key_fingerprint, role, created_at, updated_at
      FROM Users WHERE id = ?
    `).get(newUserId);

    return res.status(201).json({
      message: 'Account created and RSA-3072 key pair generated successfully.',
      user: serializeSafeUser(createdUser),
      csrfToken: req.session.csrfToken
    });
  } catch (err) {
    if (err && err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username or email is already registered.' });
    }
    return next(err);
  } finally {
    zeroBuffer(privateKeyBuffer);
  }
});

// POST /api/auth/login
router.post('/login', sameOriginCheck, checkLoginRateLimit, async (req, res, next) => {
  try {
    const identifier = String(req.body?.identifier || req.body?.email || req.body?.username || '').trim();
    const password = String(req.body?.password || '');

    if (!identifier || !password) {
      return res.status(400).json({ error: 'Username/email and password are required.' });
    }

    const db = getDb();
    const user = db.prepare(`
      SELECT * FROM Users WHERE email = ? OR username = ?
    `).get(identifier.toLowerCase(), identifier);

    if (!user) {
      // Mitigate timing-based account enumeration by running a dummy hash verification
      await verifyPassword(
        '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$1234567890abcdef1234567890abcdef1234567890',
        password
      );
      recordLoginFailure(req, identifier);
      logActivity({
        userId: null,
        action: 'LOGIN_FAILED',
        resourceType: 'auth',
        req,
        status: 'FAILURE',
        details: 'Invalid credentials submitted (unknown account)'
      });
      return res.status(401).json({ error: 'Invalid username/email or password.' });
    }

    const ok = await verifyPassword(user.password_hash, password);
    if (!ok) {
      recordLoginFailure(req, identifier);
      logActivity({
        userId: user.id,
        action: 'LOGIN_FAILED',
        resourceType: 'user',
        resourceId: String(user.id),
        req,
        status: 'FAILURE',
        details: 'Invalid password submitted'
      });
      return res.status(401).json({ error: 'Invalid username/email or password.' });
    }

    clearLoginFailures(req, identifier);
    await regenerateSession(req);
    req.session.userId = user.id;
    req.session.csrfToken = generateCsrfToken();
    await saveSession(req);

    logActivity({
      userId: user.id,
      action: 'LOGIN',
      resourceType: 'user',
      resourceId: String(user.id),
      req,
      status: 'SUCCESS',
      details: 'User logged in successfully'
    });

    return res.json({
      message: 'Login successful.',
      user: serializeSafeUser(user),
      csrfToken: req.session.csrfToken
    });
  } catch (err) {
    return next(err);
  }
});

// POST /api/auth/logout
router.post('/logout', requireAuth, requireCsrf, (req, res) => {
  const userId = req.session.userId;
  logActivity({
    userId,
    action: 'LOGOUT',
    resourceType: 'user',
    resourceId: String(userId),
    req,
    status: 'SUCCESS',
    details: 'User logged out'
  });

  req.session.destroy((err) => {
    res.clearCookie('ciphervault.sid', {
      httpOnly: true,
      sameSite: 'lax',
      secure: config.COOKIE_SECURE
    });
    if (err) {
      return res.status(500).json({ error: 'Could not complete logout.' });
    }
    return res.json({ message: 'Logged out successfully.' });
  });
});

// GET /api/auth/me
router.get('/me', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.prepare(`
    SELECT id, username, email, full_name, public_key_pem, public_key_fingerprint, role, created_at, updated_at
    FROM Users WHERE id = ?
  `).get(req.session.userId);

  if (!user) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: 'Session is no longer valid.' });
  }

  if (!req.session.csrfToken) {
    req.session.csrfToken = generateCsrfToken();
  }

  return res.json({
    user: serializeSafeUser(user),
    csrfToken: req.session.csrfToken,
    limits: {
      maxFileSizeMb: config.MAX_FILE_SIZE_MB,
      maxFileSizeBytes: config.MAX_FILE_SIZE_BYTES,
      allowedExtensions: Array.from(config.ALLOWED_EXTENSIONS).sort()
    }
  });
});

// POST /api/auth/change-password
// Re-encrypts the user's RSA-3072 private key under the new password-derived KEK
// so all previously uploaded and shared files remain seamlessly decryptable.
router.post('/change-password', requireAuth, requireCsrf, async (req, res, next) => {
  let unlockedPrivateKey = null;
  try {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    const confirmPassword = String(req.body?.confirmPassword || '');

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required.' });
    }
    if (newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'New passwords do not match.' });
    }
    if (currentPassword === newPassword) {
      return res.status(400).json({ error: 'New password must be different from your current password.' });
    }
    const pwCheck = validatePasswordStrength(newPassword);
    if (!pwCheck.valid) {
      return res.status(400).json({ error: pwCheck.message });
    }

    const db = getDb();
    const user = db.prepare('SELECT * FROM Users WHERE id = ?').get(req.session.userId);
    if (!user) {
      return res.status(404).json({ error: 'User account not found.' });
    }

    const valid = await verifyPassword(user.password_hash, currentPassword);
    if (!valid) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }

    const aadContext = `ciphervault-pk:${user.username.toLowerCase()}`;
    unlockedPrivateKey = await decryptPrivateKey(user, currentPassword, aadContext);

    const newHash = await hashPassword(newPassword);
    const reencrypted = await encryptPrivateKey(
      unlockedPrivateKey.toString('utf8'),
      newPassword,
      crypto.randomBytes(config.CRYPTO.KEK_SALT_LENGTH),
      aadContext
    );

    const updateTx = db.transaction(() => {
      db.prepare(`
        UPDATE Users
        SET password_hash = ?,
            encrypted_private_key = ?,
            private_key_iv = ?,
            private_key_tag = ?,
            kek_salt = ?,
            updated_at = datetime('now')
        WHERE id = ?
      `).run(
        newHash,
        reencrypted.encryptedPrivateKey,
        reencrypted.iv,
        reencrypted.authTag,
        reencrypted.kekSalt,
        user.id
      );
    });
    updateTx();

    await regenerateSession(req);
    req.session.userId = user.id;
    req.session.csrfToken = generateCsrfToken();
    await saveSession(req);

    logActivity({
      userId: user.id,
      action: 'PASSWORD_CHANGE',
      resourceType: 'user',
      resourceId: String(user.id),
      req,
      status: 'SUCCESS',
      details: 'Password changed and RSA-3072 private key re-encrypted under fresh Argon2id KEK'
    });

    return res.json({
      message: 'Password updated and private key securely re-encrypted.',
      csrfToken: req.session.csrfToken
    });
  } catch (err) {
    if (err.message === 'INVALID_KEY_UNLOCK') {
      return res.status(401).json({ error: 'Failed to unlock private key with current password.' });
    }
    return next(err);
  } finally {
    zeroBuffer(unlockedPrivateKey);
  }
});

module.exports = router;
