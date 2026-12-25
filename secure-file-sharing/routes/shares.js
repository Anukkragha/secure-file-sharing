'use strict';

const express = require('express');
const { getDb } = require('../db/database');
const {
  verifyPassword,
  decryptPrivateKey,
  unwrapAesKeyWithPrivateKey,
  wrapAesKeyWithPublicKey,
  zeroBuffer
} = require('../services/cryptoService');
const { logActivity } = require('../services/activityService');
const { requireAuth, requireCsrf } = require('../middleware/security');

const router = express.Router();

// POST /api/shares - Share an encrypted file by re-wrapping its AES key for the recipient
router.post('/', requireAuth, requireCsrf, async (req, res, next) => {
  let unlockedPrivateKey = null;
  let aesKey = null;

  try {
    const fileId = String(req.body?.fileId || '').trim();
    const recipientId = parseInt(req.body?.recipientId, 10);
    const password = String(req.body?.password || '');
    const notes = String(req.body?.notes || '').trim().slice(0, 240);
    const rawExpiresAt = req.body?.expiresAt ? String(req.body.expiresAt).trim() : null;
    const userId = req.session.userId;

    if (!fileId) {
      return res.status(400).json({ error: 'Please select a file to share.' });
    }
    if (!Number.isInteger(recipientId) || recipientId <= 0) {
      return res.status(400).json({ error: 'Please select a valid recipient.' });
    }
    if (recipientId === userId) {
      return res.status(400).json({ error: 'You cannot share a file with yourself.' });
    }
    if (!password) {
      return res.status(400).json({ error: 'Your password is required to unlock your private key and wrap the file key for the recipient.' });
    }

    let expiresAt = null;
    if (rawExpiresAt) {
      const parsed = new Date(rawExpiresAt);
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        return res.status(400).json({ error: 'Expiration date must be a valid future date.' });
      }
      expiresAt = parsed.toISOString();
    }

    const db = getDb();
    const file = db.prepare('SELECT id, owner_id, original_filename FROM Files WHERE id = ?').get(fileId);
    if (!file) {
      return res.status(404).json({ error: 'File not found.' });
    }
    if (file.owner_id !== userId) {
      logActivity({
        userId,
        action: 'ACCESS_DENIED',
        resourceType: 'file',
        resourceId: fileId,
        req,
        status: 'DENIED',
        details: 'Attempted to share a file not owned by user'
      });
      return res.status(403).json({ error: 'Only the file owner can share this file.' });
    }

    const owner = db.prepare('SELECT * FROM Users WHERE id = ?').get(userId);
    const recipient = db.prepare(`
      SELECT id, username, full_name, email, public_key_pem, public_key_fingerprint
      FROM Users WHERE id = ?
    `).get(recipientId);

    if (!recipient) {
      return res.status(404).json({ error: 'Selected recipient does not exist.' });
    }

    const pwValid = await verifyPassword(owner.password_hash, password);
    if (!pwValid) {
      return res.status(401).json({ error: 'Incorrect password. Private key could not be unlocked.' });
    }

    const ownerWrappedKey = db.prepare(`
      SELECT wrapped_key FROM Encrypted_Keys WHERE file_id = ? AND user_id = ?
    `).get(fileId, userId);

    if (!ownerWrappedKey) {
      return res.status(500).json({ error: 'Owner wrapped key record is missing.' });
    }

    // 1. Unlock owner's RSA-3072 private key
    const aadContext = `ciphervault-pk:${owner.username.toLowerCase()}`;
    unlockedPrivateKey = await decryptPrivateKey(owner, password, aadContext);

    // 2. Unwrap file's AES-256 key
    aesKey = unwrapAesKeyWithPrivateKey(ownerWrappedKey.wrapped_key, unlockedPrivateKey);

    // 3. Re-wrap the AES-256 key using the recipient's RSA-3072 public key (RSA-OAEP-SHA256)
    const recipientWrappedKey = wrapAesKeyWithPublicKey(aesKey, recipient.public_key_pem);

    let shareId;
    const shareTx = db.transaction(() => {
      db.prepare(`
        INSERT INTO Shared_Files (file_id, owner_id, recipient_id, permission, is_revoked, notes, shared_at, revoked_at, expires_at)
        VALUES (?, ?, ?, 'download', 0, ?, datetime('now'), NULL, ?)
        ON CONFLICT(file_id, recipient_id) DO UPDATE SET
          is_revoked = 0,
          revoked_at = NULL,
          notes = excluded.notes,
          expires_at = excluded.expires_at,
          shared_at = datetime('now')
      `).run(fileId, userId, recipient.id, notes, expiresAt);

      const row = db.prepare('SELECT id FROM Shared_Files WHERE file_id = ? AND recipient_id = ?').get(fileId, recipient.id);
      shareId = row.id;

      db.prepare(`
        INSERT INTO Encrypted_Keys (file_id, user_id, wrapped_key, key_algorithm, created_at)
        VALUES (?, ?, ?, 'RSA-OAEP-3072-SHA256', datetime('now'))
        ON CONFLICT(file_id, user_id) DO UPDATE SET
          wrapped_key = excluded.wrapped_key,
          key_algorithm = excluded.key_algorithm,
          created_at = datetime('now')
      `).run(fileId, recipient.id, recipientWrappedKey);
    });
    shareTx();

    logActivity({
      userId,
      action: 'SHARE',
      resourceType: 'share',
      resourceId: String(shareId),
      targetUserId: recipient.id,
      req,
      status: 'SUCCESS',
      details: `Shared "${file.original_filename}" with @${recipient.username} (AES key wrapped via RSA-OAEP-3072-SHA256)`
    });

    return res.status(201).json({
      message: `File shared securely with ${recipient.full_name} (@${recipient.username}).`,
      share: {
        id: shareId,
        fileId,
        originalFilename: file.original_filename,
        recipient: {
          id: recipient.id,
          username: recipient.username,
          fullName: recipient.full_name,
          email: recipient.email,
          publicKeyFingerprint: recipient.public_key_fingerprint
        },
        permission: 'download',
        notes,
        expiresAt,
        isRevoked: false
      }
    });
  } catch (err) {
    if (err.message === 'INVALID_KEY_UNLOCK') {
      return res.status(401).json({ error: 'Unable to unlock private key. Please verify your password.' });
    }
    return next(err);
  } finally {
    zeroBuffer(unlockedPrivateKey);
    zeroBuffer(aesKey);
  }
});

// GET /api/shares/by-me - List all shares created by the logged-in user (active & revoked)
router.get('/by-me', requireAuth, (req, res, next) => {
  try {
    const db = getDb();
    const rows = db.prepare(`
      SELECT
        sf.id AS share_id,
        sf.file_id,
        sf.permission,
        sf.is_revoked,
        sf.notes,
        sf.shared_at,
        sf.revoked_at,
        sf.expires_at,
        f.original_filename,
        f.file_size,
        f.algorithm,
        u.id AS recipient_id,
        u.username AS recipient_username,
        u.full_name AS recipient_full_name,
        u.email AS recipient_email,
        u.public_key_fingerprint AS recipient_fingerprint
      FROM Shared_Files sf
      JOIN Files f ON f.id = sf.file_id
      JOIN Users u ON u.id = sf.recipient_id
      WHERE sf.owner_id = ?
      ORDER BY sf.is_revoked ASC, sf.shared_at DESC
    `).all(req.session.userId);

    const shares = rows.map((r) => ({
      shareId: r.share_id,
      fileId: r.file_id,
      originalFilename: r.original_filename,
      fileSize: r.file_size,
      algorithm: r.algorithm,
      permission: r.permission,
      isRevoked: r.is_revoked === 1,
      notes: r.notes || '',
      sharedAt: r.shared_at,
      revokedAt: r.revoked_at,
      expiresAt: r.expires_at,
      expired: r.expires_at ? new Date(r.expires_at).getTime() <= Date.now() : false,
      recipient: {
        id: r.recipient_id,
        username: r.recipient_username,
        fullName: r.recipient_full_name,
        email: r.recipient_email,
        publicKeyFingerprint: r.recipient_fingerprint
      }
    }));

    return res.json({ shares });
  } catch (err) {
    return next(err);
  }
});

function handleRevoke(req, res, next) {
  try {
    const shareId = parseInt(req.params.shareId, 10);
    const userId = req.session.userId;

    if (!Number.isInteger(shareId) || shareId <= 0) {
      return res.status(400).json({ error: 'Invalid share ID.' });
    }

    const db = getDb();
    const share = db.prepare(`
      SELECT sf.id, sf.file_id, sf.owner_id, sf.recipient_id, sf.is_revoked,
             f.original_filename, u.username AS recipient_username
      FROM Shared_Files sf
      JOIN Files f ON f.id = sf.file_id
      JOIN Users u ON u.id = sf.recipient_id
      WHERE sf.id = ?
    `).get(shareId);

    if (!share) {
      return res.status(404).json({ error: 'Share record not found.' });
    }
    if (share.owner_id !== userId) {
      logActivity({
        userId,
        action: 'ACCESS_DENIED',
        resourceType: 'share',
        resourceId: String(shareId),
        req,
        status: 'DENIED',
        details: 'Unauthorized revoke attempt blocked'
      });
      return res.status(403).json({ error: 'Only the file owner can revoke access.' });
    }
    if (share.is_revoked === 1) {
      return res.json({ message: 'Access was already revoked.' });
    }

    // Defense-in-depth: mark share revoked AND delete recipient's wrapped AES key
    const revokeTx = db.transaction(() => {
      db.prepare(`
        UPDATE Shared_Files
        SET is_revoked = 1, revoked_at = datetime('now')
        WHERE id = ? AND owner_id = ?
      `).run(shareId, userId);

      db.prepare(`
        DELETE FROM Encrypted_Keys
        WHERE file_id = ? AND user_id = ?
      `).run(share.file_id, share.recipient_id);
    });
    revokeTx();

    logActivity({
      userId,
      action: 'REVOKE',
      resourceType: 'share',
      resourceId: String(shareId),
      targetUserId: share.recipient_id,
      req,
      status: 'SUCCESS',
      details: `Revoked @${share.recipient_username}'s access to "${share.original_filename}" and deleted wrapped key`
    });

    return res.json({ message: `Access revoked for @${share.recipient_username}. Future downloads are blocked.` });
  } catch (err) {
    return next(err);
  }
}

router.post('/:shareId/revoke', requireAuth, requireCsrf, handleRevoke);
router.delete('/:shareId', requireAuth, requireCsrf, handleRevoke);

module.exports = router;
