'use strict';

const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const { getDb } = require('../db/database');
const {
  encryptFileHybrid,
  decryptFileWithKey,
  decryptPrivateKey,
  unwrapAesKeyWithPrivateKey,
  verifyPassword,
  zeroBuffer,
  generateStoredFilename
} = require('../services/cryptoService');
const { logActivity } = require('../services/activityService');
const {
  requireAuth,
  requireCsrf,
  sanitizeFilename,
  safeResolveUploadPath,
  buildContentDisposition
} = require('../middleware/security');
const { handleSingleUpload } = require('../middleware/upload');

const router = express.Router();

function isExpired(expiresAt) {
  if (!expiresAt) return false;
  const ts = new Date(expiresAt).getTime();
  return Number.isFinite(ts) && ts <= Date.now();
}

// POST /api/files/upload
router.post('/upload', requireAuth, requireCsrf, handleSingleUpload, async (req, res, next) => {
  let writtenFilePath = null;
  try {
    if (!req.file || !req.file.buffer) {
      return res.status(400).json({ error: 'Please select a file to upload.' });
    }
    if (req.file.size === 0) {
      return res.status(400).json({ error: 'Empty files are not allowed.' });
    }

    const db = getDb();
    const owner = db.prepare('SELECT id, username, public_key_pem FROM Users WHERE id = ?').get(req.session.userId);
    if (!owner) {
      return res.status(401).json({ error: 'User account not found.' });
    }

    const fileId = crypto.randomUUID();
    const originalFilename = sanitizeFilename(req.file.originalname);
    const storedFilename = generateStoredFilename();
    const mimeType = String(req.file.mimetype || 'application/octet-stream').slice(0, 120);
    const fileSize = req.file.buffer.length;

    // Hybrid encryption: AES-256-GCM for file + RSA-3072-OAEP-SHA256 for AES key
    const encrypted = encryptFileHybrid(req.file.buffer, fileId, owner.public_key_pem);

    // Zero plaintext upload buffer as soon as encryption completes
    zeroBuffer(req.file.buffer);

    writtenFilePath = safeResolveUploadPath(storedFilename);
    fs.writeFileSync(writtenFilePath, encrypted.encryptedData, { mode: 0o600 });

    const encryptedSize = encrypted.encryptedData.length;

    const saveTx = db.transaction(() => {
      db.prepare(`
        INSERT INTO Files (
          id, owner_id, original_filename, stored_filename, mime_type,
          file_size, encrypted_size, iv, auth_tag, sha256_hash, algorithm
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        fileId,
        owner.id,
        originalFilename,
        storedFilename,
        mimeType,
        fileSize,
        encryptedSize,
        encrypted.iv,
        encrypted.authTag,
        encrypted.sha256Hash,
        encrypted.algorithm
      );

      db.prepare(`
        INSERT INTO Encrypted_Keys (file_id, user_id, wrapped_key, key_algorithm)
        VALUES (?, ?, ?, ?)
      `).run(fileId, owner.id, encrypted.wrappedAesKey, encrypted.keyAlgorithm);
    });

    saveTx();

    logActivity({
      userId: owner.id,
      action: 'UPLOAD',
      resourceType: 'file',
      resourceId: fileId,
      req,
      status: 'SUCCESS',
      details: `Encrypted & uploaded "${originalFilename}" (${fileSize} bytes, AES-256-GCM + RSA-OAEP-3072-SHA256)`
    });

    return res.status(201).json({
      message: 'File encrypted and uploaded securely.',
      file: {
        id: fileId,
        originalFilename,
        mimeType,
        fileSize,
        encryptedSize,
        sha256Hash: encrypted.sha256Hash,
        algorithm: encrypted.algorithm,
        keyAlgorithm: encrypted.keyAlgorithm,
        ivBytes: 12,
        authTagBytes: 16,
        createdAt: new Date().toISOString()
      }
    });
  } catch (err) {
    if (writtenFilePath && fs.existsSync(writtenFilePath)) {
      try {
        fs.unlinkSync(writtenFilePath);
      } catch {
        // Ignore cleanup failure
      }
    }
    return next(err);
  }
});

// GET /api/files/my
router.get('/my', requireAuth, (req, res, next) => {
  try {
    const db = getDb();
    const rows = db.prepare(`
      SELECT
        f.id,
        f.original_filename,
        f.mime_type,
        f.file_size,
        f.encrypted_size,
        f.sha256_hash,
        f.algorithm,
        f.created_at,
        (
          SELECT COUNT(*) FROM Shared_Files sf
          WHERE sf.file_id = f.id AND sf.is_revoked = 0
        ) AS active_share_count
      FROM Files f
      WHERE f.owner_id = ?
      ORDER BY f.created_at DESC
    `).all(req.session.userId);

    return res.json({
      files: rows.map((f) => ({
        id: f.id,
        originalFilename: f.original_filename,
        mimeType: f.mime_type,
        fileSize: f.file_size,
        encryptedSize: f.encrypted_size,
        sha256Hash: f.sha256_hash,
        algorithm: f.algorithm,
        activeShareCount: f.active_share_count,
        createdAt: f.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
});

// GET /api/files/shared-with-me
router.get('/shared-with-me', requireAuth, (req, res, next) => {
  try {
    const db = getDb();
    const rows = db.prepare(`
      SELECT
        sf.id AS share_id,
        sf.file_id,
        sf.permission,
        sf.notes,
        sf.shared_at,
        sf.expires_at,
        f.original_filename,
        f.mime_type,
        f.file_size,
        f.encrypted_size,
        f.sha256_hash,
        f.algorithm,
        u.id AS owner_id,
        u.username AS owner_username,
        u.full_name AS owner_full_name,
        u.public_key_fingerprint AS owner_fingerprint
      FROM Shared_Files sf
      JOIN Files f ON f.id = sf.file_id
      JOIN Users u ON u.id = sf.owner_id
      WHERE sf.recipient_id = ? AND sf.is_revoked = 0
      ORDER BY sf.shared_at DESC
    `).all(req.session.userId);

    const files = rows.map((r) => ({
      shareId: r.share_id,
      fileId: r.file_id,
      originalFilename: r.original_filename,
      mimeType: r.mime_type,
      fileSize: r.file_size,
      encryptedSize: r.encrypted_size,
      sha256Hash: r.sha256_hash,
      algorithm: r.algorithm,
      permission: r.permission,
      notes: r.notes || '',
      sharedAt: r.shared_at,
      expiresAt: r.expires_at,
      expired: isExpired(r.expires_at),
      owner: {
        id: r.owner_id,
        username: r.owner_username,
        fullName: r.owner_full_name,
        publicKeyFingerprint: r.owner_fingerprint
      }
    }));

    return res.json({ files });
  } catch (err) {
    return next(err);
  }
});

// GET /api/files/:id - Metadata inspection (authorized users only)
router.get('/:id', requireAuth, (req, res, next) => {
  try {
    const fileId = String(req.params.id || '').trim();
    const userId = req.session.userId;
    const db = getDb();

    const file = db.prepare(`
      SELECT f.id, f.owner_id, f.original_filename, f.mime_type, f.file_size,
             f.encrypted_size, f.iv, f.auth_tag, f.sha256_hash, f.algorithm, f.created_at,
             u.username AS owner_username, u.full_name AS owner_full_name,
             u.public_key_fingerprint AS owner_fingerprint
      FROM Files f
      JOIN Users u ON u.id = f.owner_id
      WHERE f.id = ?
    `).get(fileId);

    if (!file) {
      return res.status(404).json({ error: 'File not found.' });
    }

    const isOwner = file.owner_id === userId;
    let share = null;
    if (!isOwner) {
      share = db.prepare(`
        SELECT id, permission, is_revoked, expires_at, shared_at, notes
        FROM Shared_Files
        WHERE file_id = ? AND recipient_id = ? AND is_revoked = 0
      `).get(fileId, userId);

      if (!share || isExpired(share.expires_at)) {
        logActivity({
          userId,
          action: 'ACCESS_DENIED',
          resourceType: 'file',
          resourceId: fileId,
          req,
          status: 'DENIED',
          details: 'Unauthorized metadata access attempt blocked'
        });
        return res.status(403).json({ error: 'You are not authorized to access this file.' });
      }
    }

    const keyRow = db.prepare(`
      SELECT key_algorithm, created_at FROM Encrypted_Keys WHERE file_id = ? AND user_id = ?
    `).get(fileId, userId);

    const activeShareCount = db.prepare(`
      SELECT COUNT(*) AS cnt FROM Shared_Files WHERE file_id = ? AND is_revoked = 0
    `).get(fileId).cnt;

    return res.json({
      file: {
        id: file.id,
        originalFilename: file.original_filename,
        mimeType: file.mime_type,
        fileSize: file.file_size,
        encryptedSize: file.encrypted_size,
        sha256Hash: file.sha256_hash,
        algorithm: file.algorithm,
        keyAlgorithm: keyRow ? keyRow.key_algorithm : 'RSA-OAEP-3072-SHA256',
        ivBytes: Buffer.from(file.iv, 'base64').length,
        authTagBytes: Buffer.from(file.auth_tag, 'base64').length,
        hasWrappedKey: Boolean(keyRow),
        aadBound: true,
        isOwner,
        activeShareCount: isOwner ? activeShareCount : undefined,
        owner: {
          username: file.owner_username,
          fullName: file.owner_full_name,
          publicKeyFingerprint: file.owner_fingerprint
        },
        createdAt: file.created_at
      }
    });
  } catch (err) {
    return next(err);
  }
});

// POST /api/files/:id/download - Authorize, unlock private key, unwrap AES key, decrypt & verify GCM tag
router.post('/:id/download', requireAuth, requireCsrf, async (req, res, next) => {
  let unlockedPrivateKey = null;
  let aesKey = null;
  let decryptedBytes = null;

  try {
    const fileId = String(req.params.id || '').trim();
    const password = String(req.body?.password || '');
    const userId = req.session.userId;

    if (!password) {
      return res.status(400).json({ error: 'Password is required to unlock your private key for decryption.' });
    }

    const db = getDb();
    const file = db.prepare('SELECT * FROM Files WHERE id = ?').get(fileId);
    if (!file) {
      return res.status(404).json({ error: 'File not found.' });
    }

    const isOwner = file.owner_id === userId;
    if (!isOwner) {
      const share = db.prepare(`
        SELECT id, is_revoked, expires_at FROM Shared_Files
        WHERE file_id = ? AND recipient_id = ?
      `).get(fileId, userId);

      if (!share || share.is_revoked === 1 || isExpired(share.expires_at)) {
        logActivity({
          userId,
          action: 'ACCESS_DENIED',
          resourceType: 'file',
          resourceId: fileId,
          targetUserId: file.owner_id,
          req,
          status: 'DENIED',
          details: share?.is_revoked ? 'Download denied: access was revoked' : (share ? 'Download denied: share expired' : 'Download denied: not authorized')
        });
        return res.status(403).json({
          error: share?.is_revoked
            ? 'Access to this file has been revoked by the owner.'
            : (share ? 'This shared file link has expired.' : 'You are not authorized to download this file.')
        });
      }
    }

    const user = db.prepare('SELECT * FROM Users WHERE id = ?').get(userId);
    if (!user) {
      return res.status(401).json({ error: 'User account not found.' });
    }

    const pwValid = await verifyPassword(user.password_hash, password);
    if (!pwValid) {
      return res.status(401).json({ error: 'Incorrect password. Private key could not be unlocked.' });
    }

    const wrappedKeyRow = db.prepare(`
      SELECT wrapped_key FROM Encrypted_Keys WHERE file_id = ? AND user_id = ?
    `).get(fileId, userId);

    if (!wrappedKeyRow) {
      logActivity({
        userId,
        action: 'ACCESS_DENIED',
        resourceType: 'file',
        resourceId: fileId,
        req,
        status: 'DENIED',
        details: 'No wrapped encryption key available for user'
      });
      return res.status(403).json({ error: 'No decryption key is available for your account.' });
    }

    const encPath = safeResolveUploadPath(file.stored_filename);
    if (!fs.existsSync(encPath)) {
      return res.status(404).json({ error: 'Encrypted file blob is missing from storage.' });
    }

    // 1. Unlock user's RSA-3072 private key into memory
    const aadContext = `ciphervault-pk:${user.username.toLowerCase()}`;
    unlockedPrivateKey = await decryptPrivateKey(user, password, aadContext);

    // 2. Unwrap file's AES-256 key using RSA-OAEP-SHA256
    aesKey = unwrapAesKeyWithPrivateKey(wrappedKeyRow.wrapped_key, unlockedPrivateKey);

    // 3. Read ciphertext and decrypt with AES-256-GCM + verify auth tag + SHA-256 digest
    const encryptedBuffer = fs.readFileSync(encPath);
    decryptedBytes = decryptFileWithKey(
      encryptedBuffer,
      aesKey,
      file.iv,
      file.auth_tag,
      file.id,
      file.sha256_hash
    );

    logActivity({
      userId,
      action: 'DOWNLOAD',
      resourceType: 'file',
      resourceId: file.id,
      targetUserId: isOwner ? null : file.owner_id,
      req,
      status: 'SUCCESS',
      details: `Decrypted & downloaded "${file.original_filename}" (GCM tag & SHA-256 verified)`
    });

    res.setHeader('Content-Type', file.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', buildContentDisposition(file.original_filename));
    res.setHeader('Content-Length', String(decryptedBytes.length));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-File-Integrity', 'VERIFIED-AES-256-GCM');
    res.setHeader('X-File-SHA256', file.sha256_hash);

    return res.end(decryptedBytes);
  } catch (err) {
    if (err.message === 'INVALID_KEY_UNLOCK') {
      return res.status(401).json({ error: 'Unable to unlock private key. Please verify your password.' });
    }
    if (
      err.message === 'INTEGRITY_VERIFICATION_FAILED' ||
      err.message === 'CHECKSUM_MISMATCH' ||
      err.message === 'INVALID_IV_LENGTH' ||
      err.message === 'INVALID_AUTH_TAG_LENGTH'
    ) {
      logActivity({
        userId: req.session.userId,
        action: 'INTEGRITY_CHECK_FAILED',
        resourceType: 'file',
        resourceId: String(req.params.id || ''),
        req,
        status: 'FAILURE',
        details: 'AES-256-GCM authentication tag or SHA-256 integrity verification failed — possible tampering'
      });
      return res.status(422).json({
        error: 'File integrity verification failed! The encrypted file or authentication tag may have been tampered with.'
      });
    }
    if (err.message === 'PATH_TRAVERSAL_BLOCKED' || err.message === 'INVALID_STORED_FILENAME') {
      return res.status(400).json({ error: 'Invalid file reference.' });
    }
    return next(err);
  } finally {
    zeroBuffer(unlockedPrivateKey);
    zeroBuffer(aesKey);
    zeroBuffer(decryptedBytes);
  }
});

// DELETE /api/files/:id - Owner permanently deletes file, shares, keys, and ciphertext blob
router.delete('/:id', requireAuth, requireCsrf, (req, res, next) => {
  try {
    const fileId = String(req.params.id || '').trim();
    const userId = req.session.userId;
    const db = getDb();

    const file = db.prepare('SELECT id, owner_id, original_filename, stored_filename FROM Files WHERE id = ?').get(fileId);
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
        details: 'Unauthorized file delete attempt blocked'
      });
      return res.status(403).json({ error: 'Only the file owner can delete this file.' });
    }

    const encPath = safeResolveUploadPath(file.stored_filename);

    const deleteTx = db.transaction(() => {
      db.prepare('DELETE FROM Files WHERE id = ? AND owner_id = ?').run(fileId, userId);
    });
    deleteTx();

    if (fs.existsSync(encPath)) {
      fs.unlinkSync(encPath);
    }

    logActivity({
      userId,
      action: 'DELETE',
      resourceType: 'file',
      resourceId: fileId,
      req,
      status: 'SUCCESS',
      details: `Deleted encrypted file "${file.original_filename}" and all associated wrapped keys`
    });

    return res.json({ message: 'File deleted permanently.' });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
