'use strict';

const express = require('express');
const { getDb } = require('../db/database');
const config = require('../config/env');
const { requireAuth } = require('../middleware/security');

const router = express.Router();

// GET /api/dashboard/summary
router.get('/dashboard/summary', requireAuth, (req, res, next) => {
  try {
    const userId = req.session.userId;
    const db = getDb();

    const uploadedStats = db.prepare(`
      SELECT COUNT(*) AS count, COALESCE(SUM(file_size), 0) AS total_bytes,
             COALESCE(SUM(encrypted_size), 0) AS total_encrypted_bytes
      FROM Files WHERE owner_id = ?
    `).get(userId);

    const sharedByMeCount = db.prepare(`
      SELECT COUNT(*) AS count FROM Shared_Files
      WHERE owner_id = ? AND is_revoked = 0
    `).get(userId).count;

    const sharedWithMeCount = db.prepare(`
      SELECT COUNT(*) AS count FROM Shared_Files
      WHERE recipient_id = ? AND is_revoked = 0
        AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
    `).get(userId).count;

    const revokedCount = db.prepare(`
      SELECT COUNT(*) AS count FROM Shared_Files
      WHERE owner_id = ? AND is_revoked = 1
    `).get(userId).count;

    const recentActivities = db.prepare(`
      SELECT
        a.id,
        a.action,
        a.resource_type,
        a.resource_id,
        a.status,
        a.details,
        a.ip_address,
        a.created_at,
        u.username AS actor_username,
        tu.username AS target_username
      FROM Activity_Logs a
      LEFT JOIN Users u ON u.id = a.user_id
      LEFT JOIN Users tu ON tu.id = a.target_user_id
      WHERE a.user_id = ? OR a.target_user_id = ?
      ORDER BY a.created_at DESC, a.id DESC
      LIMIT 8
    `).all(userId, userId);

    return res.json({
      stats: {
        totalUploaded: uploadedStats.count,
        totalBytes: uploadedStats.total_bytes,
        totalEncryptedBytes: uploadedStats.total_encrypted_bytes,
        sharedByMe: sharedByMeCount,
        sharedWithMe: sharedWithMeCount,
        revokedShares: revokedCount
      },
      cryptoProfile: {
        fileCipher: 'AES-256-GCM',
        keyWrapping: 'RSA-3072 OAEP (SHA-256)',
        passwordKdf: 'Argon2id (64 MiB)',
        integrity: '16-byte GCM Tag + SHA-256',
        architecture: 'Server-Assisted Hybrid Encryption',
        maxFileSizeMb: config.MAX_FILE_SIZE_MB
      },
      recentActivities: recentActivities.map((a) => ({
        id: a.id,
        action: a.action,
        resourceType: a.resource_type,
        resourceId: a.resource_id,
        status: a.status,
        details: a.details,
        ipAddress: a.ip_address,
        actorUsername: a.actor_username,
        targetUsername: a.target_username,
        createdAt: a.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
});

// GET /api/activity - Paginated & filterable activity logs for current user
router.get('/activity', requireAuth, (req, res, next) => {
  try {
    const userId = req.session.userId;
    const action = String(req.query.action || '').trim().toUpperCase();
    const search = String(req.query.q || '').trim();
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '50', 10)));
    const offset = Math.max(0, parseInt(req.query.offset || '0', 10));

    const conditions = ['(a.user_id = ? OR a.target_user_id = ?)'];
    const params = [userId, userId];

    if (action && action !== 'ALL') {
      conditions.push('a.action = ?');
      params.push(action);
    }
    if (search) {
      const pattern = `%${search.replace(/[%_\\]/g, '\\$&')}%`;
      conditions.push(`(a.details LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\' OR tu.username LIKE ? ESCAPE '\\')`);
      params.push(pattern, pattern, pattern);
    }

    const whereClause = conditions.join(' AND ');
    const db = getDb();

    const totalRow = db.prepare(`
      SELECT COUNT(*) AS total
      FROM Activity_Logs a
      LEFT JOIN Users u ON u.id = a.user_id
      LEFT JOIN Users tu ON tu.id = a.target_user_id
      WHERE ${whereClause}
    `).get(...params);

    const rows = db.prepare(`
      SELECT
        a.id,
        a.action,
        a.resource_type,
        a.resource_id,
        a.status,
        a.details,
        a.ip_address,
        a.created_at,
        u.username AS actor_username,
        tu.username AS target_username
      FROM Activity_Logs a
      LEFT JOIN Users u ON u.id = a.user_id
      LEFT JOIN Users tu ON tu.id = a.target_user_id
      WHERE ${whereClause}
      ORDER BY a.created_at DESC, a.id DESC
      LIMIT ? OFFSET ?
    `).all(...params, limit, offset);

    return res.json({
      total: totalRow.total,
      limit,
      offset,
      logs: rows.map((a) => ({
        id: a.id,
        action: a.action,
        resourceType: a.resource_type,
        resourceId: a.resource_id,
        status: a.status,
        details: a.details,
        ipAddress: a.ip_address,
        actorUsername: a.actor_username,
        targetUsername: a.target_username,
        createdAt: a.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
