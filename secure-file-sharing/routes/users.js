'use strict';

const express = require('express');
const { getDb } = require('../db/database');
const { requireAuth } = require('../middleware/security');

const router = express.Router();

// GET /api/users/search?q=... - Search registered users to share files with
router.get('/search', requireAuth, (req, res, next) => {
  try {
    const query = String(req.query.q || '').trim();
    const db = getDb();

    let rows;
    if (!query) {
      rows = db.prepare(`
        SELECT id, username, email, full_name, public_key_fingerprint, created_at
        FROM Users
        WHERE id != ?
        ORDER BY username ASC
        LIMIT 25
      `).all(req.session.userId);
    } else {
      const pattern = `%${query.replace(/[%_\\]/g, '\\$&')}%`;
      rows = db.prepare(`
        SELECT id, username, email, full_name, public_key_fingerprint, created_at
        FROM Users
        WHERE id != ?
          AND (
            username LIKE ? ESCAPE '\\'
            OR email LIKE ? ESCAPE '\\'
            OR full_name LIKE ? ESCAPE '\\'
          )
        ORDER BY username ASC
        LIMIT 25
      `).all(req.session.userId, pattern, pattern, pattern);
    }

    return res.json({
      users: rows.map((u) => ({
        id: u.id,
        username: u.username,
        email: u.email,
        fullName: u.full_name,
        publicKeyFingerprint: u.public_key_fingerprint,
        createdAt: u.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
