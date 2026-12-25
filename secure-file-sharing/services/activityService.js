'use strict';

const { getDb } = require('../db/database');

const ALLOWED_ACTIONS = new Set([
  'REGISTER', 'LOGIN', 'LOGOUT', 'LOGIN_FAILED',
  'UPLOAD', 'SHARE', 'DOWNLOAD', 'REVOKE', 'DELETE',
  'PASSWORD_CHANGE', 'ACCESS_DENIED', 'INTEGRITY_CHECK_FAILED'
]);

const ALLOWED_STATUSES = new Set(['SUCCESS', 'FAILURE', 'DENIED']);

/**
 * Extracts client IP safely from Express request.
 */
function getClientIp(req) {
  if (!req) return 'unknown';
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return String(ip).slice(0, 64);
}

/**
 * Truncates and strips control characters from user agent or detail strings.
 */
function sanitizeLogText(value, maxLen = 300) {
  if (value === null || value === undefined) return null;
  return String(value).replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxLen);
}

/**
 * Records an audit activity event in SQLite.
 * SECURITY: Never pass passwords, private keys, AES keys, or session tokens in `details`.
 */
function logActivity({
  userId = null,
  action,
  resourceType = null,
  resourceId = null,
  targetUserId = null,
  req = null,
  status = 'SUCCESS',
  details = null
}) {
  try {
    if (!ALLOWED_ACTIONS.has(action)) {
      return;
    }
    const safeStatus = ALLOWED_STATUSES.has(status) ? status : 'SUCCESS';
    const db = getDb();
    const stmt = db.prepare(`
      INSERT INTO Activity_Logs (
        user_id, action, resource_type, resource_id, target_user_id,
        ip_address, user_agent, status, details
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      userId,
      action,
      sanitizeLogText(resourceType, 40),
      sanitizeLogText(resourceId, 100),
      targetUserId,
      getClientIp(req),
      sanitizeLogText(req?.get?.('user-agent'), 220),
      safeStatus,
      sanitizeLogText(details, 400)
    );
  } catch (err) {
    // Logging must never crash the primary request or leak details
    console.error('[AUDIT_LOG_ERROR]', err.message);
  }
}

module.exports = {
  logActivity
};
