'use strict';

const session = require('express-session');

/**
 * Lightweight SQLite-backed express-session store using better-sqlite3.
 * Avoids MemoryStore warnings and persists sessions safely across restarts.
 */
class SQLiteSessionStore extends session.Store {
  constructor(db, options = {}) {
    super();
    this.db = db;
    this.ttlMs = options.ttlMs || 2 * 60 * 60 * 1000;
    this.cleanupIntervalMs = options.cleanupIntervalMs || 15 * 60 * 1000;

    this.getStmt = db.prepare('SELECT sess, expire FROM Sessions WHERE sid = ?');
    this.setStmt = db.prepare(`
      INSERT INTO Sessions (sid, sess, expire)
      VALUES (?, ?, ?)
      ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expire = excluded.expire
    `);
    this.destroyStmt = db.prepare('DELETE FROM Sessions WHERE sid = ?');
    this.touchStmt = db.prepare('UPDATE Sessions SET expire = ? WHERE sid = ?');
    this.clearExpiredStmt = db.prepare('DELETE FROM Sessions WHERE expire <= ?');

    // Run periodic cleanup of expired sessions without blocking process exit
    this.timer = setInterval(() => this.pruneExpired(), this.cleanupIntervalMs);
    if (typeof this.timer.unref === 'function') {
      this.timer.unref();
    }
  }

  pruneExpired() {
    try {
      this.clearExpiredStmt.run(Date.now());
    } catch {
      // Ignore cleanup errors during shutdown
    }
  }

  getExpiration(sess) {
    if (sess && sess.cookie && sess.cookie.expires) {
      return new Date(sess.cookie.expires).getTime();
    }
    return Date.now() + this.ttlMs;
  }

  get(sid, callback) {
    try {
      const row = this.getStmt.get(sid);
      if (!row) return callback(null, null);
      if (row.expire <= Date.now()) {
        this.destroyStmt.run(sid);
        return callback(null, null);
      }
      const parsed = JSON.parse(row.sess);
      return callback(null, parsed);
    } catch (err) {
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    try {
      const expire = this.getExpiration(sess);
      this.setStmt.run(sid, JSON.stringify(sess), expire);
      return callback && callback(null);
    } catch (err) {
      return callback && callback(err);
    }
  }

  destroy(sid, callback) {
    try {
      this.destroyStmt.run(sid);
      return callback && callback(null);
    } catch (err) {
      return callback && callback(err);
    }
  }

  touch(sid, sess, callback) {
    try {
      const expire = this.getExpiration(sess);
      this.touchStmt.run(expire, sid);
      return callback && callback(null);
    } catch (err) {
      return callback && callback(err);
    }
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

module.exports = SQLiteSessionStore;
