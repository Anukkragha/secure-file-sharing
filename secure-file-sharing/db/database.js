'use strict';

const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const config = require('../config/env');

let dbInstance = null;

function ensureDirectories() {
  fs.mkdirSync(path.dirname(config.DB_PATH), { recursive: true });
  fs.mkdirSync(config.UPLOAD_DIR, { recursive: true });
}

function createSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS Users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      public_key_pem TEXT NOT NULL,
      public_key_fingerprint TEXT NOT NULL,
      encrypted_private_key TEXT NOT NULL,
      private_key_iv TEXT NOT NULL,
      private_key_tag TEXT NOT NULL,
      kek_salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS Files (
      id TEXT PRIMARY KEY,
      owner_id INTEGER NOT NULL,
      original_filename TEXT NOT NULL,
      stored_filename TEXT NOT NULL UNIQUE,
      mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL CHECK (file_size >= 0),
      encrypted_size INTEGER NOT NULL CHECK (encrypted_size >= 0),
      iv TEXT NOT NULL,
      auth_tag TEXT NOT NULL,
      sha256_hash TEXT NOT NULL,
      algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (owner_id) REFERENCES Users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Shared_Files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id TEXT NOT NULL,
      owner_id INTEGER NOT NULL,
      recipient_id INTEGER NOT NULL,
      permission TEXT NOT NULL DEFAULT 'download' CHECK (permission IN ('download')),
      is_revoked INTEGER NOT NULL DEFAULT 0 CHECK (is_revoked IN (0, 1)),
      notes TEXT DEFAULT '',
      shared_at TEXT NOT NULL DEFAULT (datetime('now')),
      revoked_at TEXT,
      expires_at TEXT,
      UNIQUE (file_id, recipient_id),
      FOREIGN KEY (file_id) REFERENCES Files(id) ON DELETE CASCADE,
      FOREIGN KEY (owner_id) REFERENCES Users(id) ON DELETE CASCADE,
      FOREIGN KEY (recipient_id) REFERENCES Users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Encrypted_Keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id TEXT NOT NULL,
      user_id INTEGER NOT NULL,
      wrapped_key TEXT NOT NULL,
      key_algorithm TEXT NOT NULL DEFAULT 'RSA-OAEP-3072-SHA256',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (file_id, user_id),
      FOREIGN KEY (file_id) REFERENCES Files(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Activity_Logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      action TEXT NOT NULL CHECK (action IN (
        'REGISTER', 'LOGIN', 'LOGOUT', 'LOGIN_FAILED',
        'UPLOAD', 'SHARE', 'DOWNLOAD', 'REVOKE', 'DELETE',
        'PASSWORD_CHANGE', 'ACCESS_DENIED', 'INTEGRITY_CHECK_FAILED'
      )),
      resource_type TEXT,
      resource_id TEXT,
      target_user_id INTEGER,
      ip_address TEXT,
      user_agent TEXT,
      status TEXT NOT NULL DEFAULT 'SUCCESS' CHECK (status IN ('SUCCESS', 'FAILURE', 'DENIED')),
      details TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE SET NULL,
      FOREIGN KEY (target_user_id) REFERENCES Users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS Sessions (
      sid TEXT PRIMARY KEY,
      sess TEXT NOT NULL,
      expire INTEGER NOT NULL
    );

    -- Performance & lookup indexes
    CREATE INDEX IF NOT EXISTS idx_users_email ON Users(email);
    CREATE INDEX IF NOT EXISTS idx_users_username ON Users(username);
    CREATE INDEX IF NOT EXISTS idx_files_owner ON Files(owner_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_shared_files_owner ON Shared_Files(owner_id, is_revoked, shared_at DESC);
    CREATE INDEX IF NOT EXISTS idx_shared_files_recipient ON Shared_Files(recipient_id, is_revoked, shared_at DESC);
    CREATE INDEX IF NOT EXISTS idx_shared_files_file ON Shared_Files(file_id);
    CREATE INDEX IF NOT EXISTS idx_encrypted_keys_lookup ON Encrypted_Keys(file_id, user_id);
    CREATE INDEX IF NOT EXISTS idx_activity_user_time ON Activity_Logs(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_activity_target_time ON Activity_Logs(target_user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_activity_action ON Activity_Logs(action);
    CREATE INDEX IF NOT EXISTS idx_sessions_expire ON Sessions(expire);
  `);
}

function getDb() {
  if (!dbInstance) {
    ensureDirectories();
    dbInstance = new Database(config.DB_PATH);
    dbInstance.pragma('journal_mode = WAL');
    dbInstance.pragma('foreign_keys = ON');
    dbInstance.pragma('busy_timeout = 5000');
    createSchema(dbInstance);
  }
  return dbInstance;
}

function closeDb() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

module.exports = {
  getDb,
  closeDb,
  ensureDirectories
};
