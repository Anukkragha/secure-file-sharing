'use strict';

const path = require('path');
const crypto = require('crypto');
require('dotenv').config();

const ROOT_DIR = path.resolve(__dirname, '..');

function resolvePath(envVal, fallbackRelative) {
  if (!envVal) return path.resolve(ROOT_DIR, fallbackRelative);
  return path.isAbsolute(envVal) ? envVal : path.resolve(ROOT_DIR, envVal);
}

const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';

// Generate an ephemeral secret in dev if missing so first-time demo runs don't crash;
// require a real secret in production.
let sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret || sessionSecret === 'replace-this-with-a-random-64-character-hex-secret') {
  if (IS_PROD) {
    throw new Error('SESSION_SECRET environment variable must be set to a strong random value in production.');
  }
  sessionSecret = crypto.randomBytes(32).toString('hex');
  console.warn('[WARN] SESSION_SECRET not configured in .env; using an ephemeral secret for this session. Copy .env.example to .env and set a permanent secret.');
}

const MAX_FILE_SIZE_MB = Math.max(1, parseInt(process.env.MAX_FILE_SIZE_MB || '10', 10));

// Strict allowlist of safe document, image, archive, and text extensions
const ALLOWED_EXTENSIONS = new Set([
  '.txt', '.md', '.csv', '.json', '.xml', '.log',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.odt', '.ods', '.odp',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.bmp',
  '.zip', '.tar', '.gz', '.7z',
  '.mp3', '.mp4', '.wav',
  '.c', '.cpp', '.h', '.java', '.js', '.ts', '.html', '.css', '.sql', '.py'
]);

// Explicitly block executable / script-host extensions as defense-in-depth
const BLOCKED_EXTENSIONS = new Set([
  '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.msi', '.scr',
  '.com', '.pif', '.jar', '.sh', '.php', '.asp', '.aspx', '.jsp', '.hta', '.reg'
]);

const config = {
  ROOT_DIR,
  NODE_ENV,
  IS_PROD,
  PORT: parseInt(process.env.PORT || '3000', 10),
  SESSION_SECRET: sessionSecret,
  COOKIE_SECURE: process.env.COOKIE_SECURE === 'true',
  SESSION_MAX_AGE_MS: Math.max(1, parseInt(process.env.SESSION_MAX_AGE_HOURS || '2', 10)) * 60 * 60 * 1000,
  DB_PATH: resolvePath(process.env.DB_PATH, 'storage/ciphervault.db'),
  UPLOAD_DIR: resolvePath(process.env.UPLOAD_DIR, 'storage/uploads'),
  MAX_FILE_SIZE_MB,
  MAX_FILE_SIZE_BYTES: MAX_FILE_SIZE_MB * 1024 * 1024,
  LOGIN_MAX_ATTEMPTS: Math.max(3, parseInt(process.env.LOGIN_MAX_ATTEMPTS || '5', 10)),
  LOGIN_WINDOW_MS: Math.max(1, parseInt(process.env.LOGIN_WINDOW_MINUTES || '15', 10)) * 60 * 1000,
  TRUST_PROXY: process.env.TRUST_PROXY === 'true',
  ALLOWED_EXTENSIONS,
  BLOCKED_EXTENSIONS,
  CRYPTO: {
    AES_ALGORITHM: 'aes-256-gcm',
    AES_KEY_LENGTH: 32,
    GCM_IV_LENGTH: 12,
    GCM_TAG_LENGTH: 16,
    RSA_MODULUS_LENGTH: 3072,
    RSA_PUBLIC_EXPONENT: 65537,
    RSA_OAEP_HASH: 'sha256',
    ARGON2_MEMORY_COST: 65536, // 64 MiB
    ARGON2_TIME_COST: 3,
    ARGON2_PARALLELISM: 4,
    KEK_SALT_LENGTH: 32
  }
};

module.exports = config;
