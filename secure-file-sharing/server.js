'use strict';

const path = require('path');
const express = require('express');
const session = require('express-session');
const config = require('./config/env');
const { getDb, closeDb } = require('./db/database');
const SQLiteSessionStore = require('./services/sessionStore');
const { securityHeaders, ensureCsrfToken } = require('./middleware/security');

const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const fileRoutes = require('./routes/files');
const shareRoutes = require('./routes/shares');
const dashboardRoutes = require('./routes/dashboard');

function createApp() {
  const app = express();
  const db = getDb();

  if (config.TRUST_PROXY) {
    app.set('trust proxy', 1);
  }

  app.disable('x-powered-by');
  app.use(securityHeaders);

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '1mb' }));

  const sessionStore = new SQLiteSessionStore(db, {
    ttlMs: config.SESSION_MAX_AGE_MS
  });
  app.locals.sessionStore = sessionStore;

  app.use(
    session({
      name: 'ciphervault.sid',
      secret: config.SESSION_SECRET,
      store: sessionStore,
      resave: false,
      saveUninitialized: false,
      rolling: true,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: config.COOKIE_SECURE,
        maxAge: config.SESSION_MAX_AGE_MS
      }
    })
  );

  app.use(ensureCsrfToken);

  // Serve Bootstrap 5 and Bootstrap Icons locally so the app works offline too
  app.use(
    '/vendor/bootstrap',
    express.static(path.join(config.ROOT_DIR, 'node_modules/bootstrap/dist'), {
      maxAge: '7d'
    })
  );
  app.use(
    '/vendor/bootstrap-icons',
    express.static(path.join(config.ROOT_DIR, 'node_modules/bootstrap-icons/font'), {
      maxAge: '7d'
    })
  );

  // Static frontend assets
  app.use(express.static(path.join(config.ROOT_DIR, 'public')));

  // Serve favicon cleanly
  app.get('/favicon.ico', (req, res) => {
    res.type('image/svg+xml');
    res.sendFile(path.join(config.ROOT_DIR, 'public/favicon.svg'));
  });

  // Health endpoint (non-sensitive)
  app.get('/api/health', (req, res) => {
    res.json({
      status: 'ok',
      service: 'CipherVault Secure File Sharing',
      timestamp: new Date().toISOString()
    });
  });

  // Mount API routes
  app.use('/api/auth', authRoutes);
  app.use('/api/users', userRoutes);
  app.use('/api/files', fileRoutes);
  app.use('/api/shares', shareRoutes);
  app.use('/api', dashboardRoutes);

  // API 404 handler
  app.use('/api/*', (req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Clean page fallback for unknown routes
  app.use((req, res) => {
    res.status(404).sendFile(path.join(config.ROOT_DIR, 'public/index.html'));
  });

  // Safe global error handler — never leak stack traces or secrets
  app.use((err, req, res, next) => {
    if (res.headersSent) {
      return next(err);
    }
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON request body.' });
    }
    console.error('[SERVER_ERROR]', err.message);
    return res.status(500).json({ error: 'An unexpected internal server error occurred.' });
  });

  return app;
}

if (require.main === module) {
  const app = createApp();
  const server = app.listen(config.PORT, () => {
    console.log('=====================================================');
    console.log('  CipherVault — Secure File Sharing Using Cryptography');
    console.log(`  Server running at: http://localhost:${config.PORT}`);
    console.log(`  Environment: ${config.NODE_ENV}`);
    console.log(`  Database: ${config.DB_PATH}`);
    console.log(`  Storage: ${config.UPLOAD_DIR}`);
    console.log(`  Max upload size: ${config.MAX_FILE_SIZE_MB} MB`);
    console.log('  Architecture: Server-Assisted Hybrid Encryption');
    console.log('  Crypto: AES-256-GCM + RSA-3072-OAEP (SHA-256) + Argon2id');
    console.log('=====================================================');
  });

  const shutdown = () => {
    console.log('\nShutting down CipherVault server...');
    server.close(() => {
      if (app.locals.sessionStore) app.locals.sessionStore.stop();
      closeDb();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createApp };
