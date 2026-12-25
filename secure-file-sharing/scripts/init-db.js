'use strict';

const { getDb, closeDb } = require('../db/database');
const config = require('../config/env');

console.log('Initializing CipherVault SQLite database...');
const db = getDb();

const tables = db.prepare(`
  SELECT name FROM sqlite_master
  WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
  ORDER BY name
`).all();

console.log(`Database path: ${config.DB_PATH}`);
console.log(`Upload directory: ${config.UPLOAD_DIR}`);
console.log('Initialized tables:', tables.map((t) => t.name).join(', '));

closeDb();
console.log('Database initialization complete.');
