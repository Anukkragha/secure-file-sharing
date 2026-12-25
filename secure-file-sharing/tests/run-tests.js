'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

// Configure isolated temporary environment BEFORE loading app modules
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ciphervault-test-'));
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = crypto.randomBytes(32).toString('hex');
process.env.DB_PATH = path.join(tmpDir, 'test.db');
process.env.UPLOAD_DIR = path.join(tmpDir, 'uploads');
process.env.MAX_FILE_SIZE_MB = '1';
process.env.LOGIN_MAX_ATTEMPTS = '5';
process.env.COOKIE_SECURE = 'false';

const { createApp } = require('../server');
const { getDb, closeDb } = require('../db/database');
const cryptoService = require('../services/cryptoService');

class CookieClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookie = '';
    this.csrfToken = '';
  }

  captureCookies(res) {
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : []);
    if (setCookies.length) {
      const pairs = setCookies.map((c) => c.split(';')[0]);
      this.cookie = pairs.join('; ');
    }
    return setCookies;
  }

  async req(method, urlPath, { json, formData, csrf = true } = {}) {
    const headers = {};
    if (this.cookie) headers.Cookie = this.cookie;
    if (csrf && this.csrfToken && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      headers['X-CSRF-Token'] = this.csrfToken;
    }
    let body;
    if (json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    } else if (formData) {
      body = formData;
    }

    const res = await fetch(`${this.baseUrl}${urlPath}`, { method, headers, body });
    const rawCookies = this.captureCookies(res);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : Buffer.from(await res.arrayBuffer());
    if (data && typeof data === 'object' && !Buffer.isBuffer(data) && data.csrfToken) {
      this.csrfToken = data.csrfToken;
    }
    return { status: res.status, headers: res.headers, data, rawCookies };
  }
}

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  [FAIL] ${name}`);
    console.error(`         ${err.message}`);
  }
}

async function run() {
  console.log('\nCipherVault Automated Security & Integration Test Suite');
  console.log('=======================================================');

  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const alice = new CookieClient(baseUrl);
  const bob = new CookieClient(baseUrl);
  const anon = new CookieClient(baseUrl);

  const alicePass = 'Alice!Strong#2026';
  const aliceNewPass = 'Alice!Rotated#2027';
  const bobPass = 'Bob!Secure#2026';

  const secretContent = Buffer.from(
    'CONFIDENTIAL B.Tech CSE (Networks) Lab Report — Hybrid Crypto Test Payload 1234567890!\n',
    'utf8'
  );
  let uploadedFileId = null;
  let storedEncPath = null;
  let shareId = null;
  let aliceId = null;
  let bobId = null;

  try {
    await test('Health check returns 200 and defensive security headers', async () => {
      const res = await anon.req('GET', '/api/health');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.data.status, 'ok');
      assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
      assert.strictEqual(res.headers.get('x-frame-options'), 'DENY');
      assert.strictEqual(res.headers.get('x-powered-by'), null);
      assert.ok(res.headers.get('content-security-policy').includes("script-src 'self'"));
    });

    await test('Unauthenticated requests to protected endpoints return 401', async () => {
      assert.strictEqual((await anon.req('GET', '/api/auth/me')).status, 401);
      assert.strictEqual((await anon.req('GET', '/api/files/my')).status, 401);
      assert.strictEqual((await anon.req('GET', '/api/dashboard/summary')).status, 401);
      assert.strictEqual((await anon.req('GET', '/api/activity')).status, 401);
    });

    await test('Registration rejects weak passwords', async () => {
      const res = await anon.req('POST', '/api/auth/register', {
        json: { fullName: 'Weak User', username: 'weakuser', email: 'weak@test.com', password: 'password123', confirmPassword: 'password123' }
      });
      assert.strictEqual(res.status, 400);
    });

    await test('Register Alice & Bob with Argon2id + RSA-3072 key pairs', async () => {
      const resA = await alice.req('POST', '/api/auth/register', {
        json: { fullName: 'Alice Johnson', username: 'alice', email: 'alice@test.edu', password: alicePass, confirmPassword: alicePass }
      });
      assert.strictEqual(resA.status, 201);
      assert.ok(resA.data.csrfToken);
      assert.ok(resA.rawCookies.some((c) => c.toLowerCase().includes('httponly') && c.toLowerCase().includes('samesite=lax')));
      assert.strictEqual(resA.data.user.password_hash, undefined);
      assert.strictEqual(resA.data.user.encrypted_private_key, undefined);
      assert.strictEqual(resA.data.user.private_key_iv, undefined);
      assert.strictEqual(resA.data.user.kek_salt, undefined);
      assert.ok(resA.data.user.publicKeyPem.includes('BEGIN PUBLIC KEY'));
      assert.ok(resA.data.user.publicKeyFingerprint.includes(':'));
      aliceId = resA.data.user.id;

      const resB = await bob.req('POST', '/api/auth/register', {
        json: { fullName: 'Bob Smith', username: 'bob', email: 'bob@test.edu', password: bobPass, confirmPassword: bobPass }
      });
      assert.strictEqual(resB.status, 201);
      bobId = resB.data.user.id;

      // Verify DB stores ONLY encrypted private key & Argon2id hash
      const db = getDb();
      const row = db.prepare('SELECT password_hash, public_key_pem, encrypted_private_key FROM Users WHERE id = ?').get(aliceId);
      assert.ok(row.password_hash.startsWith('$argon2id$'));
      assert.ok(!row.encrypted_private_key.includes('BEGIN PRIVATE KEY'));
      const pubKey = crypto.createPublicKey(row.public_key_pem);
      assert.strictEqual(pubKey.asymmetricKeyDetails.modulusLength, 3072);
    });

    await test('Duplicate registration is rejected with 409', async () => {
      const res = await anon.req('POST', '/api/auth/register', {
        json: { fullName: 'Alice Clone', username: 'alice', email: 'alice2@test.edu', password: alicePass, confirmPassword: alicePass }
      });
      assert.strictEqual(res.status, 409);
    });

    await test('User search returns Bob for Alice and omits sensitive fields', async () => {
      const res = await alice.req('GET', '/api/users/search?q=bob');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.data.users.length, 1);
      assert.strictEqual(res.data.users[0].username, 'bob');
      assert.strictEqual(res.data.users[0].encrypted_private_key, undefined);
      assert.strictEqual(res.data.users[0].password_hash, undefined);
    });

    await test('CSRF protection rejects mutating request without X-CSRF-Token', async () => {
      const res = await alice.req('POST', '/api/shares', {
        csrf: false,
        json: { fileId: 'fake', recipientId: bobId, password: alicePass }
      });
      assert.strictEqual(res.status, 403);
    });

    await test('File validation blocks .exe, empty files, and oversized files', async () => {
      const exeForm = new FormData();
      exeForm.append('file', new Blob(['MZfake']), 'malware.exe');
      assert.strictEqual((await alice.req('POST', '/api/files/upload', { formData: exeForm })).status, 400);

      const emptyForm = new FormData();
      emptyForm.append('file', new Blob([]), 'empty.txt');
      assert.strictEqual((await alice.req('POST', '/api/files/upload', { formData: emptyForm })).status, 400);

      const bigForm = new FormData();
      bigForm.append('file', new Blob([Buffer.alloc(1024 * 1024 + 10)]), 'big.txt');
      assert.strictEqual((await alice.req('POST', '/api/files/upload', { formData: bigForm })).status, 413);
    });

    await test('Alice uploads a file and ciphertext is stored under random UUID name', async () => {
      const fd = new FormData();
      fd.append('file', new Blob([secretContent], { type: 'text/plain' }), 'lab-secret.txt');
      const res = await alice.req('POST', '/api/files/upload', { formData: fd });
      assert.strictEqual(res.status, 201);
      uploadedFileId = res.data.file.id;
      assert.strictEqual(res.data.file.algorithm, 'AES-256-GCM');
      assert.strictEqual(res.data.file.ivBytes, 12);
      assert.strictEqual(res.data.file.authTagBytes, 16);

      const db = getDb();
      const row = db.prepare('SELECT stored_filename, iv, auth_tag, sha256_hash FROM Files WHERE id = ?').get(uploadedFileId);
      assert.ok(/^[a-f0-9-]+\.enc$/i.test(row.stored_filename));
      assert.strictEqual(Buffer.from(row.iv, 'base64').length, 12);
      assert.strictEqual(Buffer.from(row.auth_tag, 'base64').length, 16);

      storedEncPath = path.join(process.env.UPLOAD_DIR, row.stored_filename);
      assert.ok(fs.existsSync(storedEncPath));
      const encBytes = fs.readFileSync(storedEncPath);
      assert.ok(!encBytes.includes(Buffer.from('CONFIDENTIAL')));
      assert.strictEqual(row.sha256_hash, cryptoService.sha256Hex(secretContent));
    });

    await test('Multiple uploads generate unique nonces (IVs) never reused', async () => {
      const fd2 = new FormData();
      fd2.append('file', new Blob([secretContent], { type: 'text/plain' }), 'lab-secret-copy.txt');
      const res2 = await alice.req('POST', '/api/files/upload', { formData: fd2 });
      assert.strictEqual(res2.status, 201);
      const db = getDb();
      const rows = db.prepare('SELECT iv FROM Files WHERE owner_id = ?').all(aliceId);
      assert.strictEqual(new Set(rows.map((r) => r.iv)).size, rows.length);
      // Clean up extra copy
      await alice.req('DELETE', `/api/files/${res2.data.file.id}`);
    });

    await test('Bob cannot access or download Alice file before sharing (403)', async () => {
      assert.strictEqual((await bob.req('GET', `/api/files/${uploadedFileId}`)).status, 403);
      assert.strictEqual((await bob.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: bobPass } })).status, 403);
    });

    await test('Alice downloads & decrypts her file (wrong pw 401, right pw exact match)', async () => {
      const bad = await alice.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: 'WrongPassword!1' } });
      assert.strictEqual(bad.status, 401);

      const good = await alice.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: alicePass } });
      assert.strictEqual(good.status, 200);
      assert.strictEqual(good.headers.get('x-file-integrity'), 'VERIFIED-AES-256-GCM');
      assert.strictEqual(good.data.equals(secretContent), true);
    });

    await test('Alice shares file with Bob via RSA-OAEP-SHA256 key re-wrapping', async () => {
      const selfShare = await alice.req('POST', '/api/shares', {
        json: { fileId: uploadedFileId, recipientId: aliceId, password: alicePass }
      });
      assert.strictEqual(selfShare.status, 400);

      const wrongPw = await alice.req('POST', '/api/shares', {
        json: { fileId: uploadedFileId, recipientId: bobId, password: 'WrongPassword!1' }
      });
      assert.strictEqual(wrongPw.status, 401);

      const res = await alice.req('POST', '/api/shares', {
        json: { fileId: uploadedFileId, recipientId: bobId, password: alicePass, notes: 'Lab 4 reference' }
      });
      assert.strictEqual(res.status, 201);
      shareId = res.data.share.id;

      // Verify distinct wrapped keys exist for Alice and Bob
      const db = getDb();
      const keys = db.prepare('SELECT user_id, wrapped_key FROM Encrypted_Keys WHERE file_id = ?').all(uploadedFileId);
      assert.strictEqual(keys.length, 2);
      assert.notStrictEqual(keys[0].wrapped_key, keys[1].wrapped_key);
    });

    await test('Bob sees shared file and successfully decrypts & downloads it', async () => {
      const list = await bob.req('GET', '/api/files/shared-with-me');
      assert.strictEqual(list.status, 200);
      assert.strictEqual(list.data.files.length, 1);
      assert.strictEqual(list.data.files[0].fileId, uploadedFileId);

      const dl = await bob.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: bobPass } });
      assert.strictEqual(dl.status, 200);
      assert.strictEqual(dl.headers.get('x-file-integrity'), 'VERIFIED-AES-256-GCM');
      assert.strictEqual(dl.data.equals(secretContent), true);
    });

    await test('Non-owner Bob cannot delete or revoke Alice file/share (403)', async () => {
      assert.strictEqual((await bob.req('DELETE', `/api/files/${uploadedFileId}`)).status, 403);
      assert.strictEqual((await bob.req('POST', `/api/shares/${shareId}/revoke`)).status, 403);
    });

    await test('AES-256-GCM detects tampered ciphertext on disk (422)', async () => {
      const original = fs.readFileSync(storedEncPath);
      const tampered = Buffer.from(original);
      tampered[0] ^= 0xff; // Flip bits in byte 0
      fs.writeFileSync(storedEncPath, tampered);

      try {
        const res = await bob.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: bobPass } });
        assert.strictEqual(res.status, 422);
        assert.ok(res.data.error.toLowerCase().includes('integrity'));
      } finally {
        fs.writeFileSync(storedEncPath, original);
      }
    });

    await test('Revoking access deletes wrapped key and blocks future downloads (403)', async () => {
      const rev = await alice.req('POST', `/api/shares/${shareId}/revoke`);
      assert.strictEqual(rev.status, 200);

      const db = getDb();
      const keyRow = db.prepare('SELECT * FROM Encrypted_Keys WHERE file_id = ? AND user_id = ?').get(uploadedFileId, bobId);
      assert.strictEqual(keyRow, undefined);

      const dl = await bob.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: bobPass } });
      assert.strictEqual(dl.status, 403);

      const list = await bob.req('GET', '/api/files/shared-with-me');
      assert.strictEqual(list.data.files.length, 0);
    });

    await test('Password change re-encrypts RSA private key and preserves file decryption', async () => {
      const cp = await alice.req('POST', '/api/auth/change-password', {
        json: { currentPassword: alicePass, newPassword: aliceNewPass, confirmPassword: aliceNewPass }
      });
      assert.strictEqual(cp.status, 200);

      // Old password cannot decrypt
      assert.strictEqual((await alice.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: alicePass } })).status, 401);

      // New password unlocks re-encrypted private key & decrypts original file
      const dl = await alice.req('POST', `/api/files/${uploadedFileId}/download`, { json: { password: aliceNewPass } });
      assert.strictEqual(dl.status, 200);
      assert.strictEqual(dl.data.equals(secretContent), true);
    });

    await test('Activity logs record key lifecycle events and NEVER contain secrets', async () => {
      const db = getDb();
      const actions = new Set(db.prepare('SELECT DISTINCT action FROM Activity_Logs').all().map((r) => r.action));
      for (const expected of ['REGISTER', 'UPLOAD', 'SHARE', 'DOWNLOAD', 'REVOKE', 'ACCESS_DENIED', 'INTEGRITY_CHECK_FAILED', 'PASSWORD_CHANGE']) {
        assert.ok(actions.has(expected), `Expected action ${expected} in Activity_Logs`);
      }

      const allDetails = db.prepare('SELECT details FROM Activity_Logs').all().map((r) => r.details || '').join('\n');
      assert.ok(!allDetails.includes(alicePass));
      assert.ok(!allDetails.includes(aliceNewPass));
      assert.ok(!allDetails.includes(bobPass));
      assert.ok(!allDetails.includes('BEGIN PRIVATE KEY'));
    });

    await test('Dashboard summary returns accurate counts', async () => {
      const dash = await alice.req('GET', '/api/dashboard/summary');
      assert.strictEqual(dash.status, 200);
      assert.strictEqual(dash.data.stats.totalUploaded, 1);
      assert.strictEqual(dash.data.stats.sharedByMe, 0);
      assert.strictEqual(dash.data.stats.revokedShares, 1);
    });

    await test('Deleting file cascades DB records and removes encrypted blob from disk', async () => {
      const del = await alice.req('DELETE', `/api/files/${uploadedFileId}`);
      assert.strictEqual(del.status, 200);
      assert.strictEqual(fs.existsSync(storedEncPath), false);

      const db = getDb();
      assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM Files WHERE id = ?').get(uploadedFileId).c, 0);
      assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM Shared_Files WHERE file_id = ?').get(uploadedFileId).c, 0);
      assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM Encrypted_Keys WHERE file_id = ?').get(uploadedFileId).c, 0);
    });

    await test('Brute-force protection locks out repeated failed logins (429)', async () => {
      const attacker = new CookieClient(baseUrl);
      for (let i = 0; i < 5; i++) {
        const res = await attacker.req('POST', '/api/auth/login', {
          json: { identifier: 'bob', password: `WrongPass!${i}` }
        });
        assert.strictEqual(res.status, 401);
      }
      const blocked = await attacker.req('POST', '/api/auth/login', {
        json: { identifier: 'bob', password: bobPass }
      });
      assert.strictEqual(blocked.status, 429);
      assert.ok(blocked.headers.get('retry-after'));
    });

    await test('Direct crypto unit check: AAD mismatch throws integrity error', async () => {
      const { publicKeyPem, privateKeyPem } = await cryptoService.generateRsaKeyPair();
      const plain = Buffer.from('AAD binding verification');
      const enc = cryptoService.encryptFileHybrid(plain, 'file-id-A', publicKeyPem);
      const aesKey = cryptoService.unwrapAesKeyWithPrivateKey(enc.wrappedAesKey, Buffer.from(privateKeyPem));
      assert.throws(() => {
        cryptoService.decryptFileWithKey(enc.encryptedData, aesKey, enc.iv, enc.authTag, 'file-id-B', enc.sha256Hash);
      }, /INTEGRITY_VERIFICATION_FAILED/);
      cryptoService.zeroBuffer(aesKey);
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (app.locals.sessionStore) app.locals.sessionStore.stop();
    closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log('=======================================================');
  console.log(`Test Summary: ${passed} passed, ${failed} failed\n`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
