'use strict';

const crypto = require('crypto');
const argon2 = require('argon2');
const config = require('../config/env');

const { CRYPTO } = config;

/**
 * Overwrites a Buffer with zeroes after cryptographic operations complete.
 * Helps reduce the lifetime of sensitive key material in process memory.
 */
function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

/**
 * Computes a SHA-256 hex digest of a Buffer or string.
 */
function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Generates a human-readable colon-separated SHA-256 fingerprint for a PEM public key.
 */
function computePublicKeyFingerprint(publicKeyPem) {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: 'spki', format: 'der' });
  const digest = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
  return digest.match(/.{1,4}/g).join(':');
}

/**
 * Hashes a user password with Argon2id for authentication storage.
 */
async function hashPassword(password) {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: CRYPTO.ARGON2_MEMORY_COST,
    timeCost: CRYPTO.ARGON2_TIME_COST,
    parallelism: CRYPTO.ARGON2_PARALLELISM
  });
}

/**
 * Verifies a plaintext password against a stored Argon2id hash.
 */
async function verifyPassword(storedHash, password) {
  try {
    return await argon2.verify(storedHash, password);
  } catch {
    return false;
  }
}

/**
 * Derives a 32-byte Key Encryption Key (KEK) from the user's password and a
 * separate per-user salt using Argon2id (domain-separated from the login hash).
 */
async function deriveKEK(password, saltBuffer) {
  const raw = await argon2.hash(password, {
    type: argon2.argon2id,
    raw: true,
    hashLength: CRYPTO.AES_KEY_LENGTH,
    salt: saltBuffer,
    memoryCost: CRYPTO.ARGON2_MEMORY_COST,
    timeCost: CRYPTO.ARGON2_TIME_COST,
    parallelism: CRYPTO.ARGON2_PARALLELISM
  });
  return Buffer.from(raw);
}

/**
 * Generates an RSA-3072 key pair exported as SPKI (public) and PKCS#8 (private) PEM strings.
 */
function generateRsaKeyPair() {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair(
      'rsa',
      {
        modulusLength: CRYPTO.RSA_MODULUS_LENGTH,
        publicExponent: CRYPTO.RSA_PUBLIC_EXPONENT,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      },
      (err, publicKeyPem, privateKeyPem) => {
        if (err) return reject(err);
        const fingerprint = computePublicKeyFingerprint(publicKeyPem);
        resolve({ publicKeyPem, privateKeyPem, fingerprint });
      }
    );
  });
}

/**
 * Encrypts a user's RSA private key PEM using AES-256-GCM and a password-derived KEK.
 * Uses a fresh 12-byte random IV and binds context via AAD.
 */
async function encryptPrivateKey(privateKeyPem, password, existingSaltBuffer = null, aadContext = 'ciphervault-private-key-v1') {
  const salt = existingSaltBuffer || crypto.randomBytes(CRYPTO.KEK_SALT_LENGTH);
  const iv = crypto.randomBytes(CRYPTO.GCM_IV_LENGTH);
  const kek = await deriveKEK(password, salt);
  const plaintext = Buffer.from(privateKeyPem, 'utf8');

  try {
    const cipher = crypto.createCipheriv(CRYPTO.AES_ALGORITHM, kek, iv, {
      authTagLength: CRYPTO.GCM_TAG_LENGTH
    });
    cipher.setAAD(Buffer.from(aadContext, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return {
      encryptedPrivateKey: encrypted.toString('base64'),
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      kekSalt: salt.toString('base64')
    };
  } finally {
    zeroBuffer(kek);
    zeroBuffer(plaintext);
  }
}

/**
 * Unlocks (decrypts) a user's RSA private key PEM into a temporary Buffer using the password.
 * Throws an error if the password is wrong or ciphertext/tag is tampered with.
 * Caller MUST zero the returned Buffer after use via zeroBuffer().
 */
async function decryptPrivateKey(userRecord, password, aadContext = 'ciphervault-private-key-v1') {
  const salt = Buffer.from(userRecord.kek_salt, 'base64');
  const iv = Buffer.from(userRecord.private_key_iv, 'base64');
  const authTag = Buffer.from(userRecord.private_key_tag, 'base64');
  const ciphertext = Buffer.from(userRecord.encrypted_private_key, 'base64');
  const kek = await deriveKEK(password, salt);

  try {
    const decipher = crypto.createDecipheriv(CRYPTO.AES_ALGORITHM, kek, iv, {
      authTagLength: CRYPTO.GCM_TAG_LENGTH
    });
    decipher.setAAD(Buffer.from(aadContext, 'utf8'));
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('INVALID_KEY_UNLOCK');
  } finally {
    zeroBuffer(kek);
  }
}

/**
 * Wraps a 32-byte AES-256 key with a recipient's RSA-3072 public key using RSA-OAEP-SHA256.
 */
function wrapAesKeyWithPublicKey(aesKeyBuffer, publicKeyPem) {
  const wrapped = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: CRYPTO.RSA_OAEP_HASH
    },
    aesKeyBuffer
  );
  return wrapped.toString('base64');
}

/**
 * Unwraps an RSA-OAEP-SHA256 wrapped AES key using the unlocked private key PEM Buffer.
 * Caller MUST zero the returned Buffer after use.
 */
function unwrapAesKeyWithPrivateKey(wrappedKeyBase64, privateKeyPemBuffer) {
  const wrappedBuffer = Buffer.from(wrappedKeyBase64, 'base64');
  return crypto.privateDecrypt(
    {
      key: privateKeyPemBuffer,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: CRYPTO.RSA_OAEP_HASH
    },
    wrappedBuffer
  );
}

/**
 * Encrypts a file Buffer using AES-256-GCM with a freshly generated 32-byte key
 * and fresh 12-byte nonce/IV. Binds the file ID as Additional Authenticated Data (AAD).
 * Wraps the AES key with the owner's RSA-3072 public key and zeroes the raw AES key.
 */
function encryptFileHybrid(fileBuffer, fileId, ownerPublicKeyPem) {
  const aesKey = crypto.randomBytes(CRYPTO.AES_KEY_LENGTH);
  const iv = crypto.randomBytes(CRYPTO.GCM_IV_LENGTH);

  try {
    const sha256Hash = sha256Hex(fileBuffer);
    const cipher = crypto.createCipheriv(CRYPTO.AES_ALGORITHM, aesKey, iv, {
      authTagLength: CRYPTO.GCM_TAG_LENGTH
    });
    cipher.setAAD(Buffer.from(String(fileId), 'utf8'));
    const encryptedData = Buffer.concat([cipher.update(fileBuffer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    const wrappedAesKey = wrapAesKeyWithPublicKey(aesKey, ownerPublicKeyPem);

    return {
      encryptedData,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      sha256Hash,
      wrappedAesKey,
      algorithm: 'AES-256-GCM',
      keyAlgorithm: 'RSA-OAEP-3072-SHA256'
    };
  } finally {
    zeroBuffer(aesKey);
  }
}

/**
 * Decrypts a file Buffer using AES-256-GCM, verifying both the 16-byte GCM authentication
 * tag and the stored SHA-256 plaintext checksum before returning decrypted bytes.
 */
function decryptFileWithKey(encryptedBuffer, aesKeyBuffer, ivBase64, authTagBase64, fileId, expectedSha256) {
  const iv = Buffer.from(ivBase64, 'base64');
  const authTag = Buffer.from(authTagBase64, 'base64');

  if (iv.length !== CRYPTO.GCM_IV_LENGTH) {
    throw new Error('INVALID_IV_LENGTH');
  }
  if (authTag.length !== CRYPTO.GCM_TAG_LENGTH) {
    throw new Error('INVALID_AUTH_TAG_LENGTH');
  }

  let decrypted;
  try {
    const decipher = crypto.createDecipheriv(CRYPTO.AES_ALGORITHM, aesKeyBuffer, iv, {
      authTagLength: CRYPTO.GCM_TAG_LENGTH
    });
    decipher.setAAD(Buffer.from(String(fileId), 'utf8'));
    decipher.setAuthTag(authTag);
    decrypted = Buffer.concat([decipher.update(encryptedBuffer), decipher.final()]);
  } catch {
    throw new Error('INTEGRITY_VERIFICATION_FAILED');
  }

  if (expectedSha256) {
    const actualHash = sha256Hex(decrypted);
    const a = Buffer.from(actualHash, 'hex');
    const b = Buffer.from(expectedSha256, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      zeroBuffer(decrypted);
      throw new Error('CHECKSUM_MISMATCH');
    }
  }

  return decrypted;
}

/**
 * Generates a cryptographically strong random CSRF token.
 */
function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Generates a random server-side filename for encrypted file storage.
 */
function generateStoredFilename() {
  return `${crypto.randomUUID()}.enc`;
}

module.exports = {
  zeroBuffer,
  sha256Hex,
  computePublicKeyFingerprint,
  hashPassword,
  verifyPassword,
  deriveKEK,
  generateRsaKeyPair,
  encryptPrivateKey,
  decryptPrivateKey,
  wrapAesKeyWithPublicKey,
  unwrapAesKeyWithPrivateKey,
  encryptFileHybrid,
  decryptFileWithKey,
  generateCsrfToken,
  generateStoredFilename
};
