'use strict';

/**
 * Cryptographic Service for Secure File Sharing System (Task 5)
 * - AES-256-GCM authenticated encryption at rest
 * - SHA-256 plaintext integrity verification
 * - scrypt salted password hashing with constant-time comparison
 * - HMAC-SHA256 signed expiring download tokens
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const AES_ALGO = 'aes-256-gcm';
const IV_BYTES = 12;
const KEY_BYTES = 32;

/**
 * Load 32-byte master key from VAULT_MASTER_KEY env var or a local key file.
 * Creates the local key file on first startup so server restarts can decrypt files.
 */
function loadOrCreateMasterKey(keyFilePath) {
  const envHex = process.env.VAULT_MASTER_KEY;
  if (envHex) {
    if (!/^[0-9a-fA-F]{64}$/.test(envHex)) {
      throw new Error('VAULT_MASTER_KEY must be a 64-character hex string (32 bytes).');
    }
    return Buffer.from(envHex, 'hex');
  }

  const resolvedPath = path.resolve(keyFilePath);
  if (fs.existsSync(resolvedPath)) {
    const fileHex = fs.readFileSync(resolvedPath, 'utf8').trim();
    if (!/^[0-9a-fA-F]{64}$/.test(fileHex)) {
      throw new Error(`Invalid key format in ${resolvedPath}`);
    }
    return Buffer.from(fileHex, 'hex');
  }

  fs.mkdirSync(path.dirname(resolvedPath), { recursive: true });
  const key = crypto.randomBytes(KEY_BYTES);
  fs.writeFileSync(resolvedPath, key.toString('hex'), { encoding: 'utf8', mode: 0o600 });
  return key;
}

/**
 * Derive a dedicated subkey for HMAC share-link signing from the master key.
 */
function deriveSigningKey(masterKey) {
  return crypto.createHmac('sha256', masterKey).update('share-token-signing-v1').digest();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function encryptBuffer(plaintextBuffer, masterKey) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(AES_ALGO, masterKey, iv);
  const ciphertextBuffer = Buffer.concat([cipher.update(plaintextBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ivHex: iv.toString('hex'),
    tagHex: authTag.toString('hex'),
    ciphertextBuffer,
    sha256Hex: sha256Hex(plaintextBuffer),
  };
}

function decryptBuffer(ciphertextBuffer, ivHex, tagHex, masterKey, expectedSha256Hex) {
  const decipher = crypto.createDecipheriv(AES_ALGO, masterKey, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const plaintext = Buffer.concat([decipher.update(ciphertextBuffer), decipher.final()]);

  if (expectedSha256Hex) {
    const actualHash = sha256Hex(plaintext);
    const actualBuf = Buffer.from(actualHash, 'hex');
    const expectedBuf = Buffer.from(expectedSha256Hex, 'hex');
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      throw new Error('File integrity check failed: SHA-256 mismatch.');
    }
  }

  return plaintext;
}

function createSignedShareToken(payload, signingKey) {
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', signingKey)
    .update(encodedPayload)
    .digest('base64url');
  return `${encodedPayload}.${signature}`;
}

function verifySignedShareToken(token, signingKey) {
  if (typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'Malformed token' };
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'Malformed token' };
  }
  const [encodedPayload, providedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', signingKey)
    .update(encodedPayload)
    .digest('base64url');

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, reason: 'Invalid token signature' };
  }

  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
    if (!payload.expiresAt || Date.now() > Number(payload.expiresAt)) {
      return { valid: false, reason: 'Share link has expired' };
    }
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: 'Corrupted token payload' };
  }
}

module.exports = {
  loadOrCreateMasterKey,
  deriveSigningKey,
  hashPassword,
  verifyPassword,
  sha256Hex,
  encryptBuffer,
  decryptBuffer,
  createSignedShareToken,
  verifySignedShareToken,
};
