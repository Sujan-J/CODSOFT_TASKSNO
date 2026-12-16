'use strict';

/**
 * HTTP Server & API Router for Secure File Sharing System (Task 5)
 * Implements Authentication, RBAC, AES-256-GCM Encrypted Storage,
 * SHA-256 Integrity Checks, Expiring Share Links, and Security Audit Logs.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { URL } = require('node:url');

const {
  createSignedShareToken,
  decryptBuffer,
  deriveSigningKey,
  encryptBuffer,
  hashPassword,
  loadOrCreateMasterKey,
  verifyPassword,
  verifySignedShareToken,
} = require('./cryptoService');
const { initializeDatabase } = require('./db');
const {
  ROLES,
  VALID_SHARE_SCOPES,
  canDeleteFile,
  canReadFile,
  canShareFile,
  hasPermission,
} = require('./rbac');

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB max plaintext upload
const MAX_JSON_BODY_BYTES = 8 * 1024 * 1024; // Accommodates Base64 overhead
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

const STATIC_MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'file.bin'));
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  return (cleaned || 'uploaded_file.bin').slice(0, 120);
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      cookies[key] = decodeURIComponent(val);
    }
  }
  return cookies;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BODY_BYTES) {
        reject(Object.assign(new Error('Request payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });

    req.on('error', (err) => reject(err));
  });
}

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'self'");
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  applySecurityHeaders(res);
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function createVaultApp(options = {}) {
  const baseDir = path.resolve(__dirname, '..');
  const dbPath = options.dbPath || path.join(baseDir, 'data', 'vault.db');
  const storageDir = path.resolve(options.storageDir || path.join(baseDir, 'storage'));
  const keyFilePath = options.keyFilePath || path.join(baseDir, 'data', '.vault_key');
  const publicDir = path.resolve(options.publicDir || path.join(baseDir, 'public'));

  fs.mkdirSync(storageDir, { recursive: true });

  const masterKey = loadOrCreateMasterKey(keyFilePath);
  const signingKey = deriveSigningKey(masterKey);
  const db = initializeDatabase(dbPath);

  function logAudit(username, action, detail) {
    db.prepare(
      'INSERT INTO audit_logs (username, action, detail, created_at) VALUES (?, ?, ?, ?)'
    ).run(username || 'anonymous', action, detail, Date.now());
  }

  function getAuthenticatedUser(req) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies.vault_session;
    if (!token) return null;

    const row = db
      .prepare(
        `SELECT s.token, s.expires_at, u.id, u.username, u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ?`
      )
      .get(token);

    if (!row) return null;
    if (Date.now() > row.expires_at) {
      db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
      return null;
    }

    return { id: row.id, username: row.username, role: row.role, sessionToken: row.token };
  }

  function serveStaticAsset(reqPath, res) {
    const relPath = reqPath === '/' ? 'index.html' : reqPath.replace(/^\/+/, '');
    const resolved = path.resolve(publicDir, relPath);
    if (!resolved.startsWith(publicDir + path.sep) && resolved !== path.join(publicDir, 'index.html')) {
      return sendJson(res, 403, { error: 'Forbidden' });
    }
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      return sendJson(res, 404, { error: 'Not found' });
    }

    const ext = path.extname(resolved).toLowerCase();
    const mime = STATIC_MIME_TYPES[ext] || 'application/octet-stream';
    const content = fs.readFileSync(resolved);
    applySecurityHeaders(res);
    res.writeHead(200, { 'Content-Type': mime, 'Content-Length': content.length });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method.toUpperCase();

    try {
      // Static Frontend Routes
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        return serveStaticAsset(pathname, res);
      }

      // Auth: Register (strictly non-admin roles allowed)
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        const requestedRole = String(body.role || ROLES.VIEWER).toLowerCase();

        if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
          return sendJson(res, 400, {
            error: 'Username must be 3–24 alphanumeric or underscore characters.',
          });
        }
        if (password.length < 8) {
          return sendJson(res, 400, { error: 'Password must be at least 8 characters long.' });
        }
        // Prevent self-registration privilege escalation to admin
        const assignedRole = requestedRole === ROLES.UPLOADER ? ROLES.UPLOADER : ROLES.VIEWER;

        const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (existing) {
          return sendJson(res, 409, { error: 'Username already exists.' });
        }

        const result = db
          .prepare('INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)')
          .run(username, hashPassword(password), assignedRole, Date.now());

        logAudit(username, 'REGISTER', `Registered account with role=${assignedRole}`);
        return sendJson(res, 201, {
          user: { id: Number(result.lastInsertRowid), username, role: assignedRole },
        });
      }

      // Auth: Login
      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');

        const user = db
          .prepare('SELECT id, username, password_hash, role FROM users WHERE username = ?')
          .get(username);

        if (!user || !verifyPassword(password, user.password_hash)) {
          logAudit(username || 'unknown', 'LOGIN_FAILED', 'Invalid username or password');
          return sendJson(res, 401, { error: 'Invalid credentials' });
        }

        const sessionToken = crypto.randomBytes(32).toString('hex');
        const expiresAt = Date.now() + SESSION_TTL_MS;
        db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(
          sessionToken,
          user.id,
          expiresAt
        );

        logAudit(user.username, 'LOGIN_SUCCESS', `Logged in with role=${user.role}`);
        const cookie = `vault_session=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`;
        return sendJson(
          res,
          200,
          { user: { id: user.id, username: user.username, role: user.role } },
          { 'Set-Cookie': cookie }
        );
      }

      // Auth: Logout
      if (method === 'POST' && pathname === '/api/auth/logout') {
        const user = getAuthenticatedUser(req);
        if (user) {
          db.prepare('DELETE FROM sessions WHERE token = ?').run(user.sessionToken);
          logAudit(user.username, 'LOGOUT', 'Session terminated');
        }
        return sendJson(
          res,
          200,
          { status: 'logged_out' },
          { 'Set-Cookie': 'vault_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' }
        );
      }

      // Auth: Current User
      if (method === 'GET' && pathname === '/api/auth/me') {
        const user = getAuthenticatedUser(req);
        if (!user) return sendJson(res, 401, { error: 'Authentication required' });
        return sendJson(res, 200, {
          user: { id: user.id, username: user.username, role: user.role },
        });
      }

      // Public Temporary Share Download (Token-Verified + Expiry + Revocation Checked)
      if (method === 'GET' && pathname.startsWith('/api/share/')) {
        const token = decodeURIComponent(pathname.slice('/api/share/'.length));
        const verification = verifySignedShareToken(token, signingKey);
        if (!verification.valid) {
          logAudit('share-link', 'SHARE_DENIED', verification.reason);
          return sendJson(res, 403, { error: verification.reason });
        }

        const { shareId, fileId } = verification.payload;
        const shareRow = db
          .prepare('SELECT id, file_id, expires_at, revoked FROM share_links WHERE id = ? AND file_id = ?')
          .get(shareId, fileId);

        if (!shareRow || shareRow.revoked === 1) {
          logAudit('share-link', 'SHARE_REVOKED', `Attempted revoked shareId=${shareId}`);
          return sendJson(res, 403, { error: 'Share link has been revoked or does not exist' });
        }
        if (Date.now() > shareRow.expires_at) {
          return sendJson(res, 403, { error: 'Share link has expired' });
        }

        const fileRow = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);
        if (!fileRow) {
          return sendJson(res, 404, { error: 'File no longer exists' });
        }

        const encryptedPath = path.join(storageDir, fileRow.stored_name);
        if (!fs.existsSync(encryptedPath)) {
          return sendJson(res, 404, { error: 'Encrypted file missing on disk' });
        }

        const ciphertext = fs.readFileSync(encryptedPath);
        const plaintext = decryptBuffer(
          ciphertext,
          fileRow.iv_hex,
          fileRow.auth_tag_hex,
          masterKey,
          fileRow.sha256_hash
        );

        db.prepare('UPDATE share_links SET download_count = download_count + 1 WHERE id = ?').run(shareId);
        logAudit('share-link', 'SHARE_DOWNLOAD', `Downloaded file=${fileRow.original_name} via share=${shareId}`);

        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': fileRow.mime_type || 'application/octet-stream',
          'Content-Length': plaintext.length,
          'Content-Disposition': `attachment; filename="${fileRow.original_name}"`,
        });
        return res.end(plaintext);
      }

      // Authenticated API Endpoints below
      const user = getAuthenticatedUser(req);
      if (!user) {
        return sendJson(res, 401, { error: 'Authentication required' });
      }

      // List accessible files
      if (method === 'GET' && pathname === '/api/files') {
        const rows = db
          .prepare(
            `SELECT f.*, u.username AS owner_username
             FROM files f
             JOIN users u ON u.id = f.owner_id
             ORDER BY f.created_at DESC`
          )
          .all();

        const accessible = rows
          .filter((row) => canReadFile(user, row))
          .map((row) => ({
            id: row.id,
            originalName: row.original_name,
            mimeType: row.mime_type,
            sizeBytes: row.size_bytes,
            sha256Hash: row.sha256_hash,
            ownerId: row.owner_id,
            ownerUsername: row.owner_username,
            sharedWith: row.shared_with,
            createdAt: row.created_at,
            canShare: canShareFile(user, row),
            canDelete: canDeleteFile(user, row),
          }));

        return sendJson(res, 200, { files: accessible });
      }

      // Upload & Encrypt File
      if (method === 'POST' && pathname === '/api/files') {
        if (!hasPermission(user.role, 'file:upload')) {
          logAudit(user.username, 'UPLOAD_DENIED', `Role=${user.role} cannot upload files`);
          return sendJson(res, 403, { error: 'Forbidden: your role cannot upload files.' });
        }

        const body = await readJsonBody(req);
        const safeName = sanitizeFilename(body.filename);
        const contentBase64 = String(body.contentBase64 || '');
        const mimeType = String(body.mimeType || 'application/octet-stream').slice(0, 100);
        const sharedWith = String(body.sharedWith || 'private').toLowerCase();

        if (!VALID_SHARE_SCOPES.includes(sharedWith)) {
          return sendJson(res, 400, { error: 'Invalid sharedWith visibility scope.' });
        }
        if (!contentBase64) {
          return sendJson(res, 400, { error: 'File content is required.' });
        }

        const plaintextBuffer = Buffer.from(contentBase64, 'base64');
        if (plaintextBuffer.length === 0 || plaintextBuffer.length > MAX_UPLOAD_BYTES) {
          return sendJson(res, 400, {
            error: `File size must be between 1 byte and ${MAX_UPLOAD_BYTES / (1024 * 1024)} MB.`,
          });
        }

        const { ivHex, tagHex, ciphertextBuffer, sha256Hex } = encryptBuffer(plaintextBuffer, masterKey);
        const fileId = crypto.randomUUID();
        const storedName = `${fileId}.enc`;
        fs.writeFileSync(path.join(storageDir, storedName), ciphertextBuffer);

        db.prepare(
          `INSERT INTO files
           (id, original_name, stored_name, mime_type, size_bytes, sha256_hash, iv_hex, auth_tag_hex, owner_id, shared_with, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          fileId,
          safeName,
          storedName,
          mimeType,
          plaintextBuffer.length,
          sha256Hex,
          ivHex,
          tagHex,
          user.id,
          sharedWith,
          Date.now()
        );

        logAudit(user.username, 'FILE_UPLOAD', `Encrypted & stored ${safeName} (${plaintextBuffer.length} bytes)`);
        return sendJson(res, 201, {
          file: {
            id: fileId,
            originalName: safeName,
            sizeBytes: plaintextBuffer.length,
            sha256Hash: sha256Hex,
            sharedWith,
            encryptedAtRest: true,
          },
        });
      }

      // Download & Decrypt File (RBAC checked)
      const downloadMatch = pathname.match(/^\/api\/files\/([a-zA-Z0-9-]+)\/download$/);
      if (method === 'GET' && downloadMatch) {
        const fileId = downloadMatch[1];
        const fileRow = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);
        if (!fileRow) return sendJson(res, 404, { error: 'File not found' });

        if (!canReadFile(user, fileRow)) {
          logAudit(user.username, 'DOWNLOAD_DENIED', `Forbidden access to fileId=${fileId}`);
          return sendJson(res, 403, { error: 'Forbidden: access denied' });
        }

        const encryptedPath = path.join(storageDir, fileRow.stored_name);
        if (!fs.existsSync(encryptedPath)) {
          return sendJson(res, 404, { error: 'Encrypted file missing on disk' });
        }

        const ciphertext = fs.readFileSync(encryptedPath);
        const plaintext = decryptBuffer(
          ciphertext,
          fileRow.iv_hex,
          fileRow.auth_tag_hex,
          masterKey,
          fileRow.sha256_hash
        );

        logAudit(user.username, 'FILE_DOWNLOAD', `Decrypted & downloaded ${fileRow.original_name}`);
        applySecurityHeaders(res);
        res.writeHead(200, {
          'Content-Type': fileRow.mime_type || 'application/octet-stream',
          'Content-Length': plaintext.length,
          'Content-Disposition': `attachment; filename="${fileRow.original_name}"`,
        });
        return res.end(plaintext);
      }

      // Generate Temporary Expiring Share Link
      const shareCreateMatch = pathname.match(/^\/api\/files\/([a-zA-Z0-9-]+)\/share$/);
      if (method === 'POST' && shareCreateMatch) {
        const fileId = shareCreateMatch[1];
        const fileRow = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);
        if (!fileRow) return sendJson(res, 404, { error: 'File not found' });

        if (!canShareFile(user, fileRow)) {
          logAudit(user.username, 'SHARE_CREATE_DENIED', `Role=${user.role} denied share on fileId=${fileId}`);
          return sendJson(res, 403, { error: 'Forbidden: you cannot create share links for this file.' });
        }

        const body = await readJsonBody(req);
        const ttlSeconds = Number(body.ttlSeconds ?? 300);
        if (!Number.isFinite(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 604800) {
          return sendJson(res, 400, { error: 'ttlSeconds must be between 1 and 604800 (7 days).' });
        }

        const shareId = crypto.randomUUID();
        const now = Date.now();
        const expiresAt = now + Math.round(ttlSeconds * 1000);

        db.prepare(
          'INSERT INTO share_links (id, file_id, created_by, expires_at, revoked, download_count, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)'
        ).run(shareId, fileId, user.id, expiresAt, now);

        const token = createSignedShareToken({ shareId, fileId, expiresAt }, signingKey);
        logAudit(user.username, 'SHARE_CREATED', `Created ${ttlSeconds}s share link for ${fileRow.original_name}`);

        return sendJson(res, 201, {
          share: {
            id: shareId,
            fileId,
            token,
            sharePath: `/api/share/${encodeURIComponent(token)}`,
            expiresAt,
          },
        });
      }

      // List share links for a file
      const shareListMatch = pathname.match(/^\/api\/files\/([a-zA-Z0-9-]+)\/shares$/);
      if (method === 'GET' && shareListMatch) {
        const fileId = shareListMatch[1];
        const fileRow = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);
        if (!fileRow) return sendJson(res, 404, { error: 'File not found' });
        if (!canShareFile(user, fileRow)) {
          return sendJson(res, 403, { error: 'Forbidden' });
        }

        const links = db
          .prepare('SELECT id, expires_at, revoked, download_count, created_at FROM share_links WHERE file_id = ? ORDER BY created_at DESC')
          .all(fileId);
        return sendJson(res, 200, { shares: links });
      }

      // Revoke a share link
      const shareRevokeMatch = pathname.match(/^\/api\/shares\/([a-zA-Z0-9-]+)$/);
      if (method === 'DELETE' && shareRevokeMatch) {
        const shareId = shareRevokeMatch[1];
        const shareRow = db.prepare('SELECT * FROM share_links WHERE id = ?').get(shareId);
        if (!shareRow) return sendJson(res, 404, { error: 'Share link not found' });
        if (user.role !== ROLES.ADMIN && shareRow.created_by !== user.id) {
          return sendJson(res, 403, { error: 'Forbidden' });
        }
        db.prepare('UPDATE share_links SET revoked = 1 WHERE id = ?').run(shareId);
        logAudit(user.username, 'SHARE_REVOKED', `Revoked shareId=${shareId}`);
        return sendJson(res, 200, { status: 'revoked' });
      }

      // Delete Encrypted File
      const deleteMatch = pathname.match(/^\/api\/files\/([a-zA-Z0-9-]+)$/);
      if (method === 'DELETE' && deleteMatch) {
        const fileId = deleteMatch[1];
        const fileRow = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);
        if (!fileRow) return sendJson(res, 404, { error: 'File not found' });

        if (!canDeleteFile(user, fileRow)) {
          logAudit(user.username, 'DELETE_DENIED', `Forbidden delete on fileId=${fileId}`);
          return sendJson(res, 403, { error: 'Forbidden: you cannot delete this file.' });
        }

        const encryptedPath = path.join(storageDir, fileRow.stored_name);
        if (fs.existsSync(encryptedPath)) {
          fs.unlinkSync(encryptedPath);
        }
        db.prepare('DELETE FROM files WHERE id = ?').run(fileId);
        logAudit(user.username, 'FILE_DELETED', `Deleted ${fileRow.original_name}`);
        return sendJson(res, 200, { status: 'deleted' });
      }

      // Admin-only Security Audit Logs
      if (method === 'GET' && pathname === '/api/audit-logs') {
        if (!hasPermission(user.role, 'audit:read')) {
          logAudit(user.username, 'AUDIT_DENIED', `Role=${user.role} tried reading audit logs`);
          return sendJson(res, 403, { error: 'Forbidden: admin role required' });
        }
        const logs = db
          .prepare('SELECT id, username, action, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT 40')
          .all();
        return sendJson(res, 200, { logs });
      }

      return sendJson(res, 404, { error: 'Endpoint not found' });
    } catch (err) {
      const status = err.statusCode || 500;
      const safeMessage = status < 500 ? err.message : 'Internal server error';
      return sendJson(res, status, { error: safeMessage });
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server,
    db,
    storageDir,
    masterKey,
    close: () => {
      db.close();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

module.exports = { createVaultApp, sanitizeFilename };
