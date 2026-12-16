'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, describe, it } = require('node:test');

const { createVaultApp } = require('../src/app');

function extractCookie(setCookieHeader) {
  if (!setCookieHeader) return '';
  return String(setCookieHeader).split(';')[0];
}

describe('Task 5 – SecureVault Security & Functional Verification', () => {
  let tmpDir;
  let vault;
  let baseUrl;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'task5-vault-test-'));
    vault = createVaultApp({
      dbPath: path.join(tmpDir, 'test_vault.db'),
      storageDir: path.join(tmpDir, 'storage'),
      keyFilePath: path.join(tmpDir, '.vault_key'),
    });

    await new Promise((resolve) => {
      vault.server.listen(0, '127.0.0.1', () => {
        const addr = vault.server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await vault.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function loginAs(username, password) {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    assert.equal(res.status, 200);
    const cookie = extractCookie(res.headers.get('set-cookie'));
    assert.ok(cookie.startsWith('vault_session='));
    return cookie;
  }

  it('rejects unauthenticated access and includes security headers', async () => {
    const res = await fetch(`${baseUrl}/api/files`);
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('content-security-policy'), "default-src 'self'");
  });

  it('prevents admin privilege escalation via self-registration', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'new_student',
        password: 'StrongPassword!99',
        role: 'admin',
      }),
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.user.role, 'viewer');
  });

  it('encrypts files at rest with AES-256-GCM and detects ciphertext tampering', async () => {
    const uploaderCookie = await loginAs('uploader', 'UploadVault!2026');
    const secretText = 'CONFIDENTIAL_INTERNSHIP_REPORT_DATA_2026';

    const upRes = await fetch(`${baseUrl}/api/files`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: uploaderCookie,
      },
      body: JSON.stringify({
        filename: '../../my report<script>.txt',
        mimeType: 'text/plain',
        contentBase64: Buffer.from(secretText, 'utf8').toString('base64'),
        sharedWith: 'private',
      }),
    });
    assert.equal(upRes.status, 201);
    const upData = await upRes.json();
    assert.equal(upData.file.encryptedAtRest, true);
    assert.equal(upData.file.originalName, 'my_report_script_.txt');

    // Verify disk file is encrypted (does not contain plaintext)
    const encFiles = fs.readdirSync(path.join(tmpDir, 'storage'));
    assert.equal(encFiles.length, 1);
    const encPath = path.join(tmpDir, 'storage', encFiles[0]);
    const rawDiskBytes = fs.readFileSync(encPath);
    assert.equal(rawDiskBytes.includes(Buffer.from(secretText, 'utf8')), false);

    // Authorized download returns exact decrypted plaintext
    const dlRes = await fetch(`${baseUrl}/api/files/${upData.file.id}/download`, {
      headers: { Cookie: uploaderCookie },
    });
    assert.equal(dlRes.status, 200);
    assert.equal(await dlRes.text(), secretText);

    // Tamper 1 byte in stored ciphertext -> decryption must fail!
    const backup = Buffer.from(rawDiskBytes);
    rawDiskBytes[0] ^= 0xff;
    fs.writeFileSync(encPath, rawDiskBytes);

    const tamperedRes = await fetch(`${baseUrl}/api/files/${upData.file.id}/download`, {
      headers: { Cookie: uploaderCookie },
    });
    assert.equal(tamperedRes.status, 500);

    // Restore valid ciphertext for subsequent cleanup
    fs.writeFileSync(encPath, backup);
  });

  it('enforces RBAC across admin, uploader, and viewer roles', async () => {
    const uploaderCookie = await loginAs('uploader', 'UploadVault!2026');
    const viewerCookie = await loginAs('viewer', 'ViewVault!2026');
    const adminCookie = await loginAs('admin', 'AdminVault!2026');

    // Viewer cannot upload
    const viewerUpload = await fetch(`${baseUrl}/api/files`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: viewerCookie },
      body: JSON.stringify({
        filename: 'blocked.txt',
        contentBase64: Buffer.from('nope').toString('base64'),
      }),
    });
    assert.equal(viewerUpload.status, 403);

    // Upload a private file and a viewer-shared file
    const privRes = await fetch(`${baseUrl}/api/files`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: uploaderCookie },
      body: JSON.stringify({
        filename: 'private_notes.txt',
        contentBase64: Buffer.from('PRIVATE_CONTENT').toString('base64'),
        sharedWith: 'private',
      }),
    });
    const privFile = (await privRes.json()).file;

    const sharedRes = await fetch(`${baseUrl}/api/files`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: uploaderCookie },
      body: JSON.stringify({
        filename: 'shared_guide.txt',
        contentBase64: Buffer.from('PUBLIC_GUIDE').toString('base64'),
        sharedWith: 'viewer',
      }),
    });
    const sharedFile = (await sharedRes.json()).file;

    // Viewer denied private file, allowed shared file, denied delete & audit logs
    const vPrivDl = await fetch(`${baseUrl}/api/files/${privFile.id}/download`, {
      headers: { Cookie: viewerCookie },
    });
    assert.equal(vPrivDl.status, 403);

    const vSharedDl = await fetch(`${baseUrl}/api/files/${sharedFile.id}/download`, {
      headers: { Cookie: viewerCookie },
    });
    assert.equal(vSharedDl.status, 200);
    assert.equal(await vSharedDl.text(), 'PUBLIC_GUIDE');

    const vDelete = await fetch(`${baseUrl}/api/files/${sharedFile.id}`, {
      method: 'DELETE',
      headers: { Cookie: viewerCookie },
    });
    assert.equal(vDelete.status, 403);

    const vAudit = await fetch(`${baseUrl}/api/audit-logs`, {
      headers: { Cookie: viewerCookie },
    });
    assert.equal(vAudit.status, 403);

    // Admin can access private file and read audit logs
    const aPrivDl = await fetch(`${baseUrl}/api/files/${privFile.id}/download`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(aPrivDl.status, 200);

    const aAudit = await fetch(`${baseUrl}/api/audit-logs`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(aAudit.status, 200);
    const auditData = await aAudit.json();
    assert.ok(auditData.logs.length > 0);
  });

  it('supports temporary signed share links with expiration and revocation', async () => {
    const uploaderCookie = await loginAs('uploader', 'UploadVault!2026');
    const upRes = await fetch(`${baseUrl}/api/files`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: uploaderCookie },
      body: JSON.stringify({
        filename: 'temp_share.txt',
        contentBase64: Buffer.from('TEMP_LINK_SECRET').toString('base64'),
        sharedWith: 'private',
      }),
    });
    const fileId = (await upRes.json()).file.id;

    // Create 60s share link
    const shareRes = await fetch(`${baseUrl}/api/files/${fileId}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: uploaderCookie },
      body: JSON.stringify({ ttlSeconds: 60 }),
    });
    assert.equal(shareRes.status, 201);
    const { share } = await shareRes.json();

    // Download via temporary link succeeds without session cookie
    const tempDl = await fetch(`${baseUrl}${share.sharePath}`);
    assert.equal(tempDl.status, 200);
    assert.equal(await tempDl.text(), 'TEMP_LINK_SECRET');

    // Tampered token signature rejected
    const tamperedPath = `${share.sharePath.slice(0, -3)}XXX`;
    const badSig = await fetch(`${baseUrl}${tamperedPath}`);
    assert.equal(badSig.status, 403);

    // Revoking link blocks subsequent downloads
    const revRes = await fetch(`${baseUrl}/api/shares/${share.id}`, {
      method: 'DELETE',
      headers: { Cookie: uploaderCookie },
    });
    assert.equal(revRes.status, 200);

    const afterRevoke = await fetch(`${baseUrl}${share.sharePath}`);
    assert.equal(afterRevoke.status, 403);

    // Short 1s TTL expires cleanly
    const shortRes = await fetch(`${baseUrl}/api/files/${fileId}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: uploaderCookie },
      body: JSON.stringify({ ttlSeconds: 1 }),
    });
    const shortShare = (await shortRes.json()).share;
    await new Promise((r) => setTimeout(r, 1150));
    const expiredDl = await fetch(`${baseUrl}${shortShare.sharePath}`);
    assert.equal(expiredDl.status, 403);
  });
});
