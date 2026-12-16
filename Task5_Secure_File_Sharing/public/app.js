'use strict';

/**
 * Frontend Client for SecureVault (Task 5)
 * Communicates with Node.js API using cookie sessions (`credentials: 'same-origin'`)
 * and renders all dynamic data safely via `textContent`.
 */

const state = {
  user: null,
};

function showStatus(message, type = 'success') {
  const banner = document.getElementById('status-banner');
  banner.textContent = message;
  banner.className = `status-banner ${type}`;
}

function clearStatus() {
  const banner = document.getElementById('status-banner');
  banner.className = 'status-banner hidden';
  banner.textContent = '';
}

async function apiRequest(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || '');
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error('Could not read file'));
    reader.readAsDataURL(file);
  });
}

function renderShareBox(share) {
  const box = document.getElementById('share-output-box');
  box.replaceChildren();

  const fullUrl = `${window.location.origin}${share.sharePath}`;
  const expText = new Date(share.expiresAt).toLocaleString();

  const urlCode = document.createElement('code');
  urlCode.textContent = fullUrl;

  const meta = document.createElement('p');
  meta.className = 'muted small';
  meta.textContent = `Expires at: ${expText}`;

  const btnRow = document.createElement('div');
  btnRow.className = 'actions-cell';

  const openLink = document.createElement('a');
  openLink.href = share.sharePath;
  openLink.className = 'btn btn-sm btn-primary';
  openLink.textContent = 'Test Download Link';

  const revokeBtn = document.createElement('button');
  revokeBtn.type = 'button';
  revokeBtn.className = 'btn btn-sm btn-danger';
  revokeBtn.textContent = 'Revoke Link';
  revokeBtn.addEventListener('click', async () => {
    try {
      await apiRequest(`/api/shares/${encodeURIComponent(share.id)}`, { method: 'DELETE' });
      box.replaceChildren();
      const info = document.createElement('p');
      info.className = 'muted';
      info.textContent = 'Share link revoked. Attempting to open the old token will now return 403.';
      box.appendChild(info);
      showStatus('Temporary share link revoked.', 'success');
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  btnRow.append(openLink, revokeBtn);
  box.append(urlCode, meta, btnRow);
}

async function loadFiles() {
  const tbody = document.getElementById('files-table-body');
  const data = await apiRequest('/api/files');
  tbody.replaceChildren();

  if (!data.files.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'muted';
    td.textContent = 'No encrypted files visible for your account yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  data.files.forEach((f) => {
    const tr = document.createElement('tr');

    const nameTd = document.createElement('td');
    nameTd.textContent = f.originalName;

    const ownerTd = document.createElement('td');
    ownerTd.textContent = f.ownerUsername;

    const scopeTd = document.createElement('td');
    scopeTd.textContent = f.sharedWith;

    const sizeTd = document.createElement('td');
    sizeTd.textContent = formatBytes(f.sizeBytes);

    const hashTd = document.createElement('td');
    const hashCode = document.createElement('code');
    hashCode.textContent = `${f.sha256Hash.slice(0, 14)}...`;
    hashCode.title = f.sha256Hash;
    hashTd.appendChild(hashCode);

    const actionsTd = document.createElement('td');
    actionsTd.className = 'actions-cell';

    const dlLink = document.createElement('a');
    dlLink.href = `/api/files/${encodeURIComponent(f.id)}/download`;
    dlLink.className = 'btn btn-sm btn-secondary';
    dlLink.textContent = 'Decrypt & Download';
    actionsTd.appendChild(dlLink);

    if (f.canShare) {
      const shareBtn = document.createElement('button');
      shareBtn.type = 'button';
      shareBtn.className = 'btn btn-sm btn-outline';
      shareBtn.textContent = 'Share Link';
      shareBtn.addEventListener('click', async () => {
        try {
          const ttlSeconds = Number(document.getElementById('share-ttl-select').value);
          const res = await apiRequest(`/api/files/${encodeURIComponent(f.id)}/share`, {
            method: 'POST',
            body: JSON.stringify({ ttlSeconds }),
          });
          renderShareBox(res.share);
          showStatus(`Generated temporary ${ttlSeconds}s download link for ${f.originalName}.`, 'success');
        } catch (err) {
          showStatus(err.message, 'error');
        }
      });
      actionsTd.appendChild(shareBtn);
    }

    if (f.canDelete) {
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-sm btn-danger';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', async () => {
        try {
          await apiRequest(`/api/files/${encodeURIComponent(f.id)}`, { method: 'DELETE' });
          showStatus(`Deleted encrypted file ${f.originalName}.`, 'success');
          await refreshWorkspace();
        } catch (err) {
          showStatus(err.message, 'error');
        }
      });
      actionsTd.appendChild(delBtn);
    }

    tr.append(nameTd, ownerTd, scopeTd, sizeTd, hashTd, actionsTd);
    tbody.appendChild(tr);
  });
}

async function loadAuditLogs() {
  const auditCard = document.getElementById('audit-card');
  if (!state.user || state.user.role !== 'admin') {
    auditCard.classList.add('hidden');
    return;
  }

  auditCard.classList.remove('hidden');
  const tbody = document.getElementById('audit-table-body');
  const data = await apiRequest('/api/audit-logs');
  tbody.replaceChildren();

  data.logs.forEach((log) => {
    const tr = document.createElement('tr');
    const timeTd = document.createElement('td');
    timeTd.textContent = new Date(log.created_at).toLocaleTimeString();

    const userTd = document.createElement('td');
    userTd.textContent = log.username;

    const actionTd = document.createElement('td');
    const code = document.createElement('code');
    code.textContent = log.action;
    actionTd.appendChild(code);

    const detailTd = document.createElement('td');
    detailTd.textContent = log.detail;

    tr.append(timeTd, userTd, actionTd, detailTd);
    tbody.appendChild(tr);
  });
}

async function refreshWorkspace() {
  await loadFiles();
  await loadAuditLogs();
}

function updateUiForUser(user) {
  state.user = user;
  const authSec = document.getElementById('auth-section');
  const vaultSec = document.getElementById('vault-section');
  const sessionBar = document.getElementById('user-session-bar');
  const pill = document.getElementById('active-user-pill');
  const uploadForm = document.getElementById('upload-form');
  const viewerNotice = document.getElementById('viewer-upload-notice');

  if (!user) {
    authSec.classList.remove('hidden');
    vaultSec.classList.add('hidden');
    sessionBar.classList.add('hidden');
    return;
  }

  authSec.classList.add('hidden');
  vaultSec.classList.remove('hidden');
  sessionBar.classList.remove('hidden');
  pill.textContent = `${user.username} (${user.role.toUpperCase()})`;

  const canUpload = user.role === 'admin' || user.role === 'uploader';
  uploadForm.classList.toggle('hidden', !canUpload);
  viewerNotice.classList.toggle('hidden', canUpload);

  refreshWorkspace().catch((err) => showStatus(err.message, 'error'));
}

async function bootstrap() {
  // Demo role fill buttons
  document.querySelectorAll('.demo-fill-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById('login-username').value = btn.dataset.user || '';
      document.getElementById('login-password').value = btn.dataset.pass || '';
    });
  });

  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearStatus();
    try {
      const username = document.getElementById('login-username').value;
      const password = document.getElementById('login-password').value;
      const res = await apiRequest('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      showStatus(`Signed in as ${res.user.username} (${res.user.role}).`, 'success');
      updateUiForUser(res.user);
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  document.getElementById('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearStatus();
    try {
      const username = document.getElementById('reg-username').value;
      const password = document.getElementById('reg-password').value;
      const role = document.getElementById('reg-role').value;
      const res = await apiRequest('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ username, password, role }),
      });
      showStatus(`Account created for ${res.user.username} (${res.user.role}). Please sign in.`, 'success');
      document.getElementById('register-form').reset();
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  document.getElementById('logout-btn').addEventListener('click', async () => {
    await apiRequest('/api/auth/logout', { method: 'POST' });
    updateUiForUser(null);
    showStatus('Signed out cleanly.', 'success');
  });

  document.getElementById('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearStatus();
    const fileInput = document.getElementById('upload-file-input');
    const file = fileInput.files[0];
    if (!file) {
      showStatus('Select a file first.', 'error');
      return;
    }

    try {
      const contentBase64 = await readFileAsBase64(file);
      const sharedWith = document.getElementById('upload-scope').value;
      const res = await apiRequest('/api/files', {
        method: 'POST',
        body: JSON.stringify({
          filename: file.name,
          mimeType: file.type || 'application/octet-stream',
          contentBase64,
          sharedWith,
        }),
      });
      showStatus(`Encrypted & uploaded ${res.file.originalName} (SHA-256: ${res.file.sha256Hash.slice(0, 12)}...).`, 'success');
      fileInput.value = '';
      await refreshWorkspace();
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  document.getElementById('refresh-files-btn').addEventListener('click', () => {
    refreshWorkspace().catch((err) => showStatus(err.message, 'error'));
  });

  document.getElementById('refresh-audit-btn').addEventListener('click', () => {
    loadAuditLogs().catch((err) => showStatus(err.message, 'error'));
  });

  try {
    const me = await apiRequest('/api/auth/me');
    updateUiForUser(me.user);
  } catch {
    updateUiForUser(null);
  }
}

document.addEventListener('DOMContentLoaded', bootstrap);
