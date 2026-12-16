'use strict';

/**
 * Role-Based Access Control (RBAC) Policy Module
 * Roles:
 *  - admin:    Full access (upload, view/download all files, share, delete any, view audit logs)
 *  - uploader: Upload files, view/download own or shared files, share/delete own files
 *  - viewer:   View/download files shared with 'all' or 'viewer'; cannot upload, share, or delete
 */

const ROLES = Object.freeze({
  ADMIN: 'admin',
  UPLOADER: 'uploader',
  VIEWER: 'viewer',
});

const VALID_SHARE_SCOPES = Object.freeze(['private', 'all', 'uploader', 'viewer']);

const ROLE_PERMISSIONS = Object.freeze({
  [ROLES.ADMIN]: new Set([
    'file:upload',
    'file:read_all',
    'file:share_any',
    'file:delete_any',
    'audit:read',
  ]),
  [ROLES.UPLOADER]: new Set([
    'file:upload',
    'file:read_own_or_shared',
    'file:share_own',
    'file:delete_own',
  ]),
  [ROLES.VIEWER]: new Set(['file:read_shared']),
});

function hasPermission(role, permission) {
  const perms = ROLE_PERMISSIONS[role];
  return Boolean(perms && perms.has(permission));
}

function canReadFile(user, fileRecord) {
  if (!user || !fileRecord) return false;
  if (user.role === ROLES.ADMIN) return true;
  if (fileRecord.owner_id === user.id) return true;
  if (fileRecord.shared_with === 'all') return true;
  if (fileRecord.shared_with === user.role) return true;
  return false;
}

function canShareFile(user, fileRecord) {
  if (!user || !fileRecord) return false;
  if (user.role === ROLES.ADMIN) return true;
  return user.role === ROLES.UPLOADER && fileRecord.owner_id === user.id;
}

function canDeleteFile(user, fileRecord) {
  if (!user || !fileRecord) return false;
  if (user.role === ROLES.ADMIN) return true;
  return user.role === ROLES.UPLOADER && fileRecord.owner_id === user.id;
}

module.exports = {
  ROLES,
  VALID_SHARE_SCOPES,
  hasPermission,
  canReadFile,
  canShareFile,
  canDeleteFile,
};
