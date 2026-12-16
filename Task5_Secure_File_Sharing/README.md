# SecureVault — Encrypted File Sharing System (RBAC & Expiring Links)

**CodSoft Cyber Security Internship — Task 5**  
**Intern:** J Sujan (DEC BATCH C42)

---

## 1. Project Overview
**SecureVault** is a full-stack secure file-sharing web application built with **Node.js (v24 built-in HTTP, `node:crypto`, and `node:sqlite`)** and a **Vanilla HTML5/CSS3/JS** frontend—requiring **zero external `npm` dependencies**.

Every uploaded file is encrypted on the server using **AES-256-GCM** before being saved to disk, protected by **Role-Based Access Control (`admin`, `uploader`, `viewer`)**, integrity-verified with **SHA-256**, and shareable via **HMAC-SHA256 signed temporary download links** with configurable expiration times and instant revocation.

---

## 2. Core Features & Security Controls
- **Authentication & Sessions (`scrypt` + `HttpOnly` Cookies):**
  - Passwords hashed with random 16-byte salts via `crypto.scryptSync` and checked with `crypto.timingSafeEqual`.
  - Random 32-byte server-side session tokens stored in SQLite (`sessions` table) and delivered via `HttpOnly; SameSite=Lax` cookies.
  - Self-registration strictly permits `viewer` or `uploader` roles (preventing admin privilege escalation).
- **AES-256-GCM Encryption at Rest (`src/cryptoService.js`):**
  - Every file is encrypted with a unique 12-byte random IV (`crypto.randomBytes(12)`) and authenticated with a 16-byte GCM tag.
  - Plaintext SHA-256 hashes are stored in SQLite and verified during decryption to detect ciphertext or storage tampering.
  - Files are stored as `<uuid>.enc` on disk rather than raw filenames, preventing path traversal and uploaded-script execution.
- **Role-Based Access Control (`src/rbac.js`):**
  - `admin`: Upload, view/download all files, create/revoke share links, delete any file, and view Security Audit Logs.
  - `uploader`: Upload files, view/download own or role-shared files, share/delete own files.
  - `viewer`: View/download files shared with `all` or `viewer`; denied upload, share creation, deletion, and admin audit logs (`403 Forbidden`).
- **Temporary Expiring & Revocable Share Links:**
  - Generates HMAC-SHA256 signed tokens (`GET /api/share/<token>`) with selectable TTL (`60s`, `300s`, `3600s`, `86400s`).
  - Verifies signature, expiration timestamp, and database revocation flag before decrypting and serving downloads.
- **Security Headers:** Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'`, and `Referrer-Policy: no-referrer`.

---

## 3. Folder Structure

```text
Task5_Secure_File_Sharing/
|-- package.json
|-- server.js                 # HTTP server entry point (default http://127.0.0.1:5050)
|-- src/
|   |-- app.js                # API router, security headers, upload/download/share handlers
|   |-- db.js                 # SQLite schema & seeded RBAC demo accounts
|   |-- cryptoService.js      # AES-256-GCM, scrypt, SHA-256, HMAC signed tokens
|   |-- rbac.js               # Role permission matrix & file ownership policies
|-- public/
|   |-- index.html            # Responsive dark-mode SecureVault web UI
|   |-- style.css             # Styling matching the CodSoft cybersecurity theme
|   |-- app.js                # Frontend API client & safe DOM rendering
|-- tests/
|   |-- security.test.js      # Automated node:test suite for crypto, RBAC, and share links
|-- README.md
```

---

## 4. How to Run Locally

No `npm install` is required (uses Node.js v24 built-in modules).

```powershell
cd Task5_Secure_File_Sharing
node server.js
```
Open `http://127.0.0.1:5050` in your browser.

### Seeded Demo Accounts (For Local Evaluation)
| Role | Username | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| `admin` | `admin` | `AdminVault!2026` | Full access + Security Audit Log |
| `uploader` | `uploader` | `UploadVault!2026` | Upload, share, and delete own files |
| `viewer` | `viewer` | `ViewVault!2026` | View/download shared files only |

*(Set `VAULT_MASTER_KEY` to a 64-character hex string in production; otherwise a random 32-byte key is generated in gitignored `data/.vault_key` on first startup.)*

---

## 5. Testing & Verification

Run the automated security test suite:
```powershell
node --test Task5_Secure_File_Sharing/tests/security.test.js
```

### Verified Results
- **Automated `node:test` Suite (5 / 5 Passing):**
  1. Unauthenticated access rejected (`401`) with security headers verified.
  2. Self-registration privilege escalation to `admin` blocked (assigned `viewer`).
  3. AES-256-GCM encryption at rest verified on disk (no plaintext stored) + 1-byte ciphertext tampering detected and rejected.
  4. RBAC matrix enforced across `admin`, `uploader`, and `viewer` roles (`403` on unauthorized upload, private file read, delete, and audit logs).
  5. Temporary signed share links verified for valid download, tampered signature rejection (`403`), immediate revocation (`403`), and automatic TTL expiration (`403`).
- **Live Browser UI QA (`http://127.0.0.1:5050`):** Verified `0` console errors across Viewer RBAC restriction check, Admin login + audit log view, encrypted file upload (`demo-note.txt`), temporary share link generation & revocation, file deletion, and sign out.
