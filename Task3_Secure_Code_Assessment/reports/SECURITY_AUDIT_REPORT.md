# Automated Static Security Assessment Report

- **Target Scanned:** `Task3_Secure_Code_Assessment/target_app_vulnerable/app.py`
- **Generated:** `2026-12-16 02:11 UTC`
- **Total Findings:** `11`

## Severity Summary

| Severity | Count |
| :--- | :---: |
| CRITICAL | 2 |
| HIGH | 6 |
| MEDIUM | 2 |
| LOW | 1 |

## Detailed Findings

### 1. [CRITICAL] SQL Injection via Dynamic Query Construction (`SAST-01`)
- **Location:** `app.py` (Line 104)
- **Classification:** `CWE-89` | `A03:2021 Injection`
- **Code Snippet:** `user = conn.execute(query).fetchone()`
- **Risk Description:** 'execute()' receives a dynamically formatted or concatenated SQL string.
- **Recommended Fix:** Use parameterized queries with placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).

### 2. [CRITICAL] SQL Injection via Dynamic Query Construction (`SAST-01`)
- **Location:** `app.py` (Line 123)
- **Classification:** `CWE-89` | `A03:2021 Injection`
- **Code Snippet:** `rows = [dict(r) for r in conn.execute(sql).fetchall()]`
- **Risk Description:** 'execute()' receives a dynamically formatted or concatenated SQL string.
- **Recommended Fix:** Use parameterized queries with placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).

### 3. [HIGH] Hardcoded Credential or Secret Key (`SAST-04`)
- **Location:** `app.py` (Line 19)
- **Classification:** `CWE-798` | `A07:2021 Identification and Authentication Failures`
- **Code Snippet:** `HARDCODED_SECRET_KEY = "codsoft-dev-secret-key-do-not-use"`
- **Risk Description:** Variable 'HARDCODED_SECRET_KEY' is assigned a hardcoded string literal in source code.
- **Recommended Fix:** Load secrets from environment variables (os.environ.get) or a secrets manager, never commit them in code.

### 4. [HIGH] Hardcoded Credential or Secret Key (`SAST-04`)
- **Location:** `app.py` (Line 20)
- **Classification:** `CWE-798` | `A07:2021 Identification and Authentication Failures`
- **Code Snippet:** `INTERNAL_API_TOKEN = "sk_live_example_hardcoded_token_987654"`
- **Risk Description:** Variable 'INTERNAL_API_TOKEN' is assigned a hardcoded string literal in source code.
- **Recommended Fix:** Load secrets from environment variables (os.environ.get) or a secrets manager, never commit them in code.

### 5. [HIGH] Cross-Site Scripting (XSS) via Unescaped HTML Template (`SAST-02`)
- **Location:** `app.py` (Line 136)
- **Classification:** `CWE-79` | `A03:2021 Injection`
- **Code Snippet:** `return render_template_string(html_page)`
- **Risk Description:** 'render_template_string()' renders an interpolated HTML string directly, bypassing Jinja2 auto-escaping.
- **Recommended Fix:** Pass variables as template context arguments (render_template_string('... {{ term }}', term=term)) or use static templates.

### 6. [HIGH] Potential Broken Access Control (IDOR) (`SAST-08`)
- **Location:** `app.py` (Line 139)
- **Classification:** `CWE-639` | `A01:2021 Broken Access Control`
- **Code Snippet:** `def get_note(note_id: int):`
- **Risk Description:** Route 'get_note' accepts a resource ID parameter without verifying session identity or resource ownership.
- **Recommended Fix:** Require authenticated session context and enforce ownership (e.g., WHERE id = ? AND owner_id = ?).

### 7. [HIGH] Path Traversal Risk in File Download (`SAST-05`)
- **Location:** `app.py` (Line 160)
- **Classification:** `CWE-22` | `A01:2021 Broken Access Control`
- **Code Snippet:** `return send_file(target_path)`
- **Risk Description:** File path joined from user-controlled filename is passed to send_file() without canonical containment checks.
- **Recommended Fix:** Sanitize with secure_filename() and verify Path(target).resolve().is_relative_to(base_dir.resolve()).

### 8. [HIGH] OS Command Injection via subprocess(shell=True) (`SAST-03`)
- **Location:** `app.py` (Line 166)
- **Classification:** `CWE-78` | `A03:2021 Injection`
- **Code Snippet:** `result = subprocess.run(`
- **Risk Description:** 'subprocess.run()' is called with shell=True, allowing shell metacharacter injection.
- **Recommended Fix:** Pass an argument list with shell=False and strictly validate user inputs against an allowlist.

### 9. [MEDIUM] Weak Hash Algorithm (hashlib.md5) (`SAST-06`)
- **Location:** `app.py` (Line 25)
- **Classification:** `CWE-327` | `A02:2021 Cryptographic Failures`
- **Code Snippet:** `return hashlib.md5(password.encode("utf-8")).hexdigest()`
- **Risk Description:** 'hashlib.md5' is cryptographically broken and unsuitable for password storage or integrity checks.
- **Recommended Fix:** Use Argon2 (argon2-cffi) or scrypt/PBKDF2 via werkzeug.security.generate_password_hash for passwords.

### 10. [MEDIUM] Flask Debug Mode Enabled (`SAST-07`)
- **Location:** `app.py` (Line 181)
- **Classification:** `CWE-489` | `A05:2021 Security Misconfiguration`
- **Code Snippet:** `vulnerable_app.run(host="0.0.0.0", port=5001, debug=True)`
- **Risk Description:** Running Flask with debug=True exposes the interactive Werkzeug debugger and stack traces.
- **Recommended Fix:** Disable debug mode in production (debug=False) and bind to 127.0.0.1 unless a reverse proxy is used.

### 11. [LOW] Sensitive Error Detail Exposure (`SAST-07`)
- **Location:** `app.py` (Line 112)
- **Classification:** `CWE-209` | `A05:2021 Security Misconfiguration`
- **Code Snippet:** `return jsonify({"status": "error", "detail": str(exc)}), 500`
- **Risk Description:** Converting raw exception objects via str(exc) in responses can leak internal SQL or stack details.
- **Recommended Fix:** Log full errors server-side and return generic user-facing error messages.
