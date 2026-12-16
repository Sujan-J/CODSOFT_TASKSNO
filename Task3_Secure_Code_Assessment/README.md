# Secure Code Assessment & Python AST Security Scanner

**CodSoft Cyber Security Internship — Task 3**  
**Intern:** J Sujan (DEC BATCH C42)

---

## 1. Project Overview
This project performs a complete **Static and Dynamic Secure Code Assessment** on a Python/Flask + SQLite web application (**Student Note Vault**). Rather than relying only on manual inspection, it pairs:
1. A deliberately vulnerable educational baseline (`target_app_vulnerable/app.py`),
2. A custom **Python AST-based Static Application Security Testing (SAST) scanner** (`scanner/secure_audit_scanner.py`) with intra-procedural taint tracking,
3. An automated **Vulnerability Assessment Report** (`reports/SECURITY_AUDIT_REPORT.md` & `reports/audit_results.json`),
4. A fully **remediated, hardened application** (`target_app_secure/app.py`), and
5. An automated **exploit-vs-remediation verification suite** (`tests/test_security_assessment.py`).

---

## 2. Folder Structure

```text
Task3_Secure_Code_Assessment/
|-- scanner/
|   |-- secure_audit_scanner.py      # Python AST SAST scanner (zero external deps)
|-- target_app_vulnerable/
|   |-- app.py                       # Educational vulnerable Flask + SQLite app
|   |-- sample_files/welcome.txt     # Safe sample asset for download testing
|-- target_app_secure/
|   |-- app.py                       # Hardened Flask + SQLite app (all fixes applied)
|   |-- sample_files/welcome.txt     # Safe sample asset for download testing
|-- tests/
|   |-- test_security_assessment.py  # 8 automated SAST + dynamic Flask security tests
|-- reports/
|   |-- SECURITY_AUDIT_REPORT.md     # Generated human-readable vulnerability report
|   |-- audit_results.json           # Machine-readable JSON findings
|-- README.md                        # Project documentation
```

---

## 3. Vulnerabilities Assessed & Remediated

| Rule ID | Vulnerability | CWE | OWASP Top 10 (2021) | Remediation Applied in `target_app_secure/app.py` |
| :--- | :--- | :--- | :--- | :--- |
| `SAST-01` | SQL Injection (Login & Search) | CWE-89 | A03:2021 Injection | Parameterized SQLite queries (`?` placeholders) |
| `SAST-02` | Reflected Cross-Site Scripting (XSS) | CWE-79 | A03:2021 Injection | Jinja2 context auto-escaping (`{{ term }}`) + `CSP` header |
| `SAST-03` | OS Command Injection (`shell=True`) | CWE-78 | A03:2021 Injection | Strict hostname regex allowlist + `shell=False` argument vector |
| `SAST-04` | Hardcoded Secret Key & API Token | CWE-798 | A07:2021 Identification & Auth Failures | `os.environ.get("FLASK_SECRET_KEY")` + runtime `secrets.token_hex(32)` |
| `SAST-05` | Path Traversal in File Download | CWE-22 | A01:2021 Broken Access Control | `secure_filename()` + canonical `Path.resolve().is_relative_to()` check |
| `SAST-06` | Weak Password Hashing (`MD5`) | CWE-327 | A02:2021 Cryptographic Failures | Salted hashing via `werkzeug.security.generate_password_hash` / `check_password_hash` |
| `SAST-07` | Debug Mode & Raw Error Exposure | CWE-489 / CWE-209 | A05:2021 Security Misconfiguration | `debug=False`, `127.0.0.1` bind, generic HTTP 500 JSON, server-side logging |
| `SAST-08` | Broken Access Control (IDOR) | CWE-639 | A01:2021 Broken Access Control | Authenticated session check + ownership verification (`row["owner_id"] == user_id`) |

---

## 4. How to Run the Scanner & Verification Tests

### Prerequisites
- Python 3.10+ (tested on Python 3.13.14)
- Flask 3.x (used by the sample target apps and Flask `test_client` tests; `secure_audit_scanner.py` uses Python's standard library only)

### Run the Static Security Scanner
From the repository root (`CODSOFT_TASKSNO/`):

```powershell
# Scan the vulnerable application and regenerate Markdown & JSON reports
python Task3_Secure_Code_Assessment/scanner/secure_audit_scanner.py Task3_Secure_Code_Assessment/target_app_vulnerable/app.py --json-out Task3_Secure_Code_Assessment/reports/audit_results.json --md-out Task3_Secure_Code_Assessment/reports/SECURITY_AUDIT_REPORT.md

# Scan the hardened application (expected: 0 findings)
python Task3_Secure_Code_Assessment/scanner/secure_audit_scanner.py Task3_Secure_Code_Assessment/target_app_secure/app.py
```

### Run Automated SAST + Dynamic Exploit/Fix Tests
```powershell
python -m unittest discover -s Task3_Secure_Code_Assessment/tests -v
```

### Verified Test Summary
- **Vulnerable App SAST Scan:** Detected **11 findings** (`2 CRITICAL`, `6 HIGH`, `2 MEDIUM`, `1 LOW`) across all 8 rules (`SAST-01` through `SAST-08`).
- **Secure App SAST Scan:** Detected **0 findings**.
- **Automated `unittest` Suite:** **8 / 8 tests passed** (`test_scanner_detects_all_vulnerable_rules`, `test_scanner_reports_zero_findings_on_secure_app`, `test_sql_injection_blocked_in_secure_app`, `test_reflected_xss_escaped_in_secure_app`, `test_idor_prevented_in_secure_app`, `test_path_traversal_blocked_in_secure_app`, `test_command_injection_blocked_in_secure_app`, and `test_security_headers_present_on_secure_app`).

---

## 5. Ethical & Educational Notice
`target_app_vulnerable/app.py` contains intentional coding flaws solely for local static/dynamic security testing inside isolated unit tests or localhost demos. **Do not expose the vulnerable app to public networks or production environments.**
