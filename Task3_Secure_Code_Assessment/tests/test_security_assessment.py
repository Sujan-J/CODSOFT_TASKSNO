"""
Automated Static & Dynamic Security Assessment Tests for Task 3.

Verifies:
1. Static AST scanner detects all intentional OWASP vulnerabilities in `target_app_vulnerable/app.py`.
2. Static AST scanner reports 0 findings on the remediated `target_app_secure/app.py`.
3. Dynamic Flask test_client exploit vs. remediation tests confirm SQLi, XSS, IDOR,
   Path Traversal, Command Injection, and security headers behave as expected.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TASK3_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TASK3_DIR))

from scanner.secure_audit_scanner import scan_python_file  # noqa: E402
from target_app_secure.app import create_app as create_secure_app  # noqa: E402
from target_app_vulnerable.app import create_app as create_vulnerable_app  # noqa: E402


class TestStaticSecurityScanner(unittest.TestCase):
    """Validate SAST rules against vulnerable vs. hardened codebases."""

    def test_scanner_detects_all_vulnerable_rules(self) -> None:
        vuln_file = TASK3_DIR / "target_app_vulnerable" / "app.py"
        findings = scan_python_file(vuln_file, TASK3_DIR)
        detected_rules = {f.rule_id for f in findings}

        expected_rules = {
            "SAST-01",  # SQL Injection
            "SAST-02",  # Reflected XSS
            "SAST-03",  # OS Command Injection (shell=True)
            "SAST-04",  # Hardcoded secrets
            "SAST-05",  # Path Traversal
            "SAST-06",  # Weak MD5 hashing
            "SAST-07",  # Debug=True & raw str(exc) disclosure
            "SAST-08",  # Broken Access Control / IDOR
        }
        self.assertTrue(
            expected_rules.issubset(detected_rules),
            f"Missing expected SAST rules: {expected_rules - detected_rules}",
        )

    def test_scanner_reports_zero_findings_on_secure_app(self) -> None:
        secure_file = TASK3_DIR / "target_app_secure" / "app.py"
        findings = scan_python_file(secure_file, TASK3_DIR)
        self.assertEqual(
            findings,
            [],
            f"Expected 0 SAST findings on secure app, got: {findings}",
        )


class TestDynamicExploitVsRemediation(unittest.TestCase):
    """Compare exploitability in vulnerable app vs. protection in secure app."""

    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="task3_sec_test_"))
        vuln_files = self.tmp_dir / "vuln_files"
        sec_files = self.tmp_dir / "sec_files"
        vuln_files.mkdir()
        sec_files.mkdir()
        (vuln_files / "welcome.txt").write_text("Safe vulnerable sample", encoding="utf-8")
        (sec_files / "welcome.txt").write_text("Safe secure sample", encoding="utf-8")
        # Dummy parent file outside files_dir to test traversal safely inside tmp_dir
        (self.tmp_dir / "secret_parent.txt").write_text("TOP_SECRET_PARENT", encoding="utf-8")

        self.vuln_app = create_vulnerable_app(
            db_path=str(self.tmp_dir / "vuln.db"),
            files_dir=str(vuln_files),
        )
        self.sec_app = create_secure_app(
            db_path=str(self.tmp_dir / "sec.db"),
            files_dir=str(sec_files),
        )
        self.vuln_client = self.vuln_app.test_client()
        self.sec_client = self.sec_app.test_client()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _login_secure_alice(self) -> None:
        resp = self.sec_client.post(
            "/login",
            json={"username": "alice", "password": "AlicePass!2026"},
        )
        self.assertEqual(resp.status_code, 200)

    def test_sql_injection_blocked_in_secure_app(self) -> None:
        sqli_payload = {"username": "alice' --", "password": "wrong-password"}
        vuln_resp = self.vuln_client.post("/login", json=sqli_payload)
        self.assertEqual(vuln_resp.status_code, 200)

        sec_resp = self.sec_client.post("/login", json=sqli_payload)
        self.assertEqual(sec_resp.status_code, 401)

    def test_reflected_xss_escaped_in_secure_app(self) -> None:
        payload = "<script>alert(1)</script>"
        vuln_resp = self.vuln_client.get(f"/search?q={payload}")
        self.assertIn(b"<script>alert(1)</script>", vuln_resp.data)

        self._login_secure_alice()
        sec_resp = self.sec_client.get(f"/search?q={payload}")
        self.assertEqual(sec_resp.status_code, 200)
        self.assertNotIn(b"<script>", sec_resp.data)
        self.assertIn(b"&lt;script&gt;", sec_resp.data)

    def test_idor_prevented_in_secure_app(self) -> None:
        # Bob's private note is id=2; vulnerable app leaks it even unauthenticated
        vuln_resp = self.vuln_client.get("/notes/2")
        self.assertEqual(vuln_resp.status_code, 200)
        self.assertIn(b"CONFIDENTIAL", vuln_resp.data)

        # Unauthenticated request rejected
        unauth_resp = self.sec_client.get("/notes/2")
        self.assertEqual(unauth_resp.status_code, 401)

        # Authenticated Alice cannot access Bob's note (403 Forbidden), can read her own (id=1)
        self._login_secure_alice()
        forbidden_resp = self.sec_client.get("/notes/2")
        self.assertEqual(forbidden_resp.status_code, 403)
        own_resp = self.sec_client.get("/notes/1")
        self.assertEqual(own_resp.status_code, 200)

    def test_path_traversal_blocked_in_secure_app(self) -> None:
        vuln_resp = self.vuln_client.get("/download?file=../secret_parent.txt")
        self.assertEqual(vuln_resp.status_code, 200)
        self.assertIn(b"TOP_SECRET_PARENT", vuln_resp.data)
        vuln_resp.close()

        self._login_secure_alice()
        sec_traversal = self.sec_client.get("/download?file=../secret_parent.txt")
        self.assertEqual(sec_traversal.status_code, 400)
        sec_traversal.close()

        sec_valid = self.sec_client.get("/download?file=welcome.txt")
        self.assertEqual(sec_valid.status_code, 200)
        self.assertIn(b"Safe secure sample", sec_valid.data)
        sec_valid.close()

    def test_command_injection_blocked_in_secure_app(self) -> None:
        vuln_resp = self.vuln_client.get("/diagnostics?host=127.0.0.1+%26+echo+INJECTED_OK")
        self.assertEqual(vuln_resp.status_code, 200)
        self.assertIn(b"INJECTED_OK", vuln_resp.data)

        self._login_secure_alice()
        sec_bad = self.sec_client.get("/diagnostics?host=127.0.0.1+%26+echo+INJECTED_OK")
        self.assertEqual(sec_bad.status_code, 400)

        sec_good = self.sec_client.get("/diagnostics?host=127.0.0.1")
        self.assertEqual(sec_good.status_code, 200)
        self.assertIn(b"Checking host 127.0.0.1", sec_good.data)

    def test_security_headers_present_on_secure_app(self) -> None:
        resp = self.sec_client.get("/notes/1")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Content-Security-Policy"), "default-src 'self'")


if __name__ == "__main__":
    unittest.main(verbosity=2)
