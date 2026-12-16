"""
REMEDIATED SECURE APPLICATION — Task 3 (Secure Code Assessment).

Student Note Vault (Hardened Version) demonstrating OWASP Top 10 fixes:
- Environment-based secret key & secure session cookie flags
- Salted password hashing via werkzeug.security (scrypt)
- Parameterized SQLite queries (preventing SQL Injection)
- Jinja2 context auto-escaping + security headers (preventing XSS)
- Authenticated ownership enforcement (preventing IDOR)
- Canonical path containment checks (preventing Path Traversal)
- Strict allowlist input validation + shell=False (preventing Command Injection)
- Generic error handling and debug=False (preventing info disclosure)
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import sqlite3
import subprocess
import sys
from pathlib import Path
from flask import Flask, jsonify, render_template_string, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
HOST_ALLOWLIST_RE = re.compile(r"^[A-Za-z0-9.-]{1,64}$")

logger = logging.getLogger(__name__)

# Safe static Jinja2 template using auto-escaped {{ }} placeholders
SEARCH_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
  <head><meta charset="UTF-8"><title>Search Results</title></head>
  <body>
    <h1>Search Results for: {{ term }}</h1>
    <p>Matches found: {{ count }}</p>
  </body>
</html>
"""


def init_db(db_path: str) -> None:
    """Initialize SQLite schema and seed demo accounts with salted password hashes."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL
        )
        """
    )

    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        cur.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("alice", generate_password_hash("AlicePass!2026"), "student"),
        )
        cur.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("bob", generate_password_hash("BobSecret#99"), "student"),
        )
        cur.execute(
            "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
            (1, "Alice Study Plan", "Review OWASP Top 10 and SQL injection defenses."),
        )
        cur.execute(
            "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
            (2, "Bob Private Research", "CONFIDENTIAL: Internship project grading draft."),
        )
    conn.commit()
    conn.close()


def create_app(db_path: str | None = None, files_dir: str | None = None) -> Flask:
    """Create the hardened Student Note Vault Flask application."""
    app = Flask(__name__)
    # FIX VULN-03: Load secret key from environment or generate strong runtime secret
    app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["DB_PATH"] = db_path or str(BASE_DIR / "notes_secure.db")
    app.config["FILES_DIR"] = files_dir or str(BASE_DIR / "sample_files")

    os.makedirs(app.config["FILES_DIR"], exist_ok=True)
    init_db(app.config["DB_PATH"])

    def get_db() -> sqlite3.Connection:
        conn = sqlite3.connect(app.config["DB_PATH"])
        conn.row_factory = sqlite3.Row
        return conn

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or request.form
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if not username or not password:
            return jsonify({"status": "error", "message": "Username and password required"}), 400

        conn = get_db()
        try:
            # FIX VULN-01 & VULN-04: Parameterized query + salted hash verification
            user = conn.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                return jsonify(
                    {
                        "status": "ok",
                        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
                    }
                ), 200
            return jsonify({"status": "error", "message": "Invalid credentials"}), 401
        except sqlite3.Error:
            # FIX VULN-08: Log internally without exposing raw exception text to clients
            logger.exception("Database error during login")
            return jsonify({"status": "error", "message": "Internal server error"}), 500
        finally:
            conn.close()

    @app.route("/search", methods=["GET"])
    def search_notes():
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({"error": "Authentication required"}), 401

        term = request.args.get("q", "")[:100]
        conn = get_db()
        try:
            # FIX VULN-01 & VULN-05: Parameterized LIKE query scoped to authenticated owner
            rows = conn.execute(
                "SELECT id, title, content FROM notes WHERE owner_id = ? AND title LIKE ?",
                (user_id, f"%{term}%"),
            ).fetchall()
        finally:
            conn.close()

        # FIX VULN-02: Jinja2 auto-escapes {{ term }} and {{ count }}
        return render_template_string(SEARCH_TEMPLATE, term=term, count=len(rows))

    @app.route("/notes/<int:note_id>", methods=["GET"])
    def get_note(note_id: int):
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({"error": "Authentication required"}), 401

        conn = get_db()
        try:
            # FIX VULN-05: Enforce ownership check in query to prevent IDOR
            row = conn.execute(
                "SELECT id, owner_id, title, content FROM notes WHERE id = ?",
                (note_id,),
            ).fetchone()
            if not row:
                return jsonify({"error": "Note not found"}), 404
            if row["owner_id"] != user_id:
                return jsonify({"error": "Forbidden: access denied"}), 403
            return jsonify(dict(row)), 200
        finally:
            conn.close()

    @app.route("/download", methods=["GET"])
    def download_file():
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401

        raw_name = request.args.get("file", "")
        if not raw_name or ".." in raw_name or "/" in raw_name or "\\" in raw_name:
            return jsonify({"error": "Invalid filename"}), 400

        # FIX VULN-06: Sanitize filename and verify canonical containment inside FILES_DIR
        safe_name = secure_filename(raw_name)
        if not safe_name:
            return jsonify({"error": "Invalid filename"}), 400

        base_dir = Path(app.config["FILES_DIR"]).resolve()
        target_path = (base_dir / safe_name).resolve()
        if not target_path.is_relative_to(base_dir) or not target_path.is_file():
            return jsonify({"error": "File not found"}), 404

        return send_file(target_path)

    @app.route("/diagnostics", methods=["GET"])
    def network_diagnostics():
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401

        host = request.args.get("host", "127.0.0.1").strip()
        # FIX VULN-07: Strict allowlist validation + shell=False argument vector
        if not HOST_ALLOWLIST_RE.fullmatch(host):
            return jsonify({"error": "Invalid host format"}), 400

        result = subprocess.run(
            [sys.executable, "-c", "import sys; print('Checking host', sys.argv[1])", host],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return jsonify({"output": result.stdout.strip()}), 200

    return app


if __name__ == "__main__":
    secure_app = create_app()
    # FIX VULN-08: Localhost binding and debug mode disabled
    secure_app.run(host="127.0.0.1", port=5002, debug=False)
