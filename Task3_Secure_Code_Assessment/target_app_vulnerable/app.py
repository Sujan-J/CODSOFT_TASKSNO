"""
EDUCATIONAL VULNERABLE APPLICATION — DO NOT DEPLOY IN PRODUCTION.

Student Note Vault (Vulnerable Version) created strictly for Task 3
(Secure Code Assessment) of the CodSoft Cyber Security Internship.
Contains intentional OWASP Top 10 / CWE weaknesses for static and dynamic auditing.
"""

import hashlib
import os
import sqlite3
import subprocess
from pathlib import Path
from flask import Flask, jsonify, render_template_string, request, send_file, session

BASE_DIR = Path(__file__).resolve().parent

# VULN-03 (CWE-798): Hardcoded secret key & API token in source code
HARDCODED_SECRET_KEY = "codsoft-dev-secret-key-do-not-use"
INTERNAL_API_TOKEN = "sk_live_example_hardcoded_token_987654"


def weak_md5_hash(password: str) -> str:
    """VULN-04 (CWE-327 / CWE-916): Unsalted MD5 password hash."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def init_db(db_path: str) -> None:
    """Initialize sample SQLite database with demo student accounts and notes."""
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
            ("alice", weak_md5_hash("AlicePass!2026"), "student"),
        )
        cur.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("bob", weak_md5_hash("BobSecret#99"), "student"),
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
    """Create the deliberately vulnerable Flask application for audit testing."""
    app = Flask(__name__)
    app.secret_key = HARDCODED_SECRET_KEY
    app.config["DB_PATH"] = db_path or str(BASE_DIR / "notes_vulnerable.db")
    app.config["FILES_DIR"] = files_dir or str(BASE_DIR / "sample_files")

    os.makedirs(app.config["FILES_DIR"], exist_ok=True)
    init_db(app.config["DB_PATH"])

    def get_db() -> sqlite3.Connection:
        conn = sqlite3.connect(app.config["DB_PATH"])
        conn.row_factory = sqlite3.Row
        return conn

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(silent=True) or request.form
        username = data.get("username", "")
        password = data.get("password", "")
        pw_hash = weak_md5_hash(password)

        conn = get_db()
        try:
            # VULN-01 (CWE-89): Direct string interpolation enables SQL Injection
            query = (
                f"SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
            )
            user = conn.execute(query).fetchone()
            if user:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                return jsonify({"status": "ok", "user": dict(user)}), 200
            return jsonify({"status": "error", "message": "Invalid credentials"}), 401
        except Exception as exc:
            # VULN-08 (CWE-209): Exposing raw database/internal exception details
            return jsonify({"status": "error", "detail": str(exc)}), 500
        finally:
            conn.close()

    @app.route("/search", methods=["GET"])
    def search_notes():
        term = request.args.get("q", "")
        conn = get_db()
        try:
            # VULN-01 (CWE-89): Second SQL Injection vector via LIKE query
            sql = f"SELECT id, title, content FROM notes WHERE title LIKE '%{term}%'"
            rows = [dict(r) for r in conn.execute(sql).fetchall()]
        finally:
            conn.close()

        # VULN-02 (CWE-79): Unescaped HTML f-string causes Reflected XSS
        html_page = f"""
        <html>
          <body>
            <h1>Search Results for: {term}</h1>
            <p>Matches found: {len(rows)}</p>
          </body>
        </html>
        """
        return render_template_string(html_page)

    @app.route("/notes/<int:note_id>", methods=["GET"])
    def get_note(note_id: int):
        # VULN-05 (CWE-639): Broken Access Control (IDOR) — missing auth & owner check
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT id, owner_id, title, content FROM notes WHERE id = ?",
                (note_id,),
            ).fetchone()
            if not row:
                return jsonify({"error": "Note not found"}), 404
            return jsonify(dict(row)), 200
        finally:
            conn.close()

    @app.route("/download", methods=["GET"])
    def download_file():
        filename = request.args.get("file", "")
        # VULN-06 (CWE-22): Unvalidated path join allows directory traversal (e.g. ../app.py)
        target_path = os.path.join(app.config["FILES_DIR"], filename)
        if not os.path.isfile(target_path):
            return jsonify({"error": "File not found"}), 404
        return send_file(target_path)

    @app.route("/diagnostics", methods=["GET"])
    def network_diagnostics():
        host = request.args.get("host", "127.0.0.1")
        # VULN-07 (CWE-78): OS Command Injection via shell=True with user input
        result = subprocess.run(
            f"echo Checking host {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return jsonify({"output": result.stdout.strip()}), 200

    return app


if __name__ == "__main__":
    vulnerable_app = create_app()
    # VULN-08 (CWE-489): Debug mode enabled on all interfaces
    vulnerable_app.run(host="0.0.0.0", port=5001, debug=True)
