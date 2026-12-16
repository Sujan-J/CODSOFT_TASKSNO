"""
Static Application Security Testing (SAST) Scanner for Python/Flask Codebases.

Built for Task 3 (Secure Code Assessment) of the CodSoft Cyber Security Internship.
Uses Python's built-in `ast` module with intra-procedural taint tracking and
security heuristics to detect OWASP Top 10 / CWE vulnerabilities.
"""

from __future__ import annotations

import argparse
import ast
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

SECRET_VAR_KEYWORDS = ("secret", "password", "passwd", "api_key", "apikey", "token")
SAFE_SECRET_PLACEHOLDERS = {"", "changeme", "placeholder", "example", "none"}


@dataclass(frozen=True)
class Finding:
    """Represents a single static security finding in source code."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file_path: str
    line: int
    code_snippet: str
    description: str
    recommendation: str


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Return True if an AST expression constructs a string via interpolation or concatenation."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _get_call_name(node: ast.Call) -> str:
    """Return dotted name for simple Call AST nodes (e.g., 'hashlib.md5', 'subprocess.run')."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _func_contains_any_name(
    func_node: ast.FunctionDef, names: tuple[str, ...], include_strings: bool = False
) -> bool:
    """Check whether any identifier or attribute matching `names` appears in a function AST."""
    for child in ast.walk(func_node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
        if isinstance(child, ast.Attribute) and child.attr in names:
            return True
        if include_strings and isinstance(child, ast.Constant) and isinstance(child.value, str):
            lowered = child.value.lower()
            if any(name in lowered for name in names):
                return True
    return False


class SecurityAstVisitor(ast.NodeVisitor):
    """AST visitor performing intra-procedural taint and vulnerability checks."""

    def __init__(self, file_path: Path, source_lines: list[str]) -> None:
        self.file_path = str(file_path)
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        # Function-local taint sets reset on each function definition
        self.tainted_sql_vars: set[str] = set()
        self.tainted_html_vars: set[str] = set()
        self.tainted_path_vars: set[str] = set()
        self._current_func_has_path_guard = False

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def _add(
        self,
        rule_id: str,
        title: str,
        severity: str,
        cwe: str,
        owasp: str,
        lineno: int,
        description: str,
        recommendation: str,
    ) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                cwe=cwe,
                owasp=owasp,
                file_path=self.file_path,
                line=lineno,
                code_snippet=self._snippet(lineno),
                description=description,
                recommendation=recommendation,
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev_sql = self.tainted_sql_vars.copy()
        prev_html = self.tainted_html_vars.copy()
        prev_path = self.tainted_path_vars.copy()
        prev_guard = self._current_func_has_path_guard

        self.tainted_sql_vars.clear()
        self.tainted_html_vars.clear()
        self.tainted_path_vars.clear()
        self._current_func_has_path_guard = _func_contains_any_name(
            node, ("secure_filename", "is_relative_to", "commonpath", "resolve")
        )

        # SAST-08: Heuristic check for IDOR on route handlers taking object IDs
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and _get_call_name(dec).endswith("route"):
                route_args = [
                    arg.value
                    for arg in dec.args
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                ]
                has_id_param = any("<" in r and "id" in r.lower() for r in route_args)
                if has_id_param:
                    has_auth = _func_contains_any_name(
                        node, ("session", "current_user", "login_required")
                    )
                    if not has_auth:
                        self._add(
                            "SAST-08",
                            "Potential Broken Access Control (IDOR)",
                            "HIGH",
                            "CWE-639",
                            "A01:2021 Broken Access Control",
                            node.lineno,
                            f"Route '{node.name}' accepts a resource ID parameter without verifying session identity or resource ownership.",
                            "Require authenticated session context and enforce ownership (e.g., WHERE id = ? AND owner_id = ?).",
                        )

        self.generic_visit(node)

        self.tainted_sql_vars = prev_sql
        self.tainted_html_vars = prev_html
        self.tainted_path_vars = prev_path
        self._current_func_has_path_guard = prev_guard

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            var_name = target.id
            lower_name = var_name.lower()

            # SAST-04: Hardcoded secrets in string literals
            if any(kw in lower_name for kw in SECRET_VAR_KEYWORDS):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    val = node.value.value.strip()
                    if val.lower() not in SAFE_SECRET_PLACEHOLDERS and len(val) >= 6:
                        self._add(
                            "SAST-04",
                            "Hardcoded Credential or Secret Key",
                            "HIGH",
                            "CWE-798",
                            "A07:2021 Identification and Authentication Failures",
                            node.lineno,
                            f"Variable '{var_name}' is assigned a hardcoded string literal in source code.",
                            "Load secrets from environment variables (os.environ.get) or a secrets manager, never commit them in code.",
                        )

            # Track dynamic SQL / HTML / Path variables within the function
            if _is_dynamic_string_expr(node.value):
                src_text = ast.unparse(node.value).upper()
                if any(kw in src_text for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ")):
                    self.tainted_sql_vars.add(var_name)
                if "<" in src_text and ">" in src_text:
                    self.tainted_html_vars.add(var_name)

            if isinstance(node.value, ast.Call) and _get_call_name(node.value) == "os.path.join":
                if not self._current_func_has_path_guard:
                    self.tainted_path_vars.add(var_name)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _get_call_name(node)

        # SAST-01: SQL Injection in execute() / executemany()
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
            if node.args:
                arg0 = node.args[0]
                is_tainted = _is_dynamic_string_expr(arg0) or (
                    isinstance(arg0, ast.Name) and arg0.id in self.tainted_sql_vars
                )
                if is_tainted:
                    self._add(
                        "SAST-01",
                        "SQL Injection via Dynamic Query Construction",
                        "CRITICAL",
                        "CWE-89",
                        "A03:2021 Injection",
                        node.lineno,
                        f"'{node.func.attr}()' receives a dynamically formatted or concatenated SQL string.",
                        "Use parameterized queries with placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (val,))).",
                    )

        # SAST-02: Reflected/Stored XSS via render_template_string() or Markup()
        if call_name in ("render_template_string", "flask.render_template_string", "Markup", "markupsafe.Markup"):
            if node.args:
                arg0 = node.args[0]
                is_tainted = _is_dynamic_string_expr(arg0) or (
                    isinstance(arg0, ast.Name) and arg0.id in self.tainted_html_vars
                )
                if is_tainted:
                    self._add(
                        "SAST-02",
                        "Cross-Site Scripting (XSS) via Unescaped HTML Template",
                        "HIGH",
                        "CWE-79",
                        "A03:2021 Injection",
                        node.lineno,
                        f"'{call_name}()' renders an interpolated HTML string directly, bypassing Jinja2 auto-escaping.",
                        "Pass variables as template context arguments (render_template_string('... {{ term }}', term=term)) or use static templates.",
                    )

        # SAST-03: OS Command Injection
        if call_name in ("os.system", "os.popen"):
            self._add(
                "SAST-03",
                "OS Command Injection Risk",
                "HIGH",
                "CWE-78",
                "A03:2021 Injection",
                node.lineno,
                f"Use of '{call_name}()' invokes a system shell directly.",
                "Avoid shell invocation; use subprocess.run([...], shell=False) with strict allowlist validation.",
            )
        if call_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "SAST-03",
                        "OS Command Injection via subprocess(shell=True)",
                        "HIGH",
                        "CWE-78",
                        "A03:2021 Injection",
                        node.lineno,
                        f"'{call_name}()' is called with shell=True, allowing shell metacharacter injection.",
                        "Pass an argument list with shell=False and strictly validate user inputs against an allowlist.",
                    )

        # SAST-05: Path Traversal in send_file()
        if call_name in ("send_file", "flask.send_file") and node.args:
            arg0 = node.args[0]
            if not self._current_func_has_path_guard and (
                isinstance(arg0, ast.Name) and arg0.id in self.tainted_path_vars
                or (isinstance(arg0, ast.Call) and _get_call_name(arg0) == "os.path.join")
            ):
                self._add(
                    "SAST-05",
                    "Path Traversal Risk in File Download",
                    "HIGH",
                    "CWE-22",
                    "A01:2021 Broken Access Control",
                    node.lineno,
                    "File path joined from user-controlled filename is passed to send_file() without canonical containment checks.",
                    "Sanitize with secure_filename() and verify Path(target).resolve().is_relative_to(base_dir.resolve()).",
                )

        # SAST-06: Weak Cryptographic Hash Functions
        if call_name in ("hashlib.md5", "hashlib.sha1"):
            self._add(
                "SAST-06",
                f"Weak Hash Algorithm ({call_name})",
                "MEDIUM",
                "CWE-327",
                "A02:2021 Cryptographic Failures",
                node.lineno,
                f"'{call_name}' is cryptographically broken and unsuitable for password storage or integrity checks.",
                "Use Argon2 (argon2-cffi) or scrypt/PBKDF2 via werkzeug.security.generate_password_hash for passwords.",
            )

        # SAST-07: Insecure Flask Debug / Dangerous Builtins / Raw Exception Exposure
        if call_name.endswith(".run"):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "SAST-07",
                        "Flask Debug Mode Enabled",
                        "MEDIUM",
                        "CWE-489",
                        "A05:2021 Security Misconfiguration",
                        node.lineno,
                        "Running Flask with debug=True exposes the interactive Werkzeug debugger and stack traces.",
                        "Disable debug mode in production (debug=False) and bind to 127.0.0.1 unless a reverse proxy is used.",
                    )
        if call_name in ("eval", "exec", "pickle.loads"):
            self._add(
                "SAST-07",
                f"Dangerous Dynamic Execution / Deserialization ({call_name})",
                "HIGH",
                "CWE-94",
                "A03:2021 Injection",
                node.lineno,
                f"'{call_name}()' can execute arbitrary code when processing untrusted input.",
                "Replace with safe parsing (json.loads or ast.literal_eval).",
            )

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            for child in ast.walk(node):
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Name)
                    and child.func.id == "str"
                    and child.args
                    and isinstance(child.args[0], ast.Name)
                    and child.args[0].id == node.name
                ):
                    self._add(
                        "SAST-07",
                        "Sensitive Error Detail Exposure",
                        "LOW",
                        "CWE-209",
                        "A05:2021 Security Misconfiguration",
                        child.lineno,
                        "Converting raw exception objects via str(exc) in responses can leak internal SQL or stack details.",
                        "Log full errors server-side and return generic user-facing error messages.",
                    )
        self.generic_visit(node)


def scan_python_file(file_path: Path, base_dir: Path | None = None) -> list[Finding]:
    """Scan a single Python source file and return sorted Findings."""
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    rel_path = file_path.relative_to(base_dir) if base_dir else file_path
    visitor = SecurityAstVisitor(rel_path, source.splitlines())
    visitor.visit(tree)
    return sorted(visitor.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.line))


def scan_path(target: Path) -> list[Finding]:
    """Scan a Python file or directory recursively."""
    if target.is_file():
        return scan_python_file(target, target.parent)

    all_findings: list[Finding] = []
    for py_file in sorted(target.rglob("*.py")):
        all_findings.extend(scan_python_file(py_file, target))
    return sorted(all_findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file_path, f.line))


def format_markdown_report(findings: Iterable[Finding], scanned_target: str) -> str:
    """Generate a clean Markdown vulnerability assessment report from Findings."""
    finding_list = list(findings)
    counts = {sev: sum(1 for f in finding_list if f.severity == sev) for sev in SEVERITY_ORDER}
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# Automated Static Security Assessment Report",
        "",
        f"- **Target Scanned:** `{scanned_target}`",
        f"- **Generated:** `{generated_at}`",
        f"- **Total Findings:** `{len(finding_list)}`",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
        f"| CRITICAL | {counts['CRITICAL']} |",
        f"| HIGH | {counts['HIGH']} |",
        f"| MEDIUM | {counts['MEDIUM']} |",
        f"| LOW | {counts['LOW']} |",
        "",
        "## Detailed Findings",
        "",
    ]

    if not finding_list:
        lines.append("No static security vulnerabilities detected by the configured rules.")
    else:
        for idx, f in enumerate(finding_list, start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.severity}] {f.title} (`{f.rule_id}`)",
                    f"- **Location:** `{f.file_path}` (Line {f.line})",
                    f"- **Classification:** `{f.cwe}` | `{f.owasp}`",
                    f"- **Code Snippet:** `{f.code_snippet}`",
                    f"- **Risk Description:** {f.description}",
                    f"- **Recommended Fix:** {f.recommendation}",
                    "",
                ]
            )

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CyberShield/CodSoft Task 3 Python AST Static Security Scanner"
    )
    parser.add_argument("target", help="Path to Python file or directory to scan")
    parser.add_argument("--json-out", help="Optional path to save JSON findings")
    parser.add_argument("--md-out", help="Optional path to save Markdown audit report")
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    if not target_path.exists():
        print(f"Error: Target path does not exist: {target_path}")
        return 2

    findings = scan_path(target_path)
    print(f"=== Static Security Scan: {target_path.name} ({len(findings)} finding(s)) ===")
    for f in findings:
        print(f"[{f.severity}] {f.rule_id} | {f.file_path}:{f.line} | {f.title} ({f.cwe})")

    if args.json_out:
        out_json = Path(args.json_out)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")

    if args.md_out:
        out_md = Path(args.md_out)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(format_markdown_report(findings, str(args.target)), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
