"""Deterministic static analyzers for supported languages."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

from analyzers.base import AnalyzerResult, BaseAnalyzer


def finding(
    filename: str,
    line: int,
    title: str,
    severity: str,
    category: str,
    evidence: str,
    description: str,
    recommendation: str,
) -> dict:
    return {
        "agent": "language_analyzer",
        "file": filename,
        "line": max(1, line),
        "column": 1,
        "severity": severity,
        "category": category,
        "title": title,
        "message": description,
        "evidence": evidence,
        "description": description,
        "recommendation": recommendation,
        "confidence": 1.0,
        "source": "static",
        "validation_status": "VERIFIED",
    }


def line_matches(code: str, pattern: str) -> list[tuple[int, str]]:
    regex = re.compile(pattern, re.IGNORECASE)
    return [
        (number, line)
        for number, line in enumerate(code.splitlines(), 1)
        if regex.search(line)
    ]


class PythonAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            findings.append(finding(
                filename, exc.lineno or 1, "Python syntax error", "HIGH", "bug",
                code.splitlines()[max(0, (exc.lineno or 1) - 1)] if code.splitlines() else "",
                f"The Python source cannot be parsed: {exc.msg}.",
                "Fix the reported syntax error and rerun the analysis.",
            ))
            return AnalyzerResult(findings)
        dangerous = {
            "eval": ("Use of eval()", "eval() can execute attacker-controlled code."),
            "exec": ("Use of exec()", "exec() can execute attacker-controlled code."),
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in dangerous:
                    title, description = dangerous[node.func.id]
                    evidence = code.splitlines()[node.lineno - 1].strip()
                    findings.append(finding(
                        filename, node.lineno, title, "CRITICAL", "security",
                        evidence, description,
                        "Avoid dynamic execution; use explicit parsing or dispatch logic.",
                    ))
        return AnalyzerResult(findings)


class JavaScriptTypeScriptAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\beval\s*\(", "Use of eval()", "CRITICAL", "Dynamic code execution is exploitable."),
            (r"\bnew\s+Function\s*\(", "Dynamic Function construction", "HIGH", "Generated code can execute attacker-controlled input."),
            (r"\.innerHTML\s*=", "Potential DOM XSS", "HIGH", "Assigning untrusted HTML to innerHTML can enable XSS."),
            (r"document\.write\s*\(", "Unsafe document.write()", "MEDIUM", "document.write() can introduce HTML or script injection."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Use safe DOM APIs and explicitly validate or encode untrusted input.",
                ))
        limitations = []
        node = shutil.which("node")
        if node:
            suffix = ".ts" if Path(filename).suffix in {".ts", ".tsx", ".mts", ".cts", ".typescript"} else ".js"
            with NamedTemporaryFile("w", suffix=suffix, encoding="utf-8", delete=False) as temp:
                temp.write(code)
                temp_path = temp.name
            try:
                result = subprocess.run(
                    [node, "--check", temp_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode != 0:
                    line_match = re.search(r":(\d+)", result.stderr)
                    line = int(line_match.group(1)) if line_match else 1
                    line = min(max(line, 1), max(len(code.splitlines()), 1))
                    findings.append(finding(
                        filename, line, "JavaScript/TypeScript syntax error", "HIGH", "bug",
                        code.splitlines()[max(0, line - 1)] if code.splitlines() else "",
                        "The JavaScript/TypeScript source could not pass node syntax checking.",
                        "Fix the reported syntax error.",
                    ))
            except (OSError, subprocess.TimeoutExpired):
                limitations.append("Node syntax checking timed out or could not start.")
            finally:
                Path(temp_path).unlink(missing_ok=True)
        else:
            limitations.append("Node.js is unavailable; JavaScript/TypeScript syntax checking was limited.")
        return AnalyzerResult(findings=findings, limitations=limitations)


class JavaAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"Runtime\.getRuntime\(\)\.exec\s*\(", "Potential command execution", "HIGH", "Runtime.exec may execute attacker-controlled commands."),
            (r"\bStatement\b.*\bexecute(Query|Update)?\s*\(", "Potential SQL injection", "HIGH", "String-built JDBC SQL can allow SQL injection."),
            (r"new\s+ObjectInputStream\s*\(", "Unsafe Java deserialization", "HIGH", "Object deserialization of untrusted data can execute malicious code."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Use argument lists, PreparedStatement, or a vetted deserialization format.",
                ))
        return AnalyzerResult(findings=findings, limitations=["Full Java compilation and type analysis require javac and project dependencies."])


class CCppAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\b(strcpy|strcat|sprintf|gets)\s*\(", "Unsafe C string function", "HIGH", "This function may overflow destination buffers."),
            (r"\bsystem\s*\(", "Potential command injection", "HIGH", "system() executes a shell command built from a string."),
            (r"\bscanf\s*\(", "Potential unchecked input", "MEDIUM", "scanf input can overflow fixed-size buffers."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Use bounded APIs, argument-safe process APIs, and validate input sizes.",
                ))
        return AnalyzerResult(findings=findings, limitations=["C/C++ compiler diagnostics require a configured compiler and complete include/build context."])


class GoAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\bexec\.Command\s*\(", "Potential command execution", "MEDIUM", "Review command arguments for attacker-controlled input."),
            (r"\bdatabase/sql.*Query(?:Context)?\s*\(", "Potential SQL query", "MEDIUM", "Use parameterized SQL instead of string interpolation."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Avoid shell interpretation and use parameterized APIs.",
                ))
        limitations = []
        gofmt = shutil.which("gofmt")
        if gofmt:
            try:
                result = subprocess.run(
                    [gofmt, "-d", filename],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode != 0:
                    limitations.append("gofmt could not analyze the file.")
            except (OSError, subprocess.TimeoutExpired):
                limitations.append("gofmt could not start or timed out.")
        else:
            limitations.append("gofmt is unavailable; Go syntax formatting validation was limited.")
        return AnalyzerResult(findings=findings, limitations=limitations)


class PHPAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\beval\s*\(", "Use of eval()", "CRITICAL", "eval() executes PHP code dynamically."),
            (r"\b(shell_exec|exec|system|passthru)\s*\(", "Potential PHP command execution", "HIGH", "Shell execution can enable command injection."),
            (r"\binclude\s*\(?\s*\$_(?:GET|POST|REQUEST)", "Potential local file inclusion", "HIGH", "User-controlled include paths may expose local files."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Avoid dynamic execution and allowlist file or command inputs.",
                ))
        limitations = []
        php = shutil.which("php")
        if php:
            try:
                result = subprocess.run(
                    [php, "-l", "-n", filename],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode != 0:
                    findings.append(finding(
                        filename, 1, "PHP syntax error", "HIGH", "bug",
                        code.splitlines()[0] if code.splitlines() else "",
                        "The PHP source could not pass php -l syntax checking.",
                        "Fix the reported PHP syntax error.",
                    ))
            except (OSError, subprocess.TimeoutExpired):
                limitations.append("PHP syntax checking timed out or could not start.")
        else:
            limitations.append("PHP CLI is unavailable; PHP syntax checking was limited.")
        return AnalyzerResult(findings=findings, limitations=limitations)


class RubyAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\beval\s*\(", "Use of eval()", "CRITICAL", "Ruby eval() executes generated code."),
            (r"\b(?:system|exec|`)\s*\(?", "Potential command execution", "HIGH", "Shell command construction may allow command injection."),
            (r"YAML\.load\s*\(", "Unsafe YAML deserialization", "HIGH", "YAML.load on untrusted input can instantiate unsafe objects."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Avoid dynamic execution and use safe deserialization APIs.",
                ))
        return AnalyzerResult(findings=findings, limitations=["Ruby syntax validation is limited unless ruby -c is available."])


class WebAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        suffix = Path(filename).suffix.lower()
        if suffix in {".html", ".htm"}:
            patterns = (
                (r"\bon(?:error|load|click)\s*=", "Inline HTML event handler", "MEDIUM", "Inline event handlers increase the impact of HTML injection."),
                (r"<script[^>]*src\s*=", "External script reference", "LOW", "Review external script provenance and integrity."),
                (r"\bjavascript:", "JavaScript URL", "HIGH", "javascript: URLs can execute script in an HTML context."),
            )
        else:
            patterns = (
                (r"url\s*\(\s*[\"']?\s*javascript:", "JavaScript URL in CSS", "HIGH", "This URL pattern can execute script in legacy contexts."),
                (r"expression\s*\(", "CSS expression()", "HIGH", "CSS expressions execute JavaScript in legacy browsers."),
            )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Prefer CSP-compatible handlers and trusted, integrity-protected resources.",
                ))
        return AnalyzerResult(findings=findings)


class ConfigurationAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        suffix = Path(filename).suffix.lower()
        if suffix in {".json", ".jsonc"}:
            try:
                json.loads(code)
            except json.JSONDecodeError as exc:
                findings.append(finding(
                    filename, exc.lineno or 1, "Invalid JSON", "HIGH", "bug",
                    code.splitlines()[max(0, (exc.lineno or 1) - 1)] if code.splitlines() else "",
                    f"The JSON document is invalid: {exc.msg}.",
                    "Fix the JSON syntax and rerun the analysis.",
                ))
        else:
            try:
                import yaml
                yaml.safe_load(code)
            except ImportError:
                return AnalyzerResult(
                    findings=findings,
                    limitations=["PyYAML is unavailable; YAML parsing validation was not run."],
                )
            except yaml.YAMLError as exc:
                mark = getattr(exc, "problem_mark", None)
                line = mark.line + 1 if mark else 1
                findings.append(finding(
                    filename, line, "Invalid YAML", "HIGH", "bug",
                    code.splitlines()[line - 1] if line <= len(code.splitlines()) else "",
                    "The YAML document is invalid.",
                    "Fix the YAML indentation or syntax.",
                ))
        return AnalyzerResult(findings=findings)


class SQLAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\bDROP\s+(TABLE|DATABASE)\b", "Destructive DROP statement", "HIGH", "DROP statements permanently remove database objects."),
            (r"\bTRUNCATE\s+TABLE\b", "Destructive TRUNCATE statement", "HIGH", "TRUNCATE removes table data."),
            (r"--\s*.*password|password\s*=\s*['\"]", "Potential embedded credential", "CRITICAL", "Credentials should not be embedded in SQL scripts."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Move destructive operations behind migration safeguards and use secret management.",
                ))
        return AnalyzerResult(findings=findings, limitations=["Full SQL dialect validation requires a database parser and target schema."])


class ShellAnalyzer(BaseAnalyzer):
    def analyze(self, code: str, filename: str) -> AnalyzerResult:
        findings: list[dict] = []
        patterns = (
            (r"\bcurl\b.*\|\s*(?:sudo\s+)?(?:ba)?sh\b", "Pipe remote content to shell", "CRITICAL", "Executing downloaded content as shell code is unsafe."),
            (r"\beval\s+", "Use of shell eval", "CRITICAL", "eval can execute attacker-controlled shell code."),
            (r"\bchmod\s+(?:777|a\+x)\b", "Unsafe shell permissions", "MEDIUM", "Overly broad executable permissions increase risk."),
        )
        for pattern, title, severity, description in patterns:
            for line, evidence in line_matches(code, pattern):
                findings.append(finding(
                    filename, line, title, severity, "security", evidence,
                    description,
                    "Avoid dynamic shell execution and use least-privilege permissions.",
                ))
        limitations = []
        bash = shutil.which("bash")
        if bash:
            try:
                result = subprocess.run(
                    [bash, "-n", filename],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode != 0:
                    findings.append(finding(
                        filename, 1, "Shell syntax error", "HIGH", "bug",
                        code.splitlines()[0] if code.splitlines() else "",
                        "The shell source could not pass bash -n syntax checking.",
                        "Fix the reported shell syntax error.",
                    ))
            except (OSError, subprocess.TimeoutExpired):
                limitations.append("bash -n timed out or could not start.")
        else:
            limitations.append("Bash is unavailable; shell syntax checking was limited.")
        return AnalyzerResult(findings=findings, limitations=limitations)
