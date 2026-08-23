"""Layer 3: Code Patterns — dangerous code pattern detection."""

from __future__ import annotations

import re
from pathlib import Path

from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity

# Only source-code files are scanned to keep signal high and noise low.
CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".mjs",
        ".cjs",
        ".php",
        ".java",
        ".kt",
        ".scala",
        ".rb",
        ".go",
        ".cs",
        ".vue",
        ".svelte",
        ".html",
        ".htm",
        ".jsp",
        ".asp",
        ".aspx",
        ".cshtml",
    }
)

_REC_SQLI = (
    "Use parameterized queries or prepared statements instead of building "
    "SQL with string interpolation."
)
_REC_XSS = (
    "Avoid injecting raw HTML; use safe text APIs or sanitize input with a "
    "vetted library."
)
_REC_DESER = (
    "Do not deserialize untrusted data; prefer safe formats (JSON) and "
    "restricted loaders (e.g. yaml.SafeLoader)."
)
_REC_EVAL = (
    "Remove dynamic code execution; refactor to explicit logic or use "
    "ast.literal_eval for plain data."
)
_REC_SHELL = (
    "Avoid invoking a shell with untrusted input; pass an argument list and "
    "never combine it with shell=True."
)

CodePattern = tuple[str, re.Pattern[str], Severity, str]

# SQL keyword core reused across SQLi patterns; each is written twice so the
# body may contain the *opposite* quote type (e.g. "...name='{}'").
_SQL_KW = r"\b(?:select\b|insert\s+into\b|update\b|delete\s+from\b)"


def _sql_pattern(tail: str) -> re.Pattern[str]:
    """Build a line regex: quoted SQL string followed by ``tail``."""
    return re.compile(
        rf"(?i)\"[^\"]*{_SQL_KW}[^\"]*\"{tail}"
        rf"|'[^']*{_SQL_KW}[^']*'{tail}"
    )


# Compiled regex patterns for dangerous code constructs.
CODE_PATTERNS: list[CodePattern] = [
    # --- SQL injection ---
    (
        "SQL Injection via f-string",
        re.compile(
            rf"(?i)f\"(?=[^\"]*{_SQL_KW})(?=[^\"]*\{{)[^\"]*\""
            rf"|f'(?=[^']*{_SQL_KW})(?=[^']*\{{)[^']*'"
        ),
        Severity.HIGH,
        _REC_SQLI,
    ),
    (
        "SQL Injection via format()",
        _sql_pattern(r"\s*\.\s*format\s*\("),
        Severity.HIGH,
        _REC_SQLI,
    ),
    (
        "SQL Injection via String Concatenation",
        _sql_pattern(r"\s*\+"),
        Severity.HIGH,
        _REC_SQLI,
    ),
    (
        "SQL Injection via % Formatting",
        _sql_pattern(r"\s*%\s*[\w(]"),
        Severity.HIGH,
        _REC_SQLI,
    ),
    (
        "SQL Injection via Template Literal",
        re.compile(
            r"(?i)`[^`]*\b(?:select|insert\s+into|update\b|delete\s+from)\b[^`]*\$\{"
        ),
        Severity.HIGH,
        _REC_SQLI,
    ),
    # --- XSS ---
    (
        "React dangerouslySetInnerHTML",
        re.compile(r"dangerouslySetInnerHTML"),
        Severity.MEDIUM,
        _REC_XSS,
    ),
    (
        "innerHTML Assignment",
        re.compile(r"\.innerHTML\s*=[^=]"),
        Severity.MEDIUM,
        _REC_XSS,
    ),
    (
        "document.write Usage",
        re.compile(r"document\.writel?n?\s*\("),
        Severity.MEDIUM,
        _REC_XSS,
    ),
    (
        "Vue v-html Directive",
        re.compile(r"v-html\s*="),
        Severity.MEDIUM,
        _REC_XSS,
    ),
    (
        "render_template_string with Variable",
        re.compile(r"\brender_template_string\s*\(\s*(?!['\"])"),
        Severity.MEDIUM,
        _REC_XSS,
    ),
    # --- Insecure deserialization ---
    (
        "Unsafe Pickle Deserialization",
        re.compile(r"\bpickle\.loads?\s*\("),
        Severity.HIGH,
        _REC_DESER,
    ),
    (
        "Unsafe cPickle Deserialization",
        re.compile(r"\bcPickle\.loads?\s*\("),
        Severity.HIGH,
        _REC_DESER,
    ),
    (
        "Unsafe YAML Load",
        re.compile(r"\byaml\.load\s*\((?![^)]*(?:SafeLoader|FullLoader|BaseLoader))"),
        Severity.HIGH,
        _REC_DESER,
    ),
    (
        "marshal Deserialization",
        re.compile(r"\bmarshal\.loads?\s*\("),
        Severity.HIGH,
        _REC_DESER,
    ),
    (
        "PHP unserialize Call",
        re.compile(r"\bunserialize\s*\("),
        Severity.HIGH,
        _REC_DESER,
    ),
    (
        "Java ObjectInputStream",
        re.compile(r"\bnew\s+ObjectInputStream\s*\("),
        Severity.HIGH,
        _REC_DESER,
    ),
    # --- Dynamic code execution ---
    (
        "eval() Usage",
        re.compile(r"(?<![.\w])eval\s*\("),
        Severity.HIGH,
        _REC_EVAL,
    ),
    (
        "exec() Usage",
        re.compile(r"(?<![.\w])exec\s*\("),
        Severity.HIGH,
        _REC_EVAL,
    ),
    # --- Command injection ---
    (
        "os.system Call",
        re.compile(r"\bos\.system\s*\("),
        Severity.HIGH,
        _REC_SHELL,
    ),
    (
        "os.popen Call",
        re.compile(r"\bos\.popen\s*\("),
        Severity.HIGH,
        _REC_SHELL,
    ),
    (
        "subprocess with shell=True",
        re.compile(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True"),
        Severity.HIGH,
        _REC_SHELL,
    ),
]


class PatternsLayer(BaseLayer):
    """Layer 3: Detect dangerous code patterns in source files."""

    @property
    def name(self) -> str:
        return "code-patterns"

    @property
    def description(self) -> str:
        return (
            "Detect dangerous code patterns: SQL injection, XSS, insecure "
            "deserialization, dynamic code execution, shell invocation"
        )

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []

        if target.is_file():
            findings.extend(self._scan_file(target))
        elif target.is_dir():
            for file_path in self._iter_files(target):
                findings.extend(self._scan_file(file_path))

        return findings

    def _iter_files(self, directory: Path) -> list[Path]:
        """Iterate over source-code files in directory."""
        files: list[Path] = []

        for item in directory.rglob("*"):
            if item.is_file() and not self._should_skip(item):
                if item.suffix.lower() in CODE_EXTENSIONS:
                    files.append(item)
        return files

    def _scan_file(self, file_path: Path) -> list[Finding]:
        """Scan a single source file for dangerous patterns."""
        findings: list[Finding] = []

        if file_path.is_file() and file_path.suffix.lower() not in CODE_EXTENSIONS:
            return findings

        content = self._read_text(file_path)
        if content is None:
            return findings

        for line_num, line in enumerate(content.splitlines(), start=1):
            for pattern_name, pattern, severity, recommendation in CODE_PATTERNS:
                match = pattern.search(line)
                if match:
                    findings.append(
                        Finding(
                            layer="code-patterns",
                            severity=severity,
                            title=pattern_name,
                            description=(
                                f"{pattern_name} detected in {file_path.name}"
                            ),
                            file_path=str(file_path),
                            line_number=line_num,
                            evidence=line.strip()[:100],
                            recommendation=recommendation,
                        )
                    )

        return findings
