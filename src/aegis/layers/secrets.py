"""Layer 1: Secrets Detection."""

from __future__ import annotations

import re
from pathlib import Path

from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity


# Compiled regex patterns for common secrets
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Severity]] = [
    # AWS
    (
        "AWS Access Key",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        Severity.CRITICAL,
    ),
    (
        "AWS Secret Key",
        re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
        Severity.CRITICAL,
    ),
    # GitHub
    (
        "GitHub Token",
        re.compile(r"ghp_[A-Za-z0-9]{36}"),
        Severity.CRITICAL,
    ),
    (
        "GitHub OAuth",
        re.compile(r"gho_[A-Za-z0-9]{36}"),
        Severity.CRITICAL,
    ),
    # Generic API Key patterns
    (
        "Generic API Key",
        re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,})['\"]"),
        Severity.HIGH,
    ),
    # Generic Secret/Password patterns
    (
        "Hardcoded Password",
        re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"),
        Severity.HIGH,
    ),
    (
        "Hardcoded Secret",
        re.compile(r"(?i)(secret|token)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{20,})['\"]"),
        Severity.HIGH,
    ),
    # Private Keys
    (
        "Private Key",
        re.compile(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    # Connection strings
    (
        "Database URL",
        re.compile(r"(?i)(mysql|postgres|postgresql|mongodb|redis):\/\/[^\s]+"),
        Severity.HIGH,
    ),
    # JWT
    (
        "JWT Token",
        re.compile(r"eyJ[A-Za-z0-9_\-]*\.eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+"),
        Severity.HIGH,
    ),
    # Slack
    (
        "Slack Token",
        re.compile(r"xox[baprs]-[A-Za-z0-9\-]+"),
        Severity.CRITICAL,
    ),
    # Google API
    (
        "Google API Key",
        re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
        Severity.CRITICAL,
    ),
    # Heroku
    (
        "Heroku API Key",
        re.compile(r"(?i)heroku[_-]?api[_-]?key\s*[:=]\s*['\"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"),
        Severity.CRITICAL,
    ),
    # Generic high-entropy strings (catch-all)
    (
        "High Entropy String",
        re.compile(r"(?i)(key|secret|token|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.\/+=]{32,})['\"]"),
        Severity.MEDIUM,
    ),
]


class SecretsLayer(BaseLayer):
    """Layer 1: Detect hardcoded secrets and credentials."""

    @property
    def name(self) -> str:
        return "secrets"

    @property
    def description(self) -> str:
        return "Detect hardcoded secrets, API keys, tokens, and credentials"

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []

        if target.is_file():
            file_findings = self._scan_file(target)
            findings.extend(file_findings)
        elif target.is_dir():
            for file_path in self._iter_files(target):
                file_findings = self._scan_file(file_path)
                findings.extend(file_findings)

        return findings

    def _iter_files(self, directory: Path) -> list[Path]:
        """Iterate over scannable files in directory."""
        files: list[Path] = []
        exclude = [".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"]

        for item in directory.rglob("*"):
            if item.is_file() and not self._should_skip(item, exclude):
                files.append(item)
        return files

    def _scan_file(self, file_path: Path) -> list[Finding]:
        """Scan a single file for secrets."""
        findings: list[Finding] = []

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return findings

        for line_num, line in enumerate(content.splitlines(), start=1):
            for pattern_name, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    findings.append(
                        Finding(
                            layer="secrets",
                            severity=severity,
                            title=pattern_name,
                            description=f"Found {pattern_name.lower()} in {file_path.name}",
                            file_path=str(file_path),
                            line_number=line_num,
                            evidence=line.strip()[:100],
                            recommendation=f"Remove hardcoded {pattern_name.lower()} and use environment variables or a secrets manager.",
                        )
                    )

        return findings
