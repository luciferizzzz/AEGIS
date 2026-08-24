"""Layer 4: Configuration — insecure application configuration detection."""

from __future__ import annotations

import re
from pathlib import Path

from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity

# Configuration file extensions scanned by this layer.
CONFIG_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".xml",
    }
)

# Source-code extensions are scanned too, because frameworks configure
# behavior (debug flags, CORS origins, TLS options) directly in code.
CONFIG_CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".java",
        ".rb",
        ".php",
        ".vue",
    }
)

_REC_DEBUG = (
    "Disable debug mode outside local development; drive it from "
    "environment-specific settings."
)
_REC_CORS = (
    "Restrict allowed origins to an explicit allowlist; never combine "
    "wildcard origins with credentialed requests."
)
_REC_TLS = (
    "Keep TLS certificate verification enabled; disabling it exposes "
    "traffic to man-in-the-middle attacks."
)
_REC_AUTH = (
    "Keep CSRF protection and secure cookie flags enabled in production."
)
_REC_EXPOSE = (
    "Bind services to specific interfaces and expose management endpoints "
    "only to trusted networks."
)
_REC_JWT = (
    "Never allow the JWT 'none' algorithm; pin an explicit allowlist of "
    "signing algorithms."
)

ConfigPattern = tuple[str, re.Pattern[str], Severity, str]

# Compiled regex patterns for insecure configuration.
CONFIG_PATTERNS: list[ConfigPattern] = [
    # --- Debug mode ---
    (
        "Flask Debug Mode Enabled",
        re.compile(r"(?i)\bapp\.run\s*\([^)]*\bdebug\s*=\s*(?:true|1|yes|on)\b"),
        Severity.MEDIUM,
        _REC_DEBUG,
    ),
    (
        "Debug Mode Enabled in Settings",
        re.compile(r"(?im)(?:^|\s)(?:FLASK_)?DEBUG\s*=\s*(?:true|1|on|yes)\b"),
        Severity.MEDIUM,
        _REC_DEBUG,
    ),
    (
        "Debug Enabled in Config File",
        re.compile(r"(?i)['\"]?\bdebug\b['\"]?\s*:\s*(?:true|yes|on)\b"),
        Severity.MEDIUM,
        _REC_DEBUG,
    ),
    # --- CORS misconfiguration ---
    (
        "Wildcard CORS Header",
        re.compile(
            r"(?i)['\"]?Access-Control-Allow-Origin['\"]?(?:\]\s*)?"
            r"(?:[=:,]\s*|\s+)['\"]?\*"
        ),
        Severity.MEDIUM,
        _REC_CORS,
    ),
    (
        "Express CORS Wildcard Origin",
        re.compile(
            r"(?i)\bcors\s*\(\s*\{[^}]*\b(?:origin|origins)\s*:\s*"
            r"(?:['\"]\*['\"]|\*|true\b)"
        ),
        Severity.MEDIUM,
        _REC_CORS,
    ),
    (
        "CORS Allow-All Origins",
        re.compile(
            r"(?i)\b(?:origins|allow_origins|allowed_origins)\s*=\s*"
            r"\[?\s*['\"]\*['\"]|\bCORS_ALLOW_ALL_ORIGINS\s*=\s*True\b"
        ),
        Severity.MEDIUM,
        _REC_CORS,
    ),
    (
        "Spring CORS Wildcard Origin",
        re.compile(r"(?i)\.allowedOrigins\s*\(\s*['\"]\*['\"]\s*\)"),
        Severity.MEDIUM,
        _REC_CORS,
    ),
    # --- Disabled TLS verification ---
    (
        "TLS Verification Disabled (requests)",
        re.compile(r"(?i)\bverify\s*=\s*False\b"),
        Severity.HIGH,
        _REC_TLS,
    ),
    (
        "TLS Verification Disabled (rejectUnauthorized)",
        re.compile(r"(?i)\brejectUnauthorized\s*:\s*false\b"),
        Severity.HIGH,
        _REC_TLS,
    ),
    (
        "NODE_TLS_REJECT_UNAUTHORIZED Disabled",
        re.compile(
            r"(?i)\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?(?:0|false)\b"
        ),
        Severity.HIGH,
        _REC_TLS,
    ),
    (
        "TLS Verification Disabled (InsecureSkipVerify)",
        re.compile(r"(?i)InsecureSkipVerify\s*:\s*true\b"),
        Severity.HIGH,
        _REC_TLS,
    ),
    (
        "ssl.CERT_NONE Verification",
        re.compile(r"(?i)\bverify_mode\s*=\s*ssl\.CERT_NONE\b"),
        Severity.HIGH,
        _REC_TLS,
    ),
    (
        "SSL Verification Disabled in Config",
        re.compile(
            r"(?i)\b(?:ssl_verify|verify_ssl|tls_verify|check_ssl|sslVerify|"
            r"validate_certificate)\s*[=:]\s*(?:false|no|off|0)\b"
        ),
        Severity.HIGH,
        _REC_TLS,
    ),
    # --- Auth/session hardening switched off ---
    (
        "CSRF Protection Disabled",
        re.compile(
            r"(?i)\bWTF_CSRF_ENABLED\s*=\s*False\b|\bcsrf_enabled\s*=\s*False\b"
            r"|(?:^|\s)CSRF_PROTECTION\s*=\s*(?:false|0)\b"
        ),
        Severity.MEDIUM,
        _REC_AUTH,
    ),
    (
        "Session Cookie Security Disabled",
        re.compile(
            r"(?i)\b(?:SESSION_COOKIE_(?:SECURE|HTTPONLY)|CSRF_COOKIE_SECURE)"
            r"\s*=\s*False\b|\bSESSION_COOKIE_SAMESITE\s*=\s*['\"]None['\"]"
        ),
        Severity.MEDIUM,
        _REC_AUTH,
    ),
    (
        "Cookie Security Disabled in Config",
        re.compile(
            r"(?im)^\s*['\"]?(?:session_cookie_secure|csrf_cookie_secure|"
            r"cookie_secure|secure_cookies?)['\"]?\s*[=:]\s*(?:false|no|off|0)\b"
        ),
        Severity.MEDIUM,
        _REC_AUTH,
    ),
    # --- Exposure / insecure defaults ---
    (
        "Wildcard Allowed Hosts",
        re.compile(r"(?i)\bALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]"),
        Severity.HIGH,
        _REC_EXPOSE,
    ),
    (
        "Management Endpoints Fully Exposed",
        re.compile(
            r"(?i)management\.endpoints\.web\.exposure\.include\s*[:=]\s*['\"]?\*"
        ),
        Severity.HIGH,
        _REC_EXPOSE,
    ),
    (
        "Service Bound to 0.0.0.0",
        re.compile(
            r"(?i)\b(?:host|bind|address|listen)\s*[=:]\s*['\"]?0\.0\.0\.0\b"
        ),
        Severity.LOW,
        _REC_EXPOSE,
    ),
    # --- Unsafe JWT algorithms ---
    (
        "JWT 'none' Algorithm Allowed",
        re.compile(
            r"(?i)\balg(?:orithms?)?\s*[=:]\s*(?:\[[^]]*)?['\"]?none\b"
        ),
        Severity.HIGH,
        _REC_JWT,
    ),
]


class ConfigurationLayer(BaseLayer):
    """Layer 4: Detect insecure configuration in code and config files."""

    @property
    def name(self) -> str:
        return "configuration"

    @property
    def description(self) -> str:
        return (
            "Detect insecure configuration: debug mode, wildcard CORS/hosts, "
            "disabled TLS verification, weak session/CSRF settings, exposed "
            "management endpoints, unsafe JWT algorithms"
        )

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []

        if target.is_file():
            findings.extend(self._scan_file(target))
        elif target.is_dir():
            for file_path in self._iter_files(target):
                findings.extend(self._scan_file(file_path))

        return findings

    def _is_target_file(self, file_path: Path) -> bool:
        """Config files, .env/.gitconfig dotfiles, and framework sources."""
        lowered_name = file_path.name.lower()
        if lowered_name in {".env", ".gitconfig"} or lowered_name.startswith(".env."):
            return True
        suffix = file_path.suffix.lower()
        return suffix in CONFIG_EXTENSIONS or suffix in CONFIG_CODE_EXTENSIONS

    def _iter_files(self, directory: Path) -> list[Path]:
        """Iterate over scannable files in directory."""
        files: list[Path] = []

        for item in directory.rglob("*"):
            if item.is_file() and not self._should_skip(item):
                if self._is_target_file(item):
                    files.append(item)
        return files

    def _scan_file(self, file_path: Path) -> list[Finding]:
        """Scan a single file for insecure configuration lines."""
        findings: list[Finding] = []

        if file_path.is_file() and not self._is_target_file(file_path):
            return findings

        content = self._read_text(file_path)
        if content is None:
            return findings

        for line_num, line in enumerate(content.splitlines(), start=1):
            for pattern_name, pattern, severity, recommendation in CONFIG_PATTERNS:
                match = pattern.search(line)
                if match:
                    findings.append(
                        Finding(
                            layer="configuration",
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
