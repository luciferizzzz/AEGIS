"""Report generator for AEGIS scan results."""

from __future__ import annotations

import json
import re
from io import StringIO
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.core.config import severity_at_least
from aegis.models import ScanResult, Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def format_text(
    result: ScanResult,
    color: bool = True,
    show_evidence: bool = True,
    min_severity: str = "info",
) -> str:
    """Format scan result as human-readable text.

    Args:
        result: ScanResult to format.
        color: Whether to use ANSI colors.
        show_evidence: Whether to show evidence snippets.
        min_severity: Minimum severity to display.

    Returns:
        Formatted string.
    """
    buf = StringIO()

    # Header
    buf.write(f"\n{'='*60}\n")
    buf.write("  AEGIS Security Scan Report\n")
    buf.write(f"{'='*60}\n\n")

    # Summary
    buf.write(f"  Files scanned: {result.files_scanned}\n")
    buf.write(f"  Scan time:     {result.scan_time:.2f}s\n")
    buf.write(f"  Layers run:    {', '.join(result.layers_run)}\n\n")

    # Score
    score_str = _colorize(f"{result.score:.1f}/10.0", _score_color(result.score), color)
    buf.write(f"  Risk Score: {score_str}\n\n")

    # Findings by severity (filtered)
    by_severity = result.by_severity

    for severity in Severity:
        if not severity_at_least(severity.value, min_severity):
            continue
        findings = by_severity[severity]
        if not findings:
            continue

        icon = severity.icon
        label = severity.value.upper()
        header = f"  {icon} {label} ({len(findings)})"
        buf.write(f"{_colorize(header, severity.color if color else None, color)}\n")
        buf.write(f"  {'-'*50}\n")

        for f in findings:
            loc = ""
            if f.file_path:
                loc = f.file_path
                if f.line_number:
                    loc += f":{f.line_number}"
                loc = f" [{loc}]"

            buf.write(f"    - {f.title}{loc}\n")
            buf.write(f"      {DIM}{f.description}{RESET if color else ''}\n")

            if show_evidence and f.evidence:
                evidence = f.evidence[:80]
                buf.write(f"      Evidence: {DIM}{evidence}{RESET if color else ''}\n")

            if f.recommendation:
                buf.write(f"      Fix: {f.recommendation}\n")

            buf.write("\n")

    # No findings
    displayed = [f for f in result.findings if severity_at_least(f.severity.value, min_severity)]
    if result.total_findings == 0:
        buf.write("  [OK] No security issues found!\n\n")
    elif not displayed:
        buf.write(
            f"  [OK] {result.total_findings} finding(s) below "
            f"'{min_severity}' threshold - nothing to show.\n\n"
        )

    buf.write(f"{'='*60}\n")
    return buf.getvalue()


def format_json(result: ScanResult) -> str:
    """Format scan result as JSON.

    Args:
        result: ScanResult to format.

    Returns:
        JSON string.
    """
    data = {"tool": "aegis", "version": __version__, **result.to_dict()}
    return json.dumps(data, indent=2, default=str)


def format_sarif(result: ScanResult) -> str:
    """Format scan result as SARIF v2.1.0 (GitHub Code Scanning compatible).

    Args:
        result: ScanResult to format.

    Returns:
        SARIF JSON string.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in result.findings:
        rule_id = f"AEGIS{f.severity.name}-{_slug(f.title)}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": _slug(f.title),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {
                    "text": f.recommendation or f.description,
                    "markdown": (
                        f"**{f.title}**\n\n{f.description}\n\n"
                        f"**Fix:** {f.recommendation or 'Review manually.'}"
                    ),
                },
                "properties": {
                    "security-severity": str(_cve_severity(f.severity)),
                    "tags": ["security", f"aegis.layer.{f.layer}"],
                },
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
            }

        location: dict[str, Any] = {}
        if f.file_path:
            artifact_location = {"uri": Path(f.file_path).as_posix()}
            region: dict[str, Any] = {"startLine": max(1, f.line_number or 1)}
            if f.evidence:
                region["snippet"] = {"text": f.evidence}
            location = {
                "physicalLocation": {
                    "artifactLocation": artifact_location,
                    "region": region,
                }
            }

        entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f"{f.title}: {f.description}"},
        }
        if location:
            entry["locations"] = [location]
        results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AEGIS",
                        "version": __version__,
                        "informationUri": "https://github.com/luciferizzzz/AEGIS",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _slug(text: str) -> str:
    """Convert a title into a stable identifier fragment."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "finding"


def _sarif_level(severity: Severity) -> str:
    """Map AEGIS severity to SARIF level."""
    mapping = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    return mapping[severity]


def _cve_severity(severity: Severity) -> float:
    """Approximate GitHub security-severity value (CVSS-like)."""
    mapping = {
        Severity.CRITICAL: 9.5,
        Severity.HIGH: 8.0,
        Severity.MEDIUM: 5.5,
        Severity.LOW: 3.0,
        Severity.INFO: 1.0,
    }
    return mapping[severity]


def _colorize(text: str, color_code: str | None, enabled: bool) -> str:
    """Apply color to text if enabled."""
    if not enabled or not color_code:
        return text
    return f"{color_code}{text}{RESET}"


def _score_color(score: float) -> str:
    """Get color for risk score."""
    if score >= 8.0:
        return "\033[92m"  # Green
    elif score >= 6.0:
        return "\033[93m"  # Yellow
    elif score >= 4.0:
        return "\033[33m"  # Orange
    else:
        return "\033[91m"  # Red
