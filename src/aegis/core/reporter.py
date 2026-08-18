"""Report generator for AEGIS scan results."""

from __future__ import annotations

import json
from io import StringIO

from aegis.models import ScanResult, Severity


RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def format_text(result: ScanResult, color: bool = True, show_evidence: bool = True) -> str:
    """Format scan result as human-readable text.

    Args:
        result: ScanResult to format.
        color: Whether to use ANSI colors.
        show_evidence: Whether to show evidence snippets.

    Returns:
        Formatted string.
    """
    buf = StringIO()

    # Header
    buf.write(f"\n{'='*60}\n")
    buf.write(f"  AEGIS Security Scan Report\n")
    buf.write(f"{'='*60}\n\n")

    # Summary
    buf.write(f"  Files scanned: {result.files_scanned}\n")
    buf.write(f"  Scan time:     {result.scan_time:.2f}s\n")
    buf.write(f"  Layers run:    {', '.join(result.layers_run)}\n\n")

    # Score
    score_str = _colorize(f"{result.score:.1f}/10.0", _score_color(result.score), color)
    buf.write(f"  Risk Score: {score_str}\n\n")

    # Findings by severity
    by_severity = result.by_severity

    for severity in Severity:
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
    if result.total_findings == 0:
        buf.write("  [OK] No security issues found!\n\n")

    buf.write(f"{'='*60}\n")
    return buf.getvalue()


def format_json(result: ScanResult) -> str:
    """Format scan result as JSON.

    Args:
        result: ScanResult to format.

    Returns:
        JSON string.
    """
    return json.dumps(result.to_dict(), indent=2, default=str)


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
