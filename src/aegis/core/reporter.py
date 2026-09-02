"""Report generator for AEGIS scan results."""

from __future__ import annotations

import html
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


def format_html(
    result: ScanResult,
    min_severity: str = "info",
    show_evidence: bool = True,
) -> str:
    """Format scan result as a self-contained HTML report.

    The report is a single file with inline CSS (no external assets) so it
    can easily be shared with non-technical stakeholders. Risk score is shown
    as a colored badge + a simple bar; findings are grouped by severity with
    color-coded cards.

    Args:
        result: ScanResult to format.
        min_severity: Minimum severity to display.
        show_evidence: Whether to show evidence snippets.

    Returns:
        A complete HTML document as a string.
    """
    # --- Summary data ---
    by_severity = result.by_severity
    counts = {s.value: len(by_severity[s]) for s in Severity}
    total = result.total_findings
    score = result.score
    score_level, score_color = _score_meta(score)
    score_pct = max(0.0, min(100.0, score * 10.0))

    severity_order = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]
    severity_labels = {s: s.value.upper() for s in Severity}
    severity_hex = {
        Severity.CRITICAL: "#d93a3a",
        Severity.HIGH: "#e8890c",
        Severity.MEDIUM: "#d4a017",
        Severity.LOW: "#2e9e5b",
        Severity.INFO: "#6b7280",
    }

    # --- Build finding sections (filtered by min severity) ---
    sections: list[str] = []
    for sev in severity_order:
        if not severity_at_least(sev.value, min_severity):
            continue
        findings = by_severity[sev]
        if not findings:
            continue
        color = severity_hex[sev]

        cards: list[str] = []
        for f in findings:
            loc = html.escape(f.file_path or "n/a")
            if f.line_number:
                loc += f":{f.line_number}"
            evidence_html = ""
            if show_evidence and f.evidence:
                evidence_html = (
                    "<pre class='evidence'>"
                    + html.escape(f.evidence[:200])
                    + "</pre>"
                )
            fix_html = ""
            if f.recommendation:
                fix_html = (
                    "<p class='fix'><strong>Fix:</strong> "
                    + html.escape(f.recommendation)
                    + "</p>"
                )
            cards.append(
                f"""
                <div class="finding-card" style="border-left: 4px solid {color};">
                  <div class="finding-head">
                    <span class="badge" style="background: {color};">{sev.value}</span>
                    <span class="finding-title">{html.escape(f.title)}</span>
                    <span class="layer-tag">{html.escape(f.layer)}</span>
                  </div>
                  <div class="finding-meta">{loc}</div>
                  <p class="finding-desc">{html.escape(f.description)}</p>
                  {fix_html}
                  {evidence_html}
                </div>"""
            )

        sections.append(
            f"""
            <h2 style="color: {color};">{severity_labels[sev]}
            <span class="count" style="background: {color};">{len(findings)}</span></h2>
            {''.join(cards)}"""
        )

    if not sections:
        if total == 0:
            empty = "<div class='empty'>No security issues found!</div>"
        else:
            empty = (
                "<div class='empty'>"
                + f"{total} finding(s) below '{html.escape(min_severity)}' threshold "
                + "- nothing to display.</div>"
            )
        sections.append(empty)

    # --- Summary chips per severity ---
    chips = "".join(
        f"<div class='chip'><span class='chip-num' style='color:{severity_hex[s]}'>"
        f"{counts[s.value]}</span><span class='chip-label'>{s.value.upper()}</span></div>"
        for s in severity_order
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AEGIS Security Scan Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
      Helvetica, Arial, sans-serif;
    background: #0f172a; color: #e2e8f0; line-height: 1.55;
    padding: 32px 16px;
  }}
  .container {{ max-width: 860px; margin: 0 auto; }}
  header {{ text-align: center; margin-bottom: 28px; }}
  .logo {{ font-size: 30px; font-weight: 800; letter-spacing: 1px; }}
  .logo span {{ color: #38bdf8; }}
  .tagline {{ color: #94a3b8; margin-top: 4px; font-size: 14px; }}
  .summary-card {{
    background: #1e293b; border-radius: 12px; padding: 24px;
    margin-bottom: 24px; border: 1px solid #334155;
  }}
  .score-row {{ display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }}
  .score-badge {{
    font-size: 40px; font-weight: 800; text-align: center; min-width: 150px;
  }}
  .score-badge .lvl {{ display: block; font-size: 14px; font-weight: 600; }}
  .score-bar {{ flex: 1; min-width: 180px; }}
  .bar-track {{ background: #334155; height: 14px; border-radius: 7px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 7px; }}
  .meta {{ display: flex; gap: 24px; flex-wrap: wrap; margin: 18px 0 10px;
    color: #94a3b8; font-size: 14px; }}
  .chips {{ display: flex; gap: 10px; flex-wrap: wrap; margin-top: 10px; }}
  .chip {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px;
    padding: 8px 14px; text-align: center; }}
  .chip-num {{ font-size: 20px; font-weight: 800; }}
  .chip-label {{ display: block; font-size: 11px; color: #94a3b8;
    letter-spacing: 0.5px; }}
  h2 {{ font-size: 18px; margin: 26px 0 12px; display: flex; align-items: center;
    gap: 8px; }}
  .count {{ color: #fff; border-radius: 999px; font-size: 13px;
    padding: 2px 10px; }}
  .finding-card {{ background: #1e293b; border: 1px solid #334155;
    border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
  .finding-head {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .badge {{ color: #fff; font-size: 11px; font-weight: 700; letter-spacing: .5px;
    border-radius: 5px; padding: 3px 8px; text-transform: capitalize; }}
  .finding-title {{ font-weight: 700; font-size: 15px; }}
  .layer-tag {{ margin-left: auto; background: #334155; color: #cbd5e1;
    border-radius: 5px; font-size: 11px; padding: 2px 7px; }}
  .finding-meta {{ color: #94a3b8; font-size: 13px; margin: 8px 0 4px; }}
  .finding-desc {{ margin-bottom: 8px; }}
  .fix {{ color: #a7f3d0; background: #134e4a; border-radius: 6px;
    padding: 8px 10px; font-size: 13px; margin-bottom: 8px; }}
  .evidence {{ background: #0f172a; color: #cbd5e1; font-size: 12px;
    padding: 8px 10px; border-radius: 6px; overflow-x: auto;
    border: 1px solid #334155; }}
  .empty {{ background: #134e4a; color: #a7f3d0; border-radius: 10px;
    padding: 16px; text-align: center; font-weight: 600; }}
  footer {{ text-align: center; color: #64748b; font-size: 12px;
    margin-top: 32px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="logo">AEGIS <span>Security Scan Report</span></div>
    <div class="tagline">Audit yourself before someone else does.</div>
  </header>

  <div class="summary-card">
    <div class="score-row">
      <div class="score-badge" style="color: {score_color};">
        {score:.1f}<span class="lvl">{score_level}</span>
      </div>
      <div class="score-bar">
        <div class="bar-track">
          <div class="bar-fill" style="width: {score_pct:.1f}%; background: {score_color};"></div>
        </div>
        <div class="meta">
          <span>Files: {result.files_scanned} scanned</span>
          <span>Time: {result.scan_time:.2f}s</span>
          <span>Layers: {html.escape(', '.join(result.layers_run))}</span>
        </div>
        <div class="chips">{chips}</div>
      </div>
    </div>
  </div>

  {''.join(sections)}

  <footer>Generated by AEGIS v{__version__} - local-first, no data leaves your machine.</footer>
</div>
</body>
</html>"""
    return doc


def _score_meta(score: float) -> tuple[str, str]:
    """Return (level label, hex color) for a risk score."""
    if score >= 8.0:
        return "Healthy", "#22c55e"
    elif score >= 6.0:
        return "Fair", "#eab308"
    elif score >= 4.0:
        return "Poor", "#f97316"
    else:
        return "Bad", "#ef4444"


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
