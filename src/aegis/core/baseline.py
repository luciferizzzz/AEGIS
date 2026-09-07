"""Baseline & diff mode for AEGIS scan results.

A baseline is a snapshot of a previous scan (risk score + finding
fingerprints). Comparing a new scan against a baseline lets you:

- show only *new* (or changed) findings since the last scan, and
- fail CI when the risk score has *regressed* below the baseline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.models import Finding, ScanResult


def finding_fingerprint(finding: Finding) -> str:
    """Return a stable identifier for a finding.

    Two scans of the same codebase produce the same fingerprint for the same
    underlying issue, so it can be used to detect new/removed findings.
    """
    return "|".join(
        [
            finding.layer or "",
            finding.title or "",
            finding.file_path or "",
            str(finding.line_number or ""),
        ]
    )


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return finding.to_dict()


def save_baseline(result: ScanResult, path: Path) -> None:
    """Persist a scan result as a JSON baseline file."""
    baseline: dict[str, Any] = {
        "tool": "aegis",
        "version": __version__,
        "score": result.score,
        "findings": [_finding_dict(f) for f in result.findings],
        "layers_run": result.layers_run,
    }
    path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")


def load_baseline(path: Path) -> dict[str, Any]:
    """Load a baseline JSON file into a dict.

    Raises:
        OSError: If the file cannot be read.
        ValueError: If the file is not valid JSON or has an unexpected shape.
    """
    content = path.read_text(encoding="utf-8")
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid baseline JSON in {path}: {e}") from e

    if not isinstance(data, dict):
        raise ValueError(f"Baseline root must be a mapping, got {type(data).__name__}")

    baseline_findings = data.get("findings", [])
    if not isinstance(baseline_findings, list):
        raise ValueError("Baseline 'findings' must be a list")
    for item in baseline_findings:
        if not isinstance(item, dict):
            raise ValueError("Baseline findings must be mappings")

    return data


def _baseline_score(baseline: dict[str, Any]) -> float | None:
    score = baseline.get("score")
    if isinstance(score, (int, float)):
        return float(score)
    return None


def compare_to_baseline(
    result: ScanResult, baseline: dict[str, Any]
) -> dict[str, Any]:
    """Compare a fresh scan result against a baseline snapshot.

    Returns a dict describing the diff:
    - ``new_findings``: findings present now but not in the baseline.
    - ``new_unique``: number of new findings.
    - ``removed``: count of baseline findings no longer present.
    - ``score_before``: baseline risk score (or None if absent).
    - ``score_now``: current risk score.
    - ``regressed``: True if the current score is lower than baseline.
    """
    baseline_findings = baseline.get("findings", [])
    baseline_keys = {
        _baseline_key(item) for item in baseline_findings if isinstance(item, dict)
    }

    new_findings: list[Finding] = []
    for f in result.findings:
        if finding_fingerprint(f) not in baseline_keys:
            new_findings.append(f)

    current_keys = {finding_fingerprint(f) for f in result.findings}
    removed = sum(1 for k in baseline_keys if k not in current_keys)

    score_before = _baseline_score(baseline)
    score_now = result.score
    regressed = False
    if score_before is not None and score_now < score_before:
        regressed = True

    return {
        "new_findings": new_findings,
        "new_unique": len(new_findings),
        "removed": removed,
        "score_before": score_before,
        "score_now": score_now,
        "regressed": regressed,
    }


def _baseline_key(item: dict[str, Any]) -> str:
    """Build a fingerprint from a baseline finding dict (same fields as Finding)."""
    return "|".join(
        [
            str(item.get("layer") or ""),
            str(item.get("title") or ""),
            str(item.get("file_path") or ""),
            str(item.get("line_number") or ""),
        ]
    )
