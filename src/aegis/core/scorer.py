"""Risk scoring engine for AEGIS."""

from __future__ import annotations

from aegis.models import Finding, ScanResult, Severity


def calculate_score(findings: list[Finding]) -> float:
    """Calculate risk score from findings.

    Score starts at 10.0 (perfect) and decreases based on findings.
    Formula: score = 10 - (weighted_sum / max_possible) * 10

    Args:
        findings: List of findings to score.

    Returns:
        Risk score between 0.0 and 10.0.
    """
    if not findings:
        return 10.0

    # Count findings by severity
    severity_counts: dict[Severity, int] = {s: 0 for s in Severity}
    for f in findings:
        severity_counts[f.severity] += 1

    # Weighted sum using severity weights
    weighted_sum = sum(
        severity_counts[s] * s.weight for s in Severity
    )

    # Max possible (if all were critical)
    max_possible = len(findings) * Severity.CRITICAL.weight

    if max_possible == 0:
        return 10.0

    # Score: 10 = perfect, 0 = worst
    score = 10.0 - (weighted_sum / max_possible) * 10.0

    # Clamp to 0.0-10.0
    return max(0.0, min(10.0, round(score, 1)))


def score_result(result: ScanResult) -> ScanResult:
    """Update a ScanResult with calculated score.

    Args:
        result: ScanResult to update.

    Returns:
        Updated ScanResult with score set.
    """
    result.score = calculate_score(result.findings)
    return result
