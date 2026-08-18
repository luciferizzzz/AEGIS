"""Tests for risk scoring engine."""

from aegis.core.scorer import calculate_score
from aegis.models import Finding, ScanResult, Severity


class TestScorer:
    def test_no_findings_perfect_score(self):
        assert calculate_score([]) == 10.0

    def test_all_info_minimal_impact(self):
        findings = [
            Finding(layer="test", severity=Severity.INFO, title="I1", description=""),
            Finding(layer="test", severity=Severity.INFO, title="I2", description=""),
        ]
        score = calculate_score(findings)
        assert score == 10.0

    def test_critical_findings_low_score(self):
        findings = [
            Finding(layer="test", severity=Severity.CRITICAL, title="C1", description=""),
            Finding(layer="test", severity=Severity.CRITICAL, title="C2", description=""),
            Finding(layer="test", severity=Severity.CRITICAL, title="C3", description=""),
        ]
        score = calculate_score(findings)
        assert score < 5.0

    def test_mixed_severities(self):
        findings = [
            Finding(layer="test", severity=Severity.CRITICAL, title="C1", description=""),
            Finding(layer="test", severity=Severity.LOW, title="L1", description=""),
        ]
        score = calculate_score(findings)
        assert 0.0 <= score <= 10.0

    def test_score_is_clamped(self):
        findings = [
            Finding(layer="test", severity=Severity.CRITICAL, title=f"C{i}", description="")
            for i in range(100)
        ]
        score = calculate_score(findings)
        assert score >= 0.0
        assert score <= 10.0

    def test_score_result_updates_scan_result(self):
        result = ScanResult(
            findings=[
                Finding(layer="test", severity=Severity.HIGH, title="H1", description=""),
            ]
        )
        result.score = calculate_score(result.findings)
        assert result.score < 10.0
        assert result.score > 0.0
