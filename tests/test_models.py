"""Tests for AEGIS data models."""

from aegis.models import Finding, ScanResult, Severity


class TestSeverity:
    def test_weight_values(self):
        assert Severity.CRITICAL.weight == 10.0
        assert Severity.HIGH.weight == 7.0
        assert Severity.MEDIUM.weight == 4.0
        assert Severity.LOW.weight == 2.0
        assert Severity.INFO.weight == 0.0

    def test_all_severities_exist(self):
        assert len(Severity) == 5


class TestFinding:
    def test_creation(self):
        f = Finding(
            layer="secrets",
            severity=Severity.HIGH,
            title="Test Finding",
            description="A test finding",
        )
        assert f.layer == "secrets"
        assert f.severity == Severity.HIGH
        assert f.file_path is None
        assert f.line_number is None

    def test_to_dict(self):
        f = Finding(
            layer="secrets",
            severity=Severity.CRITICAL,
            title="API Key",
            description="Found API key",
            file_path="test.py",
            line_number=10,
            evidence="api_key = 'abc123'",
            recommendation="Use env vars",
        )
        d = f.to_dict()
        assert d["layer"] == "secrets"
        assert d["severity"] == "critical"
        assert d["file_path"] == "test.py"
        assert d["line_number"] == 10


class TestScanResult:
    def test_empty_result(self):
        r = ScanResult()
        assert r.total_findings == 0
        assert r.score == 10.0
        assert not r.has_critical

    def test_by_severity(self):
        r = ScanResult(
            findings=[
                Finding(layer="test", severity=Severity.HIGH, title="H1", description=""),
                Finding(layer="test", severity=Severity.HIGH, title="H2", description=""),
                Finding(layer="test", severity=Severity.CRITICAL, title="C1", description=""),
            ]
        )
        by = r.by_severity
        assert len(by[Severity.HIGH]) == 2
        assert len(by[Severity.CRITICAL]) == 1
        assert len(by[Severity.MEDIUM]) == 0

    def test_has_critical(self):
        r = ScanResult(
            findings=[
                Finding(layer="test", severity=Severity.LOW, title="L1", description=""),
            ]
        )
        assert not r.has_critical

        r.findings.append(
            Finding(layer="test", severity=Severity.CRITICAL, title="C1", description="")
        )
        assert r.has_critical

    def test_to_dict(self):
        r = ScanResult(
            findings=[
                Finding(layer="test", severity=Severity.HIGH, title="H1", description="desc"),
            ],
            score=7.0,
            scan_time=1.5,
            files_scanned=10,
            layers_run=["secrets"],
        )
        d = r.to_dict()
        assert d["score"] == 7.0
        assert d["files_scanned"] == 10
        assert d["summary"]["total"] == 1
        assert d["summary"]["by_severity"]["high"] == 1
