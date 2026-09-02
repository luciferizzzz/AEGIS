"""Tests for the HTML report format (Layer-independent, reporter.py)."""

from click.testing import CliRunner

from aegis.cli import main
from aegis.core.reporter import format_html
from aegis.models import Finding, ScanResult, Severity


def _make_result(*findings: Finding) -> ScanResult:
    return ScanResult(
        findings=list(findings),
        score=6.5,
        scan_time=0.5,
        files_scanned=10,
        layers_run=["secrets", "dependencies"],
    )


class TestFormatHtml:
    def test_clean_report(self):
        result = _make_result()
        doc = format_html(result)
        assert doc.startswith("<!DOCTYPE html>")
        assert "AEGIS Security Scan Report" in doc
        assert "No security issues found" in doc
        assert "6.5" in doc

    def test_renders_all_findings_with_evidence(self):
        finding = Finding(
            layer="secrets",
            severity=Severity.HIGH,
            title="AWS Access Key",
            description="Found aws access key in config.",
            file_path="src/config.py",
            line_number=12,
            evidence='AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
            recommendation="Use a secrets manager.",
        )
        doc = format_html(_make_result(finding))
        assert "AWS Access Key" in doc
        assert "aws access key" in doc
        assert "src/config.py:12" in doc
        assert "Use a secrets manager." in doc
        assert "AWS_KEY" in doc
        assert "secrets" in doc
        assert "HIGH" in doc

    def test_html_escaping(self):
        finding = Finding(
            layer="secrets",
            severity=Severity.LOW,
            title='<script>alert("xss")</script>',
            description="<b>bold</b> & more",
            evidence="<img src=x onerror=alert(1)>",
        )
        doc = format_html(_make_result(finding))
        assert "<script>alert" not in doc
        assert "&lt;script&gt;" in doc
        assert "<img src=x onerror" not in doc

    def test_min_severity_filters(self):
        low = Finding(layer="x", severity=Severity.LOW, title="Low one", description="d")
        doc_all = format_html(_make_result(low), min_severity="info")
        doc_filtered = format_html(_make_result(low), min_severity="high")
        assert "Low one" in doc_all
        assert "Low one" not in doc_filtered
        assert "finding(s) below" in doc_filtered

    def test_no_evidence_hides_snippets(self):
        finding = Finding(
            layer="x",
            severity=Severity.MEDIUM,
            title="Secret",
            description="desc",
            evidence="super-secret-evidence-12345",
        )
        doc = format_html(_make_result(finding), show_evidence=False)
        assert "super-secret-evidence-12345" not in doc

    def test_score_levels(self):
        for score, expected in [
            (9.5, "Healthy"),
            (7.0, "Fair"),
            (5.0, "Poor"),
            (2.0, "Bad"),
        ]:
            result = ScanResult(score=score)
            assert expected in format_html(result)


class TestCliHtmlOutput:
    def test_scan_html_clean(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--format", "html", str(tmp_path)])
        assert result.exit_code == 0
        assert result.output.startswith("<!DOCTYPE html>")
        assert "AEGIS Security Scan Report" in result.output

    def test_scan_html_with_findings(self, tmp_path):
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--format", "html", str(tmp_path)])
        assert result.exit_code == 2
        assert "AWS Access Key" in result.output or "AWS" in result.output
        assert "CRITICAL" in result.output
