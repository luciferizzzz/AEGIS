"""Tests for baseline & diff mode (core/baseline.py + CLI wiring)."""

import json

from click.testing import CliRunner

from aegis.cli import main
from aegis.core.baseline import (
    compare_to_baseline,
    finding_fingerprint,
    load_baseline,
    save_baseline,
)
from aegis.models import Finding, ScanResult, Severity


def _finding(
    layer="secrets",
    title="AWS Access Key",
    path="src/config.py",
    line=12,
    severity=Severity.HIGH,
):
    return Finding(
        layer=layer,
        severity=severity,
        title=title,
        description="desc",
        file_path=path,
        line_number=line,
    )


class TestFingerprint:
    def test_stable_across_severity_change(self):
        a = finding_fingerprint(_finding())
        b = finding_fingerprint(_finding(severity=Severity.LOW))
        assert a == b

    def test_differs_by_location(self):
        a = finding_fingerprint(_finding())
        b = finding_fingerprint(_finding(line=99))
        assert a != b


class TestBaseline:
    def test_save_and_load_roundtrip(self, tmp_path):
        result = ScanResult(
            findings=[_finding(), _finding(title="Other", line=30)],
            score=5.5,
            files_scanned=10,
            layers_run=["secrets"],
        )
        path = tmp_path / "baseline.json"
        save_baseline(result, path)
        data = load_baseline(path)
        assert data["tool"] == "aegis"
        assert data["score"] == 5.5
        assert len(data["findings"]) == 2

    def test_load_invalid_json(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        try:
            load_baseline(path)
            assert False, "expected ValueError"
        except ValueError:
            pass

    def test_load_unexpected_shape(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text('{"findings": "nope"}', encoding="utf-8")
        try:
            load_baseline(path)
            assert False, "expected ValueError"
        except ValueError:
            pass


class TestCompare:
    def test_no_new_findings(self):
        findings = [_finding(), _finding(title="Other", line=30)]
        result = ScanResult(findings=list(findings), score=5.5)
        baseline = {
            "score": 5.5,
            "findings": [f.to_dict() for f in findings],
        }
        diff = compare_to_baseline(result, baseline)
        assert diff["new_unique"] == 0
        assert diff["new_findings"] == []
        assert diff["removed"] == 0
        assert diff["regressed"] is False

    def test_new_finding_detected(self):
        baseline_findings = [_finding()]
        result = ScanResult(
            findings=[_finding(), _finding(title="Brand New", line=99)],
            score=4.0,
        )
        baseline = {
            "score": 5.5,
            "findings": [f.to_dict() for f in baseline_findings],
        }
        diff = compare_to_baseline(result, baseline)
        assert diff["new_unique"] == 1
        assert [f.title for f in diff["new_findings"]] == ["Brand New"]
        assert diff["removed"] == 0

    def test_removed_count(self):
        result = ScanResult(findings=[], score=10.0)
        baseline = {"score": 5.5, "findings": [_finding().to_dict()]}
        diff = compare_to_baseline(result, baseline)
        assert diff["removed"] == 1
        assert diff["new_unique"] == 0

    def test_regression_flag(self):
        result = ScanResult(findings=[_finding()], score=3.0)
        baseline = {"score": 8.0, "findings": []}
        diff = compare_to_baseline(result, baseline)
        assert diff["regressed"] is True

    def test_improvement_not_regression(self):
        result = ScanResult(findings=[], score=9.0)
        baseline = {"score": 6.0, "findings": []}
        diff = compare_to_baseline(result, baseline)
        assert diff["regressed"] is False


class TestCliBaseline:
    def test_save_baseline_writes_file(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        baseline = tmp_path / "baseline.json"
        runner = CliRunner()
        result = runner.invoke(
            main, ["scan", "--save-baseline", str(baseline), str(tmp_path)]
        )
        assert result.exit_code == 0
        assert baseline.exists()
        data = json.loads(baseline.read_text(encoding="utf-8"))
        assert data["tool"] == "aegis"
        assert "findings" in data

    def test_baseline_filter_reports_only_new(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        baseline = tmp_path / "baseline.json"
        runner = CliRunner()

        # Baseline: add one finding
        baseline_data = {
            "tool": "aegis",
            "version": "0.0.0",
            "score": 10.0,
            "layers_run": ["secrets"],
            "findings": [
                {
                    "layer": "secrets",
                    "severity": "critical",
                    "title": "AWS Access Key",
                    "description": "d",
                    "file_path": f"{tmp_path}\\secret.py",
                    "line_number": 1,
                }
            ],
        }
        baseline.write_text(json.dumps(baseline_data), encoding="utf-8")

        # Current scan introduces a new secret at a different location
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "other.py").write_text('GITHUB_TOKEN = "ghp_1234567890abcdef"\n')

        result = runner.invoke(
            main, ["scan", "--baseline", str(baseline), "--fail-on", "never", str(tmp_path)]
        )
        assert result.exit_code == 0
        assert "Baseline diff" in result.output
        json_out = runner.invoke(
            main,
            [
                "scan",
                "--baseline",
                str(baseline),
                "--fail-on",
                "never",
                "--format",
                "json",
                str(tmp_path),
            ],
        )
        data = json.loads(json_out.output)
        assert data["baseline"]["diff"] is True
        # The aws finding at secret.py is already in the baseline, so it must NOT
        # be reported as new; the second secret is a genuinely new finding.
        for f in data["findings"]:
            assert f["title"] != "AWS Access Key"
        assert len(data["findings"]) >= 1

    def test_fail_on_regression(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        baseline = tmp_path / "baseline.json"
        baseline_data = {
            "tool": "aegis",
            "version": "0.0.0",
            "score": 10.0,
            "findings": [],
        }
        baseline.write_text(json.dumps(baseline_data), encoding="utf-8")

        # Current scan has a high finding -> score drops -> regression
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["scan", "--baseline", str(baseline), "--fail-on", "regression", str(tmp_path)],
        )
        assert result.exit_code == 1
        assert "REGRESSED" in result.output

    def test_fail_on_regression_clean(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        baseline = tmp_path / "baseline.json"
        baseline_data = {
            "tool": "aegis",
            "version": "0.0.0",
            "score": 10.0,
            "findings": [],
        }
        baseline.write_text(json.dumps(baseline_data), encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["scan", "--baseline", str(baseline), "--fail-on", "regression", str(tmp_path)],
        )
        assert result.exit_code == 0

    def test_baseline_invalid_file(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        bad = tmp_path / "bad.json"
        bad.write_text("{bad json", encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(
            main, ["scan", "--baseline", str(bad), str(tmp_path)]
        )
        assert result.exit_code != 0
