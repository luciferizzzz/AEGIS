"""Tests for CLI interface."""

import json
from pathlib import Path

from click.testing import CliRunner

import aegis
from aegis.cli import main


class TestCLI:
    def test_version(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "aegis" in result.output.lower()
        assert aegis.__version__ in result.output

    def test_layers_command(self):
        runner = CliRunner()
        result = runner.invoke(main, ["layers"])
        assert result.exit_code == 0
        assert "secrets" in result.output
        assert "dependencies" in result.output
        assert "code-patterns" in result.output
        assert "configuration" in result.output

    def test_scan_nonexistent_target(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "/nonexistent/path"])
        assert result.exit_code != 0

    def test_scan_clean_directory(self, tmp_path):
        (tmp_path / "clean.py").write_text('x = 1\nprint("hello")\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 0
        assert "AEGIS" in result.output

    def test_scan_json_output(self, tmp_path):
        (tmp_path / "test.py").write_text('x = 1\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--format", "json", str(tmp_path)])
        assert result.exit_code == 0
        assert '"findings"' in result.output
        assert '"score"' in result.output


class TestScanConfigOption:
    def test_scan_with_config_disables_layer(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("requests>=2.19.0\n")
        cfg_file = tmp_path / "aegis.yaml"
        cfg_file.write_text("layers:\n  dependencies:\n    enabled: false\n")
        runner = CliRunner()
        result = runner.invoke(
            main, ["scan", "--config", str(cfg_file), str(tmp_path)]
        )
        assert result.exit_code == 0
        assert "Unpinned" not in result.output

    def test_scan_with_invalid_config_fails(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        cfg_file = tmp_path / "bad.yaml"
        cfg_file.write_text("key: [unclosed\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--config", str(cfg_file), str(tmp_path)])
        assert result.exit_code != 0

    def test_min_severity_filters_output(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask>=1.0\n")
        runner = CliRunner()
        shown = runner.invoke(
            main, ["scan", "--min-severity", "info", str(tmp_path)]
        )
        filtered = runner.invoke(
            main, ["scan", "--min-severity", "high", str(tmp_path)]
        )
        assert "Unpinned" in shown.output
        assert "Unpinned" not in filtered.output
        assert "below 'high' threshold" in filtered.output


class TestFailOn:
    def test_fail_on_never(self, tmp_path):
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--fail-on", "never", str(tmp_path)])
        assert result.exit_code == 0

    def test_fail_on_high_with_medium_findings(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("flask>=1.0\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--fail-on", "high", str(tmp_path)])
        assert result.exit_code == 0

        result = runner.invoke(main, ["scan", "--fail-on", "medium", str(tmp_path)])
        assert result.exit_code == 1

    def test_fail_on_auto_critical_exits_2(self, tmp_path):
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--fail-on", "auto", str(tmp_path)])
        assert result.exit_code == 2

    def test_fail_on_auto_clean_exits_0(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan", str(tmp_path)])
        assert result.exit_code == 0


class TestSarifOutput:
    def test_sarif_clean_project(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 1\n")
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--format", "sarif", str(tmp_path)])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["version"] == "2.1.0"
        assert data["runs"][0]["tool"]["driver"]["name"] == "AEGIS"
        assert data["runs"][0]["results"] == []

    def test_sarif_with_findings(self, tmp_path):
        (tmp_path / "secret.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "--format", "sarif", str(tmp_path)])
        assert result.exit_code == 2
        data = json.loads(result.output)
        results = data["runs"][0]["results"]
        assert len(results) >= 1
        assert results[0]["level"] == "error"
        assert "locations" in results[0]
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert any(r["id"] == results[0]["ruleId"] for r in rules)


class TestInitCommand:
    def test_init_creates_config(self, tmp_path):
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            result = runner.invoke(main, ["init"])
            assert result.exit_code == 0
            assert Path("aegis.yaml").exists()

    def test_init_refuses_overwrite(self, tmp_path):
        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            Path("aegis.yaml").write_text("existing: true\n")
            result = runner.invoke(main, ["init"])
            assert result.exit_code != 0
