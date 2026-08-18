"""Tests for CLI interface."""

from click.testing import CliRunner

from aegis.cli import main


class TestCLI:
    def test_version(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "aegis" in result.output.lower() or "0.1.0" in result.output

    def test_layers_command(self):
        runner = CliRunner()
        result = runner.invoke(main, ["layers"])
        assert result.exit_code == 0
        assert "secrets" in result.output
        assert "dependencies" in result.output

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
