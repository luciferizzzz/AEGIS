"""Tests for Layer 2: Dependency Audit."""

from pathlib import Path

from aegis.layers.dependencies import DependenciesLayer
from aegis.models import Severity


class TestDependenciesLayer:
    def setup_method(self):
        self.layer = DependenciesLayer()

    def test_layer_name(self):
        assert self.layer.name == "dependencies"

    def test_detect_unpinned_requirement(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests>=2.19.0\nflask>=1.0\n")
        findings = self.layer.scan(req_file)
        unpinned = [f for f in findings if f.title == "Unpinned Dependency"]
        assert len(unpinned) == 2

    def test_pinned_requirements_are_clean(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests==2.28.0\nflask==2.3.0\n")
        findings = self.layer.scan(req_file)
        unpinned = [f for f in findings if f.title == "Unpinned Dependency"]
        assert len(unpinned) == 0

    def test_detect_vulnerable_package(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests==2.19.0\n")
        findings = self.layer.scan(req_file)
        vulnerable = [f for f in findings if f.title == "Known Vulnerable Dependency"]
        assert len(vulnerable) == 1
        assert vulnerable[0].severity == Severity.HIGH

    def test_skip_comments_and_empty_lines(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("# This is a comment\n\n-i https://pypi.org/simple\nrequests==2.28.0\n")
        findings = self.layer.scan(req_file)
        assert len(findings) == 0

    def test_parse_package_lock(self, tmp_path: Path):
        lock_file = tmp_path / "package-lock.json"
        lock_file.write_text('{"dependencies": {"lodash": {"version": "4.17.21"}}}')
        findings = self.layer.scan(lock_file)
        # lodash 4.17.21 is not in vulnerable list, should be clean
        vulnerable = [f for f in findings if f.title == "Known Vulnerable Dependency"]
        assert len(vulnerable) == 0

    def test_parse_package_lock_vulnerable(self, tmp_path: Path):
        lock_file = tmp_path / "package-lock.json"
        lock_file.write_text('{"dependencies": {"requests": {"version": "2.19.0"}}}')
        findings = self.layer.scan(lock_file)
        vulnerable = [f for f in findings if f.title == "Known Vulnerable Dependency"]
        assert len(vulnerable) == 1

    def test_scan_directory_finds_dep_files(self, tmp_path: Path):
        (tmp_path / "requirements.txt").write_text("requests>=2.19.0\n")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "app.py").write_text("print('hello')\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) >= 1

    def test_finding_has_line_number(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests>=2.19.0\n")
        findings = self.layer.scan(req_file)
        assert findings[0].line_number == 1

    def test_finding_layer_is_dependencies(self, tmp_path: Path):
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("requests>=2.19.0\n")
        findings = self.layer.scan(req_file)
        assert all(f.layer == "dependencies" for f in findings)
