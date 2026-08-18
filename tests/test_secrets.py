"""Tests for Layer 1: Secrets Detection."""

from pathlib import Path

from aegis.layers.secrets import SecretsLayer
from aegis.models import Severity


class TestSecretsLayer:
    def setup_method(self):
        self.layer = SecretsLayer()

    def test_layer_name(self):
        assert self.layer.name == "secrets"

    def test_detect_aws_key(self, tmp_path: Path):
        test_file = tmp_path / "config.py"
        test_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1
        assert any("AWS" in f.title for f in findings)

    def test_detect_github_token(self, tmp_path: Path):
        test_file = tmp_path / ".env"
        test_file.write_text('GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234\n')
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1
        assert any("GitHub" in f.title for f in findings)

    def test_detect_private_key(self, tmp_path: Path):
        test_file = tmp_path / "key.pem"
        test_file.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK...\n")
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1
        assert any("Private Key" in f.title for f in findings)

    def test_detect_password(self, tmp_path: Path):
        test_file = tmp_path / "config.py"
        test_file.write_text('password = "supersecret123"\n')
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1

    def test_detect_api_key(self, tmp_path: Path):
        test_file = tmp_path / "settings.py"
        test_file.write_text('API_KEY = "my-api-key-12345678901234567890"\n')
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1

    def test_no_false_positives_on_clean_file(self, tmp_path: Path):
        test_file = tmp_path / "clean.py"
        test_file.write_text('x = 1\nprint("hello")\n')
        findings = self.layer.scan(test_file)
        assert len(findings) == 0

    def test_scan_directory(self, tmp_path: Path):
        (tmp_path / "a.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
        (tmp_path / "b.py").write_text('x = 1\n')
        findings = self.layer.scan(tmp_path)
        assert len(findings) >= 1

    def test_finding_has_file_path(self, tmp_path: Path):
        test_file = tmp_path / "test.py"
        test_file.write_text('SECRET_TOKEN = "abcdefghijklmnop1234567890abcd"\n')
        findings = self.layer.scan(test_file)
        assert len(findings) >= 1
        assert findings[0].file_path is not None

    def test_finding_severity_is_correct_type(self, tmp_path: Path):
        test_file = tmp_path / "test.py"
        test_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        findings = self.layer.scan(test_file)
        for f in findings:
            assert isinstance(f.severity, Severity)
