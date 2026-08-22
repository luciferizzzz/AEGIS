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


class TestNewPatternsV11:
    """New secret patterns introduced in v1.1.0."""

    def setup_method(self):
        self.layer = SecretsLayer()

    def test_detect_openai_key(self, tmp_path: Path):
        # Assembled at runtime so the literal fixture never matches a real
        # key format on disk (keeps GitHub push protection happy).
        marker = "T3Bl" + "bkFJ"
        openai_key = f"sk-proj-{'a' * 20}{marker}{'b' * 11}"
        test_file = tmp_path / "app.py"
        test_file.write_text(f'OPENAI_KEY = "{openai_key}"\n')
        findings = self.layer.scan(test_file)
        assert any(f.title == "OpenAI API Key" for f in findings)
        assert any(
            f.title == "OpenAI API Key" and f.severity == Severity.CRITICAL
            for f in findings
        )

    def test_detect_anthropic_key(self, tmp_path: Path):
        test_file = tmp_path / "app.py"
        test_file.write_text('ANTHROPIC_KEY = "sk-ant-api03-1234567890abcdefghij"\n')
        findings = self.layer.scan(test_file)
        assert any(f.title == "Anthropic API Key" for f in findings)

    def test_detect_stripe_live_key(self, tmp_path: Path):
        test_file = tmp_path / "billing.py"
        test_file.write_text('STRIPE_KEY = "sk_live_1234567890abcdefgh"\n')
        findings = self.layer.scan(test_file)
        assert any(f.title == "Stripe Secret Key" for f in findings)

    def test_detect_sendgrid_key(self, tmp_path: Path):
        test_file = tmp_path / "mailer.py"
        test_file.write_text('SENDGRID = "SG.ABCDEFGHIJKLMNOP.QRSTUVWXYZ123456"\n')
        findings = self.layer.scan(test_file)
        assert any(f.title == "SendGrid API Key" for f in findings)

    def test_detect_npm_token(self, tmp_path: Path):
        test_file = tmp_path / ".npmrc"
        test_file.write_text("//registry.npmjs.org/:_authToken=npm_abcdefghij0123456789abcdefghij012345\n")
        findings = self.layer.scan(test_file)
        assert any(f.title == "npm Token" for f in findings)

    def test_detect_pypi_token(self, tmp_path: Path):
        test_file = tmp_path / ".pypirc"
        token = "pypi-AgEIcHlwaS5vcmc" + "A" * 50
        test_file.write_text(f"password = {token}\n")
        findings = self.layer.scan(test_file)
        assert any(f.title == "PyPI Upload Token" for f in findings)

    def test_detect_database_url_with_credentials(self, tmp_path: Path):
        test_file = tmp_path / "settings.py"
        test_file.write_text("DB = postgres://admin:s3cr3tpass@db.example.com:5432/app\n")
        findings = self.layer.scan(test_file)
        assert any(f.title == "Database URL" for f in findings)

    def test_clean_database_url_without_credentials_not_flagged(self, tmp_path: Path):
        test_file = tmp_path / "settings.py"
        test_file.write_text("DB = postgres://localhost:5432/app\n")
        findings = self.layer.scan(test_file)
        assert not any(f.title == "Database URL" for f in findings)


class TestConfigAwareSecretsLayer:
    def test_max_file_size_skips_large_files(self, tmp_path: Path):
        big_file = tmp_path / "big.py"
        big_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n' + "# pad\n" * 50000)
        config = {"scan": {"max_file_size": 1024}}
        layer = SecretsLayer(config=config)
        findings = layer.scan(big_file)
        assert len(findings) == 0

    def test_custom_exclude_directory(self, tmp_path: Path):
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "leaked.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        config = {"scan": {"exclude": ["vendor"]}}
        layer = SecretsLayer(config=config)
        findings = layer.scan(tmp_path)
        assert len(findings) == 0
