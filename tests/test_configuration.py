"""Tests for Layer 4: Configuration."""

from pathlib import Path

from aegis.core.scanner import LAYER_REGISTRY, get_available_layers, scan
from aegis.layers.configuration import ConfigurationLayer
from aegis.models import Severity


class TestConfigurationLayerBasics:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_layer_name(self):
        assert self.layer.name == "configuration"

    def test_registered_in_registry(self):
        assert "configuration" in LAYER_REGISTRY
        assert LAYER_REGISTRY["configuration"] is ConfigurationLayer

    def test_available_layers_includes_configuration(self):
        assert "configuration" in get_available_layers()

    def test_scan_directory_runs_layer(self, tmp_path: Path):
        (tmp_path / ".env").write_text("DEBUG=true\n")
        result = scan(tmp_path, layers=["configuration"])
        assert "configuration" in result.layers_run
        assert result.total_findings >= 1

    def test_disabled_via_config(self, tmp_path: Path):
        (tmp_path / ".env").write_text("DEBUG=true\n")
        config = {"layers": {"configuration": {"enabled": False}}}
        result = scan(tmp_path, config=config)
        assert "configuration" not in result.layers_run


class TestDebugMode:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_flask_debug_true(self, tmp_path: Path):
        f = tmp_path / "app.py"
        f.write_text("app.run(host='0.0.0.0', debug=True)\n")
        findings = self.layer.scan(f)
        assert any("Flask Debug Mode" in x.title for x in findings)

    def test_django_debug_true(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("DEBUG = True\n")
        findings = self.layer.scan(f)
        assert any("Debug Mode Enabled in Settings" in x.title for x in findings)

    def test_dotenv_debug(self, tmp_path: Path):
        f = tmp_path / ".env.production"
        f.write_text("FLASK_DEBUG=1\n")
        findings = self.layer.scan(f)
        assert any("Debug Mode Enabled" in x.title for x in findings)

    def test_yaml_debug_true(self, tmp_path: Path):
        f = tmp_path / "config.yaml"
        f.write_text("server:\n  debug: true\n")
        findings = self.layer.scan(f)
        assert any("Debug Enabled in Config File" in x.title for x in findings)

    def test_json_debug_true(self, tmp_path: Path):
        f = tmp_path / "settings.json"
        f.write_text('{"debug": true}\n')
        findings = self.layer.scan(f)
        assert any("Debug Enabled in Config File" in x.title for x in findings)

    def test_debug_false_not_flagged(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("DEBUG = False\napp.run(debug=False)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_log_debug_key_not_flagged(self, tmp_path: Path):
        f = tmp_path / "config.yaml"
        f.write_text("log_debug: false\nlogging:\n  verbose_debug: true\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_debug_severity_is_medium(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("DEBUG = True\n")
        findings = self.layer.scan(f)
        assert findings[0].severity == Severity.MEDIUM


class TestCorsMisconfiguration:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_wildcard_cors_header(self, tmp_path: Path):
        f = tmp_path / "middleware.py"
        f.write_text('response["Access-Control-Allow-Origin"] = "*"\n')
        findings = self.layer.scan(f)
        assert any("Wildcard CORS Header" in x.title for x in findings)

    def test_nginx_wildcard_cors_header(self, tmp_path: Path):
        f = tmp_path / "nginx.conf"
        f.write_text("add_header Access-Control-Allow-Origin *;\n")
        findings = self.layer.scan(f)
        assert any("Wildcard CORS Header" in x.title for x in findings)

    def test_express_cors_star(self, tmp_path: Path):
        f = tmp_path / "server.js"
        f.write_text("app.use(cors({ origin: '*' }));\n")
        findings = self.layer.scan(f)
        assert any("Express CORS Wildcard" in x.title for x in findings)

    def test_express_cors_origin_true(self, tmp_path: Path):
        f = tmp_path / "server.js"
        f.write_text("app.use(cors({ origin: true }));\n")
        findings = self.layer.scan(f)
        assert any("Express CORS Wildcard" in x.title for x in findings)

    def test_flask_cors_origins_star(self, tmp_path: Path):
        f = tmp_path / "app.py"
        f.write_text('CORS(app, origins="*")\n')
        findings = self.layer.scan(f)
        assert any("CORS Allow-All Origins" in x.title for x in findings)

    def test_fastapi_allow_origins_star(self, tmp_path: Path):
        f = tmp_path / "main.py"
        f.write_text('add_middleware(CORSMiddleware, allow_origins=["*"])\n')
        findings = self.layer.scan(f)
        assert any("CORS Allow-All Origins" in x.title for x in findings)

    def test_spring_allowed_origins_star(self, tmp_path: Path):
        f = tmp_path / "Config.java"
        f.write_text('registry.allowedOrigins("*");\n')
        findings = self.layer.scan(f)
        assert any("Spring CORS Wildcard" in x.title for x in findings)

    def test_explicit_origin_list_not_flagged(self, tmp_path: Path):
        f = tmp_path / "main.py"
        f.write_text(
            'allow_origins=["https://app.example.com"]\n'
            'CORS(app, origins=["https://a.com", "https://b.com"])\n'
        )
        findings = self.layer.scan(f)
        assert len(findings) == 0


class TestDisabledTlsVerification:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_requests_verify_false(self, tmp_path: Path):
        f = tmp_path / "client.py"
        f.write_text("requests.get(url, verify=False)\n")
        findings = self.layer.scan(f)
        assert any("(requests)" in x.title for x in findings)
        assert all(x.severity == Severity.HIGH for x in findings)

    def test_reject_unauthorized_false(self, tmp_path: Path):
        f = tmp_path / "agent.js"
        f.write_text("https.request(url, { rejectUnauthorized: false });\n")
        findings = self.layer.scan(f)
        assert any("rejectUnauthorized" in x.title for x in findings)

    def test_node_tls_env_zero(self, tmp_path: Path):
        f = tmp_path / "server.js"
        f.write_text('process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n')
        findings = self.layer.scan(f)
        assert any("NODE_TLS_REJECT_UNAUTHORIZED" in x.title for x in findings)

    def test_node_tls_env_in_dotenv(self, tmp_path: Path):
        f = tmp_path / ".env"
        f.write_text("NODE_TLS_REJECT_UNAUTHORIZED=0\n")
        findings = self.layer.scan(f)
        assert any("NODE_TLS_REJECT_UNAUTHORIZED" in x.title for x in findings)

    def test_go_insecure_skip_verify(self, tmp_path: Path):
        f = tmp_path / "client.go"
        f.write_text("cfg := &tls.Config{InsecureSkipVerify: true}\n")
        findings = self.layer.scan(f)
        assert any("InsecureSkipVerify" in x.title for x in findings)

    def test_ssl_cert_none(self, tmp_path: Path):
        f = tmp_path / "conn.py"
        f.write_text("ctx.verify_mode = ssl.CERT_NONE\n")
        findings = self.layer.scan(f)
        assert any("CERT_NONE" in x.title for x in findings)

    def test_yaml_verify_ssl_false(self, tmp_path: Path):
        f = tmp_path / "settings.yaml"
        f.write_text("registry:\n  verify_ssl: false\n")
        findings = self.layer.scan(f)
        assert any("SSL Verification Disabled in Config" in x.title for x in findings)

    def test_git_config_ssl_verify_false(self, tmp_path: Path):
        f = tmp_path / ".gitconfig"
        f.write_text("[http]\n\tsslVerify = false\n")
        findings = self.layer.scan(f)
        assert any("SSL Verification Disabled in Config" in x.title for x in findings)

    def test_verify_true_not_flagged(self, tmp_path: Path):
        f = tmp_path / "client.py"
        f.write_text("requests.get(url, verify=True)\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0


class TestAuthSessionSettings:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_csrf_disabled_flask_wtf(self, tmp_path: Path):
        f = tmp_path / "config.py"
        f.write_text("WTF_CSRF_ENABLED = False\n")
        findings = self.layer.scan(f)
        assert any("CSRF Protection Disabled" in x.title for x in findings)

    def test_session_cookie_secure_false(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("SESSION_COOKIE_SECURE = False\n")
        findings = self.layer.scan(f)
        assert any("Session Cookie Security Disabled" in x.title for x in findings)

    def test_session_cookie_httponly_false(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("SESSION_COOKIE_HTTPONLY = False\n")
        findings = self.layer.scan(f)
        assert any("Session Cookie Security Disabled" in x.title for x in findings)

    def test_samesite_none(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("SESSION_COOKIE_SAMESITE = 'None'\n")
        findings = self.layer.scan(f)
        assert any("Session Cookie Security Disabled" in x.title for x in findings)

    def test_cookie_secure_yaml_false(self, tmp_path: Path):
        f = tmp_path / "app.yaml"
        f.write_text("session:\n  cookie_secure: false\n")
        findings = self.layer.scan(f)
        assert any("Cookie Security Disabled in Config" in x.title for x in findings)

    def test_secure_cookies_enabled_not_flagged(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0


class TestExposureDefaults:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_django_allowed_hosts_wildcard(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("ALLOWED_HOSTS = ['*']\n")
        findings = self.layer.scan(f)
        assert any("Wildcard Allowed Hosts" in x.title for x in findings)
        assert findings[0].severity == Severity.HIGH

    def test_allowed_hosts_explicit_not_flagged(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("ALLOWED_HOSTS = ['example.com', 'api.example.com']\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_spring_actuator_all_exposed(self, tmp_path: Path):
        f = tmp_path / "application.properties"
        f.write_text(
            "management.endpoints.web.exposure.include=*\n"
        )
        findings = self.layer.scan(f)
        assert any("Management Endpoints Fully Exposed" in x.title for x in findings)

    def test_bind_0_0_0_0_low_severity(self, tmp_path: Path):
        f = tmp_path / "run.py"
        f.write_text('serve(host="0.0.0.0", port=8080)\n')
        findings = self.layer.scan(f)
        assert any("Bound to 0.0.0.0" in x.title or "0.0.0.0" in x.title
                   for x in findings)
        assert all(x.severity == Severity.LOW for x in findings)


class TestJwtAlgorithms:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_jwt_algorithms_none_list(self, tmp_path: Path):
        f = tmp_path / "auth.py"
        f.write_text('token = jwt.decode(data, key, algorithms=["none"])\n')
        findings = self.layer.scan(f)
        assert any("'none' Algorithm" in x.title for x in findings)
        assert all(x.severity == Severity.HIGH for x in findings)

    def test_jwt_alg_none_yaml(self, tmp_path: Path):
        f = tmp_path / "jwt.conf"
        f.write_text("alg: none\n")
        findings = self.layer.scan(f)
        assert any("'none' Algorithm" in x.title for x in findings)

    def test_jwt_rs256_not_flagged(self, tmp_path: Path):
        f = tmp_path / "auth.py"
        f.write_text('jwt.decode(data, key, algorithms=["RS256", "ES256"])\n')
        findings = self.layer.scan(f)
        assert len(findings) == 0


class TestFileFiltering:
    def setup_method(self):
        self.layer = ConfigurationLayer()

    def test_markdown_not_scanned(self, tmp_path: Path):
        f = tmp_path / "notes.md"
        f.write_text("# docs\ndebug: true\nverify=False example\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_md_file_skipped_in_dir_scan(self, tmp_path: Path):
        (tmp_path / "README.md").write_text("example config: DEBUG = True\n")
        (tmp_path / "settings.py").write_text("DEBUG = True\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) >= 1
        assert all(x.file_path and x.file_path.endswith(".py") for x in findings)

    def test_env_dotfile_scanned_in_dir(self, tmp_path: Path):
        (tmp_path / ".env.local").write_text("FLASK_DEBUG=true\n")
        findings = self.layer.scan(tmp_path)
        assert any(x.file_path and ".env.local" in x.file_path for x in findings)

    def test_excluded_dir_skipped(self, tmp_path: Path):
        bad = tmp_path / "node_modules"
        bad.mkdir()
        (bad / ".env").write_text("DEBUG=true\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) == 0

    def test_line_numbers_reported(self, tmp_path: Path):
        f = tmp_path / "settings.py"
        f.write_text("# comment\n\nDEBUG = True\n")
        findings = self.layer.scan(f)
        assert findings[0].line_number == 3

    def test_evidence_truncated_to_100_chars(self, tmp_path: Path):
        long_line = "DEBUG = True  # " + "x" * 200 + "\n"
        f = tmp_path / "settings.py"
        f.write_text(long_line)
        findings = self.layer.scan(f)
        assert findings[0].evidence is not None
        assert len(findings[0].evidence) <= 100
