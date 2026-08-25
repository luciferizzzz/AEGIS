"""Tests for Layer 5: Infrastructure."""

from pathlib import Path

from aegis.core.scanner import LAYER_REGISTRY, get_available_layers, scan
from aegis.layers.infrastructure import InfrastructureLayer
from aegis.models import Severity


class TestInfrastructureLayerBasics:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def test_layer_name(self):
        assert self.layer.name == "infrastructure"

    def test_registered_in_registry(self):
        assert "infrastructure" in LAYER_REGISTRY
        assert LAYER_REGISTRY["infrastructure"] is InfrastructureLayer

    def test_available_layers_includes_infrastructure(self):
        assert "infrastructure" in get_available_layers()

    def test_scan_directory_runs_layer(self, tmp_path: Path):
        (tmp_path / "Dockerfile").write_text("FROM python:3.10\n")
        result = scan(tmp_path, layers=["infrastructure"])
        assert "infrastructure" in result.layers_run

    def test_disabled_via_config(self, tmp_path: Path):
        (tmp_path / "Dockerfile").write_text("FROM python:latest\n")
        config = {"layers": {"infrastructure": {"enabled": False}}}
        result = scan(tmp_path, config=config)
        assert "infrastructure" not in result.layers_run


class TestDockerPatterns:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def test_running_as_root(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("FROM python:3.10\nUSER root\n")
        findings = self.layer.scan(f)
        assert any("Running as Root" in x.title for x in findings)

    def test_latest_tag(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("FROM node:latest\n")
        findings = self.layer.scan(f)
        assert any("latest" in x.title for x in findings)

    def test_copy_secret_pem(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("COPY server.pem /app/\n")
        findings = self.layer.scan(f)
        assert any("COPY Secret" in x.title for x in findings)

    def test_copy_secret_env(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("COPY .env /app/\n")
        findings = self.layer.scan(f)
        assert any("COPY Secret" in x.title for x in findings)

    def test_add_secret_key(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("ADD id_rsa /root/.ssh/\n")
        findings = self.layer.scan(f)
        assert any("ADD Secret" in x.title for x in findings)

    def test_docker_socket_mounted(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("VOLUME /var/run/docker.sock\n")
        findings = self.layer.scan(f)
        assert any("Docker Socket" in x.title for x in findings)

    def test_privileged_mode(self, tmp_path: Path):
        f = tmp_path / "docker-compose.yml"
        f.write_text("security_opt:\n  - apparmor:unconfined\n")
        findings = self.layer.scan(f)
        # docker-compose is not a Dockerfile so it won't get DOCKER_PATTERNS
        # unless it matches K8S or IaC patterns - let's test with Dockerfile
        fd = tmp_path / "Dockerfile.prod"
        fd.write_text("FROM alpine\n# --privileged\n")
        findings = self.layer.scan(fd)
        # comment doesn't match --privileged flag, test actual flag
        fd.write_text("FROM alpine\nRUN docker run --privileged ubuntu\n")
        findings = self.layer.scan(fd)
        assert any("Privileged" in x.title for x in findings)

    def test_exposed_port(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("FROM python:3.10\nEXPOSE 8080\n")
        findings = self.layer.scan(f)
        assert any("Exposed Port" in x.title for x in findings)

    def test_user_root_not_flagged(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("FROM python:3.10\nRUN apt-get update\nUSER app\n")
        findings = self.layer.scan(f)
        assert not any("Running as Root" in x.title for x in findings)

    def test_pinned_image_not_flagged(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("FROM python:3.10-slim\n")
        findings = self.layer.scan(f)
        assert not any("latest" in x.title for x in findings)

    def test_copy_non_secret_not_flagged(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("COPY requirements.txt /app/\nCOPY src/ /app/\n")
        findings = self.layer.scan(f)
        assert not any("Secret" in x.title for x in findings)


class TestKubernetesPatterns:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def _k8s_file(self, tmp_path: Path, content: str) -> Path:
        """Create a YAML file that looks like a K8s manifest."""
        f = tmp_path / "deployment.yaml"
        f.write_text(
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: test\n"
            "spec:\n"
            + content
        )
        return f

    def test_privileged_container(self, tmp_path: Path):
        f = self._k8s_file(
            tmp_path,
            "  containers:\n"
            "  - name: app\n"
            "    securityContext:\n"
            "      privileged: true\n",
        )
        findings = self.layer.scan(f)
        assert any("Privileged Container" in x.title for x in findings)

    def test_docker_socket_k8s(self, tmp_path: Path):
        f = self._k8s_file(
            tmp_path,
            "  containers:\n"
            "  - name: app\n"
            "    volumeMounts:\n"
            "    - mountPath: /var/run/docker.sock\n",
        )
        findings = self.layer.scan(f)
        assert any("Docker Socket" in x.title for x in findings)

    def test_allow_privilege_escalation(self, tmp_path: Path):
        f = self._k8s_file(
            tmp_path,
            "  containers:\n"
            "  - name: app\n"
            "    securityContext:\n"
            "      allowPrivilegeEscalation: true\n",
        )
        findings = self.layer.scan(f)
        assert any("allowPrivilegeEscalation" in x.title for x in findings)

    def test_host_pid(self, tmp_path: Path):
        f = self._k8s_file(tmp_path, "  hostPID: true\n")
        findings = self.layer.scan(f)
        assert any("hostPID" in x.title for x in findings)

    def test_host_network(self, tmp_path: Path):
        f = self._k8s_file(tmp_path, "  hostNetwork: true\n")
        findings = self.layer.scan(f)
        assert any("hostNetwork" in x.title for x in findings)

    def test_secret_kind_detected(self, tmp_path: Path):
        f = tmp_path / "secret.yaml"
        f.write_text(
            "apiVersion: v1\n"
            "kind: Secret\n"
            "metadata:\n"
            "  name: my-secret\n"
            "type: Opaque\n"
        )
        findings = self.layer.scan(f)
        assert any("Secret" in x.title for x in findings)

    def test_privileged_false_not_flagged(self, tmp_path: Path):
        f = self._k8s_file(
            tmp_path,
            "  containers:\n"
            "  - name: app\n"
            "    securityContext:\n"
            "      privileged: false\n"
            "      allowPrivilegeEscalation: false\n",
        )
        findings = self.layer.scan(f)
        assert not any("Privileged" in x.title for x in findings)
        assert not any("allowPrivilegeEscalation" in x.title for x in findings)


class TestGitHubActionsPatterns:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def _gha_file(self, tmp_path: Path, content: str) -> Path:
        """Create a GitHub Actions workflow file."""
        workflows = tmp_path / ".github" / "workflows"
        workflows.mkdir(parents=True)
        f = workflows / "ci.yml"
        f.write_text(content)
        return f

    def test_unpinned_action(self, tmp_path: Path):
        f = self._gha_file(
            tmp_path,
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "    - uses: actions/checkout@v4\n",
        )
        findings = self.layer.scan(f)
        assert any("Unpinned Action" in x.title for x in findings)

    def test_script_injection(self, tmp_path: Path):
        f = self._gha_file(
            tmp_path,
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n"
            '    - run: echo ${{ github.event.issue.title }}\n',
        )
        findings = self.layer.scan(f)
        assert any("Script Injection" in x.title for x in findings)

    def test_input_injection(self, tmp_path: Path):
        f = self._gha_file(
            tmp_path,
            "on:\n  workflow_dispatch:\n"
            "    inputs:\n      name:\n        type: string\n"
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n"
            '    - run: echo ${{ inputs.name }}\n',
        )
        findings = self.layer.scan(f)
        assert any("Script Injection" in x.title for x in findings)

    def test_pinned_action_not_flagged(self, tmp_path: Path):
        f = self._gha_file(
            tmp_path,
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "    - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n",
        )
        findings = self.layer.scan(f)
        assert not any("Unpinned Action" in x.title for x in findings)


class TestIaCPatterns:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def test_hardcoded_aws_key(self, tmp_path: Path):
        f = tmp_path / "main.tf"
        f.write_text('access_key = "AKIAIOSFODNN7EXAMPLE"\n')
        findings = self.layer.scan(f)
        assert any("Hard-coded AWS Access Key" in x.title for x in findings)
        assert findings[0].severity == Severity.CRITICAL

    def test_s3_public_acl(self, tmp_path: Path):
        f = tmp_path / "s3.tf"
        f.write_text('acl = "public-read"\n')
        findings = self.layer.scan(f)
        assert any("S3 Bucket Public ACL" in x.title for x in findings)
        assert findings[0].severity == Severity.HIGH

    def test_s3_public_read_write(self, tmp_path: Path):
        f = tmp_path / "s3.tf"
        f.write_text('acl = "public-read-write"\n')
        findings = self.layer.scan(f)
        assert any("S3 Bucket Public ACL" in x.title for x in findings)

    def test_iam_admin_wildcard(self, tmp_path: Path):
        f = tmp_path / "iam.tf"
        f.write_text('  Action = "*" , Resource = "*"\n')
        findings = self.layer.scan(f)
        assert any("IAM Admin Wildcard" in x.title for x in findings)

    def test_non_secret_aws_key_not_flagged(self, tmp_path: Path):
        f = tmp_path / "main.tf"
        f.write_text('region = "us-east-1"\n')
        findings = self.layer.scan(f)
        assert not any("AWS Access Key" in x.title for x in findings)

    def test_private_acl_not_flagged(self, tmp_path: Path):
        f = tmp_path / "s3.tf"
        f.write_text('acl = "private"\n')
        findings = self.layer.scan(f)
        assert not any("S3 Bucket Public ACL" in x.title for x in findings)


class TestFileFiltering:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def test_regular_py_not_scanned(self, tmp_path: Path):
        f = tmp_path / "app.py"
        f.write_text("FROM python:latest\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_regular_js_not_scanned(self, tmp_path: Path):
        f = tmp_path / "server.js"
        f.write_text("// FROM node:latest\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_markdown_not_scanned(self, tmp_path: Path):
        f = tmp_path / "notes.md"
        f.write_text("# Docker\nFROM python:latest\n")
        findings = self.layer.scan(f)
        assert len(findings) == 0

    def test_dockerfile_in_excluded_dir(self, tmp_path: Path):
        bad = tmp_path / "node_modules"
        bad.mkdir()
        (bad / "Dockerfile").write_text("FROM node:latest\n")
        findings = self.layer.scan(tmp_path)
        assert len(findings) == 0

    def test_line_numbers_reported(self, tmp_path: Path):
        f = tmp_path / "Dockerfile"
        f.write_text("# comment\nFROM python:latest\n")
        findings = self.layer.scan(f)
        assert any(x.line_number == 2 for x in findings)

    def test_evidence_truncated_to_100_chars(self, tmp_path: Path):
        long_line = "EXPOSE " + "8" * 200 + "\n"
        f = tmp_path / "Dockerfile"
        f.write_text(long_line)
        findings = self.layer.scan(f)
        assert findings[0].evidence is not None
        assert len(findings[0].evidence) <= 100


class TestRegistryWiring:
    def setup_method(self):
        self.layer = InfrastructureLayer()

    def test_registry_has_infrastructure(self):
        assert "infrastructure" in LAYER_REGISTRY

    def test_available_layers_count(self):
        layers = get_available_layers()
        assert len(layers) == 5
        assert "infrastructure" in layers

    def test_config_disable_infrastructure(self, tmp_path: Path):
        (tmp_path / "Dockerfile").write_text("FROM python:latest\n")
        config = {"layers": {"infrastructure": {"enabled": False}}}
        result = scan(tmp_path, config=config)
        assert "infrastructure" not in result.layers_run

    def test_init_template_includes_infrastructure(self, tmp_path: Path):
        from click.testing import CliRunner

        from aegis.cli import main

        runner = CliRunner()
        with runner.isolated_filesystem(temp_dir=tmp_path):
            result = runner.invoke(main, ["init"])
            assert result.exit_code == 0
            content = Path("aegis.yaml").read_text()
            assert "infrastructure" in content
