"""Layer 5: Infrastructure — Docker, Kubernetes, CI/CD and IaC misconfiguration detection."""

from __future__ import annotations

import re
from pathlib import Path

from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity

# File extensions and names that indicate infrastructure files.
_DOCKERFILE_NAMES: frozenset[str] = frozenset(
    {"dockerfile", "dockerfile.prod", "dockerfile.dev", "dockerfile.test"}
)

_IAC_EXTENSIONS: frozenset[str] = frozenset({".tf", ".tfvars"})

_K8S_YAML_MARKERS: frozenset[str] = frozenset(
    {
        "apiVersion:",
        "kind:",
        "metadata:",
        "spec:",
    }
)

_CI_DIRS: frozenset[str] = frozenset({".github", ".gitlab-ci", ".circleci", ".travis.yml"})

_REC_ROOT = (
    "Run containers as a non-root user with USER directive; "
    "use --user flag or set USER in Dockerfile."
)
_REC_LATEST = (
    "Pin images to a specific tag or digest; 'latest' is mutable "
    "and breaks reproducibility."
)
_REC_EXPOSE = (
    "Only EXPOSE ports that are strictly needed; remove unnecessary "
    "port declarations."
)
_REC_COPY_SECRETS = (
    "Never COPY or ADD secret files (keys, tokens, .env) into images; "
    "use build secrets or runtime injection."
)
_REC_APT_CLEAN = (
    "Combine RUN apt-get install with cleanup in the same layer "
    "to reduce image size."
)
_REC_HEALTHCHECK = (
    "Add a HEALTHCHECK instruction so orchestrators can detect "
    "unhealthy containers."
)
_REC_PRIVILEGED = (
    "Avoid running containers in privileged mode; grant only the "
    "specific capabilities needed."
)
_REC_DOCKER_SOCKET = (
    "Do not mount the Docker socket inside containers; it grants "
    "full host access."
)
_REC_ALLOWPRIV = (
    "Set allowPrivilegeEscalation: false to prevent processes from "
    "gaining more privileges than the parent."
)
_REC_HOSTPID = (
    "Avoid sharing the host PID namespace; it leaks process info "
    "and enables signal injection."
)
_REC_HOSTNET = (
    "Avoid sharing the host network namespace unless explicitly required."
)
_REC_AWS_KEY = (
    "Do not hard-code AWS access keys; use IAM roles, instance "
    "profiles, or environment-based credential chains."
)
_REC_S3_PUBLIC = (
    "Do not set ACL to public-read or public-read-write on S3 buckets; "
    "use pre-signed URLs or CloudFront for public access."
)
_REC_IAM_ADMIN = (
    "Follow the principle of least privilege; avoid wildcards in "
    "IAM action and resource fields."
)
_REC_GHA_PULL = (
    "Pin third-party GitHub Actions to full commit SHA, not tags; "
    "tags are mutable and can be hijacked."
)
_REC_GHA_SCRIPT = (
    "Avoid using untrusted input in run steps (script injection); "
    "use environment variables instead of direct interpolation."
)
_REC_CM_PERMS = (
    "Set strict file permissions on sensitive ConfigMap/Secret data; "
    "avoid world-readable defaults."
)

InfraPattern = tuple[str, re.Pattern[str], Severity, str]

# ---------------------------------------------------------------------------
# Docker patterns
# ---------------------------------------------------------------------------
DOCKER_PATTERNS: list[InfraPattern] = [
    (
        "Docker: Running as Root (no USER directive)",
        re.compile(r"(?im)^USER\s+root\b"),
        Severity.MEDIUM,
        _REC_ROOT,
    ),
    (
        "Docker: Missing USER Directive",
        re.compile(r"(?im)^FROM\s+"),
        Severity.LOW,
        _REC_ROOT,
    ),
    (
        "Docker: Using 'latest' Tag",
        re.compile(r"(?im)^FROM\s+\S+:latest\b"),
        Severity.MEDIUM,
        _REC_LATEST,
    ),
    (
        "Docker: Unpinned Image Tag",
        re.compile(r"(?im)^FROM\s+(?!scratch\b)(?!BusyBox\b)[^:\s]+\s*$"),
        Severity.LOW,
        _REC_LATEST,
    ),
    (
        "Docker: Exposed Port",
        re.compile(r"(?im)^EXPOSE\s+"),
        Severity.INFO,
        _REC_EXPOSE,
    ),
    (
        "Docker: COPY Secret File",
        re.compile(
            r"(?im)^COPY\s+.*\.(?:pem|key|env|p12|pfx)\b"
            r"|^COPY\s+.*\b(?:id_rsa|credentials|secrets?\.json|\.env\.local)\b"
        ),
        Severity.HIGH,
        _REC_COPY_SECRETS,
    ),
    (
        "Docker: ADD Secret File",
        re.compile(
            r"(?im)^ADD\s+.*\.(?:pem|key|env|p12|pfx)\b"
            r"|^ADD\s+.*\b(?:id_rsa|credentials|secrets?\.json|\.env\.local)\b"
        ),
        Severity.HIGH,
        _REC_COPY_SECRETS,
    ),
    (
        "Docker: apt-get Without Cleanup",
        re.compile(
            r"(?im)^RUN\s+.*apt-get\s+(?:install|upgrade)\b.*(?:&&\s*rm\s+-rf\s+/var)"
        ),
        Severity.LOW,
        _REC_APT_CLEAN,
    ),
    (
        "Docker: No HEALTHCHECK Instruction",
        re.compile(r"(?im)^HEALTHCHECK\s+"),
        Severity.INFO,
        _REC_HEALTHCHECK,
    ),
    (
        "Docker: Privileged Mode",
        re.compile(r"(?im)(?:--privileged|security_opt\s*=\s*\[?\s*['\"]?apparmor:unconfined)"),
        Severity.HIGH,
        _REC_PRIVILEGED,
    ),
    (
        "Docker: Docker Socket Mounted",
        re.compile(r"(?im)/var/run/docker\.sock"),
        Severity.HIGH,
        _REC_DOCKER_SOCKET,
    ),
]

# ---------------------------------------------------------------------------
# Kubernetes patterns
# ---------------------------------------------------------------------------
K8S_PATTERNS: list[InfraPattern] = [
    (
        "K8s: Privileged Container",
        re.compile(r"(?im)privileged\s*:\s*true\b"),
        Severity.HIGH,
        _REC_PRIVILEGED,
    ),
    (
        "K8s: Docker Socket Mounted",
        re.compile(r"(?im)/var/run/docker\.sock"),
        Severity.HIGH,
        _REC_DOCKER_SOCKET,
    ),
    (
        "K8s: allowPrivilegeEscalation Enabled",
        re.compile(r"(?im)allowPrivilegeEscalation\s*:\s*true\b"),
        Severity.HIGH,
        _REC_ALLOWPRIV,
    ),
    (
        "K8s: hostPID Enabled",
        re.compile(r"(?im)hostPID\s*:\s*true\b"),
        Severity.MEDIUM,
        _REC_HOSTPID,
    ),
    (
        "K8s: hostNetwork Enabled",
        re.compile(r"(?im)hostNetwork\s*:\s*true\b"),
        Severity.MEDIUM,
        _REC_HOSTNET,
    ),
    (
        "K8s: Secret with base64 Data",
        re.compile(r"(?im)^kind\s*:\s*Secret\b"),
        Severity.INFO,
        _REC_CM_PERMS,
    ),
]

# ---------------------------------------------------------------------------
# GitHub Actions patterns
# ---------------------------------------------------------------------------
GHA_PATTERNS: list[InfraPattern] = [
    (
        "GHA: Unpinned Action Tag",
        re.compile(
            r"(?im)uses\s*:\s*\S+@(?:v\d+|main|master|latest)\b(?!\s*#.*pinned)"
        ),
        Severity.MEDIUM,
        _REC_GHA_PULL,
    ),
    (
        "GHA: Script Injection via Expression",
        re.compile(
            r"(?im)run\s*:\s*.*\$\{\{.*(?:github\.event\.|inputs\.|env\.)"
        ),
        Severity.HIGH,
        _REC_GHA_SCRIPT,
    ),
]

# ---------------------------------------------------------------------------
# Terraform / CloudFormation patterns
# ---------------------------------------------------------------------------
IAC_PATTERNS: list[InfraPattern] = [
    (
        "IaC: Hard-coded AWS Access Key",
        re.compile(
            r"(?i)(?:access_key|aws_access_key_id)\s*=\s*[\"']AKIA[0-9A-Z]{16}"
        ),
        Severity.CRITICAL,
        _REC_AWS_KEY,
    ),
    (
        "IaC: S3 Bucket Public ACL",
        re.compile(
            r"(?i)acl\s*=\s*[\"'](?:public-read(?:-write)?|authenticated-read)"
        ),
        Severity.HIGH,
        _REC_S3_PUBLIC,
    ),
    (
        "IaC: IAM Admin Wildcard Policy",
        re.compile(
            r"(?i)(?:\"Action\"|Action)\s*=\s*[\"']?\*.*(?:\"Resource\"|Resource)\s*=\s*[\"']?\*"
        ),
        Severity.HIGH,
        _REC_IAM_ADMIN,
    ),
    (
        "IaC: Terraform AWS Provider Without Region",
        re.compile(r"(?im)provider\s+[\"']aws[\"']\s*\{"),
        Severity.INFO,
        _REC_AWS_KEY,
    ),
]


class InfrastructureLayer(BaseLayer):
    """Layer 5: Detect insecure infrastructure in Docker, K8s, CI/CD, IaC."""

    @property
    def name(self) -> str:
        return "infrastructure"

    @property
    def description(self) -> str:
        return (
            "Detect insecure infrastructure: Docker misconfigurations, "
            "Kubernetes privilege escalation, GitHub Actions injection, "
            "and Terraform/CloudFormation secrets"
        )

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []

        if target.is_file():
            findings.extend(self._scan_file(target))
        elif target.is_dir():
            for file_path in self._iter_files(target):
                findings.extend(self._scan_file(file_path))

        return findings

    # ------------------------------------------------------------------
    # File classification
    # ------------------------------------------------------------------
    def _is_infra_file(self, file_path: Path) -> bool:
        """Return True if the file is an infrastructure file."""
        name_lower = file_path.name.lower()

        # Dockerfiles
        if name_lower.startswith("dockerfile") or name_lower.endswith(".dockerfile"):
            return True

        # Terraform
        if file_path.suffix.lower() in _IAC_EXTENSIONS:
            return True

        # GitHub Actions / CI workflows
        if "workflows" in file_path.parts and file_path.suffix.lower() in {
            ".yml",
            ".yaml",
        }:
            return True
        if name_lower in {".travis.yml", ".gitlab-ci.yml"}:
            return True

        # Kubernetes manifests (YAML with apiVersion/kind markers)
        if file_path.suffix.lower() in {".yml", ".yaml"}:
            content = self._read_text(file_path)
            if content is not None:
                lines = content.splitlines()[:30]
                markers_found = sum(
                    1 for line in lines if any(m in line for m in _K8S_YAML_MARKERS)
                )
                if markers_found >= 2:
                    return True

        return False

    def _iter_files(self, directory: Path) -> list[Path]:
        """Iterate over infrastructure files in directory."""
        files: list[Path] = []

        for item in directory.rglob("*"):
            if item.is_file() and not self._should_skip(item):
                if self._is_infra_file(item):
                    files.append(item)
        return files

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------
    def _scan_file(self, file_path: Path) -> list[Finding]:
        """Scan a single infrastructure file."""
        findings: list[Finding] = []

        if not self._is_infra_file(file_path):
            return findings

        content = self._read_text(file_path)
        if content is None:
            return findings

        patterns = self._get_patterns_for_file(file_path)

        for line_num, line in enumerate(content.splitlines(), start=1):
            for pattern_name, pattern, severity, recommendation in patterns:
                match = pattern.search(line)
                if match:
                    # Skip duplicate "Missing USER" if we already found a USER line
                    if pattern_name == "Docker: Missing USER Directive":
                        if self._has_user_directive(content):
                            continue
                    findings.append(
                        Finding(
                            layer="infrastructure",
                            severity=severity,
                            title=pattern_name,
                            description=(
                                f"{pattern_name} detected in {file_path.name}"
                            ),
                            file_path=str(file_path),
                            line_number=line_num,
                            evidence=line.strip()[:100],
                            recommendation=recommendation,
                        )
                    )

        return findings

    def _get_patterns_for_file(self, file_path: Path) -> list[InfraPattern]:
        """Return the relevant pattern set for a file type."""
        name_lower = file_path.name.lower()

        if name_lower.startswith("dockerfile") or name_lower.endswith(".dockerfile"):
            return DOCKER_PATTERNS

        if file_path.suffix.lower() in _IAC_EXTENSIONS:
            return IAC_PATTERNS

        if "workflows" in file_path.parts and file_path.suffix.lower() in {
            ".yml",
            ".yaml",
        }:
            return GHA_PATTERNS

        # Kubernetes YAML
        if file_path.suffix.lower() in {".yml", ".yaml"}:
            return K8S_PATTERNS + IAC_PATTERNS

        return []

    @staticmethod
    def _has_user_directive(content: str) -> bool:
        """Check if a Dockerfile has any non-root USER directive."""
        for line in content.splitlines():
            if re.match(r"(?i)^USER\s+(?!root\b)", line.strip()):
                return True
        return False
