"""Layer 2: Dependency Audit."""

from __future__ import annotations

import json
import re
from pathlib import Path

from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity

# Known vulnerable package patterns (curated offline database)
VULNERABLE_PACKAGES: dict[str, list[str]] = {
    "requests": ["2.19.0", "2.19.1", "2.20.0", "2.20.1"],
    "flask": ["0.10", "0.10.1", "0.11", "0.11.1"],
    "django": ["2.0", "2.0.1", "2.0.2", "2.1", "2.1.1", "2.1.2"],
    "pillow": ["6.0.0", "6.1.0", "6.2.0", "6.2.1", "6.2.2"],
    "cryptography": ["2.0", "2.0.1", "2.0.2", "2.0.3"],
    "urllib3": ["1.24.0", "1.24.1", "1.24.2", "1.25.0", "1.25.1"],
    "lodash": ["4.17.4", "4.17.10", "4.17.11"],
    "jinja2": ["2.10", "2.10.1", "2.11.0"],
    "pyyaml": ["5.1", "5.1.1", "5.1.2"],
}


class DependenciesLayer(BaseLayer):
    """Layer 2: Audit dependencies for known vulnerabilities and issues."""

    @property
    def name(self) -> str:
        return "dependencies"

    @property
    def description(self) -> str:
        return "Audit dependencies for known CVEs and outdated packages"

    def scan(self, target: Path) -> list[Finding]:
        findings: list[Finding] = []

        if target.is_file():
            findings.extend(self._scan_file(target))
        elif target.is_dir():
            for dep_file in self._find_dep_files(target):
                findings.extend(self._scan_file(dep_file))

        return findings

    def _find_dep_files(self, directory: Path) -> list[Path]:
        """Find all dependency files in directory."""
        dep_files: list[Path] = []

        patterns = [
            "requirements*.txt",
            "Pipfile.lock",
            "package-lock.json",
            "yarn.lock",
            "Cargo.lock",
            "pyproject.toml",
        ]

        for pattern in patterns:
            for file_path in directory.rglob(pattern):
                if not self._should_skip(file_path):
                    dep_files.append(file_path)

        return dep_files

    def _scan_file(self, file_path: Path) -> list[Finding]:
        """Scan a dependency file."""
        content = self._read_text(file_path)
        if content is None:
            return []

        name = file_path.name.lower()

        if name.startswith("requirements"):
            return self._parse_requirements(file_path, content)
        elif name == "package-lock.json":
            return self._parse_package_lock(file_path, content)
        elif name == "pyproject.toml":
            return self._parse_pyproject(file_path, content)

        return []

    def _parse_requirements(self, file_path: Path, content: str) -> list[Finding]:
        """Parse requirements.txt style files."""
        findings: list[Finding] = []

        for line_num, line in enumerate(content.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            # Parse package==version or package>=version
            match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*([><=!~]+)\s*([\d\.]+)", line)
            if not match:
                continue

            package_name = match.group(1).lower()
            version_spec = match.group(2)
            version = match.group(3)

            # Check for unpinned versions
            if version_spec in (">=", "~=", ">"):
                findings.append(
                    Finding(
                        layer="dependencies",
                        severity=Severity.MEDIUM,
                        title="Unpinned Dependency",
                        description=f"{package_name} is not pinned to a specific version",
                        file_path=str(file_path),
                        line_number=line_num,
                        evidence=line,
                        recommendation=f"Pin to a specific version: {package_name}=={version}",
                    )
                )

            # Check for known vulnerable versions
            if package_name in VULNERABLE_PACKAGES:
                if version in VULNERABLE_PACKAGES[package_name]:
                    findings.append(
                        Finding(
                            layer="dependencies",
                            severity=Severity.HIGH,
                            title="Known Vulnerable Dependency",
                            description=(
                                f"{package_name}=={version} has known security vulnerabilities"
                            ),
                            file_path=str(file_path),
                            line_number=line_num,
                            evidence=line,
                            recommendation=f"Upgrade {package_name} to the latest stable version",
                        )
                    )

        return findings

    def _parse_package_lock(self, file_path: Path, content: str) -> list[Finding]:
        """Parse package-lock.json."""
        findings: list[Finding] = []

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        packages = data.get("dependencies", {})
        for name, info in packages.items():
            if not isinstance(info, dict):
                continue
            version = info.get("version", "")
            if not version:
                continue

            # Check top-level for vulnerable versions
            name_lower = name.lower()
            if name_lower in VULNERABLE_PACKAGES:
                # Check full version and major.minor
                ver_parts = version.split(".")
                check_ver = ".".join(ver_parts[:2]) if len(ver_parts) >= 2 else version
                if (
                    version in VULNERABLE_PACKAGES[name_lower]
                    or check_ver in VULNERABLE_PACKAGES[name_lower]
                ):
                    findings.append(
                        Finding(
                            layer="dependencies",
                            severity=Severity.HIGH,
                            title="Known Vulnerable Dependency",
                            description=f"{name}@{version} has known security vulnerabilities",
                            file_path=str(file_path),
                            evidence=f"{name}@{version}",
                            recommendation=f"Update {name} to the latest stable version",
                        )
                    )

        return findings

    def _parse_pyproject(self, file_path: Path, content: str) -> list[Finding]:
        """Parse pyproject.toml for dependencies."""
        findings: list[Finding] = []

        # Simple regex-based parsing (no tomllib dependency needed for 3.10 support)
        in_deps = False
        for line_num, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()

            if stripped.startswith("dependencies"):
                in_deps = True
                continue

            if in_deps:
                if stripped == "]":
                    in_deps = False
                    continue

                # Check for unpinned
                match = re.match(r'"([a-zA-Z0-9_\-\.]+)\s*([><=!~]+)\s*([\d\.]+)"', stripped)
                if match:
                    package_name = match.group(1).lower()
                    version_spec = match.group(2)
                    version = match.group(3)

                    if version_spec in (">=", "~=", ">"):
                        findings.append(
                            Finding(
                                layer="dependencies",
                                severity=Severity.MEDIUM,
                                title="Unpinned Dependency",
                                description=f"{package_name} is not pinned to a specific version",
                                file_path=str(file_path),
                                line_number=line_num,
                                evidence=stripped,
                                recommendation=(
                                    f"Pin to a specific version: {package_name}=={version}"
                                ),
                            )
                        )

        return findings
