"""Data models for AEGIS findings and scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    """Severity level for security findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> float:
        """Default weight for risk scoring."""
        weights = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.0,
            Severity.MEDIUM: 4.0,
            Severity.LOW: 2.0,
            Severity.INFO: 0.0,
        }
        return weights[self]

    @property
    def color(self) -> str:
        """ANSI color code for terminal output."""
        colors = {
            Severity.CRITICAL: "\033[91m",  # Red
            Severity.HIGH: "\033[93m",      # Yellow
            Severity.MEDIUM: "\033[33m",    # Orange
            Severity.LOW: "\033[92m",       # Green
            Severity.INFO: "\033[37m",      # White
        }
        return colors[self]

    @property
    def icon(self) -> str:
        """Icon for terminal output."""
        icons = {
            Severity.CRITICAL: "[!]",
            Severity.HIGH: "[*]",
            Severity.MEDIUM: "[-]",
            Severity.LOW: "[+]",
            Severity.INFO: "[ ]",
        }
        return icons[self]


@dataclass
class Finding:
    """A single security finding."""

    layer: str
    severity: Severity
    title: str
    description: str
    file_path: str | None = None
    line_number: int | None = None
    evidence: str | None = None
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "layer": self.layer,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }


@dataclass
class ScanResult:
    """Result of a complete security scan."""

    findings: list[Finding] = field(default_factory=list)
    score: float = 10.0
    scan_time: float = 0.0
    files_scanned: int = 0
    layers_run: list[str] = field(default_factory=list)

    @property
    def by_severity(self) -> dict[Severity, list[Finding]]:
        """Group findings by severity."""
        result: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            result[f.severity].append(f)
        return result

    @property
    def total_findings(self) -> int:
        """Total number of findings."""
        return len(self.findings)

    @property
    def has_critical(self) -> bool:
        """Check if there are any critical findings."""
        return any(f.severity == Severity.CRITICAL for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "scan_time": self.scan_time,
            "files_scanned": self.files_scanned,
            "layers_run": self.layers_run,
            "summary": {
                "total": self.total_findings,
                "by_severity": {
                    s.value: len(fs) for s, fs in self.by_severity.items()
                },
            },
        }
