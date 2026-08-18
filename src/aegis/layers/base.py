"""Abstract base class for scan layers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from aegis.models import Finding


class BaseLayer(ABC):
    """Abstract base class that all scan layers must implement."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Layer name."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Layer description."""

    @abstractmethod
    def scan(self, target: Path) -> list[Finding]:
        """Scan the target path and return findings.

        Args:
            target: Root directory or file to scan.

        Returns:
            List of Finding objects discovered.
        """

    def _should_skip(self, path: Path, exclude: list[str] | None = None) -> bool:
        """Check if a path should be skipped."""
        if exclude is None:
            exclude = [".git", "__pycache__", "node_modules", ".venv", "venv"]

        parts = path.parts
        return any(ex in parts for ex in exclude)
