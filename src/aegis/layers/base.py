"""Abstract base class for scan layers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from aegis.core.config import get_excludes, get_max_file_size
from aegis.models import Finding


class BaseLayer(ABC):
    """Abstract base class that all scan layers must implement.

    Layers receive an optional configuration dict. Subclasses should use
    ``self.excludes`` and ``self.max_file_size`` instead of hardcoding.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}
        self.excludes: list[str] = get_excludes(self.config)
        self.max_file_size: int = get_max_file_size(self.config)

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
            exclude = self.excludes

        parts = path.parts
        return any(ex in parts for ex in exclude)

    def _is_readable(self, file_path: Path) -> bool:
        """Check file size limit and readability before reading content."""
        try:
            return file_path.stat().st_size <= self.max_file_size
        except OSError:
            return False

    def _read_text(self, file_path: Path) -> str | None:
        """Read file content respecting the max file size, or None on failure."""
        if not self._is_readable(file_path):
            return None
        try:
            return file_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return None
