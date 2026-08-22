"""Configuration loading for AEGIS."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_EXCLUDES: list[str] = [
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".eggs",
]

DEFAULT_MAX_FILE_SIZE = 1_048_576  # 1MB

SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def default_config() -> dict[str, Any]:
    """Return the built-in default configuration."""
    return {
        "scan": {
            "exclude": list(DEFAULT_EXCLUDES),
            "max_file_size": DEFAULT_MAX_FILE_SIZE,
        },
        "layers": {},
        "risk_scoring": {},
        "reporting": {},
    }


def load_config(path: Path | None) -> dict[str, Any]:
    """Load configuration from a YAML file and merge with defaults.

    Args:
        path: Path to YAML config file, or None for defaults only.

    Returns:
        Merged configuration dict.

    Raises:
        ValueError: If the file cannot be parsed as YAML.
        OSError: If the file cannot be read.
    """
    config = default_config()
    if path is None:
        return config

    content = path.read_text(encoding="utf-8")
    try:
        user_config = yaml.safe_load(content)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML in {path}: {e}") from e

    if user_config is None:
        return config
    if not isinstance(user_config, dict):
        raise ValueError(f"Config root must be a mapping, got {type(user_config).__name__}")

    _deep_merge(config, user_config)
    return config


def get_excludes(config: dict[str, Any] | None) -> list[str]:
    """Get the exclude directory list from config."""
    if not config:
        return list(DEFAULT_EXCLUDES)
    scan_cfg = config.get("scan", {})
    excludes = scan_cfg.get("exclude")
    if isinstance(excludes, list):
        merged = list(DEFAULT_EXCLUDES)
        for item in excludes:
            if isinstance(item, str) and item not in merged:
                merged.append(item)
        return merged
    return list(DEFAULT_EXCLUDES)


def get_max_file_size(config: dict[str, Any] | None) -> int:
    """Get the max file size (bytes) allowed for scanning."""
    if not config:
        return DEFAULT_MAX_FILE_SIZE
    value = config.get("scan", {}).get("max_file_size")
    if isinstance(value, int) and value > 0:
        return value
    return DEFAULT_MAX_FILE_SIZE


def is_layer_enabled(config: dict[str, Any] | None, layer_name: str) -> bool:
    """Check whether a layer is enabled in config (default: enabled)."""
    if not config:
        return True
    layer_cfg = config.get("layers", {}).get(layer_name, {})
    if isinstance(layer_cfg, dict):
        return bool(layer_cfg.get("enabled", True))
    return True


def severity_at_least(severity: str, min_severity: str) -> bool:
    """Check whether a severity meets or exceeds the minimum threshold."""
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(min_severity, 0)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> None:
    """Recursively merge override into base, in place."""
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
