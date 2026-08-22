"""Tests for configuration loading."""

from pathlib import Path

import pytest

from aegis.core.config import (
    default_config,
    get_excludes,
    get_max_file_size,
    is_layer_enabled,
    load_config,
    severity_at_least,
)


class TestDefaultConfig:
    def test_defaults_structure(self):
        config = default_config()
        assert config["scan"]["exclude"] == [
            ".git",
            "__pycache__",
            "node_modules",
            ".venv",
            "venv",
            "dist",
            "build",
            ".eggs",
        ]
        assert config["scan"]["max_file_size"] == 1048576

    def test_load_none_returns_defaults(self):
        config = load_config(None)
        assert "scan" in config
        assert "layers" in config


class TestLoadConfig:
    def test_load_valid_yaml(self, tmp_path: Path):
        cfg_file = tmp_path / "aegis.yaml"
        cfg_file.write_text(
            """
scan:
  max_file_size: 2048
layers:
  secrets:
    enabled: false
"""
        )
        config = load_config(cfg_file)
        assert config["scan"]["max_file_size"] == 2048
        assert config["scan"]["exclude"] == default_config()["scan"]["exclude"]
        assert config["layers"]["secrets"]["enabled"] is False

    def test_load_empty_yaml(self, tmp_path: Path):
        cfg_file = tmp_path / "aegis.yaml"
        cfg_file.write_text("")
        config = load_config(cfg_file)
        assert "scan" in config

    def test_load_invalid_yaml_raises(self, tmp_path: Path):
        cfg_file = tmp_path / "aegis.yaml"
        cfg_file.write_text("key: [unclosed")
        with pytest.raises(ValueError):
            load_config(cfg_file)

    def test_load_non_mapping_raises(self, tmp_path: Path):
        cfg_file = tmp_path / "aegis.yaml"
        cfg_file.write_text("- just\n- a\n- list\n")
        with pytest.raises(ValueError):
            load_config(cfg_file)


class TestHelpers:
    def test_get_excludes_none(self):
        assert ".git" in get_excludes(None)

    def test_get_excludes_merges_custom(self):
        config = {"scan": {"exclude": ["custom-dir"]}}
        excludes = get_excludes(config)
        assert "custom-dir" in excludes
        assert ".git" in excludes

    def test_get_max_file_size(self):
        assert get_max_file_size(None) == 1048576
        assert get_max_file_size({"scan": {"max_file_size": 100}}) == 100
        assert get_max_file_size({"scan": {}}) == 1048576

    def test_is_layer_enabled_default_true(self):
        assert is_layer_enabled(None, "secrets") is True
        assert is_layer_enabled({}, "secrets") is True

    def test_is_layer_enabled_false(self):
        config = {"layers": {"secrets": {"enabled": False}}}
        assert is_layer_enabled(config, "secrets") is False

    def test_severity_at_least(self):
        assert severity_at_least("critical", "high")
        assert severity_at_least("high", "high")
        assert not severity_at_least("low", "high")
        assert severity_at_least("info", "info")
