"""Main scanner orchestrator for AEGIS."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from aegis.core.config import get_excludes, get_max_file_size, is_layer_enabled
from aegis.core.scorer import calculate_score
from aegis.layers.base import BaseLayer
from aegis.layers.configuration import ConfigurationLayer
from aegis.layers.dependencies import DependenciesLayer
from aegis.layers.infrastructure import InfrastructureLayer
from aegis.layers.patterns import PatternsLayer
from aegis.layers.secrets import SecretsLayer
from aegis.models import Finding, ScanResult, Severity

# Registry of available layers
LAYER_REGISTRY: dict[str, type[BaseLayer]] = {
    "secrets": SecretsLayer,
    "dependencies": DependenciesLayer,
    "code-patterns": PatternsLayer,
    "configuration": ConfigurationLayer,
    "infrastructure": InfrastructureLayer,
}


def get_available_layers() -> list[str]:
    """Get list of available layer names."""
    return list(LAYER_REGISTRY.keys())


def scan(
    target: Path,
    layers: list[str] | None = None,
    config: dict[str, Any] | None = None,
) -> ScanResult:
    """Run a security scan on the target path.

    Args:
        target: Directory or file to scan.
        layers: Specific layers to run (None = all enabled in config).
        config: Optional configuration dict (see core.config.load_config).

    Returns:
        ScanResult with all findings and score.
    """
    start_time = time.time()

    # Determine which layers to run
    if layers is None:
        active_layers = [
            name for name in LAYER_REGISTRY if is_layer_enabled(config, name)
        ]
    else:
        active_layers = [name for name in layers if name in LAYER_REGISTRY]

    # Run layers
    all_findings: list[Finding] = []
    layers_run: list[str] = []

    for layer_name in active_layers:
        layer_class = LAYER_REGISTRY.get(layer_name)
        if layer_class is None:
            continue

        layer = layer_class(config=config)
        try:
            findings = layer.scan(target)
            all_findings.extend(findings)
            layers_run.append(layer_name)
        except Exception as e:
            # Log error but continue with other layers
            all_findings.append(
                Finding(
                    layer=layer_name,
                    severity=Severity.INFO,
                    title="Layer Error",
                    description=f"Layer {layer_name} failed: {e}",
                    recommendation="Check file permissions and path validity",
                )
            )

    # Count files scanned
    files_scanned = _count_files(target, config)

    # Calculate score
    score = calculate_score(all_findings)

    scan_time = time.time() - start_time

    return ScanResult(
        findings=all_findings,
        score=score,
        scan_time=scan_time,
        files_scanned=files_scanned,
        layers_run=layers_run,
    )


def _count_files(target: Path, config: dict[str, Any] | None = None) -> int:
    """Count scannable files in target."""
    if target.is_file():
        return 1

    count = 0
    exclude = get_excludes(config)
    max_size = get_max_file_size(config)

    for item in target.rglob("*"):
        if item.is_file():
            parts = item.parts
            if any(ex in parts for ex in exclude):
                continue
            try:
                if item.stat().st_size > max_size:
                    continue
            except OSError:
                continue
            count += 1
    return count
