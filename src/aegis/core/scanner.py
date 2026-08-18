"""Main scanner orchestrator for AEGIS."""

from __future__ import annotations

import time
from pathlib import Path

from aegis.core.scorer import calculate_score
from aegis.layers.base import BaseLayer
from aegis.layers.dependencies import DependenciesLayer
from aegis.layers.secrets import SecretsLayer
from aegis.models import Finding, ScanResult, Severity


# Registry of available layers
LAYER_REGISTRY: dict[str, type[BaseLayer]] = {
    "secrets": SecretsLayer,
    "dependencies": DependenciesLayer,
}


def get_available_layers() -> list[str]:
    """Get list of available layer names."""
    return list(LAYER_REGISTRY.keys())


def scan(
    target: Path,
    layers: list[str] | None = None,
    config: dict | None = None,
) -> ScanResult:
    """Run a security scan on the target path.

    Args:
        target: Directory or file to scan.
        layers: Specific layers to run (None = all enabled).
        config: Optional configuration dict.

    Returns:
        ScanResult with all findings and score.
    """
    start_time = time.time()

    # Determine which layers to run
    if layers is None:
        enabled = config.get("layers", {}) if config else {}
        active_layers = [
            name
            for name, layer_config in enabled.items()
            if isinstance(layer_config, dict) and layer_config.get("enabled", True)
        ]
        # If no config, run all layers
        if not active_layers:
            active_layers = list(LAYER_REGISTRY.keys())
    else:
        active_layers = [l for l in layers if l in LAYER_REGISTRY]

    # Run layers
    all_findings: list[Finding] = []
    layers_run: list[str] = []

    for layer_name in active_layers:
        layer_class = LAYER_REGISTRY.get(layer_name)
        if layer_class is None:
            continue

        layer = layer_class()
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
    files_scanned = _count_files(target)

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


def _count_files(target: Path) -> int:
    """Count scannable files in target."""
    if target.is_file():
        return 1

    count = 0
    exclude = [".git", "__pycache__", "node_modules", ".venv", "venv"]

    for item in target.rglob("*"):
        if item.is_file():
            parts = item.parts
            if not any(ex in parts for ex in exclude):
                count += 1
    return count
