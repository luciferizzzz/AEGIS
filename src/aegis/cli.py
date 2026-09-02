"""CLI interface for AEGIS."""

from __future__ import annotations

from pathlib import Path

import click

from aegis import __version__
from aegis.core.config import load_config, severity_at_least
from aegis.core.reporter import format_html, format_json, format_sarif, format_text
from aegis.core.scanner import get_available_layers, scan
from aegis.models import ScanResult

SEVERITY_CHOICES = ["critical", "high", "medium", "low", "info"]


@click.group()
@click.version_option(version=__version__, prog_name="aegis")
def main() -> None:
    """AEGIS - AI Security Posture Auditor.

    Audit yourself before someone else does.
    """


@main.command()
@click.argument("target", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-l",
    "--layer",
    "layers",
    type=click.Choice(["all"] + get_available_layers()),
    default="all",
    help="Layer(s) to run. Default: all",
)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "sarif", "html"]),
    default="text",
    help="Output format. Default: text",
)
@click.option(
    "-c",
    "--config",
    "config_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to YAML config file. Default: built-in defaults",
)
@click.option(
    "--min-severity",
    "min_severity",
    type=click.Choice(SEVERITY_CHOICES),
    default=None,
    help="Only report findings at or above this severity (text output). "
    "Can also be set via 'reporting.min_severity' in config.",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["auto", "never"] + SEVERITY_CHOICES),
    default="auto",
    help="Exit non-zero only if findings meet this severity. "
    "'auto' keeps legacy behavior (2 = critical, 1 = any finding). Default: auto.",
)
@click.option(
    "--no-color",
    is_flag=True,
    default=False,
    help="Disable colored output",
)
@click.option(
    "--no-evidence",
    is_flag=True,
    default=False,
    help="Hide evidence snippets in output",
)
def scan_cmd(
    target: Path,
    layers: str,
    output_format: str,
    config_path: Path | None,
    min_severity: str | None,
    fail_on: str,
    no_color: bool,
    no_evidence: bool,
) -> None:
    """Scan a file or directory for security issues.

    TARGET is the path to scan (file or directory).

    Examples:

        aegis scan .

        aegis scan --layer secrets ./src

        aegis scan --format json --no-color /path/to/project

        aegis scan --config aegis.yaml --fail-on high .
    """
    # Load configuration
    try:
        config = load_config(config_path)
    except (OSError, ValueError) as e:
        raise click.ClickException(str(e)) from e

    # Determine layers to run
    if layers == "all":
        layer_list = None
    else:
        layer_list = [layers]

    # Run scan
    result = scan(target=target, layers=layer_list, config=config)

    # Resolve minimum severity (CLI flag overrides config)
    effective_min = min_severity or config.get("reporting", {}).get("min_severity")
    if effective_min and effective_min not in SEVERITY_CHOICES:
        effective_min = None

    # Output
    if output_format == "json":
        click.echo(format_json(result))
    elif output_format == "sarif":
        click.echo(format_sarif(result))
    elif output_format == "html":
        click.echo(
            format_html(
                result,
                min_severity=effective_min or "info",
                show_evidence=not no_evidence,
            )
        )
    else:
        click.echo(
            format_text(
                result,
                color=not no_color,
                show_evidence=not no_evidence,
                min_severity=effective_min or "info",
            )
        )

    # Exit code policy
    raise SystemExit(_exit_code(result, fail_on))


def _exit_code(result: ScanResult, fail_on: str) -> int:
    """Compute exit code based on findings and failure threshold."""
    if fail_on == "never":
        return 0
    if fail_on == "auto":
        # Legacy behavior: critical -> 2, any finding -> 1
        if result.has_critical:
            return 2
        return 1 if result.total_findings > 0 else 0

    # Threshold mode: fail only when findings reach the severity threshold
    meets = [
        f for f in result.findings if severity_at_least(f.severity.value, fail_on)
    ]
    return 1 if meets else 0


@main.command()
def layers() -> None:
    """List available scan layers."""
    available = get_available_layers()
    click.echo("Available layers:\n")
    for name in available:
        click.echo(f"  - {name}")
    click.echo(f"\nTotal: {len(available)}")


@main.command()
def init() -> None:
    """Generate an example aegis.yaml config file in the current directory."""
    target = Path("aegis.yaml")
    if target.exists():
        raise click.ClickException(f"{target} already exists")

    example = """\
# AEGIS configuration
# Docs: https://github.com/luciferizzzz/AEGIS#configuration

scan:
  exclude:
    - .git
    - __pycache__
    - node_modules
    - .venv
    - venv
    - dist
    - build
  max_file_size: 1048576  # bytes (1MB)

layers:
  secrets:
    enabled: true
  dependencies:
    enabled: true
  code-patterns:
    enabled: true
  configuration:
    enabled: true
  infrastructure:
    enabled: true

risk_scoring:
  weights:
    critical: 10.0
    high: 7.0
    medium: 4.0
    low: 2.0
    info: 0.0

reporting:
  # format: text | json | sarif | html
  format: text
  color: true
  show_evidence: true
  # min_severity: info   # critical | high | medium | low | info
"""
    target.write_text(example, encoding="utf-8")
    click.echo(f"Created {target}")


if __name__ == "__main__":
    main()
