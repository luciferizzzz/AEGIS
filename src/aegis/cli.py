"""CLI interface for AEGIS."""

from __future__ import annotations

from pathlib import Path

import click

from aegis import __version__
from aegis.core.reporter import format_json, format_text
from aegis.core.scanner import get_available_layers, scan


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
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format. Default: text",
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
    no_color: bool,
    no_evidence: bool,
) -> None:
    """Scan a file or directory for security issues.

    TARGET is the path to scan (file or directory).

    Examples:

        aegis scan .

        aegis scan --layer secrets ./src

        aegis scan --format json --no-color /path/to/project
    """
    # Determine layers to run
    if layers == "all":
        layer_list = None
    else:
        layer_list = [layers]

    # Run scan
    result = scan(target=target, layers=layer_list)

    # Output
    if output_format == "json":
        click.echo(format_json(result))
    else:
        click.echo(format_text(result, color=not no_color, show_evidence=not no_evidence))

    # Exit code based on findings
    if result.has_critical:
        raise SystemExit(2)
    elif result.total_findings > 0:
        raise SystemExit(1)


@main.command()
def layers() -> None:
    """List available scan layers."""
    available = get_available_layers()
    click.echo("Available layers:\n")
    for name in available:
        click.echo(f"  - {name}")
    click.echo(f"\nTotal: {len(available)}")


if __name__ == "__main__":
    main()
