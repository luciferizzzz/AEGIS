"""Pre-commit hook entry point for AEGIS."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from aegis.core.config import load_config
from aegis.core.reporter import format_text
from aegis.core.scanner import scan
from aegis.models import Severity

SEVERITY_ORDER = [s.value for s in Severity]


def main() -> int:
    """Run AEGIS scan on files passed by pre-commit.

    Pre-commit passes staged files as arguments. We scan the unique
    parent directories of those files so layers that do directory-level
    analysis (dependencies, infrastructure) still work.
    """
    args = sys.argv[1:]

    # Pre-commit passes file paths; collect unique parent directories
    targets: set[Path] = set()
    files: list[Path] = []
    for arg in args:
        p = Path(arg)
        if p.is_file():
            files.append(p)
            targets.add(p.parent if p.parent != Path(".") else Path("."))
        elif p.is_dir():
            targets.add(p)

    if not targets:
        # Fallback: scan current directory
        targets = {Path(".")}
        files = []

    # Determine fail-on threshold from args or default to 'high'
    fail_on = "high"
    if "--fail-on" in args:
        idx = args.index("--fail-on")
        if idx + 1 < len(args):
            fail_on = args[idx + 1]

    # Load default config
    config = load_config(None)

    # Run scan on each target directory
    exit_code = 0
    for target in sorted(targets):
        result = scan(target=target, config=config)

        # Filter findings to only include files that were passed by pre-commit
        if files:
            file_strs = {str(f.resolve()) for f in files}
            result.findings = [
                f
                for f in result.findings
                if f.file_path and str(Path(f.file_path).resolve()) in file_strs
            ]

        # Print report
        if result.findings:
            click.echo(format_text(result, color=sys.stderr.isatty()))

            # Check threshold
            meets = [
                f
                for f in result.findings
                if SEVERITY_ORDER.index(f.severity.value)
                <= SEVERITY_ORDER.index(fail_on)
            ]
            if meets:
                exit_code = 1

    return exit_code


# Allow `python -m aegis.pre_commit` usage
if __name__ == "__main__":
    raise SystemExit(main())
