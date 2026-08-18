# AEGIS

> *"Audit yourself before someone else does."*

AI Security Posture Auditor — 5-layer security scanning for modern codebases.

## Features

- **Layer 1: Secrets Detection** — API keys, tokens, hardcoded credentials
- **Layer 2: Dependency Audit** — Known CVEs, outdated packages
- **Risk Scoring** — Prioritized findings with severity levels
- **CLI Interface** — Simple, fast, CI/CD ready

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Full scan
aegis scan .

# Secrets only
aegis scan --layer secrets .

# JSON output
aegis scan --format json .
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Lint
ruff check src/ tests/

# Type check
mypy src/
```

## Philosophy

Built on three pillars:
- **Sovereignty** — Audit locally, no data leaves your machine
- **Composability** — Modular layers, enable/disable as needed
- **Security** — Open source, transparent, zero trust

## License

MIT
