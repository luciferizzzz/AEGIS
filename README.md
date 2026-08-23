<div align="center">

# 🛡️ AEGIS

> *"Audit yourself before someone else does."*

**AI Security Posture Auditor** — layered security scanning for modern codebases.
Runs 100% locally. No cloud. No data leaves your machine.

[![Tests](https://github.com/luciferizzzz/AEGIS/actions/workflows/test.yml/badge.svg)](https://github.com/luciferizzzz/AEGIS/actions/workflows/test.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.2.0-orange)](CHANGELOG.md)

</div>

---

## Table of Contents

- [Why AEGIS](#why-aegis)
- [Features](#features)
- [Installation](#installation)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [Scan Layers](#scan-layers)
- [Risk Scoring](#risk-scoring)
- [Output Formats](#output-formats)
- [Exit Codes](#exit-codes)
- [Configuration](#configuration)
- [CI/CD Integration](#cicd-integration)
- [Architecture](#architecture)
- [Extending AEGIS](#extending-aegis)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Why AEGIS

Modern projects leak credentials into source code, ship vulnerable dependencies,
and drift into insecure configurations — usually without anyone noticing until
it's too late.

AEGIS was built by [Project 001](https://github.com/luciferizzzz) around a simple
philosophy:

| Pillar | Meaning |
|---|---|
| **Sovereignty** | Your AI. Your rules. Your infrastructure. Audits run on your machine; nothing is uploaded, ever. |
| **Composability** | Skills are apps. Every scan layer is an independent module you can enable or disable. |
| **Security** | Audit-first, zero trust. Open source, verifiable findings, no black boxes. |

## Features

- 🔐 **Secrets Detection** — 20+ patterns: AWS, GitHub, Google, Slack, OpenAI,
  Anthropic, Stripe, SendGrid, Twilio, npm, PyPI, JWTs, private keys,
  connection strings, and more
- 📦 **Dependency Audit** — unpinned versions and known-vulnerable packages
  across `requirements.txt`, `package-lock.json`, and `pyproject.toml`
- 🧠 **Code Patterns** — SQL injection, XSS sinks, insecure deserialization,
  dynamic `eval`/`exec`, shell injection across 20+ source languages
- 🎯 **Risk Scoring** — a single 0–10 score that prioritizes what matters
- 🧩 **Modular Layers** — run everything or target one layer per scan
- ⚙️ **Configurable** — YAML config with excludes, file-size limits, layer toggles
- 🤖 **CI/CD Ready** — SARIF output for GitHub Code Scanning, `--fail-on`
  thresholds, stable exit codes
- 🔒 **Local-first** — zero network calls, zero telemetry

## Installation

Requires **Python 3.10+**.

```bash
git clone https://github.com/luciferizzzz/AEGIS.git
cd AEGIS
pip install -e .
```

Verify:

```bash
aegis --version
# aegis, version 1.2.0
```

For development (tests + lint + type check):

```bash
pip install -e ".[dev]"
```

## Quickstart

```bash
# Scan the current project (all layers)
aegis scan .

# Scan another directory
aegis scan /path/to/project

# Only look for secrets
aegis scan --layer secrets ./src

# Machine-readable output
aegis scan --format json .
```

Example report:

```
============================================================
  AEGIS Security Scan Report
============================================================

  Files scanned: 63
  Scan time:     3.28s
  Layers run:    secrets, dependencies

  Risk Score: 4.2/10.0

  [!] CRITICAL (1)
  --------------------------------------------------
    - AWS Access Key [src/config.py:12]
      Found aws access key in config.py
      Evidence: AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
      Fix: Remove hardcoded aws access key and use environment variables or a secrets manager.

============================================================
```

## CLI Reference

### `aegis scan TARGET`

Scan a file or directory.

| Option | Description |
|---|---|
| `-l, --layer [all\|secrets\|dependencies\|code-patterns]` | Layer(s) to run. Default: `all` |
| `-f, --format [text\|json\|sarif]` | Output format. Default: `text` |
| `-c, --config PATH` | YAML config file (see [Configuration](#configuration)) |
| `--min-severity [critical\|high\|medium\|low\|info]` | Only display findings at/above this severity (overrides config) |
| `--fail-on [auto\|never\|critical\|high\|medium\|low\|info]` | Exit-code policy for CI. Default: `auto` |
| `--no-color` | Disable ANSI colors |
| `--no-evidence` | Hide evidence snippets |

### `aegis layers`

List all available scan layers.

### `aegis init`

Generate an example `aegis.yaml` in the current directory.

### `aegis --version`

Print version.

## Scan Layers

| # | Layer | Status | Detects |
|---|---|---|---|
| 1 | `secrets` | ✅ Active | API keys, tokens, passwords, private keys, connection strings, JWTs |
| 2 | `dependencies` | ✅ Active | Known-vulnerable package versions, unpinned dependencies |
| 3 | `code-patterns` | ✅ Active | SQL injection, XSS, insecure deserialization, eval/exec, shell injection |
| 4 | `configuration` | 🚧 Planned | CORS misconfig, debug mode in prod, insecure defaults |
| 5 | `infrastructure` | 🚧 Planned | Docker security, cloud misconfigurations, network policies |

Secrets currently detected include: AWS access/secret keys, GitHub tokens
(classic, OAuth, fine-grained), Google API keys, Slack tokens, OpenAI API keys,
Anthropic API keys, Stripe live keys, SendGrid keys, Twilio keys, Discord bot
tokens, npm tokens, PyPI upload tokens, JWTs, PEM private keys, database URLs
with embedded credentials, and generic high-entropy strings.

Dependency audit supports: `requirements*.txt`, `package-lock.json`,
`pyproject.toml`.

Code patterns scans only source files (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`,
`.php`, `.java`, `.go`, `.rb`, `.vue`, …) and detects: SQL built via f-string /
`.format()` / concatenation / `%` formatting / template literals; XSS sinks
(`innerHTML`, `dangerouslySetInnerHTML`, `document.write`, `v-html`);
insecure deserialization (`pickle`, unsafe `yaml.load`, `unserialize`,
`ObjectInputStream`); bare `eval`/`exec`; shell invocation (`os.system`,
`os.popen`, `shell=True`). Safe variants (`yaml.safe_load`,
`ast.literal_eval`) are not flagged.

## Risk Scoring

The score starts at **10.0 (perfect)** and decreases with findings, weighted by
severity:

```
score = 10.0 - (weighted_sum / max_possible_weight) * 10.0
```

| Severity | Weight | Score Range | Suggested Action |
|---|---|---|---|
| Critical | 10.0 | 9.0–10.0 remaining | Fix immediately / block release |
| High | 7.0 | 7.0–8.9 | Fix within 24h |
| Medium | 4.0 | 4.0–6.9 | Fix within 1 week |
| Low | 2.0 | 1.0–3.9 | Schedule fix |
| Info | 0.0 | 0.0–0.9 | Best-practice advice |

## Output Formats

| Format | Flag | Use case |
|---|---|---|
| Text | `--format text` | Humans, terminal, code review |
| JSON | `--format json` | Piping to other tools, dashboards |
| SARIF | `--format sarif` | GitHub Code Scanning & most CI security gates |

SARIF output is v2.1.0 compatible — upload it directly in GitHub Actions:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: aegis-results.sarif
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean scan (or nothing at/above `--fail-on` threshold) |
| `1` | Findings present (`auto` mode), or findings at/above `--fail-on` threshold |
| `2` | Critical finding present (`auto` mode) |
| `!= 0` | Usage/config errors (invalid target, invalid config, …) |

Use `--fail-on never` if you only want the report without failing CI.

## Configuration

Generate a starter config:

```bash
aegis init
```

`aegis.yaml`:

```yaml
scan:
  exclude:            # merged with built-in defaults (.git, __pycache__, ...)
    - vendor
    - generated
  max_file_size: 1048576   # bytes; larger files are skipped (default 1MB)

layers:
  secrets:
    enabled: true
  dependencies:
    enabled: true

reporting:
  format: text
  color: true
  show_evidence: true
  min_severity: info       # critical | high | medium | low | info
```

Then run:

```bash
aegis scan --config aegis.yaml .
```

Notes:

- Custom `exclude` entries are **merged** with built-in defaults, not replacing them.
- CLI flags always override config values.

## CI/CD Integration

### GitHub Actions (full example)

```yaml
name: AEGIS Security Scan

on: [push, pull_request]

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install AEGIS
        run: pip install git+https://github.com/luciferizzzz/AEGIS.git

      - name: Scan
        run: |
          aegis scan --format sarif . > aegis-results.sarif

      - name: Upload results to Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: aegis-results.sarif
```

### Enforce a severity threshold

```bash
# Fail the build only when high-or-worse findings exist
aegis scan --fail-on high .
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                      AEGIS                          │
├─────────────────────────────────────────────────────┤
│  cli.py            click-based command interface    │
│    │                                                │
│  core/scanner.py   orchestrator (layer registry)    │
│    ├── core/config.py    YAML config loader         │
│    ├── core/scorer.py    risk scoring engine        │
│    └── core/reporter.py  text / JSON / SARIF        │
│                                                     │
│  layers/base.py         abstract BaseLayer          │
│    ├── layers/secrets.py       Layer 1              │
│    ├── layers/dependencies.py  Layer 2              │
│    └── layers/patterns.py      Layer 3              │
│    (+ future layers plug in here automatically)     │
└─────────────────────────────────────────────────────┘
```

Data flow: `CLI → scanner → [layers] → findings → scorer → reporter → stdout`.
Every layer returns `Finding` objects; scoring and reporting are shared.

## Extending AEGIS

Adding a new layer takes three steps:

```python
# 1. Create src/aegis/languages/my_layer.py
from pathlib import Path
from aegis.layers.base import BaseLayer
from aegis.models import Finding, Severity

class MyLayer(BaseLayer):
    @property
    def name(self) -> str:
        return "my-layer"

    @property
    def description(self) -> str:
        return "What this layer detects"

    def scan(self, target: Path) -> list[Finding]:
        ...
```

```python
# 2. Register it in src/aegis/core/scanner.py
LAYER_REGISTRY["my-layer"] = MyLayer
```

```python
# 3. Add tests in tests/
```

The CLI picks it up automatically — no other changes needed.

## Roadmap

- [x] **Phase 1 — MVP** (v0.1.0): secrets + dependencies layers, scoring, CLI, CI
- [x] **Phase 2a** (v1.1.0): YAML config support, SARIF output, `--fail-on`,
      `--min-severity`, `aegis init`, expanded secret pattern set
- [x] **Phase 2b** (v1.2.0): Layer 3 — code patterns (SQLi, XSS,
      deserialization, eval/exec, shell injection)
- [ ] **Phase 2c**: Layer 4 (configuration), Layer 5 (infrastructure)
- [ ] **Phase 3**: OWASP Top 10 mapping, NIST CSF mapping, SOC 2 mapping,
      pre-commit hook, GitHub Action marketplace release

See [CHANGELOG.md](CHANGELOG.md) for details.

## Contributing

```bash
pip install -e ".[dev]"

pytest                    # run tests
ruff check src/ tests/    # lint
mypy src/                 # type check (strict)
```

Please make sure all three pass before opening a PR.

## Testing

Full testing guide for reviewers and contributors — including manual
acceptance scenarios and regression checklist — lives in [TESTING.md](TESTING.md).

Quick check:

```bash
pytest -v && ruff check src/ tests/ && mypy src/
```

## License

[MIT](LICENSE) — © Project 001 (Levtikvah & M.L)

<div align="center">
<sub>Built by <strong>Project 001</strong> — <em>"Your AI. Your Rules. Your Infrastructure."</em></sub>
</div>
