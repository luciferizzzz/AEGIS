<div align="center">

# 🛡️ AEGIS

> *"Audit yourself before someone else does."*

**AI Security Posture Auditor** — layered security scanning for modern codebases.
Runs 100% locally. No cloud. No data leaves your machine.

[![Tests](https://github.com/luciferizzzz/AEGIS/actions/workflows/test.yml/badge.svg)](https://github.com/luciferizzzz/AEGIS/actions/workflows/test.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.8.0-orange)](CHANGELOG.md)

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
- [Pre-commit Hook](#pre-commit-hook)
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
- ⚙️ **Configuration Audit** — debug mode in prod, wildcard CORS/hosts,
  disabled TLS verification, weak session/CSRF settings, exposed endpoints
- 🎯 **Risk Scoring** — a single 0–10 score that prioritizes what matters
- 🧩 **Modular Layers** — run everything or target one layer per scan
- ⚙️ **Configurable** — YAML config with excludes, file-size limits, layer toggles
- 🤖 **CI/CD Ready** — SARIF output for GitHub Code Scanning, `--fail-on`
  thresholds (including regression detection via baselines), stable exit codes
- 📸 **Baseline & Diff Mode** — save scan snapshots and compare future scans
  against them to surface only new findings; fail CI on score regression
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

# Shareable HTML report (great for PMs / non-technical stakeholders)
aegis scan --format html . > aegis-report.html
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
| `-l, --layer [all\|secrets\|dependencies\|code-patterns\|configuration]` | Layer(s) to run. Default: `all` |
| `-f, --format [text\|json\|sarif\|html]` | Output format. Default: `text` |
| `-c, --config PATH` | YAML config file (see [Configuration](#configuration)) |
| `--min-severity [critical\|high\|medium\|low\|info]` | Only display findings at/above this severity (overrides config) |
| `--fail-on [auto\|never\|regression\|critical\|high\|medium\|low\|info]` | Exit-code policy for CI. `regression` fails when risk score drops below `--baseline`. Default: `auto` |
| `--baseline PATH` | Compare the scan against a saved baseline and report only new/changed findings |
| `--save-baseline PATH` | Save the scan result as a JSON baseline file for later `--baseline` comparisons |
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
| 4 | `configuration` | ✅ Active | Debug mode in prod, wildcard CORS/hosts, disabled TLS verification, weak session/CSRF settings, exposed endpoints |
| 5 | `infrastructure` | ✅ Active | Docker misconfigurations, Kubernetes privilege escalation, GitHub Actions injection, Terraform/CloudFormation secrets |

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

The `configuration` layer scans config files (`.yaml`, `.yml`, `.json`,
`.toml`, `.ini`, `.cfg`, `.conf`, `.properties`, `.xml`), dotfiles
(`.env*`, `.gitconfig`) and framework source files, detecting: debug mode
left on (`app.run(debug=True)`, `DEBUG = True`, `FLASK_DEBUG=1`);
wildcard CORS (`Access-Control-Allow-Origin: *`, Express/flask-cors/FastAPI/
Spring wildcard origins); disabled TLS verification (`verify=False`,
`rejectUnauthorized: false`, `InsecureSkipVerify`, `ssl.CERT_NONE`);
hardening switched off (CSRF disabled, insecure session cookies);
exposure defaults (`ALLOWED_HOSTS = ['*']`, actuator fully exposed,
binding to `0.0.0.0`); and JWT `none` algorithms.
Explicit allowlists and secure values are not flagged.

## Risk Scoring

The score starts at **10.0 (perfect posture)** and decreases with findings,
weighted by severity:

```
score = 10.0 - (weighted_sum / max_possible) * 10.0
```

Higher is better — this is a health score, not a damage scale:

| Score | Level | Meaning |
|---|---|---|
| 8.0–10.0 | Healthy 🟢 | Clean scan, or only minor findings |
| 6.0–7.9 | Fair 🟡 | Light-to-moderate findings present |
| 4.0–5.9 | Poor 🟠 | Several significant findings |
| 0.0–3.9 | Bad 🔴 | Heavy findings — a single critical drops the floor to 0.0 |

Examples: clean project = `10.0` · one LOW finding = `8.0` · one MEDIUM =
`6.0` · one HIGH = `3.0` · any CRITICAL (even a single one) = `0.0`.

Each individual *finding* also carries a severity label, which drives the
weighting above and the report colors:

| Finding Severity | Weight |
|---|---|
| Critical | 10.0 |
| High | 7.0 |
| Medium | 4.0 |
| Low | 2.0 |
| Info | 0.0 |

## Output Formats

| Format | Flag | Use case |
|---|---|---|
| Text | `--format text` | Humans, terminal, code review |
| JSON | `--format json` | Piping to other tools, dashboards |
| SARIF | `--format sarif` | GitHub Code Scanning & most CI security gates |
| HTML | `--format html` | Self-contained, shareable reports for PMs / non-technical stakeholders |

> The HTML report is a single self-contained file (inline CSS, no external
> assets). It includes a color-coded risk score gauge, severity summary chips,
> and per-severity finding cards with location, evidence, and fix suggestions.
> Redirect it to a file to share:
> `aegis scan --format html . > report.html`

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

## Baseline & Diff Mode

Tier-2 retention feature: capture a security snapshot, then track whether the
project is improving or regressing over time.

### Save a baseline

```bash
# Snapshot the current posture into a JSON baseline file
aegis scan --save-baseline baseline.json .
```

This writes `tool`, `version`, `score`, `findings` (with stable fingerprints
per finding) and `layers_run`. Commit the baseline file to version control to
track history.

### Diff against a baseline

```bash
# Report only findings that are NEW (not present in the saved baseline)
aegis scan --baseline baseline.json .

# Same, with a machine-readable summary
aegis scan --baseline baseline.json --format json .
```

Output includes a `Baseline diff` summary:

```
Baseline diff: score 10.0 -> 0.0 | 1 new, 0 removed | REGRESSED
```

### Fail CI on regression

```bash
# Exit non-zero when the risk score drops below the baseline score
aegis scan --baseline baseline.json --fail-on regression .
```

`--fail-on regression` returns `0` when the score is equal or higher than the
baseline, and `1` when it has regressed. Pair with `--fail-on never`-style
reporting if you only want to gate without failing: combine `--baseline` with
the severity thresholds otherwise.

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
  code-patterns:
    enabled: true
  configuration:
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

### GitHub Action (recommended)

Use the ready-made **AEGIS composite action** (`action.yaml`) — no manual
installation step needed. It runs `aegis scan --format sarif --fail-on high`
and exposes the SARIF file + exit code to your workflow:

```yaml
name: AEGIS Security Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required for Code Scanning upload

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run AEGIS
        id: aegis
        uses: luciferizzzz/AEGIS@v1.6.0

      - name: Upload results to Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.aegis.outputs.sarif-file }}

      - name: Fail on high-or-worse findings
        if: steps.aegis.outputs.exit-code != '0'
        run: exit 1
```

The action's `exit-code` output is `0` when clean; `1` when findings reach the
`fail-on` threshold (default `high`). The scan step itself never fails so the
SARIF upload always runs — gate the build in a separate step like above.

All inputs are optional:

| Input | Default | Description |
|-------|---------|-------------|
| `target` | `.` | Path to scan (file or directory) |
| `fail-on` | `high` | Exit-code policy (`auto`/`never`/`critical`/`high`/`medium`/`low`/`info`) |
| `min-severity` | `info` | Only report findings at/above this severity |
| `sarif-file` | `aegis-results.sarif` | Where the SARIF report is written |
| `version` | `main` | AEGIS git ref/tag to install (e.g. `v1.6.0`) |
| `config` | *(empty)* | Optional `aegis.yaml` path |

Outputs: `sarif-file` and `exit-code`.

### Manual GitHub Actions workflow (full example)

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

## Pre-commit Hook

Run AEGIS automatically before every commit. Add this to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/luciferizzzz/AEGIS
    rev: v1.6.0  # use the latest tag
    hooks:
      - id: aegis
```

Then install the hook:

```bash
pre-commit install
```

AEGIS will now scan staged files on every `git commit`. The commit is
blocked if any finding at **high** severity or above is detected.

### Customizing the hook

Override the default `--fail-on high` threshold via `args`:

```yaml
repos:
  - repo: https://github.com/luciferizzzz/AEGIS
    rev: v1.6.0
    hooks:
      - id: aegis
        args: ["--fail-on", "medium"]  # fail on medium or worse
```

Or run only specific layers:

```yaml
repos:
  - repo: https://github.com/luciferizzzz/AEGIS
    rev: v1.6.0
    hooks:
      - id: aegis
        args: ["--layer", "secrets", "--fail-on", "critical"]
```

### Local hook (from cloned repo)

If you have AEGIS cloned locally:

```yaml
repos:
  - repo: https://github.com/luciferizzzz/AEGIS
    rev: main  # or any branch / tag
    hooks:
      - id: aegis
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
│    ├── core/baseline.py  baseline save/load/compare │
│    └── core/reporter.py  text / JSON / SARIF / HTML │
│                                                     │
│  layers/base.py         abstract BaseLayer          │
│    ├── layers/secrets.py        Layer 1              │
│    ├── layers/dependencies.py   Layer 2              │
│    ├── layers/patterns.py       Layer 3              │
│    ├── layers/configuration.py  Layer 4              │
│    └── layers/infrastructure.py Layer 5              │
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
- [x] **Phase 2c** (v1.3.0): Layer 4 — configuration (debug mode, CORS,
      TLS verification, session/CSRF hardening, exposure defaults, JWT alg)
- [x] **Phase 2d** (v1.4.0): Layer 5 — infrastructure (Docker, Kubernetes,
      GitHub Actions, Terraform/CloudFormation)
- [x] **Phase 2e** (v1.5.0): Pre-commit hook integration, `aegis-scan` entry point
- [x] **Phase 2f** (v1.6.0): GitHub Action (`action.yaml`) — SARIF to Code Scanning
- [x] **Phase 2g** (v1.7.0): HTML report — shareable single-file output for stakeholders
- [x] **Phase 2h** (v1.8.0): Baseline & diff mode — save snapshots, report new findings only, fail CI on regression
- [ ] **Phase 3**: Advanced risk scoring, OWASP Top 10 mapping, NIST CSF mapping, SOC 2 mapping,
      GitHub Action marketplace release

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
