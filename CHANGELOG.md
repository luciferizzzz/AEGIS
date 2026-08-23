# Changelog

All notable changes to AEGIS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-08-23

### Added

- **Layer 3: Code Patterns** — new `code-patterns` layer detecting dangerous
  constructs in source files (`layers/patterns.py`):
  - **SQL injection** — f-string interpolation, `.format()`, string
    concatenation, `%` formatting, and JS template literals used to build
    queries.
  - **XSS** — `dangerouslySetInnerHTML`, `.innerHTML =`, `document.write`,
    Vue `v-html=`, Flask `render_template_string()` with a variable.
  - **Insecure deserialization** — `pickle`/`cPickle`/`marshal` loads, unsafe
    `yaml.load()` (without Safe/Full/Base loader), PHP `unserialize()`,
    Java `ObjectInputStream`.
  - **Dynamic code execution** — bare `eval()` / `exec()` (safe variants such
    as `ast.literal_eval` and method calls like `model.eval()` are ignored).
  - **Command injection** — `os.system`, `os.popen`, `subprocess` with
    `shell=True`.
- Source-file filter: the layer only scans code extensions (`.py`, `.js`,
  `.ts`, `.jsx`, `.tsx`, `.php`, `.java`, `.go`, …) to keep false positives low.
- 40 new unit tests covering every pattern family, safe-code negatives,
  extension filtering, excluded dirs, config awareness, and registry wiring.

### Tests

- Grew from 72 to 112 tests.

## [1.1.0] - 2026-08-22

### Added

- **YAML configuration support** — new `aegis scan --config aegis.yaml` option;
  config controls excluded directories, max scanned file size, enabled layers,
  and reporting behavior (`core/config.py`).
- **`aegis init` command** — generates a commented example `aegis.yaml`.
- **SARIF 2.1.0 output** — `--format sarif` produces GitHub Code Scanning
  compatible reports with rule metadata, security severity, and locations.
- **`--fail-on SEVERITY|never|auto`** — CI-friendly exit code policy; fail the
  build only when findings reach a chosen severity threshold.
- **`--min-severity SEVERITY`** — filter report output by severity threshold,
  settable via CLI or `reporting.min_severity` in config.
- **New secret patterns** (Layer 1): OpenAI API keys, Anthropic API keys,
  Stripe live keys, SendGrid API keys, Twilio API keys, Discord bot tokens,
  npm tokens, PyPI upload tokens, GitHub fine-grained PATs, and database URLs
  with embedded credentials.
- **Config-aware layers** — `BaseLayer` now accepts a config dict and exposes
  `excludes`, `max_file_size`, and safe `_read_text()` helper honoring size limits.
- New vulnerable packages added to the offline dependency database: `lodash`,
  `jinja2`, `pyyaml`.

### Changed

- Secrets detection for GitHub tokens broadened to cover all token prefixes
  (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) plus fine-grained PATs.
- Database URL detection now requires embedded credentials to reduce false
  positives on plain local connection strings.
- JSON output now includes `"tool": "aegis"` and `"version"` fields.
- Dependency audit skips malformed/non-dict entries in `package-lock.json`
  instead of crashing.

### Fixed

- Files larger than the configured `max_file_size` are now skipped during
  scanning (previously the setting existed in config but was never applied).
- Misaligned indentation in `package-lock.json` vulnerable-version check.

### Tests

- Grew from 39 to 72 tests: config loading/merging, SARIF structure,
  `--fail-on` policies, `--min-severity` filtering, `aegis init`, new secret
  patterns, config-aware layer behavior.

## [0.1.0] - 2026-08-18

### Added

- Initial MVP ("Phase 1") built by Project 001.
- **Layer 1: Secrets Detection** — AWS, GitHub, Google, Slack, JWTs, private
  keys, passwords, generic API keys, connection strings.
- **Layer 2: Dependency Audit** — unpinned versions and known-vulnerable
  versions across `requirements.txt`, `package-lock.json`, `pyproject.toml`.
- Weighted risk scoring engine (`score = 10 - weighted/max * 10`).
- Text and JSON reporters with ANSI colors.
- Click-based CLI: `aegis scan`, `aegis layers`.
- GitHub Actions test workflow (pytest + ruff + mypy) on Python 3.10/3.12/3.14.
- 39 unit tests.

[1.2.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.2.0
[1.1.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.1.0
[0.1.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v0.1.0
