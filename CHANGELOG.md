# Changelog

All notable changes to AEGIS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.8.0] - 2026-09-07

### Added

- **Baseline & diff mode** — save a scan snapshot as a JSON baseline file and
  compare future scans against it to surface only new/changed findings.
  - `--save-baseline baseline.json` writes the full scan result (risk score +
    all findings) to a JSON file for later comparison.
  - `--baseline baseline.json` compares the current scan against the saved
    baseline and outputs only findings not present in the baseline. A
    "Baseline diff" summary header shows score movement, new/removed counts,
    and regression status.
  - `--fail-on regression` exits non-zero when the current risk score is
    lower than the baseline score — designed for CI gates that want to catch
    security posture degradation.
  - Baseline files include `tool`, `version`, `score`, `findings` (with stable
    fingerprints based on layer + title + file + line), and `layers_run`.

## [1.7.0] - 2026-09-02

### Added

- **HTML report** — new `--format html` output that renders a self-contained,
  shareable security report. Perfect for PMs and non-technical stakeholders who
  don't read terminal/JSON/SARIF output.
  - Single-file output with inline CSS, no external assets — just redirect to a
    file and open in any browser: `aegis scan --format html . > report.html`.
  - Color-coded risk score gauge (Healthy/Fair/Poor/Bad), severity summary
    chips, and per-severity finding cards with location, layer, evidence, and
    fix suggestions.
  - Honors `--min-severity` and `--no-evidence` like other formats.
  - All user-facing text is ASCII-safe to avoid encoding issues on Windows
    consoles; findings are HTML-escaped to prevent output injection.

## [1.6.0] - 2026-08-27

### Added

- **GitHub Action** — new composite action (`action.yaml`) wrapping
  `aegis scan --format sarif --fail-on high`. Drop into any repository and
  upload the SARIF output straight to GitHub Code Scanning (compatible since
  v1.1.0). Zero network calls from AEGIS itself — scanning stays local-first.
  - Configurable inputs: `target`, `fail-on`, `min-severity`, `sarif-file`,
    `version`, `config`.
  - Outputs `sarif-file` and `exit-code` so workflows can fail the build on
    findings after uploading the report.
  - Publishable to the GitHub Action Marketplace (README usage example +
    `branding` metadata included).

## [1.5.0] - 2026-08-26

### Added

- **Pre-commit hook** — AEGIS now integrates with the
  [pre-commit](https://pre-commit.com/) framework. Add `repo: AEGIS` and
  `id: aegis` to your `.pre-commit-config.yaml` to run a security scan before
  every commit. Default threshold is `--fail-on high`; override via `args`.
  Hook only scans staged files for fast feedback.
- **`aegis-scan` CLI entry point** — new console script for pre-commit hook
  integration.

## [1.4.0] - 2026-08-25

### Added

- **Layer 5: Infrastructure** — new `infrastructure` layer detecting insecure
  infrastructure across Docker, Kubernetes, GitHub Actions, and Terraform/CloudFormation:
  - **Docker security** — running as root (no USER directive), unpinned/`latest`
    image tags, unnecessary EXPOSE, COPY/ADD of secret files, missing HEALTHCHECK,
    privileged mode, Docker socket mounting.
  - **Kubernetes misconfigurations** — privileged containers, Docker socket mounts,
    `allowPrivilegeEscalation: true`, `hostPID`/`hostNetwork` enabled, Secrets
    with base64 data.
  - **GitHub Actions** — unpinned action tags (v1/main/master), script injection
    via `${{ github.event.* }}` / `${{ inputs.* }}` expressions in `run` steps.
  - **Terraform / CloudFormation** — hard-coded AWS access keys (`AKIA*`),
    S3 bucket public ACLs, IAM admin wildcard policies.
- Smart file classification: Dockerfiles by name, `.tf`/`.tfvars` for Terraform,
  Kubernetes manifests detected via `apiVersion`/`kind` markers in YAML, GitHub
  Actions via `.github/workflows/` path.
- 49 new unit tests covering every pattern family, safe-code negatives, file
  filtering, excluded dirs, line numbers/evidence, registry wiring, and config
  awareness.

### Tests

- Grew from 161 to 210 tests.

## [1.3.0] - 2026-08-24

### Added

- **Layer 4: Configuration** — new `configuration` layer detecting insecure
  application configuration across config files (`.yaml`, `.yml`, `.json`,
  `.toml`, `.ini`, `.cfg`, `.conf`, `.properties`, `.xml`), dotfiles
  (`.env*`, `.gitconfig`), and framework source files (`layers/configuration.py`):
  - **Debug mode enabled** — Flask `app.run(debug=True)`, Django-style
    `DEBUG = True`, `FLASK_DEBUG=1`, and `debug: true` in YAML/JSON configs.
  - **CORS misconfiguration** — wildcard `Access-Control-Allow-Origin`,
    Express `cors({ origin: '*' | true })`, flask-cors/FastAPI wildcard
    origin lists, Django `CORS_ALLOW_ALL_ORIGINS`, Spring
    `allowedOrigins("*")`.
  - **Disabled TLS verification** — requests `verify=False`,
    Node `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`,
    Go `InsecureSkipVerify: true`, `ssl.CERT_NONE`, and config keys such as
    `verify_ssl: false` / `sslVerify = false`.
  - **Auth/session hardening switched off** — CSRF disabled
    (`WTF_CSRF_ENABLED = False`), insecure session cookies
    (`SESSION_COOKIE_SECURE/HTTPONLY = False`, `SAMESITE = 'None'`),
    and config-file equivalents.
  - **Exposure / insecure defaults** — Django `ALLOWED_HOSTS = ['*']`,
    Spring Boot actuator fully exposed, services bound to `0.0.0.0`.
  - **Unsafe JWT algorithms** — `alg: none` / `algorithms=["none"]`.
- Source-file + config-file filter: the layer only scans configuration
  extensions, `.env*`/`.gitconfig` dotfiles, and framework source extensions.
- 49 new unit tests covering every pattern family, safe-config negatives,
  file filtering, excluded dirs, line numbers/evidence, registry wiring,
  and config awareness.

### Tests

- Grew from 112 to 161 tests.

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

[1.7.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.7.0
[1.6.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.6.0
[1.5.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.5.0
[1.4.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.4.0
[1.3.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.3.0
[1.2.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.2.0
[1.1.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v1.1.0
[0.1.0]: https://github.com/luciferizzzz/AEGIS/releases/tag/v0.1.0
