<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="envplumb logo" />
</p>

<h1 align="center">envplumb</h1>

<p align="center">
  <strong>Declarative <code>.env</code> contract validator, polyglot source-code usage scanner, and secret-exposure guard for modern repositories.</strong>
</p>

<p align="center">
  <a href="https://github.com/mohiuddin-khan-shiam/envplumb/actions/workflows/ci.yml"><img src="https://github.com/mohiuddin-khan-shiam/envplumb/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/mohiuddin-khan-shiam/envplumb/actions/workflows/maintenance.yml"><img src="https://github.com/mohiuddin-khan-shiam/envplumb/actions/workflows/maintenance.yml/badge.svg" alt="Maintenance" /></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/dependencies-zero%20runtime-brightgreen" alt="Zero runtime dependencies" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-informational" alt="License: MIT" /></a>
</p>

---

## Why `envplumb`?

Broken `.env` files cause silent production outages, undocumented environment variables confuse onboarding, and accidental secrets leak into `.env.example` or docs.

`envplumb` checks all three with **zero mandatory third-party runtime dependencies** and a strict **never-print-raw-secrets** guarantee across every command and output format.

## Features

- **Resilient `.env` parser:** Handles comments, inline comments (preserving `#` inside quotes), `export KEY=VAL`, single/double quotes with escapes, multiline quoted values, blank lines, UTF-8 BOM, line-number preservation, and duplicate/malformed/unterminated diagnostics.
- **Declarative `.env.schema.json` validator:** Validates 12 types (`str`, `int`, `float`, `bool`, `url`, `port`, `email`, `enum`, `regex`, `json`, `path`, `ip`), `required`, `required_in` profiles (`--env dev|staging|prod`), `min`/`max`, `choices`, `pattern`, `secret`, `deprecated`, and unknown extra keys.
- **Safe schema inference (`init`):** Generates `.env.schema.json` from an existing `.env` file while automatically inferring types and stripping raw secret values.
- **Polyglot source-code scanner (`scan`):** Uses Python `ast` for `.py` files (ignoring comments and docstrings) plus comment-aware extractors for JS/TS (`process.env`, `import.meta.env`), Go (`os.Getenv`, `os.LookupEnv`), Rust (`env::var`, `env!`, `option_env!`), and Shell (`$VAR`, `${VAR}`, `printenv`). Reports both undocumented and unused variables.
- **Secret-exposure guard (`guard`):** Detects known credential prefixes (AWS `AKIA`, GitHub `ghp_`/`github_pat_`, OpenAI `sk-`, Anthropic `sk-ant-`, Slack `xox*`, Stripe `sk_live_`, PEM private key headers, generic `password=`/`token=`) plus Shannon entropy scoring, with placeholder filtering and `--staged` git diff mode.
- **Key-only drift diff (`diff`) & `.env.example` generator (`example`):** Compares `.env` files strictly by key, emptiness, and inferred type (never printing values), and generates documented `.env.example` files with safe placeholders.
- **CI-native output formats:** `text` (ANSI-safe), `json`, `github` workflow annotations, `markdown` summaries, and `sarif` 2.1.0.

## Installation

```bash
# With uv
uv tool install git+https://github.com/mohiuddin-khan-shiam/envplumb.git

# Or from a local clone for development
git clone https://github.com/mohiuddin-khan-shiam/envplumb.git
cd envplumb
uv sync --extra dev
```

## Quick Start

Try `envplumb` against the included synthetic demo app in [`examples/demo_app/`](examples/demo_app/):

```bash
# 1. Validate a .env file against its declarative contract
envplumb validate examples/demo_app/.env.sample -s examples/demo_app/.env.schema.json --env dev

# 2. Scan source code for undocumented or unused variables
envplumb scan examples/demo_app -s examples/demo_app/.env.schema.json

# 3. Check examples/docs for accidentally committed secrets
envplumb guard examples/

# 4. Scan staged git additions before committing
envplumb guard --staged

# 5. Infer a safe schema from an existing .env file (secrets stripped)
envplumb init .env -o .env.schema.json

# 6. Generate a clean .env.example from a schema
envplumb example examples/demo_app/.env.schema.json -o .env.example

# 7. Compare two .env files by key, emptiness, and type (never prints values)
envplumb diff .env.dev .env.prod

# 8. List all built-in rules
envplumb rules
```

## Schema Example (`.env.schema.json`)

```json
{
  "version": "1",
  "allow_extra": false,
  "keys": {
    "APP_ENV": {
      "type": "enum",
      "required": true,
      "choices": ["dev", "staging", "prod"],
      "description": "Runtime deployment environment.",
      "example": "dev"
    },
    "APP_PORT": {
      "type": "port",
      "required": true,
      "min": 1024,
      "max": 65535,
      "default": 8080
    },
    "API_TOKEN": {
      "type": "str",
      "required_in": ["staging", "prod"],
      "secret": true,
      "example": "<YOUR_API_TOKEN>"
    }
  }
}
```

## Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | Clean — no warnings or errors |
| `1` | Warnings found (no errors) |
| `2` | Errors, secret leaks, or fatal CLI error (e.g. missing file / invalid schema) |

## Output Formats

Every check command (`validate`, `scan`, `guard`, `diff`) supports `--format`:

- `text` (default, respects `NO_COLOR` and `--no-color`)
- `json`
- `github` (`::error file=...,line=...::...`)
- `markdown` (ready for `$GITHUB_STEP_SUMMARY`)
- `sarif` (SARIF 2.1.0 for code scanning)

## Development

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [ROADMAP.md](ROADMAP.md), and [CHANGELOG.md](CHANGELOG.md).

## License

MIT © 2026 S. M. Mohiuddin Khan Shiam. See [LICENSE](LICENSE).
