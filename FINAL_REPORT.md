# `envplumb` v0.1.0 — Final Verification Report

- **Date:** 2026-12-27
- **Repository:** <https://github.com/mohiuddin-khan-shiam/envplumb>
- **License:** MIT (`2026 S. M. Mohiuddin Khan Shiam`)
- **Runtime:** Python 3.10+ (tested on CPython 3.12.13 via `uv`), zero mandatory third-party runtime dependencies.

## Implemented Components

| Module | Purpose |
| --- | --- |
| `src/envplumb/models.py` | `Severity`, `Finding`, `Report`, `EnvEntry`, `ParsedEnv`, `KeySpec`, `Schema`, `ScanReference`, `RuleInfo`, masking & placeholder utilities |
| `src/envplumb/rules.py` | Built-in rule registry (`EP001`–`EP003`, `EP010`–`EP017`, `EP030`–`EP032`, `EP050`–`EP053`, `EP101`–`EP109`) |
| `src/envplumb/dotenv_parser.py` | Resilient `.env` parser (comments, inline `#` preservation inside quotes, `export`, single/double quotes, escapes, multiline quoted values, UTF-8 BOM, line tracking, duplicate/malformed/unterminated diagnostics) |
| `src/envplumb/schema.py` | `.env.schema.json` loader/saver, 12-type validation primitives, safe type inference & secret stripping for `init` |
| `src/envplumb/validator.py` | Contract validator with `--env` profile support, `min`/`max`, `choices`, `pattern`, `allow_extra`, `deprecated`, and strict value masking |
| `src/envplumb/scanner.py` | Polyglot source scanner (Python `ast`, JS/TS, Go, Rust, Shell) skipping ignored dirs & binary files; reports undocumented and unused variables |
| `src/envplumb/guard.py` | Secret-exposure guard (prefix detectors `EP101`–`EP107`, generic credential assignments `EP108`, Shannon entropy `EP109`, placeholder allowlist, `# envplumb: ignore`, `--staged` git diff mode) |
| `src/envplumb/ops.py` | Key-only `.env` drift diff (`diff`) and safe `.env.example` generator (`example`) |
| `src/envplumb/reporters.py` | Formatters: `text` (ANSI-safe), `json`, `github`, `markdown`, `sarif` (2.1.0) |
| `src/envplumb/cli.py` | CLI entry point with `init`, `validate`, `scan`, `guard`, `diff`, `example`, `rules`, `--version` and deterministic exit codes (`0`/`1`/`2`) |

## Quality Checks (Executed Output)

```text
pytest:                       22 passed in 1.83s (exit 0)
ruff check .:                 All checks passed! (exit 0)
ruff format --check .:        26 files already formatted (exit 0)
mypy src (strict):            Success: no issues found in 12 source files (exit 0)
```

## CLI Verification on `examples/demo_app/` & Self-Check

| Command | Output | Exit Code |
| --- | --- | ---: |
| `envplumb --version` | `envplumb 0.1.0` | `0` |
| `envplumb validate examples/demo_app/.env.sample -s examples/demo_app/.env.schema.json --env dev` | `[OK] envplumb validate: no issues found.` | `0` |
| `envplumb validate examples/demo_app/.env.sample -s examples/demo_app/.env.schema.json --env prod` | `[OK] envplumb validate: no issues found.` | `0` |
| `envplumb scan examples/demo_app -s examples/demo_app/.env.schema.json` | `[OK] envplumb scan: no issues found.` | `0` |
| `envplumb guard examples/` | `[OK] envplumb guard: no issues found.` | `0` |
| `envplumb guard examples/ README.md src/ tests/` | `[OK] envplumb guard: no issues found.` | `0` |
| `envplumb diff examples/demo_app/.env.sample examples/demo_app/.env.example` | `[OK] envplumb diff: no issues found.` | `0` |
| `envplumb example examples/demo_app/.env.schema.json` | Documented `.env.example` emitted to stdout | `0` |
| `envplumb rules` | Built-in rule catalog printed | `0` |

## Refinements Made During Verification

1. Fixed placeholder matching in `models.py` so non-placeholder secrets containing substrings like `NotPlaceholder` are not skipped by `EP108`.
2. Updated `EP108` regexes in `guard.py` to capture `${VAR}`, `{{VAR}}`, and `<TOKEN>` templates intact so they are properly recognized as placeholders.
3. Refined `guard.py` heuristics to skip Python/JS code expressions (`re.compile(...)`, type annotations, template interpolations like `{pw}\n`) and `*_RE` regex constants, eliminating false positives during repository self-scanning (`envplumb guard examples/ README.md src/ tests/` passes with 0 errors and 0 warnings).

## Known Limitations

- `envplumb scan` uses Python `ast` for `.py`/`.pyi` files and comment-aware regex extractors for JS/TS, Go, Rust, and Shell; dynamically constructed variable names (e.g., `os.getenv(prefix + "_KEY")`) are not statically resolved.
- `envplumb guard` is a lightweight static check and does not replace dedicated secret-scanning platforms or key rotation workflows.
- `uv.lock` was generated locally by `uv sync --extra dev` during verification.
