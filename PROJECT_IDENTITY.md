# Project Identity

- **Project Name:** `envplumb`
- **Repository:** <https://github.com/mohiuddin-khan-shiam/envplumb>
- **Author / Maintainer:** S. M. Mohiuddin Khan Shiam
- **License:** MIT (`2026 S. M. Mohiuddin Khan Shiam`)
- **Runtime:** Python 3.10+ (zero mandatory third-party runtime dependencies)
- **Build System:** `hatchling` (`src/envplumb/` layout)
- **Tagline:** Declarative `.env` contract validator, polyglot source-code usage scanner, and secret-exposure guard for modern repositories.

## Scope & Design Principles

1. **Zero runtime dependencies:** Uses only the Python standard library so `envplumb` installs fast and works in restricted CI environments.
2. **Never leak secrets:** Raw secret values are masked in validator errors, guard alerts, diffs, schema inference, and example generation across every output format (`text`, `json`, `github`, `markdown`, `sarif`).
3. **Deterministic exit codes:** `0` clean, `1` warnings only, `2` errors or secret leaks.
4. **Honest documentation:** No fabricated benchmarks, adoption numbers, or unverified claims.
