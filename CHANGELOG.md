# Changelog

All notable changes to `envplumb` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Added
- Resilient `.env` parser (`envplumb.dotenv_parser`) supporting comments, inline comments preserving `#` inside quotes, `export KEY=VAL`, single/double quotes with escapes, multiline quoted values, blank lines, UTF-8 BOM, line-number preservation, and duplicate/malformed/unterminated diagnostics.
- Declarative `.env.schema.json` model and validator supporting 12 types (`str`, `int`, `float`, `bool`, `url`, `port`, `email`, `enum`, `regex`, `json`, `path`, `ip`), `required`, `required_in`, `default`, `min`/`max`, `choices`, `pattern`, `secret`, `deprecated`, `description`, and `example`.
- `envplumb init` safe schema inference with automatic secret detection and value stripping.
- Polyglot source-code usage scanner (`envplumb scan`) using Python `ast` and comment-aware regex extractors for JS/TS, Go, Rust, and Shell, reporting undocumented and unused variables.
- Secret-exposure guard (`envplumb guard`) with credential prefix rules (`EP101`–`EP108`), Shannon entropy scoring (`EP109`), placeholder filtering, inline `# envplumb: ignore` support, and `--staged` git diff scanning.
- Key-only drift comparison (`envplumb diff`) and documented `.env.example` generator (`envplumb example`).
- Five output formats: terminal (`text`), `json`, `github`, `markdown`, and `sarif` (2.1.0).
- Complete demo application under `examples/demo_app/` and CI/maintenance GitHub Actions workflows.
