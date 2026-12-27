# Contributing to `envplumb`

Thank you for your interest in improving `envplumb`!

## Development Setup

`envplumb` uses Python 3.10+ and [`uv`](https://docs.astral.sh/uv/) for dependency management:

```bash
uv sync --extra dev
```

## Quality Checks

Before opening a pull request, please ensure all checks pass:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run envplumb validate examples/demo_app/.env.sample -s examples/demo_app/.env.schema.json
uv run envplumb guard examples/
```

## Design Guidelines

1. **Zero runtime dependencies:** Core features must use only the Python standard library.
2. **Never expose secret values:** Any new rule, formatter, or command must mask sensitive values and include tests verifying raw secrets never appear in output.
3. **Synthetic test fixtures only:** Never commit real tokens or realistic raw secret literals; construct synthetic test strings dynamically in tests when testing prefix detectors.
4. **Strict typing:** Keep `mypy src` clean with strict mode enabled.

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Add focused tests for every behavioral change or bug fix.
3. Update `README.md` or `CHANGELOG.md` if CLI flags, rules, or schemas change.
4. Open a pull request describing the motivation, changes, and verification steps.
