# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability—especially any case where `envplumb` exposes a raw secret value in diagnostics, logs, diffs, generated schemas, or reports—please **do not** open a public issue.

Instead, report it privately through GitHub's **Private Vulnerability Reporting** feature on this repository (`https://github.com/mohiuddin-khan-shiam/envplumb/security/advisories/new`).

Please include:
- A minimal reproduction using **synthetic** placeholder values (never real credentials).
- The `envplumb` version and Python version.
- The command and output format (`text`, `json`, `github`, `markdown`, `sarif`) affected.

## Design Guarantees & Limitations

- `envplumb` masks matched secret values and never prints raw values in `validate`, `diff`, `guard`, `init`, or `example` outputs.
- `envplumb guard` is a lightweight static safeguard, not a replacement for dedicated enterprise secret-scanning platforms or credential rotation.
