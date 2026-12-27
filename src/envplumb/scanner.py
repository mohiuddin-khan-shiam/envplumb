"""Polyglot source-code environment variable usage scanner."""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Iterable
from pathlib import Path

from envplumb.models import Finding, Report, ScanReference, Severity

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "coverage",
    }
)

PYTHON_EXTS = frozenset({".py", ".pyi"})
JS_TS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
GO_EXTS = frozenset({".go"})
RUST_EXTS = frozenset({".rs"})
SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".envrc"})

_SHELL_BUILTINS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "PWD",
        "OLDPWD",
        "IFS",
        "TERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "TMPDIR",
        "TEMP",
        "TMP",
        "UID",
        "EUID",
        "GID",
        "PPID",
        "PID",
        "RANDOM",
        "SECONDS",
        "LINENO",
        "BASH",
        "BASH_SOURCE",
        "BASH_VERSION",
        "FUNCNAME",
        "REPLY",
        "OPTARG",
        "OPTIND",
        "PIPESTATUS",
        "PS1",
        "PS2",
        "PS4",
        "SHLVL",
        "HOSTNAME",
        "HOSTTYPE",
        "OSTYPE",
        "MACHTYPE",
        "COLUMNS",
        "LINES",
        "DISPLAY",
        "CI",
        "GITHUB_ACTIONS",
        "GITHUB_WORKSPACE",
        "GITHUB_STEP_SUMMARY",
        "RUNNER_TEMP",
        "NO_COLOR",
        "TERM_PROGRAM",
    }
)

_JS_PATTERNS = (
    re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"""\bprocess\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"""),
    re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"""\bimport\.meta\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"""),
)

_GO_PATTERNS = (
    re.compile(r"""\bos\.Getenv\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
    re.compile(r"""\bos\.LookupEnv\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
)

_RUST_PATTERNS = (
    re.compile(r"""\benv::var(?:_os)?\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)"""),
    re.compile(r"""\b(?:std::)?(?:option_)?env!\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*(?:,|\))"""),
)

_SHELL_PRINTENV_RE = re.compile(r"\bprintenv\s+([A-Z_][A-Z0-9_]{1,})\b")
_SHELL_VAR_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]{2,})(?:[^}]*)\}|\$([A-Z_][A-Z0-9_]{2,})\b")
_SHELL_EXPORT_RE = re.compile(r"^\s*export\s+([A-Z_][A-Z0-9_]{2,})=")


def is_binary_file(path: Path) -> bool:
    """Return True if ``path`` appears to be a binary file."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def iter_source_files(paths: Iterable[str | Path]) -> list[Path]:
    """Recursively collect scannable source files, skipping ignored dirs and binaries."""
    files: list[Path] = []
    seen: set[Path] = set()
    supported = PYTHON_EXTS | JS_TS_EXTS | GO_EXTS | RUST_EXTS | SHELL_EXTS

    for raw in paths:
        target = Path(raw)
        if not target.exists():
            continue
        if target.is_file():
            resolved = target.resolve()
            if (
                resolved not in seen
                and target.suffix.lower() in supported
                and not is_binary_file(target)
            ):
                seen.add(resolved)
                files.append(target)
            continue

        for root, dirs, filenames in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            root_path = Path(root)
            for filename in sorted(filenames):
                file_path = root_path / filename
                ext = file_path.suffix.lower()
                if ext not in supported and filename != ".envrc":
                    continue
                resolved = file_path.resolve()
                if resolved in seen or is_binary_file(file_path):
                    continue
                seen.add(resolved)
                files.append(file_path)

    return files


class _PythonEnvVisitor(ast.NodeVisitor):
    """AST visitor extracting Python environment variable reads."""

    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self.references: list[ScanReference] = []
        self._os_aliases: set[str] = set()
        self._getenv_aliases: set[str] = set()
        self._environ_aliases: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "os":
                self._os_aliases.add(alias.asname or "os")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "os":
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name == "getenv":
                    self._getenv_aliases.add(local)
                elif alias.name == "environ":
                    self._environ_aliases.add(local)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        key = _first_str_arg(node)
        if key is not None:
            expr = _extract_env_call_expr(
                node.func,
                os_aliases=self._os_aliases,
                getenv_aliases=self._getenv_aliases,
                environ_aliases=self._environ_aliases,
            )
            if expr is not None:
                self.references.append(
                    ScanReference(
                        key=key,
                        file=self.file_path,
                        line=node.lineno,
                        language="python",
                        expression=expr,
                    )
                )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            key = node.slice.value
            if _is_environ_expr(
                node.value,
                os_aliases=self._os_aliases,
                environ_aliases=self._environ_aliases,
            ):
                self.references.append(
                    ScanReference(
                        key=key,
                        file=self.file_path,
                        line=node.lineno,
                        language="python",
                        expression="os.environ[]",
                    )
                )
        self.generic_visit(node)


def _first_str_arg(node: ast.Call) -> str | None:
    if not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _is_os_expr(expr: ast.expr, os_aliases: set[str]) -> bool:
    return isinstance(expr, ast.Name) and expr.id in (os_aliases or {"os"})


def _is_environ_expr(
    expr: ast.expr,
    *,
    os_aliases: set[str],
    environ_aliases: set[str],
) -> bool:
    if isinstance(expr, ast.Name) and expr.id in environ_aliases:
        return True
    return (
        isinstance(expr, ast.Attribute)
        and expr.attr == "environ"
        and _is_os_expr(expr.value, os_aliases)
    )


def _extract_env_call_expr(
    func: ast.expr,
    *,
    os_aliases: set[str],
    getenv_aliases: set[str],
    environ_aliases: set[str],
) -> str | None:
    if isinstance(func, ast.Name) and func.id in getenv_aliases:
        return "getenv()"
    if isinstance(func, ast.Attribute):
        if func.attr == "getenv" and _is_os_expr(func.value, os_aliases):
            return "os.getenv()"
        if func.attr in ("get", "setdefault", "pop") and _is_environ_expr(
            func.value,
            os_aliases=os_aliases,
            environ_aliases=environ_aliases,
        ):
            return f"os.environ.{func.attr}()"
    return None


def _strip_c_style_comments(source: str) -> str:
    """Replace // and /* ... */ comments with spaces, preserving newlines and strings."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_quote: str | None = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            out.append("  ")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            out.append("  ")
            i += 2
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
        out.append(ch)
        i += 1

    return "".join(out)


def scan_file(
    path: str | Path,
    *,
    known_keys: set[str] | None = None,
) -> tuple[list[ScanReference], list[Finding]]:
    """Scan a single source file for environment variable references."""
    file_path = Path(path)
    file_str = str(file_path)
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [
            Finding(
                rule_id="EP032",
                severity=Severity.WARNING,
                message=f"Could not read source file: {exc}",
                file=file_str,
            )
        ]

    ext = file_path.suffix.lower()
    if ext in PYTHON_EXTS:
        return _scan_python(content, file_str)
    if ext in JS_TS_EXTS:
        return _scan_regex_language(
            content, file_str, "javascript", _JS_PATTERNS, "process.env"
        ), []
    if ext in GO_EXTS:
        return _scan_regex_language(content, file_str, "go", _GO_PATTERNS, "os.Getenv"), []
    if ext in RUST_EXTS:
        return _scan_regex_language(content, file_str, "rust", _RUST_PATTERNS, "env::var"), []
    if ext in SHELL_EXTS or file_path.name == ".envrc":
        return _scan_shell(content, file_str, known_keys=known_keys), []
    return [], []


def _scan_python(content: str, file_str: str) -> tuple[list[ScanReference], list[Finding]]:
    try:
        tree = ast.parse(content, filename=file_str)
    except SyntaxError as exc:
        return [], [
            Finding(
                rule_id="EP032",
                severity=Severity.WARNING,
                message=f"Could not parse Python AST: {exc.msg}",
                file=file_str,
                line=exc.lineno,
            )
        ]
    visitor = _PythonEnvVisitor(file_str)
    visitor.visit(tree)
    return visitor.references, []


def _scan_regex_language(
    content: str,
    file_str: str,
    language: str,
    patterns: tuple[re.Pattern[str], ...],
    default_expr: str,
) -> list[ScanReference]:
    cleaned = _strip_c_style_comments(content)
    refs: list[ScanReference] = []
    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        for pattern in patterns:
            for match in pattern.finditer(line):
                refs.append(
                    ScanReference(
                        key=match.group(1),
                        file=file_str,
                        line=line_no,
                        language=language,
                        expression=default_expr,
                    )
                )
    return refs


def _scan_shell(
    content: str,
    file_str: str,
    *,
    known_keys: set[str] | None = None,
) -> list[ScanReference]:
    refs: list[ScanReference] = []
    known = known_keys or set()

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        # Strip inline comment (best effort)
        line = re.sub(r"\s+#.*$", "", raw_line)

        export_match = _SHELL_EXPORT_RE.match(line)
        if export_match:
            key = export_match.group(1)
            if key not in _SHELL_BUILTINS:
                refs.append(
                    ScanReference(
                        key=key,
                        file=file_str,
                        line=line_no,
                        language="shell",
                        expression="export",
                    )
                )

        for match in _SHELL_PRINTENV_RE.finditer(line):
            key = match.group(1)
            if key not in _SHELL_BUILTINS:
                refs.append(
                    ScanReference(
                        key=key,
                        file=file_str,
                        line=line_no,
                        language="shell",
                        expression="printenv",
                    )
                )

        for match in _SHELL_VAR_RE.finditer(line):
            key = match.group(1) or match.group(2)
            if not key or key in _SHELL_BUILTINS:
                continue
            # Include uppercase vars if known OR clearly env-style (contains underscore)
            if key in known or "_" in key:
                refs.append(
                    ScanReference(
                        key=key,
                        file=file_str,
                        line=line_no,
                        language="shell",
                        expression="$VAR",
                    )
                )

    return refs


def scan_paths(
    paths: Iterable[str | Path],
    *,
    declared_keys: set[str] | None = None,
) -> tuple[list[ScanReference], Report]:
    """Scan source paths and reconcile discovered usages against ``declared_keys``."""
    files = iter_source_files(paths)
    all_refs: list[ScanReference] = []
    findings: list[Finding] = []

    for file_path in files:
        file_refs, file_findings = scan_file(file_path, known_keys=declared_keys)
        all_refs.extend(file_refs)
        findings.extend(file_findings)

    used_keys = {ref.key for ref in all_refs}
    declared = declared_keys or set()
    undocumented: list[str] = []
    unused: list[str] = []

    if declared_keys is not None:
        # Report undocumented variables referenced in code (first occurrence per key)
        first_seen: dict[str, ScanReference] = {}
        for ref in all_refs:
            if ref.key not in declared and ref.key not in first_seen:
                first_seen[ref.key] = ref

        for key in sorted(first_seen):
            ref = first_seen[key]
            undocumented.append(key)
            findings.append(
                Finding(
                    rule_id="EP030",
                    severity=Severity.WARNING,
                    message=(
                        f"Undocumented environment variable '{key}' referenced via "
                        f"{ref.expression} ({ref.language})."
                    ),
                    file=ref.file,
                    line=ref.line,
                    key=key,
                    hint="Declare this key in your .env.schema.json or .env file.",
                )
            )

        # Report dead/unused declared variables
        for key in sorted(declared - used_keys):
            unused.append(key)
            findings.append(
                Finding(
                    rule_id="EP031",
                    severity=Severity.WARNING,
                    message=f"Declared environment variable '{key}' is unused in scanned sources.",
                    key=key,
                    hint="Remove it if obsolete or verify dynamic references.",
                )
            )

    summary = {
        "files_scanned": len(files),
        "references_found": len(all_refs),
        "unique_used_keys": sorted(used_keys),
        "undocumented_keys": undocumented,
        "unused_keys": unused,
    }
    return all_refs, Report(command="scan", findings=findings, summary=summary)
