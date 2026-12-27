"""Secret-exposure guard with pattern rules and Shannon entropy scoring."""

from __future__ import annotations

import math
import os
import re
import subprocess
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from envplumb.models import Finding, Report, Severity, is_placeholder, mask_value
from envplumb.scanner import SKIP_DIRS, is_binary_file

DEFAULT_ENTROPY_THRESHOLD = 4.2
_MIN_ENTROPY_LEN = 20
_IGNORE_PRAGMA = "envplumb: ignore"

_SECRET_PREFIX_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("EP101", "AWS access key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    (
        "EP102",
        "GitHub personal access token",
        re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    (
        "EP104",
        "Anthropic API key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
    ),
    (
        "EP103",
        "OpenAI API key",
        re.compile(r"\b(sk-(?!ant-|live_|test_)[A-Za-z0-9_-]{20,})\b"),
    ),
    (
        "EP105",
        "Slack token",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    (
        "EP106",
        "Stripe live API key",
        re.compile(r"\b([rs]k_live_[A-Za-z0-9]{16,})\b"),
    ),
    (
        "EP107",
        "Private key PEM header",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)"),
    ),
)

_CREDENTIAL_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z_][A-Za-z0-9_-]*
       (?:password|passwd|pwd|secret|token|api_?key|apikey|access_?key|private_?key|client_?secret|auth_?token)
       [A-Za-z0-9_-]*)
    \s*[:=]\s*
    (?:"([^"\n]+)"|'([^'\n]+)'|(\$\{[^}\n]+\}|\{\{[^}\n]+\}\}|<[^>\n]+>|[^\s#;,]+))
    """
)

# Bare `password=...` / `token=...` etc.
_EXACT_CREDENTIAL_ASSIGN_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])
    (password|passwd|pwd|secret|token|api_?key|apikey|access_?key|private_?key|client_?secret|auth_?token)
    \s*[:=]\s*
    (?:"([^"\n]+)"|'([^'\n]+)'|(\$\{[^}\n]+\}|\{\{[^}\n]+\}\}|<[^>\n]+>|[^\s#;,]+))
    """
)

_GENERAL_ENV_ASSIGN_RE = re.compile(
    r"""^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*[:=]\s*(?:"([^"\n]+)"|'([^'\n]+)'|([^\s#]+))"""
)

_CODE_CALL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\(")
_TYPE_ANNOT_RE = re.compile(
    r"^(?:tuple|list|dict|set|frozenset|Sequence|Iterable|Optional|Union)\["
)
_TEMPLATE_IDENT_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_.]*\}(?:\\[nrt])*$")


def shannon_entropy(value: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def scan_line_for_secrets(
    line: str,
    *,
    file_path: str,
    line_no: int,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> list[Finding]:
    """Inspect a single line for secret exposure without echoing raw secrets."""
    if _IGNORE_PRAGMA in line:
        return []

    findings: list[Finding] = []
    matched_prefix = False

    # 1. Known high-confidence credential prefix rules
    for rule_id, label, pattern in _SECRET_PREFIX_RULES:
        for match in pattern.finditer(line):
            secret = match.group(1)
            if rule_id != "EP107" and is_placeholder(secret):
                continue
            matched_prefix = True
            masked = (
                "<PEM header redacted>"
                if rule_id == "EP107"
                else mask_value(secret, reveal_edges=True)
            )
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=Severity.ERROR,
                    message=f"Potential {label} detected ({masked}).",
                    file=file_path,
                    line=line_no,
                    hint="Remove the secret immediately, rotate it, and use a placeholder value.",
                )
            )

    if matched_prefix:
        return findings

    # 2. Generic credential assignments (password=, token=, api_key=, etc.)
    seen_keys: set[str] = set()
    for regex in (_CREDENTIAL_ASSIGN_RE, _EXACT_CREDENTIAL_ASSIGN_RE):
        for match in regex.finditer(line):
            key = match.group(1)
            if key in seen_keys:
                continue
            value = match.group(2) or match.group(3) or match.group(4) or ""
            if _should_skip_assignment_value(value):
                continue
            seen_keys.add(key)
            findings.append(
                Finding(
                    rule_id="EP108",
                    severity=Severity.ERROR,
                    message=(
                        f"Potential hardcoded credential assigned to '{key}' ({mask_value(value)})."
                    ),
                    file=file_path,
                    line=line_no,
                    key=key,
                    hint="Replace with a placeholder (e.g. changeme, <TOKEN>, or ${VAR}).",
                )
            )

    # 3. Shannon entropy scoring on uppercase env-style assignments
    if not seen_keys:
        env_match = _GENERAL_ENV_ASSIGN_RE.match(line)
        if env_match:
            key = env_match.group(1)
            value = env_match.group(2) or env_match.group(3) or env_match.group(4) or ""
            if (
                not key.endswith("_RE")
                and len(value) >= _MIN_ENTROPY_LEN
                and not _should_skip_entropy_value(value)
                and shannon_entropy(value) >= entropy_threshold
            ):
                entropy = shannon_entropy(value)
                findings.append(
                    Finding(
                        rule_id="EP109",
                        severity=Severity.WARNING,
                        message=(
                            f"High-entropy value ({entropy:.2f} bits/char) assigned to '{key}' "
                            f"({mask_value(value)})."
                        ),
                        file=file_path,
                        line=line_no,
                        key=key,
                        hint=(
                            "Verify this is not a real credential; use a placeholder or "
                            "add '# envplumb: ignore'."
                        ),
                    )
                )

    return findings


def _should_skip_assignment_value(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 4:
        return True
    if is_placeholder(stripped):
        return True
    # Skip Python/JS template interpolations like {pw} or {token}\n
    if _TEMPLATE_IDENT_RE.match(stripped.rstrip("\"'")):
        return True
    # Skip obvious code references, calls, type annotations, and env lookups
    if stripped.startswith(
        ("os.", "process.env", "env.", "env::", "import.meta", "settings.", "config.", "self.")
    ):
        return True
    if _CODE_CALL_RE.match(stripped) or _TYPE_ANNOT_RE.match(stripped):
        return True
    if stripped.endswith((")", "]", ":")):
        return True
    # Skip URLs pointing to example/local domains without real credentials
    if "://" in stripped and any(
        d in stripped.lower() for d in ("example.com", "example.org", "localhost", "127.0.0.1")
    ):
        return True
    # Skip JSON schema / descriptive prose fragments
    return stripped.lower() in {"str", "string", "secret", "password", "token", "bool", "int"}


def _should_skip_entropy_value(value: str) -> bool:
    stripped = value.strip()
    if is_placeholder(stripped):
        return True
    if _CODE_CALL_RE.match(stripped) or _TYPE_ANNOT_RE.match(stripped):
        return True
    if stripped.startswith(("http://", "https://")):
        return True
    # Likely a filesystem path
    return "/" in stripped and " " not in stripped and stripped.count("/") >= 2


def _iter_guard_files(paths: Iterable[str | Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            continue
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen and not is_binary_file(target):
                seen.add(resolved)
                files.append(target)
            continue

        for root, dirs, filenames in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            root_path = Path(root)
            for filename in sorted(filenames):
                file_path = root_path / filename
                resolved = file_path.resolve()
                if resolved in seen or is_binary_file(file_path):
                    continue
                seen.add(resolved)
                files.append(file_path)
    return files


def guard_paths(
    paths: Iterable[str | Path],
    *,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> Report:
    """Scan arbitrary files or directories for exposed secrets."""
    files = _iter_guard_files(paths)
    findings: list[Finding] = []

    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_str = str(file_path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            findings.extend(
                scan_line_for_secrets(
                    line,
                    file_path=file_str,
                    line_no=line_no,
                    entropy_threshold=entropy_threshold,
                )
            )

    summary = {
        "mode": "paths",
        "files_scanned": len(files),
        "entropy_threshold": entropy_threshold,
    }
    return Report(command="guard", findings=findings, summary=summary)


def guard_staged(
    *,
    cwd: str | Path | None = None,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> Report:
    """Scan staged git diff additions for exposed secrets.

    Falls back gracefully with an informational report if git is unavailable
    or the directory is not a git repository.
    """
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--unified=0", "--no-color"],
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        return Report(
            command="guard",
            findings=[
                Finding(
                    rule_id="EP109",
                    severity=Severity.INFO,
                    message="git executable not found; skipping --staged scan.",
                )
            ],
            summary={"mode": "staged", "available": False, "lines_scanned": 0},
        )

    if result.returncode != 0:
        return Report(
            command="guard",
            findings=[
                Finding(
                    rule_id="EP109",
                    severity=Severity.INFO,
                    message="Not inside a git repository; skipping --staged scan.",
                )
            ],
            summary={"mode": "staged", "available": False, "lines_scanned": 0},
        )

    findings: list[Finding] = []
    current_file = "<staged>"
    current_line = 0
    lines_scanned = 0

    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for raw in result.stdout.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:]
            continue
        if raw.startswith("+++ /dev/null"):
            current_file = "/dev/null"
            continue
        hunk_match = hunk_re.match(raw)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added_line = raw[1:]
            lines_scanned += 1
            findings.extend(
                scan_line_for_secrets(
                    added_line,
                    file_path=current_file,
                    line_no=current_line,
                    entropy_threshold=entropy_threshold,
                )
            )
            current_line += 1

    summary = {
        "mode": "staged",
        "available": True,
        "lines_scanned": lines_scanned,
        "entropy_threshold": entropy_threshold,
    }
    return Report(command="guard", findings=findings, summary=summary)
