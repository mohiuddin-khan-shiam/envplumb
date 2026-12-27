"""Resilient .env file parser with line tracking and safe diagnostics."""

from __future__ import annotations

import re
from pathlib import Path

from envplumb.models import EnvEntry, Finding, ParsedEnv, Severity

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_EXPORT_RE = re.compile(r"^export\s+")

_DOUBLE_QUOTE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
    "$": "$",
    "#": "#",
}


def parse_dotenv_file(path: str | Path) -> ParsedEnv:
    """Parse a ``.env`` file from disk into a :class:`ParsedEnv`."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8-sig")
    return parse_dotenv_string(content, path=str(file_path))


def parse_dotenv_string(content: str, path: str = "<string>") -> ParsedEnv:
    """Parse ``.env`` content preserving line numbers, quotes, and multiline values.

    Never echoes raw values in emitted findings.
    """
    parsed = ParsedEnv(path=path)
    lines = content.splitlines(keepends=True)
    total = len(lines)
    idx = 0
    seen_lines: dict[str, int] = {}

    while idx < total:
        line_no = idx + 1
        raw_line = lines[idx]
        stripped = raw_line.lstrip()

        # Skip blank lines and full-line comments
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        exported = False
        body = stripped
        export_match = _EXPORT_RE.match(body)
        if export_match:
            exported = True
            body = body[export_match.end() :]

        if "=" not in body:
            parsed.findings.append(
                Finding(
                    rule_id="EP002",
                    severity=Severity.ERROR,
                    message="Malformed .env entry: missing '=' separator.",
                    file=path,
                    line=line_no,
                    hint="Use KEY=VALUE syntax or prefix comments with '#'.",
                )
            )
            idx += 1
            continue

        raw_key, raw_rhs = body.split("=", 1)
        key = raw_key.strip()
        if not key or not _KEY_RE.match(key):
            parsed.findings.append(
                Finding(
                    rule_id="EP002",
                    severity=Severity.ERROR,
                    message="Malformed .env entry: invalid environment variable key name.",
                    file=path,
                    line=line_no,
                    hint="Keys must start with a letter or '_' and contain only [A-Za-z0-9_.-].",
                )
            )
            idx += 1
            continue

        rhs_trimmed = raw_rhs.lstrip(" \t")
        quoted = False
        value: str
        next_idx = idx + 1

        if rhs_trimmed.startswith(('"', "'")):
            quoted = True
            quote_char = rhs_trimmed[0]
            value, consumed, terminated = _parse_quoted_value(rhs_trimmed, lines, idx, quote_char)
            next_idx = idx + consumed
            if not terminated:
                parsed.findings.append(
                    Finding(
                        rule_id="EP003",
                        severity=Severity.ERROR,
                        message=f"Unterminated {quote_char} quote for key '{key}'.",
                        file=path,
                        line=line_no,
                        key=key,
                        hint=f"Add a closing {quote_char} quote.",
                    )
                )
        else:
            value = _parse_unquoted_value(rhs_trimmed)

        if key in seen_lines:
            parsed.findings.append(
                Finding(
                    rule_id="EP001",
                    severity=Severity.WARNING,
                    message=(
                        f"Duplicate key '{key}' (previously defined on line {seen_lines[key]})."
                    ),
                    file=path,
                    line=line_no,
                    key=key,
                    hint="Remove the redundant definition to avoid silent overrides.",
                )
            )
        else:
            seen_lines[key] = line_no

        parsed.entries.append(
            EnvEntry(
                key=key,
                value=value,
                line=line_no,
                raw_key=raw_key,
                quoted=quoted,
                exported=exported,
            )
        )
        idx = next_idx

    return parsed


def _parse_unquoted_value(raw: str) -> str:
    """Strip inline comments and surrounding whitespace from an unquoted value."""
    # Remove trailing newline
    text = raw.rstrip("\r\n")
    # In dotenv, an inline comment starts with '#' either at the start or preceded by whitespace
    comment_pos: int | None = None
    for i, ch in enumerate(text):
        if ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
            comment_pos = i
            break
    if comment_pos is not None:
        text = text[:comment_pos]
    return text.strip()


def _parse_quoted_value(
    first_rhs: str,
    lines: list[str],
    start_idx: int,
    quote_char: str,
) -> tuple[str, int, bool]:
    """Parse a single- or double-quoted value, supporting multiline values.

    Returns ``(decoded_value, lines_consumed, terminated)``.
    """
    buf: list[str] = []
    # Skip opening quote
    segment = first_rhs[1:]
    offset = 0
    escaped = False

    while True:
        i = 0
        length = len(segment)
        while i < length:
            ch = segment[i]
            if quote_char == '"':
                if escaped:
                    buf.append(_DOUBLE_QUOTE_ESCAPES.get(ch, "\\" + ch))
                    escaped = False
                    i += 1
                    continue
                if ch == "\\":
                    escaped = True
                    i += 1
                    continue
                if ch == quote_char:
                    return "".join(buf), offset + 1, True
                buf.append(ch)
                i += 1
            else:
                # Single-quoted values are literal (no escape processing)
                if ch == quote_char:
                    return "".join(buf), offset + 1, True
                buf.append(ch)
                i += 1

        # Handle trailing backslash before newline in double-quoted value (line continuation)
        if quote_char == '"' and escaped:
            # Remove literal newline continuation if followed by another line
            if start_idx + offset + 1 < len(lines):
                escaped = False
                if buf and buf[-1] == "\r":
                    buf.pop()
                offset += 1
                segment = lines[start_idx + offset]
                continue
            buf.append("\\")
            escaped = False

        # Reached end of current line without closing quote; continue onto next line
        if start_idx + offset + 1 >= len(lines):
            # Strip a single trailing newline if present from unterminated value
            result = "".join(buf)
            return result, offset + 1, False

        offset += 1
        segment = lines[start_idx + offset]
