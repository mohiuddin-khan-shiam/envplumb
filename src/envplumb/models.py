"""Core data models, severity definitions, and secret-masking utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity level for a diagnostic finding."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True)
class Finding:
    """A single diagnostic finding produced by any envplumb check.

    Messages and details MUST NEVER contain raw secret values.
    """

    rule_id: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None
    key: str | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
        }
        if self.file is not None:
            data["file"] = self.file
        if self.line is not None:
            data["line"] = self.line
        if self.key is not None:
            data["key"] = self.key
        if self.hint is not None:
            data["hint"] = self.hint
        return data


@dataclass
class Report:
    """Aggregated result of running an envplumb command."""

    command: str
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def exit_code(self) -> int:
        """Deterministic exit code: 0 clean, 1 warning, 2 error/leak."""
        if self.error_count > 0:
            return 2
        if self.warning_count > 0:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "exit_code": self.exit_code,
            "counts": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class EnvEntry:
    """A single parsed key/value assignment from a ``.env`` file."""

    key: str
    value: str
    line: int
    raw_key: str
    quoted: bool = False
    exported: bool = False


@dataclass
class ParsedEnv:
    """Parsed contents of a ``.env`` file preserving line numbers and issues."""

    path: str
    entries: list[EnvEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def mapping(self) -> dict[str, EnvEntry]:
        """Return last-definition-wins mapping of key name to entry."""
        result: dict[str, EnvEntry] = {}
        for entry in self.entries:
            result[entry.key] = entry
        return result

    @property
    def values(self) -> dict[str, str]:
        """Return last-definition-wins mapping of key name to value."""
        return {k: v.value for k, v in self.mapping.items()}

    def all_entries_for(self, key: str) -> list[EnvEntry]:
        return [entry for entry in self.entries if entry.key == key]


@dataclass(frozen=True)
class KeySpec:
    """Declarative schema contract for a single environment variable."""

    name: str
    type: str = "str"
    required: bool = False
    required_in: tuple[str, ...] = ()
    default: Any = None
    has_default: bool = False
    min_value: float | None = None
    max_value: float | None = None
    choices: tuple[str, ...] = ()
    pattern: str | None = None
    secret: bool = False
    deprecated: bool = False
    deprecated_message: str | None = None
    description: str | None = None
    example: str | None = None

    def is_required_for(self, env: str | None) -> bool:
        if self.required:
            return True
        if env and self.required_in:
            env_lower = env.lower()
            return any(profile.lower() == env_lower for profile in self.required_in)
        return False

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"type": self.type}
        if self.required:
            data["required"] = True
        if self.required_in:
            data["required_in"] = list(self.required_in)
        if self.has_default:
            data["default"] = self.default
        if self.min_value is not None:
            data["min"] = self.min_value
        if self.max_value is not None:
            data["max"] = self.max_value
        if self.choices:
            data["choices"] = list(self.choices)
        if self.pattern is not None:
            data["pattern"] = self.pattern
        if self.secret:
            data["secret"] = True
        if self.deprecated:
            if self.deprecated_message:
                data["deprecated"] = {
                    "enabled": True,
                    "message": self.deprecated_message,
                }
            else:
                data["deprecated"] = True
        if self.description:
            data["description"] = self.description
        if self.example is not None:
            data["example"] = self.example
        return data


@dataclass
class Schema:
    """Declarative ``.env.schema.json`` contract."""

    version: str = "1"
    allow_extra: bool = False
    keys: dict[str, KeySpec] = field(default_factory=dict)
    description: str | None = None
    source_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"version": self.version}
        if self.description:
            data["description"] = self.description
        data["allow_extra"] = self.allow_extra
        data["keys"] = {name: spec.to_dict() for name, spec in self.keys.items()}
        return data


@dataclass(frozen=True)
class ScanReference:
    """A single environment variable reference discovered in source code."""

    key: str
    file: str
    line: int
    language: str
    expression: str


@dataclass(frozen=True)
class RuleInfo:
    """Metadata describing a built-in envplumb rule."""

    rule_id: str
    category: str
    severity: Severity
    title: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
        }


SECRET_KEY_PATTERN = re.compile(
    r"(?:^|_)(?:"
    r"SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|"
    r"CLIENT_?SECRET|AUTH_?TOKEN|SIGNING_?KEY|ENCRYPTION_?KEY|CREDENTIAL|"
    r"CREDENTIALS|JWT_?SECRET|WEBHOOK_?SECRET|SERVICE_?KEY|DATABASE_?URL|"
    r"DB_?PASS(?:WORD)?|REDIS_?URL|SMTP_?PASS(?:WORD)?|DSA_?KEY|RSA_?KEY|"
    r"BEARER|SESSION_?SECRET|COOKIE_?SECRET|APP_?KEY|MASTER_?KEY"
    r")(?:$|_)",
    re.IGNORECASE,
)

_PLACEHOLDER_EXACT = {
    "",
    "none",
    "null",
    "nil",
    "n/a",
    "na",
    "tbd",
    "todo",
    "fixme",
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "placeholder",
    "your_key_here",
    "your_api_key_here",
    "your-api-key-here",
    "your_token_here",
    "your-token-here",
    "your_secret_here",
    "your-secret-here",
    "your_password_here",
    "your-password-here",
    "secret",
    "password",
    "token",
    "example",
    "sample",
    "dummy",
    "fake",
    "mock",
    "test",
    "testing",
    "development",
    "dev",
    "true",
    "false",
    "yes",
    "no",
}

_PLACEHOLDER_REGEXES = (
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^\$[A-Z_][A-Z0-9_]*$"),
    re.compile(r"^\{\{[^}]+\}\}$"),
    re.compile(r"^[xX*._-]{3,}$"),
    re.compile(r"^0{6,}$"),
    re.compile(r"^your[_-].*[_-]here$", re.IGNORECASE),
    re.compile(r"^(?:example|sample|dummy|fake|mock|placeholder|changeme)[_-]", re.IGNORECASE),
    re.compile(r"[_-](?:example|sample|dummy|fake|mock|placeholder|changeme)$", re.IGNORECASE),
    re.compile(r"^replace[_-]?with[_-]", re.IGNORECASE),
    re.compile(r"^insert[_-]", re.IGNORECASE),
    re.compile(r"^put[_-].*[_-]here$", re.IGNORECASE),
    re.compile(r"^redacted$", re.IGNORECASE),
    re.compile(r"^sk-(?:test|fake|dummy|example|placeholder)[_-]", re.IGNORECASE),
    re.compile(r"^ghp_(?:example|fake|dummy|placeholder|x+)", re.IGNORECASE),
    re.compile(r"^AKIA(?:EXAMPLE|IOSFODNN7EXAMPLE)$"),
)

_EXAMPLE_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
)


def looks_like_secret_key(key: str) -> bool:
    """Return True if an environment variable name suggests sensitive data."""
    return bool(SECRET_KEY_PATTERN.search(key))


def is_placeholder(value: str) -> bool:
    """Return True if ``value`` looks like an obvious template/placeholder."""
    stripped = value.strip().strip("\"'")
    if not stripped:
        return True
    lower = stripped.lower()
    if lower in _PLACEHOLDER_EXACT:
        return True
    if any(pattern.search(stripped) for pattern in _PLACEHOLDER_REGEXES):
        return True
    if any(
        marker in lower
        for marker in (
            "your_api_key",
            "your-api-key",
            "your_secret",
            "your-secret",
            "your_token",
            "your-token",
            "your_password",
            "your-password",
            "changeme",
            "replace_me",
            "replace-me",
            "not-a-real",
            "not_a_real",
            "fake_secret",
            "fake-secret",
            "dummy_secret",
            "dummy-secret",
            "sample_key",
            "sample-key",
            "test_only",
            "test-only",
        )
    ):
        return True
    if re.search(r"(?:^|[_\-\s])placeholder(?:$|[_\-\s])", lower) and "not" not in lower:
        return True
    if re.search(r"^[a-z]+://", lower) and any(domain in lower for domain in _EXAMPLE_DOMAINS):
        if "@" not in lower:
            return True
        userinfo = lower.split("://", 1)[1].split("@", 1)[0]
        if any(
            tok in userinfo
            for tok in (
                "user:pass",
                "user:password",
                "username:password",
                "changeme",
                "example",
                "placeholder",
                "demo",
                "sample",
                "fake",
                "<",
                "${",
            )
        ):
            return True
    return False


def mask_value(value: str, *, reveal_edges: bool = False) -> str:
    """Mask a sensitive value so raw secrets never appear in diagnostics.

    By default returns ``<redacted>`` (with length bucket only if non-empty).
    When ``reveal_edges=True`` (used sparingly for non-trivial guard tokens),
    exposes at most the first 2 characters and masks the rest.
    """
    if not value:
        return "<empty>"
    if reveal_edges and len(value) >= 12:
        return f"{value[:2]}***<redacted len={len(value)}>"
    return f"<redacted len={len(value)}>"
