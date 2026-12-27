"""Declarative .env.schema.json loader, saver, and safe type inference."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from envplumb.models import KeySpec, ParsedEnv, Schema, looks_like_secret_key

SUPPORTED_TYPES: tuple[str, ...] = (
    "str",
    "int",
    "float",
    "bool",
    "url",
    "port",
    "email",
    "enum",
    "regex",
    "json",
    "path",
    "ip",
)

BOOL_TRUE_VALUES = frozenset({"true", "1", "yes", "on"})
BOOL_FALSE_VALUES = frozenset({"false", "0", "no", "off"})
BOOL_VALUES = BOOL_TRUE_VALUES | BOOL_FALSE_VALUES

_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+|\d+[eE][+-]?\d+|\d+\.\d+[eE][+-]?\d+)$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class SchemaError(ValueError):
    """Raised when a ``.env.schema.json`` document is invalid."""


def load_schema(path: str | Path) -> Schema:
    """Load and parse a ``.env.schema.json`` file from disk."""
    schema_path = Path(path)
    try:
        raw_text = schema_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise SchemaError(f"Could not read schema file '{schema_path}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SchemaError(f"Invalid JSON in schema '{schema_path}': {exc}") from exc

    return parse_schema_dict(payload, source_path=str(schema_path))


def parse_schema_dict(payload: Any, *, source_path: str | None = None) -> Schema:
    """Parse and validate a raw dictionary into a :class:`Schema`."""
    if not isinstance(payload, dict):
        raise SchemaError("Schema root must be a JSON object.")

    version = str(payload.get("version", "1"))
    description = payload.get("description")
    if description is not None and not isinstance(description, str):
        raise SchemaError("Schema 'description' must be a string.")

    allow_extra = payload.get("allow_extra", False)
    if not isinstance(allow_extra, bool):
        raise SchemaError("Schema 'allow_extra' must be a boolean.")

    raw_keys = payload.get("keys")
    if not isinstance(raw_keys, dict):
        raise SchemaError("Schema must contain a 'keys' object.")

    keys: dict[str, KeySpec] = {}
    for key_name, raw_spec in raw_keys.items():
        if not isinstance(key_name, str) or not key_name:
            raise SchemaError("Schema key names must be non-empty strings.")
        keys[key_name] = _parse_key_spec(key_name, raw_spec)

    return Schema(
        version=version,
        allow_extra=allow_extra,
        keys=keys,
        description=description,
        source_path=source_path,
    )


def _parse_key_spec(name: str, raw: Any) -> KeySpec:
    if not isinstance(raw, dict):
        raise SchemaError(f"Schema entry for '{name}' must be an object.")

    key_type = raw.get("type", "str")
    if not isinstance(key_type, str) or key_type not in SUPPORTED_TYPES:
        allowed = ", ".join(SUPPORTED_TYPES)
        raise SchemaError(
            f"Unsupported type {key_type!r} for key '{name}'. Supported types: {allowed}."
        )

    required = raw.get("required", False)
    if not isinstance(required, bool):
        raise SchemaError(f"'required' for key '{name}' must be a boolean.")

    required_in_raw = raw.get("required_in", [])
    if not isinstance(required_in_raw, list) or not all(
        isinstance(item, str) for item in required_in_raw
    ):
        raise SchemaError(f"'required_in' for key '{name}' must be a list of strings.")

    has_default = "default" in raw
    default = raw.get("default")

    min_value = _parse_optional_number(name, "min", raw.get("min"))
    max_value = _parse_optional_number(name, "max", raw.get("max"))
    if min_value is not None and max_value is not None and min_value > max_value:
        raise SchemaError(f"'min' cannot be greater than 'max' for key '{name}'.")

    choices_raw = raw.get("choices", [])
    if not isinstance(choices_raw, list) or not all(
        isinstance(item, (str, int, float, bool)) for item in choices_raw
    ):
        raise SchemaError(f"'choices' for key '{name}' must be a list of scalar values.")
    choices = tuple(str(item) for item in choices_raw)

    if key_type == "enum" and not choices:
        raise SchemaError(f"Key '{name}' with type 'enum' must define non-empty 'choices'.")

    pattern = raw.get("pattern")
    if pattern is not None:
        if not isinstance(pattern, str):
            raise SchemaError(f"'pattern' for key '{name}' must be a string.")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise SchemaError(f"Invalid regex 'pattern' for key '{name}': {exc}") from exc

    if key_type == "regex" and pattern is None:
        raise SchemaError(f"Key '{name}' with type 'regex' must define 'pattern'.")

    secret = raw.get("secret", False)
    if not isinstance(secret, bool):
        raise SchemaError(f"'secret' for key '{name}' must be a boolean.")

    deprecated_raw = raw.get("deprecated", False)
    deprecated = False
    deprecated_message: str | None = None
    if isinstance(deprecated_raw, bool):
        deprecated = deprecated_raw
    elif isinstance(deprecated_raw, str):
        deprecated = True
        deprecated_message = deprecated_raw
    elif isinstance(deprecated_raw, dict):
        deprecated = bool(deprecated_raw.get("enabled", True))
        msg = deprecated_raw.get("message")
        if msg is not None and not isinstance(msg, str):
            raise SchemaError(f"'deprecated.message' for key '{name}' must be a string.")
        deprecated_message = msg
    else:
        raise SchemaError(f"'deprecated' for key '{name}' must be a boolean, string, or object.")

    description = raw.get("description")
    if description is not None and not isinstance(description, str):
        raise SchemaError(f"'description' for key '{name}' must be a string.")

    example = raw.get("example")
    if example is not None and not isinstance(example, str):
        example = str(example)

    return KeySpec(
        name=name,
        type=key_type,
        required=required,
        required_in=tuple(required_in_raw),
        default=default,
        has_default=has_default,
        min_value=min_value,
        max_value=max_value,
        choices=choices,
        pattern=pattern,
        secret=secret,
        deprecated=deprecated,
        deprecated_message=deprecated_message,
        description=description,
        example=example,
    )


def _parse_optional_number(key_name: str, field_name: str, value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaError(f"'{field_name}' for key '{key_name}' must be a number.")
    return float(value)


def save_schema(schema: Schema, path: str | Path) -> Path:
    """Write a :class:`Schema` to ``path`` as formatted JSON."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(schema.to_dict(), indent=2) + "\n"
    out_path.write_text(text, encoding="utf-8")
    return out_path


def is_valid_url(value: str) -> bool:
    """Return True if ``value`` looks like a valid URL with scheme and host."""
    if not _URL_SCHEME_RE.match(value):
        return False
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        return False
    if any(ch.isspace() for ch in value):
        return False
    # Handle sqlite:///path style URLs or host-bearing URLs
    return bool(parsed.hostname or parsed.scheme == "sqlite")


def is_valid_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value))


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_valid_int(value: str) -> bool:
    return bool(_INT_RE.match(value))


def is_valid_float(value: str) -> bool:
    return bool(_INT_RE.match(value) or _FLOAT_RE.match(value))


def is_valid_port(value: str) -> bool:
    if not is_valid_int(value):
        return False
    num = int(value)
    return 1 <= num <= 65535


def is_valid_bool(value: str) -> bool:
    return value.lower() in BOOL_VALUES


def is_valid_json(value: str) -> bool:
    try:
        json.loads(value)
    except json.JSONDecodeError:
        return False
    return True


def infer_value_type(key: str, value: str) -> str:
    """Infer the most specific schema type for a ``KEY=VALUE`` pair."""
    stripped = value.strip()
    if not stripped:
        return "str"

    key_upper = key.upper()
    if is_valid_bool(stripped):
        return "bool"
    if is_valid_port(stripped) and ("PORT" in key_upper):
        return "port"
    if is_valid_int(stripped):
        return "int"
    if is_valid_float(stripped):
        return "float"
    if is_valid_url(stripped):
        return "url"
    if is_valid_ip(stripped):
        return "ip"
    if is_valid_email(stripped):
        return "email"
    if stripped[0] in ("{", "[") and is_valid_json(stripped):
        return "json"
    if (
        key_upper.endswith(("_PATH", "_DIR", "_FILE")) or stripped.startswith(("./", "../", "/"))
    ) and "://" not in stripped:
        return "path"
    return "str"


def safe_placeholder_for(key: str, inferred_type: str, *, secret: bool) -> str:
    """Return a safe, clearly synthetic placeholder example for a key."""
    if secret:
        return f"<YOUR_{key.upper()}>"
    defaults: dict[str, str] = {
        "bool": "false",
        "int": "10",
        "float": "1.0",
        "port": "8000",
        "url": "https://api.example.com",
        "email": "dev@example.com",
        "ip": "127.0.0.1",
        "json": "{}",
        "path": "./data",
        "str": f"<YOUR_{key.upper()}>",
    }
    return defaults.get(inferred_type, f"<YOUR_{key.upper()}>")


def infer_schema(parsed_env: ParsedEnv) -> Schema:
    """Infer a safe ``.env.schema.json`` contract from a parsed ``.env`` file.

    All secret values are stripped and replaced with safe placeholders.
    """
    keys: dict[str, KeySpec] = {}
    for key, entry in parsed_env.mapping.items():
        inferred_type = infer_value_type(key, entry.value)
        secret = looks_like_secret_key(key)
        example = (
            safe_placeholder_for(key, inferred_type, secret=True)
            if secret
            else (
                entry.value
                if len(entry.value) <= 64 and not _looks_like_token(entry.value)
                else safe_placeholder_for(key, inferred_type, secret=False)
            )
        )
        # Never embed URLs with credentials as schema examples
        if inferred_type == "url" and "@" in entry.value:
            secret = True
            example = f"<YOUR_{key.upper()}>"

        keys[key] = KeySpec(
            name=key,
            type=inferred_type,
            required=bool(entry.value.strip()),
            secret=secret,
            description=f"Inferred {inferred_type} variable '{key}'.",
            example=example,
        )

    return Schema(
        version="1",
        allow_extra=False,
        description="Environment variable contract generated by envplumb init.",
        keys=keys,
    )


def _looks_like_token(value: str) -> bool:
    """Heuristic to avoid copying opaque credential-like values into inferred schema."""
    stripped = value.strip()
    if len(stripped) < 20:
        return False
    prefixes = ("AKIA", "ghp_", "github_pat_", "sk-", "sk_live_", "rk_live_", "xox")
    if stripped.startswith(prefixes):
        return True
    if "BEGIN" in stripped and "PRIVATE KEY" in stripped:
        return True
    has_lower = any(c.islower() for c in stripped)
    has_upper = any(c.isupper() for c in stripped)
    has_digit = any(c.isdigit() for c in stripped)
    return " " not in stripped and has_lower and has_upper and has_digit
