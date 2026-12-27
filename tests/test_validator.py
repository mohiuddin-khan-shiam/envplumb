"""Tests for schema contract model, inference, validation, and secret masking."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from envplumb.dotenv_parser import parse_dotenv_string
from envplumb.reporters import OUTPUT_FORMATS, format_report
from envplumb.schema import SchemaError, infer_schema, load_schema, parse_schema_dict
from envplumb.validator import validate_env


def _build_full_schema_dict() -> dict[str, object]:
    return {
        "version": "1",
        "allow_extra": False,
        "keys": {
            "S": {"type": "str", "required": True},
            "I": {"type": "int", "min": 1, "max": 10},
            "F": {"type": "float", "min": 0.5, "max": 2.5},
            "B": {"type": "bool"},
            "U": {"type": "url"},
            "P": {"type": "port"},
            "E": {"type": "email"},
            "EN": {"type": "enum", "choices": ["dev", "staging", "prod"]},
            "RX": {"type": "regex", "pattern": r"^v\d+\.\d+$"},
            "J": {"type": "json"},
            "PT": {"type": "path"},
            "IP": {"type": "ip"},
            "PROD_SECRET": {"type": "str", "required_in": ["prod"], "secret": True},
            "OLD_FLAG": {"type": "bool", "deprecated": "Use NEW_FLAG instead."},
        },
    }


def test_validate_all_supported_types_pass() -> None:
    schema = parse_schema_dict(_build_full_schema_dict())
    content = "\n".join(
        [
            "S=hello",
            "I=5",
            "F=1.5",
            "B=yes",
            "U=https://example.com/api",
            "P=8080",
            "E=user@example.com",
            "EN=dev",
            "RX=v1.2",
            'J={"ok":true}',
            "PT=./data/store",
            "IP=2001:db8::1",
        ]
    )
    report = validate_env(parse_dotenv_string(content), schema, env="dev")
    assert report.exit_code == 0
    assert report.findings == []


def test_validate_catches_errors_and_profiles() -> None:
    schema = parse_schema_dict(_build_full_schema_dict())
    content = "\n".join(
        [
            "I=99",
            "F=0.1",
            "B=maybe",
            "U=not-a-url",
            "P=70000",
            "E=bad-email",
            "EN=qa",
            "RX=release-1",
            "J={broken",
            "IP=999.999.1.1",
            "OLD_FLAG=true",
            "EXTRA_KEY=1",
        ]
    )
    report = validate_env(parse_dotenv_string(content), schema, env="prod")
    assert report.exit_code == 2
    rule_ids = {f.rule_id for f in report.findings}
    assert {"EP010", "EP012", "EP013", "EP014", "EP015", "EP016", "EP017"}.issubset(rule_ids)
    missing_keys = {f.key for f in report.findings if f.rule_id == "EP010"}
    assert missing_keys == {"S", "PROD_SECRET"}


def test_validate_empty_required_and_allow_extra_override() -> None:
    schema = parse_schema_dict(_build_full_schema_dict())
    content = "S=\nEXTRA=ok\n"
    report = validate_env(parse_dotenv_string(content), schema, allow_extra=True)
    rule_ids = {f.rule_id for f in report.findings}
    assert "EP011" in rule_ids
    assert "EP016" not in rule_ids


def test_secret_never_leaks_in_any_validate_output_format() -> None:
    secret_val = "ULTRA_PRIVATE_VALUE_9x8y7z6w5v"
    schema = parse_schema_dict(
        {
            "version": "1",
            "keys": {
                "API_SECRET": {"type": "regex", "pattern": r"^valid_", "secret": True},
                "DB_PORT": {"type": "port", "secret": False},
            },
        }
    )
    parsed = parse_dotenv_string(f"API_SECRET={secret_val}\nDB_PORT={secret_val}\n")
    report = validate_env(parsed, schema)
    assert report.error_count == 2
    for fmt in OUTPUT_FORMATS:
        rendered = format_report(report, fmt, no_color=True)
        assert secret_val not in rendered, f"Secret leaked in {fmt} format!"


def test_init_infer_schema_strips_real_secrets() -> None:
    synthetic_val = "super_real_" + "secret_token_ABC123xyz987"
    content = "\n".join(
        [
            "APP_PORT=8080",
            "DEBUG=true",
            "TIMEOUT=2.5",
            "API_URL=https://api.example.com",
            "ADMIN_EMAIL=admin@example.com",
            "BIND_IP=127.0.0.1",
            'CONFIG={"a":1}',
            "DATA_DIR=./storage",
            f"API_KEY={synthetic_val}",
            "DATABASE_URL=postgres://admin:topsecret@db.internal:5432/prod",
        ]
    )
    schema = infer_schema(parse_dotenv_string(content))
    dumped = json.dumps(schema.to_dict())
    assert synthetic_val not in dumped
    assert "topsecret" not in dumped
    assert schema.keys["APP_PORT"].type == "port"
    assert schema.keys["DEBUG"].type == "bool"
    assert schema.keys["TIMEOUT"].type == "float"
    assert schema.keys["API_URL"].type == "url"
    assert schema.keys["ADMIN_EMAIL"].type == "email"
    assert schema.keys["BIND_IP"].type == "ip"
    assert schema.keys["CONFIG"].type == "json"
    assert schema.keys["DATA_DIR"].type == "path"
    assert schema.keys["API_KEY"].secret is True
    assert schema.keys["DATABASE_URL"].secret is True


def test_invalid_schema_raises_schema_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"keys": {"X": {"type": "enum"}}}', encoding="utf-8")
    with pytest.raises(SchemaError, match="choices"):
        load_schema(bad_file)
