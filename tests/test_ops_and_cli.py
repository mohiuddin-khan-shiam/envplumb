"""Tests for diff, example generation, reporters, and CLI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from envplumb.cli import main
from envplumb.dotenv_parser import parse_dotenv_string
from envplumb.ops import diff_envs, generate_example
from envplumb.reporters import format_report
from envplumb.schema import parse_schema_dict


def test_diff_envs_is_key_only_and_never_exposes_values() -> None:
    secret_a = "SECRET_ALPHA_DO_NOT_PRINT_123"
    secret_b = "SECRET_BETA_DO_NOT_PRINT_456"
    env_a = parse_dotenv_string(
        f"ONLY_A={secret_a}\nPORT=8080\nEMPTY_IN_A=\nSHARED={secret_a}\n", path="a.env"
    )
    env_b = parse_dotenv_string(
        f"ONLY_B={secret_b}\nPORT=not_a_port\nEMPTY_IN_A={secret_b}\nSHARED={secret_b}\n",
        path="b.env",
    )
    report = diff_envs(env_a, env_b)
    assert report.exit_code == 1
    assert report.summary["missing_in_a"] == ["ONLY_B"]
    assert report.summary["missing_in_b"] == ["ONLY_A"]
    assert report.summary["empty_vs_set"] == ["EMPTY_IN_A"]
    assert report.summary["type_changed"] == ["PORT"]
    rendered = format_report(report, "json")
    assert secret_a not in rendered
    assert secret_b not in rendered


def test_generate_example_strips_secrets() -> None:
    schema = parse_schema_dict(
        {
            "version": "1",
            "description": "Demo schema",
            "keys": {
                "PORT": {"type": "port", "required": True, "default": 3000, "description": "Port"},
                "API_KEY": {
                    "type": "str",
                    "required_in": ["prod"],
                    "secret": True,
                    "example": "should_never_be_printed_raw",
                },
                "MODE": {"type": "enum", "choices": ["fast", "safe"]},
            },
        }
    )
    output = generate_example(schema)
    assert "PORT=3000" in output
    assert "API_KEY=<YOUR_API_KEY>" in output
    assert "should_never_be_printed_raw" not in output
    assert "MODE=fast" in output
    assert "required_in=prod" in output


def test_cli_end_to_end_and_exit_codes(tmp_path: Path, capsys: object) -> None:
    env_file = tmp_path / ".env"
    synthetic_key = "real_secret_" + "value_12345"
    env_file.write_text(f"APP_PORT=8080\nDEBUG=false\nAPI_KEY={synthetic_key}\n", encoding="utf-8")
    schema_file = tmp_path / ".env.schema.json"
    example_file = tmp_path / ".env.example"

    # init -> 0
    assert main(["init", str(env_file), "-o", str(schema_file)]) == 0
    assert synthetic_key not in schema_file.read_text(encoding="utf-8")

    # validate clean -> 0
    assert main(["validate", str(env_file), "-s", str(schema_file), "--format", "json"]) == 0

    # example -> 0
    assert main(["example", str(schema_file), "-o", str(example_file)]) == 0
    assert synthetic_key not in example_file.read_text(encoding="utf-8")

    # guard example -> 0
    assert main(["guard", str(example_file)]) == 0

    # rules -> 0
    assert main(["rules", "--format", "markdown"]) == 0

    # diff identical -> 0
    assert main(["diff", str(env_file), str(env_file)]) == 0

    # diff drifted -> 1
    other_env = tmp_path / ".env.other"
    other_env.write_text("APP_PORT=8080\nEXTRA=1\n", encoding="utf-8")
    assert main(["diff", str(env_file), str(other_env)]) == 1

    # validate missing file -> 2
    assert main(["validate", str(tmp_path / "missing.env"), "-s", str(schema_file)]) == 2

    # sarif output check on a warning report
    rc = main(["diff", str(env_file), str(other_env), "--format", "sarif"])
    assert rc == 1
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    sarif_start = captured.out.rfind('{\n  "$schema"')
    sarif_doc = json.loads(captured.out[sarif_start:])
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["tool"]["driver"]["name"] == "envplumb"
    assert len(sarif_doc["runs"][0]["results"]) >= 1
