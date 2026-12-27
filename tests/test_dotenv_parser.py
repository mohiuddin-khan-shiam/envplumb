"""Tests for envplumb.dotenv_parser."""

from __future__ import annotations

from pathlib import Path

from envplumb.dotenv_parser import parse_dotenv_file, parse_dotenv_string


def test_parse_basic_comments_and_export() -> None:
    content = """
# Full-line comment
APP_NAME=envplumb # inline comment
export DEBUG=true
HASH_IN_DOUBLE="color:#fff" # trailing comment
HASH_IN_SINGLE='value # not a comment'
NO_SPACE_HASH=abc#def
EMPTY_KEY=
"""
    parsed = parse_dotenv_string(content, path="test.env")
    assert parsed.findings == []
    values = parsed.values
    assert values["APP_NAME"] == "envplumb"
    assert values["DEBUG"] == "true"
    assert values["HASH_IN_DOUBLE"] == "color:#fff"
    assert values["HASH_IN_SINGLE"] == "value # not a comment"
    assert values["NO_SPACE_HASH"] == "abc#def"
    assert values["EMPTY_KEY"] == ""
    assert parsed.mapping["DEBUG"].exported is True
    assert parsed.mapping["APP_NAME"].line == 3
    assert parsed.mapping["HASH_IN_DOUBLE"].quoted is True


def test_parse_double_quote_escapes_and_multiline() -> None:
    content = (
        'ESCAPED="line1\\nline2\\t\\"quoted\\"\\\\end"\n'
        "SINGLE_LITERAL='line1\\nnot_newline'\n"
        'MULTI_DOUBLE="first\nsecond\nthird"\n'
        "MULTI_SINGLE='alpha\nbeta'\n"
    )
    parsed = parse_dotenv_string(content)
    assert parsed.findings == []
    assert parsed.values["ESCAPED"] == 'line1\nline2\t"quoted"\\end'
    assert parsed.values["SINGLE_LITERAL"] == "line1\\nnot_newline"
    assert parsed.values["MULTI_DOUBLE"] == "first\nsecond\nthird"
    assert parsed.values["MULTI_SINGLE"] == "alpha\nbeta"
    assert parsed.mapping["MULTI_DOUBLE"].line == 3
    assert parsed.mapping["MULTI_SINGLE"].line == 6


def test_parse_duplicate_key_warning_preserves_lines() -> None:
    content = "PORT=8000\nHOST=localhost\nPORT=9000\n"
    parsed = parse_dotenv_string(content)
    assert len(parsed.findings) == 1
    finding = parsed.findings[0]
    assert finding.rule_id == "EP001"
    assert finding.line == 3
    assert finding.key == "PORT"
    assert "line 1" in finding.message
    assert parsed.values["PORT"] == "9000"


def test_parse_malformed_and_unterminated_quote() -> None:
    content = 'NOT_AN_ASSIGNMENT\n123BAD=foo\nOPEN="hello world'
    parsed = parse_dotenv_string(content)
    rule_ids = [f.rule_id for f in parsed.findings]
    assert rule_ids == ["EP002", "EP002", "EP003"]
    assert parsed.findings[0].line == 1
    assert parsed.findings[1].line == 2
    assert parsed.findings[2].line == 3


def test_parse_file_with_utf8_bom(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("\ufeffFOO=bar\n", encoding="utf-8")
    parsed = parse_dotenv_file(env_file)
    assert parsed.findings == []
    assert parsed.values == {"FOO": "bar"}
