"""Tests for envplumb.guard secret-exposure detection and masking."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from envplumb.guard import guard_paths, guard_staged, scan_line_for_secrets, shannon_entropy
from envplumb.reporters import OUTPUT_FORMATS, format_report


def test_prefix_rules_detect_and_mask_without_leaking() -> None:
    # Build synthetic tokens dynamically so this test file itself stays clean.
    samples = [
        ("EP101", "AWS_KEY=" + "AK" + "IA" + "0123456789ABCDEF"),
        ("EP102", "GH=" + "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
        ("EP103", "OAI=" + "sk" + "-" + "projAbCdEfGhIjKlMnOpQrStUvWxYz1234"),
        ("EP104", "ANT=" + "sk-" + "ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz12"),
        ("EP105", "SLK=" + "xo" + "xb-" + "1234567890-1234567890-abcdefgh"),
        ("EP106", "STR=" + "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"),
        ("EP107", "-----BEGIN " + "RSA PRIVATE KEY-----"),
    ]
    for expected_rule, line in samples:
        findings = scan_line_for_secrets(line, file_path="demo.env", line_no=1)
        assert findings, f"Expected finding for {expected_rule}"
        assert findings[0].rule_id == expected_rule
        raw_secret = line.split("=", 1)[-1]
        if expected_rule != "EP107":
            assert raw_secret not in findings[0].message


def test_generic_credential_and_entropy_rules() -> None:
    secret_pw = "Tr0ub4dor&3_NotPlaceholder!"
    findings = scan_line_for_secrets(f"db_password={secret_pw}", file_path="cfg.env", line_no=4)
    assert any(f.rule_id == "EP108" for f in findings)
    assert secret_pw not in findings[0].message

    high_ent = "qZ9xK2mP7wR4tV8bN1cL6jF3hD5gS0aY"
    assert shannon_entropy(high_ent) > 4.2
    ent_findings = scan_line_for_secrets(
        f"MY_OPAQUE_SETTING={high_ent}", file_path="cfg.env", line_no=5
    )
    assert any(f.rule_id == "EP109" for f in ent_findings)
    assert high_ent not in ent_findings[0].message


def test_placeholders_and_ignore_pragma_are_clean() -> None:
    safe_lines = [
        "API_KEY=changeme",
        "OPENAI_API_KEY=your_api_key_here",
        "TOKEN=<TOKEN>",
        "SECRET=${APP_SECRET}",
        "API_URL=https://api.example.com/v1",
        "PASSWORD=placeholder_password",
        "DB_PASS=dummy_pass_value",
        "CUSTOM_TOKEN=supersecret_override_value  # envplumb: ignore",
    ]
    for line in safe_lines:
        assert scan_line_for_secrets(line, file_path=".env.example", line_no=1) == [], line


def test_guard_paths_masks_across_all_formats(tmp_path: Path) -> None:
    token = "gh" + "p_" + "9876543210ZyXwVuTsRqPoNmLkJiHgFeDcBa"
    target = tmp_path / "leak.txt"
    target.write_text(f"TOKEN={token}\n", encoding="utf-8")
    report = guard_paths([target])
    assert report.exit_code == 2
    for fmt in OUTPUT_FORMATS:
        rendered = format_report(report, fmt, no_color=True)
        assert token not in rendered, f"Token leaked in {fmt}!"


def test_guard_staged_outside_git_repo_graceful(tmp_path: Path) -> None:
    report = guard_staged(cwd=tmp_path)
    assert report.exit_code == 0
    assert report.summary["available"] is False


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_guard_staged_detects_staged_secret(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=tmp_path, check=True, capture_output=True)
    token = "AK" + "IA" + "ZZZZYYYYXXXX1234"
    secret_file = tmp_path / ".env.example"
    secret_file.write_text(f"AWS_ACCESS_KEY_ID={token}\n", encoding="utf-8")
    subprocess.run(["git", "add", ".env.example"], cwd=tmp_path, check=True, capture_output=True)

    report = guard_staged(cwd=tmp_path)
    assert report.exit_code == 2
    assert any(f.rule_id == "EP101" for f in report.findings)
    assert all(token not in f.message for f in report.findings)
