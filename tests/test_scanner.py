"""Tests for envplumb.scanner polyglot source-code usage scanner."""

from __future__ import annotations

from pathlib import Path

from envplumb.scanner import scan_paths


def test_polyglot_scanner_extracts_and_ignores_comments(tmp_path: Path) -> None:
    # Python with AST edge cases (comments, docstrings, aliases)
    (tmp_path / "app.py").write_text(
        '''"""Docstring mentioning os.getenv("DOCSTRING_VAR") must be ignored."""
import os
import os as operating_system
from os import environ, getenv

# os.getenv("COMMENT_VAR") must be ignored
a = os.getenv("PY_GETENV")
b = os.environ["PY_SUBSCRIPT"]
c = os.environ.get("PY_ENVIRON_GET")
d = operating_system.getenv("PY_ALIAS_OS")
e = getenv("PY_IMPORTED_GETENV")
f = environ["PY_IMPORTED_ENVIRON"]
''',
        encoding="utf-8",
    )

    # JavaScript / TypeScript
    (tmp_path / "client.ts").write_text(
        """// process.env.JS_COMMENT_VAR
/*
 * process.env.JS_BLOCK_COMMENT_VAR
 */
export const a = process.env.JS_DOT;
export const b = process.env["JS_BRACKET"];
export const c = import.meta.env.VITE_API_URL;
""",
        encoding="utf-8",
    )

    # Go
    (tmp_path / "main.go").write_text(
        """package main
import "os"
// os.Getenv("GO_COMMENT_VAR")
func main() {
    _ = os.Getenv("GO_GETENV")
    _, _ = os.LookupEnv("GO_LOOKUP")
}
""",
        encoding="utf-8",
    )

    # Rust
    (tmp_path / "lib.rs").write_text(
        """use std::env;
// env::var("RS_COMMENT_VAR")
pub fn read() {
    let _ = env::var("RS_VAR");
    let _ = env!("RS_MACRO");
    let _ = option_env!("RS_OPT_MACRO");
}
""",
        encoding="utf-8",
    )

    # Shell
    (tmp_path / "run.sh").write_text(
        """#!/usr/bin/env bash
# echo $SH_COMMENT_VAR
echo "$HOME"
echo "${SH_APP_TOKEN}"
printenv SH_PRINTENV_KEY
""",
        encoding="utf-8",
    )

    # Ignored dirs and binary file
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "dep.js").write_text("process.env.IGNORED_NODE_MOD\n", encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"os.getenv('BIN_VAR')\x00\x01\x02")

    declared = {"PY_GETENV", "DEAD_UNUSED_VAR", "HOME"}
    refs, report = scan_paths([tmp_path], declared_keys=declared)
    used_keys = {r.key for r in refs}

    expected_used = {
        "PY_GETENV",
        "PY_SUBSCRIPT",
        "PY_ENVIRON_GET",
        "PY_ALIAS_OS",
        "PY_IMPORTED_GETENV",
        "PY_IMPORTED_ENVIRON",
        "JS_DOT",
        "JS_BRACKET",
        "VITE_API_URL",
        "GO_GETENV",
        "GO_LOOKUP",
        "RS_VAR",
        "RS_MACRO",
        "RS_OPT_MACRO",
        "SH_APP_TOKEN",
        "SH_PRINTENV_KEY",
    }
    assert expected_used.issubset(used_keys)

    for ignored_key in (
        "DOCSTRING_VAR",
        "COMMENT_VAR",
        "JS_COMMENT_VAR",
        "JS_BLOCK_COMMENT_VAR",
        "GO_COMMENT_VAR",
        "RS_COMMENT_VAR",
        "SH_COMMENT_VAR",
        "IGNORED_NODE_MOD",
        "BIN_VAR",
        "HOME",
    ):
        assert ignored_key not in used_keys

    assert "DEAD_UNUSED_VAR" in report.summary["unused_keys"]
    assert "JS_DOT" in report.summary["undocumented_keys"]
    assert any(f.rule_id == "EP030" for f in report.findings)
    assert any(f.rule_id == "EP031" for f in report.findings)


def test_python_syntax_error_emits_warning(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    _, report = scan_paths([tmp_path], declared_keys=set())
    assert any(f.rule_id == "EP032" for f in report.findings)
