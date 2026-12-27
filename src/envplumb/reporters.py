"""Output formatters: text, JSON, GitHub Actions, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from envplumb import __version__
from envplumb.models import Finding, Report, Severity
from envplumb.rules import RULES_BY_ID

OUTPUT_FORMATS: tuple[str, ...] = ("text", "json", "github", "markdown", "sarif")


def format_report(
    report: Report,
    fmt: str = "text",
    *,
    no_color: bool = False,
) -> str:
    """Render a :class:`Report` in the requested format."""
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2) + "\n"
    if fmt == "github":
        return _format_github(report)
    if fmt == "markdown":
        return _format_markdown(report)
    if fmt == "sarif":
        return _format_sarif(report)
    return _format_text(report, use_color=_should_use_color(no_color))


def _should_use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _format_text(report: Report, *, use_color: bool) -> str:
    def paint(text: str, code: str) -> str:
        if not use_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    lines: list[str] = []
    if not report.findings:
        status = paint("OK", "32;1")
        lines.append(f"[{status}] envplumb {report.command}: no issues found.")
        return "\n".join(lines) + "\n"

    for finding in report.findings:
        if finding.severity == Severity.ERROR:
            badge = paint("ERROR", "31;1")
        elif finding.severity == Severity.WARNING:
            badge = paint("WARN ", "33;1")
        else:
            badge = paint("INFO ", "36;1")
        loc = _format_location(finding)
        loc_part = f" {loc}" if loc else ""
        lines.append(f"[{badge}] {finding.rule_id}{loc_part}: {finding.message}")
        if finding.hint:
            lines.append(f"        hint: {finding.hint}")

    lines.append(
        f"\nSummary ({report.command}): "
        f"{report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.info_count} info."
    )
    return "\n".join(lines) + "\n"


def _format_location(finding: Finding) -> str:
    if finding.file and finding.line is not None:
        return f"{finding.file}:{finding.line}"
    if finding.file:
        return finding.file
    return ""


def _escape_gh(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _format_github(report: Report) -> str:
    lines: list[str] = []
    for finding in report.findings:
        level = (
            "error"
            if finding.severity == Severity.ERROR
            else ("warning" if finding.severity == Severity.WARNING else "notice")
        )
        props: list[str] = []
        if finding.file:
            props.append(f"file={_escape_gh(finding.file)}")
        if finding.line is not None:
            props.append(f"line={finding.line}")
        props.append(f"title={_escape_gh(f'envplumb {finding.rule_id}')}")
        props_str = ",".join(props)
        lines.append(f"::{level} {props_str}::{_escape_gh(finding.message)}")
    return ("\n".join(lines) + "\n") if lines else ""


def _format_markdown(report: Report) -> str:
    lines: list[str] = [
        f"## envplumb `{report.command}` report",
        "",
        "| Errors | Warnings | Info | Exit Code |",
        "| ---: | ---: | ---: | ---: |",
        (
            f"| {report.error_count} | {report.warning_count} | "
            f"{report.info_count} | {report.exit_code} |"
        ),
        "",
    ]
    if not report.findings:
        lines.append("All checks passed with no findings.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Rule | Location | Message |",
            "| --- | --- | --- | --- |",
        ]
    )
    for finding in report.findings:
        loc = _format_location(finding) or "-"
        msg = finding.message.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{finding.severity.value}` | `{finding.rule_id}` | `{loc}` | {msg} |")
    return "\n".join(lines) + "\n"


def _format_sarif(report: Report) -> str:
    used_rule_ids = sorted({f.rule_id for f in report.findings})
    rules_payload: list[dict[str, Any]] = []
    for rule_id in used_rule_ids:
        info = RULES_BY_ID.get(rule_id)
        if info:
            rules_payload.append(
                {
                    "id": info.rule_id,
                    "name": info.title.replace(" ", ""),
                    "shortDescription": {"text": info.title},
                    "fullDescription": {"text": info.description},
                    "defaultConfiguration": {"level": _sarif_level(info.severity)},
                }
            )
        else:
            rules_payload.append(
                {
                    "id": rule_id,
                    "shortDescription": {"text": rule_id},
                }
            )

    results: list[dict[str, Any]] = []
    for finding in report.findings:
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity),
            "message": {"text": finding.message},
        }
        if finding.file:
            location: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file.replace("\\", "/")},
                }
            }
            if finding.line is not None and finding.line >= 1:
                location["physicalLocation"]["region"] = {"startLine": finding.line}
            entry["locations"] = [location]
        results.append(entry)

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envplumb",
                        "version": __version__,
                        "informationUri": "https://github.com/mohiuddin-khan-shiam/envplumb",
                        "rules": rules_payload,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def _sarif_level(severity: Severity) -> str:
    if severity == Severity.ERROR:
        return "error"
    if severity == Severity.WARNING:
        return "warning"
    return "note"
