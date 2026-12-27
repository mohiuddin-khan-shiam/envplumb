"""Validate parsed .env files against a declarative .env.schema.json contract."""

from __future__ import annotations

import re

from envplumb.models import Finding, KeySpec, ParsedEnv, Report, Schema, Severity, mask_value
from envplumb.schema import (
    is_valid_bool,
    is_valid_email,
    is_valid_float,
    is_valid_int,
    is_valid_ip,
    is_valid_json,
    is_valid_port,
    is_valid_url,
)


def validate_env(
    parsed_env: ParsedEnv,
    schema: Schema,
    *,
    env: str | None = None,
    allow_extra: bool | None = None,
) -> Report:
    """Validate ``parsed_env`` against ``schema``.

    Raw secret values are NEVER included in any emitted finding message or hint.
    """
    effective_allow_extra = schema.allow_extra if allow_extra is None else allow_extra
    findings: list[Finding] = list(parsed_env.findings)
    mapping = parsed_env.mapping

    # Check declared schema keys
    for key_name, spec in schema.keys.items():
        entry = mapping.get(key_name)
        is_required = spec.is_required_for(env)

        if entry is None:
            if is_required:
                profile_note = f" for environment '{env}'" if env and not spec.required else ""
                findings.append(
                    Finding(
                        rule_id="EP010",
                        severity=Severity.ERROR,
                        message=f"Missing required key '{key_name}'{profile_note}.",
                        file=parsed_env.path,
                        key=key_name,
                        hint=f"Define '{key_name}' (type: {spec.type}).",
                    )
                )
            continue

        # Deprecated check
        if spec.deprecated:
            detail = f" {spec.deprecated_message}" if spec.deprecated_message else ""
            findings.append(
                Finding(
                    rule_id="EP017",
                    severity=Severity.WARNING,
                    message=f"Key '{key_name}' is deprecated.{detail}",
                    file=parsed_env.path,
                    line=entry.line,
                    key=key_name,
                )
            )

        value = entry.value
        if value == "":
            if is_required:
                findings.append(
                    Finding(
                        rule_id="EP011",
                        severity=Severity.ERROR,
                        message=f"Required key '{key_name}' must not be empty.",
                        file=parsed_env.path,
                        line=entry.line,
                        key=key_name,
                        hint=f"Provide a valid {spec.type} value for '{key_name}'.",
                    )
                )
            continue

        _validate_value(spec, value, parsed_env.path, entry.line, findings)

    # Check unknown extra keys
    if not effective_allow_extra:
        for key_name, entry in mapping.items():
            if key_name not in schema.keys:
                findings.append(
                    Finding(
                        rule_id="EP016",
                        severity=Severity.WARNING,
                        message=f"Unknown key '{key_name}' is not declared in schema.",
                        file=parsed_env.path,
                        line=entry.line,
                        key=key_name,
                        hint="Add it to the schema or pass --allow-extra.",
                    )
                )

    summary = {
        "env_file": parsed_env.path,
        "schema_file": schema.source_path,
        "profile": env,
        "declared_keys": len(schema.keys),
        "present_keys": len(mapping),
    }
    return Report(command="validate", findings=findings, summary=summary)


def _format_display_value(spec: KeySpec, value: str) -> str:
    """Always mask secret values; keep safe non-secret values concise."""
    if spec.secret:
        return mask_value(value)
    # Also mask anything suspiciously secret-looking even if not flagged secret
    if len(value) > 40:
        return mask_value(value)
    return mask_value(value)


def _validate_value(
    spec: KeySpec,
    value: str,
    file_path: str,
    line: int,
    findings: list[Finding],
) -> None:
    display = _format_display_value(spec, value)
    key_type = spec.type

    type_ok = True
    expected_desc = key_type

    if key_type == "str":
        type_ok = True
    elif key_type == "int":
        type_ok = is_valid_int(value)
        expected_desc = "an integer"
    elif key_type == "float":
        type_ok = is_valid_float(value)
        expected_desc = "a float"
    elif key_type == "bool":
        type_ok = is_valid_bool(value)
        expected_desc = "a boolean (true/false/1/0/yes/no/on/off)"
    elif key_type == "url":
        type_ok = is_valid_url(value)
        expected_desc = "a valid URL (with scheme and host)"
    elif key_type == "port":
        type_ok = is_valid_port(value)
        expected_desc = "a TCP/UDP port integer between 1 and 65535"
    elif key_type == "email":
        type_ok = is_valid_email(value)
        expected_desc = "a valid email address"
    elif key_type == "ip":
        type_ok = is_valid_ip(value)
        expected_desc = "a valid IPv4 or IPv6 address"
    elif key_type == "json":
        type_ok = is_valid_json(value)
        expected_desc = "valid JSON"
    elif key_type == "path":
        type_ok = bool(value.strip()) and "\x00" not in value
        expected_desc = "a non-empty filesystem path"
    elif key_type == "enum":
        if value not in spec.choices:
            choices_str = ", ".join(spec.choices)
            findings.append(
                Finding(
                    rule_id="EP014",
                    severity=Severity.ERROR,
                    message=(
                        f"Key '{spec.name}' value ({display}) is not in allowed choices "
                        f"[{choices_str}]."
                    ),
                    file=file_path,
                    line=line,
                    key=spec.name,
                )
            )
        return
    elif key_type == "regex":
        if spec.pattern and not re.search(spec.pattern, value):
            findings.append(
                Finding(
                    rule_id="EP015",
                    severity=Severity.ERROR,
                    message=(
                        f"Key '{spec.name}' value ({display}) does not match required pattern "
                        f"{spec.pattern!r}."
                    ),
                    file=file_path,
                    line=line,
                    key=spec.name,
                )
            )
        return

    if not type_ok:
        findings.append(
            Finding(
                rule_id="EP012",
                severity=Severity.ERROR,
                message=f"Key '{spec.name}' value ({display}) is not {expected_desc}.",
                file=file_path,
                line=line,
                key=spec.name,
            )
        )
        return

    # Numeric range constraints
    if key_type in ("int", "float", "port") and (
        spec.min_value is not None or spec.max_value is not None
    ):
        num = float(value)
        if spec.min_value is not None and num < spec.min_value:
            findings.append(
                Finding(
                    rule_id="EP013",
                    severity=Severity.ERROR,
                    message=(
                        f"Key '{spec.name}' value ({display}) is below minimum "
                        f"{_fmt_num(spec.min_value)}."
                    ),
                    file=file_path,
                    line=line,
                    key=spec.name,
                )
            )
        if spec.max_value is not None and num > spec.max_value:
            findings.append(
                Finding(
                    rule_id="EP013",
                    severity=Severity.ERROR,
                    message=(
                        f"Key '{spec.name}' value ({display}) exceeds maximum "
                        f"{_fmt_num(spec.max_value)}."
                    ),
                    file=file_path,
                    line=line,
                    key=spec.name,
                )
            )

    # Optional choices constraint for non-enum types
    if spec.choices and value not in spec.choices:
        choices_str = ", ".join(spec.choices)
        findings.append(
            Finding(
                rule_id="EP014",
                severity=Severity.ERROR,
                message=(
                    f"Key '{spec.name}' value ({display}) is not in allowed choices "
                    f"[{choices_str}]."
                ),
                file=file_path,
                line=line,
                key=spec.name,
            )
        )

    # Optional regex pattern constraint for non-regex types
    if spec.pattern and not re.search(spec.pattern, value):
        findings.append(
            Finding(
                rule_id="EP015",
                severity=Severity.ERROR,
                message=(
                    f"Key '{spec.name}' value ({display}) does not match required pattern "
                    f"{spec.pattern!r}."
                ),
                file=file_path,
                line=line,
                key=spec.name,
            )
        )


def _fmt_num(value: float) -> str:
    return str(int(value)) if value.is_integer() else str(value)
