"""Built-in rule catalog for envplumb."""

from __future__ import annotations

from envplumb.models import RuleInfo, Severity

RULES: tuple[RuleInfo, ...] = (
    # Dotenv parsing (EP001-EP009)
    RuleInfo(
        rule_id="EP001",
        category="parser",
        severity=Severity.WARNING,
        title="Duplicate key",
        description="The same environment variable is defined more than once in the .env file.",
    ),
    RuleInfo(
        rule_id="EP002",
        category="parser",
        severity=Severity.ERROR,
        title="Malformed .env line",
        description="A line in the .env file could not be parsed as KEY=VALUE.",
    ),
    RuleInfo(
        rule_id="EP003",
        category="parser",
        severity=Severity.ERROR,
        title="Unterminated quote",
        description="A quoted value reached EOF without a matching closing quote.",
    ),
    # Schema validation (EP010-EP029)
    RuleInfo(
        rule_id="EP010",
        category="validator",
        severity=Severity.ERROR,
        title="Missing required key",
        description="A key required by the schema (or current --env profile) is absent.",
    ),
    RuleInfo(
        rule_id="EP011",
        category="validator",
        severity=Severity.ERROR,
        title="Empty required key",
        description="A required key is present but has an empty value.",
    ),
    RuleInfo(
        rule_id="EP012",
        category="validator",
        severity=Severity.ERROR,
        title="Invalid value type",
        description="A value does not satisfy its declared schema type.",
    ),
    RuleInfo(
        rule_id="EP013",
        category="validator",
        severity=Severity.ERROR,
        title="Value out of range",
        description="A numeric value violates the declared min or max constraint.",
    ),
    RuleInfo(
        rule_id="EP014",
        category="validator",
        severity=Severity.ERROR,
        title="Invalid choice",
        description="A value is not one of the schema's allowed choices.",
    ),
    RuleInfo(
        rule_id="EP015",
        category="validator",
        severity=Severity.ERROR,
        title="Pattern mismatch",
        description="A value does not match the schema's declared regular expression pattern.",
    ),
    RuleInfo(
        rule_id="EP016",
        category="validator",
        severity=Severity.WARNING,
        title="Unknown extra key",
        description="A key appears in the .env file but is not declared in the schema.",
    ),
    RuleInfo(
        rule_id="EP017",
        category="validator",
        severity=Severity.WARNING,
        title="Deprecated key",
        description="A key marked deprecated in the schema is still set in the .env file.",
    ),
    # Source-code scanner (EP030-EP049)
    RuleInfo(
        rule_id="EP030",
        category="scanner",
        severity=Severity.WARNING,
        title="Undocumented environment variable",
        description="Source code references an environment variable missing from the schema/.env.",
    ),
    RuleInfo(
        rule_id="EP031",
        category="scanner",
        severity=Severity.WARNING,
        title="Unused declared variable",
        description="A variable declared in the schema or .env was not referenced in scanned code.",
    ),
    RuleInfo(
        rule_id="EP032",
        category="scanner",
        severity=Severity.WARNING,
        title="Source file parse error",
        description="A Python source file could not be parsed by the AST scanner.",
    ),
    # Diff drift (EP050-EP059)
    RuleInfo(
        rule_id="EP050",
        category="diff",
        severity=Severity.WARNING,
        title="Key missing in first file",
        description="Key is defined in env_b but missing from env_a.",
    ),
    RuleInfo(
        rule_id="EP051",
        category="diff",
        severity=Severity.WARNING,
        title="Key missing in second file",
        description="Key is defined in env_a but missing from env_b.",
    ),
    RuleInfo(
        rule_id="EP052",
        category="diff",
        severity=Severity.WARNING,
        title="Empty vs set drift",
        description="Key is empty in one file and non-empty in the other (values never shown).",
    ),
    RuleInfo(
        rule_id="EP053",
        category="diff",
        severity=Severity.WARNING,
        title="Inferred type drift",
        description="Key has different inferred value types across the two files.",
    ),
    # Secret-exposure guard (EP101-EP109)
    RuleInfo(
        rule_id="EP101",
        category="guard",
        severity=Severity.ERROR,
        title="AWS access key ID",
        description="Detected an AWS access key ID prefix (AKIA...).",
    ),
    RuleInfo(
        rule_id="EP102",
        category="guard",
        severity=Severity.ERROR,
        title="GitHub token",
        description="Detected a GitHub personal access token prefix (ghp_ / github_pat_).",
    ),
    RuleInfo(
        rule_id="EP103",
        category="guard",
        severity=Severity.ERROR,
        title="OpenAI API key",
        description="Detected an OpenAI API key prefix (sk-...).",
    ),
    RuleInfo(
        rule_id="EP104",
        category="guard",
        severity=Severity.ERROR,
        title="Anthropic API key",
        description="Detected an Anthropic API key prefix (sk-ant-...).",
    ),
    RuleInfo(
        rule_id="EP105",
        category="guard",
        severity=Severity.ERROR,
        title="Slack token",
        description="Detected a Slack token prefix (xoxb-/xoxp-/xoxa-/xoxr-/xoxs-).",
    ),
    RuleInfo(
        rule_id="EP106",
        category="guard",
        severity=Severity.ERROR,
        title="Stripe live key",
        description="Detected a Stripe live API key prefix (sk_live_ / rk_live_).",
    ),
    RuleInfo(
        rule_id="EP107",
        category="guard",
        severity=Severity.ERROR,
        title="Private key PEM header",
        description="Detected a PEM-encoded private key block header.",
    ),
    RuleInfo(
        rule_id="EP108",
        category="guard",
        severity=Severity.ERROR,
        title="Hardcoded credential assignment",
        description=(
            "Detected a password/secret/token/api_key assignment with a non-placeholder value."
        ),
    ),
    RuleInfo(
        rule_id="EP109",
        category="guard",
        severity=Severity.WARNING,
        title="High-entropy secret candidate",
        description="Detected a high-entropy string assigned to a sensitive-looking key.",
    ),
)

RULES_BY_ID: dict[str, RuleInfo] = {rule.rule_id: rule for rule in RULES}
