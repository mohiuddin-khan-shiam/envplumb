"""Command-line interface for envplumb."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from envplumb import __version__
from envplumb.dotenv_parser import parse_dotenv_file
from envplumb.guard import DEFAULT_ENTROPY_THRESHOLD, guard_paths, guard_staged
from envplumb.ops import diff_envs, generate_example
from envplumb.reporters import OUTPUT_FORMATS, format_report
from envplumb.rules import RULES
from envplumb.scanner import scan_paths
from envplumb.schema import SchemaError, infer_schema, load_schema, save_schema
from envplumb.validator import validate_env


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envplumb",
        description=(
            "Declarative .env contract validator, polyglot source-code usage scanner, "
            "and secret-exposure guard."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"envplumb {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser(
        "init",
        help="Infer a safe .env.schema.json from an existing .env file (secrets stripped).",
    )
    p_init.add_argument("env_file", help="Path to the source .env file.")
    p_init.add_argument(
        "-o",
        "--output",
        default=".env.schema.json",
        help="Destination path for the generated schema (default: .env.schema.json).",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output schema file if it already exists.",
    )

    # validate
    p_val = subparsers.add_parser(
        "validate",
        help="Validate a .env file against a declarative .env.schema.json contract.",
    )
    p_val.add_argument("env_file", help="Path to the .env file to validate.")
    p_val.add_argument(
        "-s",
        "--schema",
        default=".env.schema.json",
        help="Path to the schema JSON file (default: .env.schema.json).",
    )
    p_val.add_argument(
        "--env",
        dest="profile",
        default=None,
        help="Target environment profile (e.g. dev, staging, prod) for required_in rules.",
    )
    extra_group = p_val.add_mutually_exclusive_group()
    extra_group.add_argument(
        "--allow-extra",
        dest="allow_extra",
        action="store_true",
        default=None,
        help="Allow keys not declared in the schema.",
    )
    extra_group.add_argument(
        "--no-allow-extra",
        dest="allow_extra",
        action="store_false",
        default=None,
        help="Warn about keys not declared in the schema.",
    )
    _add_output_args(p_val)

    # scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan source code for environment variable usages and compare with schema/.env.",
    )
    p_scan.add_argument(
        "paths",
        nargs="+",
        help="Source files or directories to scan.",
    )
    p_scan.add_argument(
        "-s",
        "--schema",
        default=None,
        help="Optional path to .env.schema.json declaring expected keys.",
    )
    p_scan.add_argument(
        "-e",
        "--env-file",
        default=None,
        help="Optional path to .env file declaring expected keys.",
    )
    _add_output_args(p_scan)

    # guard
    p_guard = subparsers.add_parser(
        "guard",
        help="Scan files or staged git diffs for exposed secrets.",
    )
    p_guard.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan for exposed secrets.",
    )
    p_guard.add_argument(
        "--staged",
        action="store_true",
        help="Scan staged git diff additions instead of filesystem paths.",
    )
    p_guard.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        help=f"Shannon entropy threshold for EP109 (default: {DEFAULT_ENTROPY_THRESHOLD}).",
    )
    _add_output_args(p_guard)

    # diff
    p_diff = subparsers.add_parser(
        "diff",
        help="Compare two .env files by key, emptiness, and type without exposing values.",
    )
    p_diff.add_argument("env_a", help="First .env file.")
    p_diff.add_argument("env_b", help="Second .env file.")
    _add_output_args(p_diff)

    # example
    p_ex = subparsers.add_parser(
        "example",
        help="Generate a documented .env.example from a .env.schema.json contract.",
    )
    p_ex.add_argument("schema", help="Path to the .env.schema.json file.")
    p_ex.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional output file path. Prints to stdout if omitted.",
    )
    p_ex.add_argument(
        "--no-descriptions",
        action="store_true",
        help="Omit descriptive comments from the generated .env.example.",
    )

    # rules
    p_rules = subparsers.add_parser(
        "rules",
        help="List all built-in envplumb rule IDs and descriptions.",
    )
    p_rules.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )

    return parser


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "guard":
            return _cmd_guard(args)
        if args.command == "diff":
            return _cmd_diff(args)
        if args.command == "example":
            return _cmd_example(args)
        if args.command == "rules":
            return _cmd_rules(args)
    except (OSError, SchemaError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parser.print_help(sys.stderr)
    return 2


def _cmd_init(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file)
    if not env_path.is_file():
        print(f"error: .env file not found: {env_path}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(
            f"error: output file already exists: {out_path} (use --force to overwrite)",
            file=sys.stderr,
        )
        return 2

    parsed = parse_dotenv_file(env_path)
    schema = infer_schema(parsed)
    save_schema(schema, out_path)
    secret_count = sum(1 for spec in schema.keys.values() if spec.secret)
    print(
        f"Generated {out_path} with {len(schema.keys)} key(s) "
        f"({secret_count} marked secret, all raw secret values stripped)."
    )
    return 1 if parsed.findings else 0


def _cmd_validate(args: argparse.Namespace) -> int:
    env_path = Path(args.env_file)
    if not env_path.is_file():
        print(f"error: .env file not found: {env_path}", file=sys.stderr)
        return 2

    schema = load_schema(args.schema)
    parsed = parse_dotenv_file(env_path)
    report = validate_env(
        parsed,
        schema,
        env=args.profile,
        allow_extra=args.allow_extra,
    )
    sys.stdout.write(format_report(report, args.format, no_color=args.no_color))
    return report.exit_code


def _cmd_scan(args: argparse.Namespace) -> int:
    declared: set[str] | None = None
    if args.schema or args.env_file:
        declared = set()
        if args.schema:
            schema = load_schema(args.schema)
            declared.update(schema.keys.keys())
        if args.env_file:
            env_path = Path(args.env_file)
            if not env_path.is_file():
                print(f"error: .env file not found: {env_path}", file=sys.stderr)
                return 2
            parsed = parse_dotenv_file(env_path)
            declared.update(parsed.mapping.keys())

    _, report = scan_paths(args.paths, declared_keys=declared)
    sys.stdout.write(format_report(report, args.format, no_color=args.no_color))
    return report.exit_code


def _cmd_guard(args: argparse.Namespace) -> int:
    if args.staged:
        report = guard_staged(entropy_threshold=args.entropy_threshold)
    else:
        targets = args.paths if args.paths else ["."]
        report = guard_paths(targets, entropy_threshold=args.entropy_threshold)
    sys.stdout.write(format_report(report, args.format, no_color=args.no_color))
    return report.exit_code


def _cmd_diff(args: argparse.Namespace) -> int:
    path_a = Path(args.env_a)
    path_b = Path(args.env_b)
    if not path_a.is_file():
        print(f"error: .env file not found: {path_a}", file=sys.stderr)
        return 2
    if not path_b.is_file():
        print(f"error: .env file not found: {path_b}", file=sys.stderr)
        return 2

    parsed_a = parse_dotenv_file(path_a)
    parsed_b = parse_dotenv_file(path_b)
    report = diff_envs(parsed_a, parsed_b)
    sys.stdout.write(format_report(report, args.format, no_color=args.no_color))
    return report.exit_code


def _cmd_example(args: argparse.Namespace) -> int:
    schema = load_schema(args.schema)
    content = generate_example(schema, include_descriptions=not args.no_descriptions)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        print(f"Generated {out_path} ({len(schema.keys)} key(s)).")
    else:
        sys.stdout.write(content)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        sys.stdout.write(json.dumps([r.to_dict() for r in RULES], indent=2) + "\n")
    elif args.format == "markdown":
        lines = [
            "| Rule | Category | Severity | Title | Description |",
            "| --- | --- | --- | --- | --- |",
        ]
        for rule in RULES:
            lines.append(
                f"| `{rule.rule_id}` | `{rule.category}` | `{rule.severity.value}` | "
                f"{rule.title} | {rule.description} |"
            )
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        for rule in RULES:
            sys.stdout.write(
                f"{rule.rule_id}  [{rule.severity.value:<7}] ({rule.category:<9}) "
                f"{rule.title}: {rule.description}\n"
            )
    return 0
