"""Command-line interface for ghacheck."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import __version__
from .core import ALL_RULES, Finding, Severity, check_paths

_ANSI = {
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[1;36m",
}
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[1;32m"
_RESET = "\033[0m"


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _parse_ignore(values: list[str] | None) -> list[str]:
    if not values:
        return []
    rules: list[str] = []
    for raw in values:
        for item in raw.split(","):
            code = item.strip().upper()
            if code:
                rules.append(code)
    return rules


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghacheck",
        description="Zero-dependency security & hygiene linter for GitHub Actions workflows.",
    )
    parser.add_argument("paths", nargs="*", help="Workflow files or directories (default: .github/workflows/*.yml|*.yaml)")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit findings as JSON")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 when MEDIUM or LOW warnings are found")
    parser.add_argument("--allow-official", action="store_true", help="Ignore unpinned official actions/* for GHA004")
    parser.add_argument("--ignore", action="append", metavar="RULES", help="Comma-separated rule IDs to ignore (e.g. GHA004,GHA006)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _format_text(
    files_checked: int,
    findings: list[Finding],
    errors: list[str],
    color: bool,
) -> str:
    lines: list[str] = []
    for err in errors:
        prefix = f"{_ANSI[Severity.HIGH]}ERROR{_RESET}" if color else "ERROR"
        lines.append(f"{prefix}  {err}")

    for item in findings:
        sev = item.severity.value.ljust(6)
        loc = f"{item.path}:{item.line}"
        if color:
            sev_str = f"{_ANSI[item.severity]}{sev}{_RESET}"
            rule_str = f"{_BOLD}{item.rule}{_RESET}"
            loc_str = f"{_DIM}{loc}{_RESET}"
        else:
            sev_str = sev
            rule_str = item.rule
            loc_str = loc
        lines.append(f"{sev_str} {rule_str} {loc_str}  {item.message}")
        if item.hint:
            hint_str = f"{_DIM}       -> {item.hint}{_RESET}" if color else f"       -> {item.hint}"
            lines.append(hint_str)

    high = sum(1 for f in findings if f.severity is Severity.HIGH)
    med = sum(1 for f in findings if f.severity is Severity.MEDIUM)
    low = sum(1 for f in findings if f.severity is Severity.LOW)

    if files_checked == 0 and not errors:
        lines.append("No workflow files found in .github/workflows/")
        return "\n".join(lines)

    summary = f"Checked {files_checked} workflow(s): {high} high, {med} medium, {low} low"
    if not findings and not errors:
        ok = f"{_GREEN}OK{_RESET}" if color else "OK"
        lines.append(f"{ok}  {summary}")
    else:
        if lines:
            lines.append("")
        lines.append(summary)
    return "\n".join(lines)


def _exit_code(findings: list[Finding], errors: list[str], strict: bool) -> int:
    if errors or any(f.severity is Severity.HIGH for f in findings):
        return 1
    if strict and findings:
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    ignored = _parse_ignore(args.ignore)

    unknown = [r for r in ignored if r not in ALL_RULES]
    if unknown:
        print(
            f"ghacheck: unknown rule(s) in --ignore: {', '.join(unknown)}",
            file=sys.stderr,
        )
        return 1

    files, findings, errors = check_paths(
        args.paths,
        allow_official=args.allow_official,
        ignore=ignored,
    )
    code = _exit_code(findings, errors, args.strict)

    if args.as_json:
        payload = {
            "version": __version__,
            "files_checked": len(files),
            "summary": {
                "high": sum(1 for f in findings if f.severity is Severity.HIGH),
                "medium": sum(1 for f in findings if f.severity is Severity.MEDIUM),
                "low": sum(1 for f in findings if f.severity is Severity.LOW),
                "errors": len(errors),
            },
            "errors": errors,
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(_format_text(len(files), findings, errors, _use_color(args.no_color)))

    return code
