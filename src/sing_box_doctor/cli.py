"""Command-line interface for sing-box-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import Finding, Severity, audit_config

_ICONS = {Severity.ERROR: "✗", Severity.WARN: "⚠", Severity.INFO: "ℹ"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sing-box-doctor",
        description=(
            "Audit a sing-box JSON config for DNS-leak risks, FakeIP "
            "misconfiguration, split-routing mistakes, and dangerous defaults."
        ),
    )
    parser.add_argument("config", help="path to a sing-box JSON config (or - for stdin)")
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit findings as JSON (for CI / tooling)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as failures (exit 1)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="only print errors (and the summary)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _load_config(source: str) -> tuple[object, str | None]:
    try:
        text = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"cannot read {source}: {exc.strerror or exc}"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON in {source}: {exc}"


def _summary(findings: list[Finding]) -> dict[str, int]:
    return {
        "errors": sum(1 for f in findings if f.severity is Severity.ERROR),
        "warnings": sum(1 for f in findings if f.severity is Severity.WARN),
        "info": sum(1 for f in findings if f.severity is Severity.INFO),
    }


def _print_text(source: str, findings: list[Finding], quiet: bool) -> None:
    counts = _summary(findings)
    print(f"sing-box-doctor: {source}")
    shown = [f for f in findings if not quiet or f.severity is Severity.ERROR]
    if not shown:
        print("  ✓ no errors" if quiet and findings else "  ✓ no issues found")
    for finding in shown:
        location = f" [{finding.path}]" if finding.path else ""
        print(f"  {_ICONS[finding.severity]} {finding.severity.value.upper():5} "
              f"{finding.code}{location}")
        print(f"      {finding.message}")
        if finding.hint:
            print(f"      → {finding.hint}")
    print(
        f"Summary: {counts['errors']} error(s), {counts['warnings']} warning(s), "
        f"{counts['info']} info"
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config, error = _load_config(args.config)
    if error:
        if args.json:
            print(json.dumps({"ok": False, "error": error}, ensure_ascii=False))
        else:
            print(f"sing-box-doctor: {error}", file=sys.stderr)
        return 2

    findings = audit_config(config)
    counts = _summary(findings)
    failed = counts["errors"] > 0 or (args.strict and counts["warnings"] > 0)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not failed,
                    "source": args.config,
                    "summary": counts,
                    "findings": [f.to_dict() for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        _print_text(args.config, findings, args.quiet)

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
