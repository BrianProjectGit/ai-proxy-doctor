"""Command-line interface for sing-box-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checks import Finding, Severity, audit_config, score_findings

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
        "--format",
        choices=["text", "json"],
        default=None,
        help="output format (default text; --json is an alias for --format json)",
    )
    parser.add_argument(
        "--only",
        metavar="CODES",
        help="comma-separated finding codes or prefixes to keep (e.g. dns/,fakeip/overlaps-lan)",
    )
    parser.add_argument(
        "--ignore",
        metavar="CODES",
        help="comma-separated finding codes or prefixes to drop",
    )
    parser.add_argument(
        "--min-severity",
        choices=["error", "warn", "info"],
        default="info",
        help="only report findings at or above this severity",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="only print errors (and the summary)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments outside strings (JSONC tolerance)."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _load_config(source: str) -> tuple[object, str | None]:
    try:
        if source == "-":
            buffer = getattr(sys.stdin, "buffer", None)
            raw = buffer.read() if buffer is not None else sys.stdin.read().encode()
        else:
            raw = Path(source).read_bytes()
    except OSError as exc:
        return None, f"cannot read {source}: {exc.strerror or exc}"
    try:
        # utf-8-sig: editors on Windows routinely prepend a BOM.
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return None, f"cannot read {source}: not valid UTF-8 ({exc.reason} at byte {exc.start})"
    try:
        return json.loads(strip_json_comments(text)), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON in {source}: {exc}"
    except RecursionError:
        return None, f"invalid JSON in {source}: nested too deeply"
    except ValueError as exc:  # e.g. integer with >4300 digits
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
        f"{counts['info']} info — score {score_findings(findings)}/100"
    )


def main(argv: list[str] | None = None) -> int:
    # Config-derived text may contain lone surrogates; never let output
    # encoding crash the audit.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass
    try:
        result = _main(argv)
        sys.stdout.flush()
        return result
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `| head`); not an audit failure.
        try:
            import os
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0


def _main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config, error = _load_config(args.config)
    as_json = args.json or args.format == "json"
    if error:
        if as_json:
            print(json.dumps({"ok": False, "error": error}, ensure_ascii=False))
        else:
            print(f"sing-box-doctor: {error}", file=sys.stderr)
        return 2

    findings = audit_config(config)
    rank = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
    floor = rank[Severity(args.min_severity)]
    findings = [f for f in findings if rank[f.severity] <= floor]

    def _match(code: str, patterns: str | None) -> bool:
        if not patterns:
            return False
        return any(
            code == pat.strip()
            or (pat.strip().endswith("/") and code.startswith(pat.strip()))
            for pat in patterns.split(",") if pat.strip()
        )

    if args.only:
        findings = [f for f in findings if _match(f.code, args.only)]
    if args.ignore:
        findings = [f for f in findings if not _match(f.code, args.ignore)]
    counts = _summary(findings)
    failed = counts["errors"] > 0 or (args.strict and counts["warnings"] > 0)

    if as_json:
        print(
            json.dumps(
                {
                    "ok": not failed,
                    "source": args.config,
                    "score": score_findings(findings),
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
