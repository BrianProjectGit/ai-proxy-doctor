#!/usr/bin/env python3
"""Maintain ``registry-snapshot.json``, the frozen finding-code registry.

Since v0.86.0 the finding-code registry (every code in
``ai_proxy_doctor.present.TITLES`` / ``SEVERITIES`` together with its
severity) is frozen under the stability policy in docs/STABILITY.md:

* adding a code is a minor change and is always allowed here;
* removing or renaming a code (a rename is a removal plus an
  addition) or changing a code's severity is a breaking change.
  This script refuses to write such a snapshot unless
  ``--allow-breaking`` is given explicitly, which is reserved for a
  major-version release and prints exactly what changed.

Usage:
  python3 scripts/update_registry_snapshot.py
      Regenerate the snapshot from the current registry.  Refuses
      (exit 1, nothing written) if that would remove a code or
      change a severity relative to the existing snapshot.
  python3 scripts/update_registry_snapshot.py --check
      Verify the snapshot exactly equals the current registry
      (same codes, same severities) without writing anything.
      Exit 0 on an exact match, 1 on any difference.
  python3 scripts/update_registry_snapshot.py --allow-breaking
      Regenerate even if codes are removed/renamed or severities
      change, printing every such change.  Major releases only.
  --snapshot PATH selects a different snapshot file (tests).

The comparison logic (``compare_registries``, ``update_snapshot``,
``check_snapshot``) is importable and operates on plain
``{code: severity}`` dicts, so tests exercise it on small fixtures
without touching the real registry or snapshot.

Zero dependencies, Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SNAPSHOT = ROOT / "registry-snapshot.json"
SCHEMA = 1
VALID_SEVERITIES = frozenset({"error", "warn", "info"})


class SnapshotError(Exception):
    """The existing snapshot or the current registry is invalid."""


class BreakingChangeRefused(Exception):
    """Regeneration would break the freeze and was not authorised.

    Carries the ``RegistryDiff`` so callers can report exactly which
    codes would be removed or change severity.
    """

    def __init__(self, diff: "RegistryDiff"):
        super().__init__(
            "refusing to update registry snapshot: "
            f"{len(diff.removed)} code(s) removed, "
            f"{len(diff.severity_changed)} severity change(s); "
            "removal/rename/severity change is breaking "
            "(see docs/STABILITY.md); use --allow-breaking only "
            "for a major-version release")
        self.diff = diff


@dataclass(frozen=True)
class RegistryDiff:
    """Difference between an old (snapshot) and new (registry) map."""

    added: tuple = ()
    removed: tuple = ()
    # code -> (old severity, new severity)
    severity_changed: dict = field(default_factory=dict)

    @property
    def breaking(self) -> bool:
        return bool(self.removed or self.severity_changed)

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed
                    or self.severity_changed)


def compare_registries(old: dict, new: dict) -> RegistryDiff:
    """Diff two ``{code: severity}`` maps deterministically."""
    added = tuple(sorted(set(new) - set(old)))
    removed = tuple(sorted(set(old) - set(new)))
    changed = {
        code: (old[code], new[code])
        for code in sorted(set(old) & set(new))
        if old[code] != new[code]
    }
    return RegistryDiff(added=added, removed=removed,
                        severity_changed=changed)


def validate_registry(codes: dict, source: str) -> None:
    """Reject a registry map that is not ``{str: valid severity}``."""
    if not isinstance(codes, dict):
        raise SnapshotError(f"{source}: codes is not an object")
    for code, severity in codes.items():
        if not isinstance(code, str) or not code:
            raise SnapshotError(f"{source}: invalid code {code!r}")
        if severity not in VALID_SEVERITIES:
            raise SnapshotError(
                f"{source}: code {code!r} has invalid severity "
                f"{severity!r} (expected one of "
                f"{sorted(VALID_SEVERITIES)})")


def build_snapshot(codes: dict, frozen_at_version: str) -> dict:
    """Snapshot document with codes in sorted order."""
    validate_registry(codes, "registry")
    return {
        "schema": SCHEMA,
        "frozen_at_version": frozen_at_version,
        "codes": {code: codes[code] for code in sorted(codes)},
    }


def render_snapshot(snapshot: dict) -> str:
    """Deterministic serialisation: fixed key order, sorted codes,
    two-space indent, trailing newline.  Re-rendering an unchanged
    registry is byte-identical."""
    ordered = build_snapshot(snapshot["codes"],
                             snapshot["frozen_at_version"])
    if snapshot.get("schema") != SCHEMA:
        raise SnapshotError(
            f"unsupported snapshot schema {snapshot.get('schema')!r} "
            f"(expected {SCHEMA})")
    return json.dumps(ordered, ensure_ascii=False, indent=2) + "\n"


def load_snapshot(path: Path) -> dict:
    """Load and validate an existing snapshot document."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"{path} is not valid JSON: {exc}") \
            from exc
    if not isinstance(data, dict):
        raise SnapshotError(f"{path}: top level is not an object")
    if data.get("schema") != SCHEMA:
        raise SnapshotError(
            f"{path}: unsupported schema {data.get('schema')!r} "
            f"(expected {SCHEMA})")
    if not isinstance(data.get("frozen_at_version"), str) \
            or not data["frozen_at_version"]:
        raise SnapshotError(
            f"{path}: frozen_at_version missing or not a string")
    validate_registry(data.get("codes"), str(path))
    return data


def current_registry() -> dict:
    """The live ``{code: severity}`` registry from present.py.

    TITLES and SEVERITIES must cover exactly the same codes; a
    mismatch is a registry bug and must not be frozen into the
    snapshot.
    """
    src = str(ROOT / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from ai_proxy_doctor.present import SEVERITIES, TITLES

    titles_only = sorted(set(TITLES) - set(SEVERITIES))
    severities_only = sorted(set(SEVERITIES) - set(TITLES))
    if titles_only or severities_only:
        raise SnapshotError(
            "registry mismatch: codes in TITLES but not SEVERITIES: "
            f"{titles_only}; codes in SEVERITIES but not TITLES: "
            f"{severities_only}")
    codes = dict(SEVERITIES)
    validate_registry(codes, "current registry")
    return codes


def current_version() -> str:
    src = str(ROOT / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from ai_proxy_doctor import __version__

    return __version__


def update_snapshot(path: Path, new_codes: dict,
                    version: str,
                    allow_breaking: bool = False) -> RegistryDiff:
    """Write ``new_codes`` to the snapshot at ``path``.

    Additions are always allowed.  Removals/renames and severity
    changes raise ``BreakingChangeRefused`` and write nothing,
    unless ``allow_breaking`` is true.  ``frozen_at_version`` is
    preserved across non-breaking updates (it records when the
    freeze began); a breaking update re-freezes at ``version``, as
    does creating a snapshot that does not exist yet.  Returns the
    diff that was applied.
    """
    validate_registry(new_codes, "registry")
    if path.exists():
        old = load_snapshot(path)
        diff = compare_registries(old["codes"], new_codes)
        if diff.breaking and not allow_breaking:
            raise BreakingChangeRefused(diff)
        if diff.breaking and allow_breaking:
            # The flag alone is not authorisation: a breaking
            # re-freeze requires an actual major-version bump
            # relative to the version the freeze began at.
            def _major(v):
                try:
                    return int(str(v).split(".")[0])
                except (ValueError, IndexError):
                    raise SnapshotError(
                        f"cannot parse major version from {v!r}")
            if _major(version) <= _major(old["frozen_at_version"]):
                raise SnapshotError(
                    "refusing breaking registry update: "
                    "--allow-breaking requires a major-version "
                    f"bump (frozen at {old['frozen_at_version']}, "
                    f"current version {version}); bump the major "
                    "version first")
        frozen_at = version if diff.breaking \
            else old["frozen_at_version"]
    else:
        diff = compare_registries({}, new_codes)
        frozen_at = version
    path.write_text(
        render_snapshot(build_snapshot(new_codes, frozen_at)),
        encoding="utf-8")
    return diff


def check_snapshot(path: Path, codes: dict) -> RegistryDiff:
    """Diff the snapshot against ``codes`` without writing.

    An empty diff means the snapshot exactly equals the registry.
    """
    validate_registry(codes, "registry")
    old = load_snapshot(path)
    return compare_registries(old["codes"], codes)


def format_diff(diff: RegistryDiff) -> list:
    """Human-readable lines describing a diff, deterministically."""
    lines = [f"added: {code}" for code in diff.added]
    lines += [f"removed: {code}" for code in diff.removed]
    lines += [
        f"severity changed: {code}: {old} -> {new}"
        for code, (old, new) in sorted(diff.severity_changed.items())
    ]
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate or verify registry-snapshot.json "
                    "(frozen finding-code registry; see "
                    "docs/STABILITY.md).")
    parser.add_argument(
        "--check", action="store_true",
        help="verify the snapshot exactly equals the current "
             "registry; write nothing")
    parser.add_argument(
        "--allow-breaking", action="store_true",
        help="permit code removal/rename or severity change "
             "(major-version releases only); prints what changed")
    parser.add_argument(
        "--snapshot", type=Path, default=DEFAULT_SNAPSHOT,
        help="snapshot file path (default: registry-snapshot.json "
             "in the repository root)")
    args = parser.parse_args(argv)
    if args.check and args.allow_breaking:
        parser.error("--check and --allow-breaking are mutually "
                     "exclusive")

    try:
        codes = current_registry()
        if args.check:
            diff = check_snapshot(args.snapshot, codes)
            if diff.empty:
                print(f"registry snapshot OK: {len(codes)} codes, "
                      "snapshot exactly matches the registry")
                return 0
            print("registry snapshot does NOT match the registry:",
                  file=sys.stderr)
            for line in format_diff(diff):
                print(f"  {line}", file=sys.stderr)
            print("run scripts/update_registry_snapshot.py to "
                  "regenerate (additions only; removal/rename/"
                  "severity change is breaking, see "
                  "docs/STABILITY.md)", file=sys.stderr)
            return 1
        diff = update_snapshot(args.snapshot, codes,
                               current_version(),
                               allow_breaking=args.allow_breaking)
    except BreakingChangeRefused as exc:
        print(str(exc), file=sys.stderr)
        for line in format_diff(exc.diff):
            print(f"  {line}", file=sys.stderr)
        print("nothing written", file=sys.stderr)
        return 1
    except SnapshotError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if diff.breaking:
        print("BREAKING registry change applied "
              "(--allow-breaking):")
        for line in format_diff(diff):
            print(f"  {line}")
    elif diff.added:
        print(f"registry snapshot updated: {len(codes)} codes "
              f"({len(diff.added)} added)")
        # List additions, but do not flood the terminal when a
        # snapshot is first created (thousands of codes); the full
        # list is in the snapshot file itself / version-control diff.
        for line in format_diff(diff)[:20]:
            print(f"  {line}")
        if len(diff.added) > 20:
            print(f"  ... and {len(diff.added) - 20} more added")
    else:
        print(f"registry snapshot already up to date: "
              f"{len(codes)} codes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
