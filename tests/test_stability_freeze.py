"""Stability freeze enforcement (v0.86.0).

``registry-snapshot.json`` freezes every finding code and its
severity.  These tests make the freeze mechanical, not prose:

- the committed snapshot exactly matches the live registry
  (``present.TITLES`` / ``present.SEVERITIES``), so a code cannot be
  removed, renamed or re-severitised without the suite failing;
- the update script's comparison logic refuses removals, renames
  and severity changes, allows additions, and only applies a
  breaking change when explicitly authorised.

The simulated-change tests run the script's importable logic on
small fixture registries in a temp directory; they never touch the
real snapshot.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT = ROOT / "registry-snapshot.json"
SCRIPT = ROOT / "scripts" / "update_registry_snapshot.py"


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "update_registry_snapshot", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: dataclasses resolve the module namespace
    # through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


snap = _load_script()

BASE = {"a/one": "error", "b/two": "warn", "c/three": "info"}


def _write_base(tmp_path, frozen="0.86.0"):
    path = tmp_path / "registry-snapshot.json"
    snap.update_snapshot(path, dict(BASE), frozen)
    return path


# --- the committed snapshot vs the live registry ---------------------

def test_snapshot_exactly_matches_current_registry():
    from ai_proxy_doctor.present import SEVERITIES, TITLES
    # The registry itself must be internally consistent: every code
    # has both a title and exactly one severity.
    assert set(TITLES) == set(SEVERITIES)
    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    assert data["codes"] == dict(SEVERITIES)
    assert len(data["codes"]) == len(SEVERITIES)
    # --check semantics against the real files: empty diff.
    assert snap.check_snapshot(SNAPSHOT, dict(SEVERITIES)).empty


def test_snapshot_shape_sorted_and_valid_severities():
    text = SNAPSHOT.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["schema"] == 1
    assert data["frozen_at_version"] == "0.86.0"
    codes = data["codes"]
    assert list(codes) == sorted(codes)
    assert set(codes.values()) <= {"error", "warn", "info"}
    assert all(isinstance(code, str) and "/" in code
               for code in codes)
    # Deterministic formatting: re-rendering is byte-identical.
    assert snap.render_snapshot(data) == text
    assert text.endswith("\n")


# --- comparison logic -------------------------------------------------

def test_compare_detects_each_change_kind():
    diff = snap.compare_registries(
        BASE, {"a/one": "warn", "b/two": "warn", "d/four": "info"})
    assert diff.added == ("d/four",)
    assert diff.removed == ("c/three",)
    assert diff.severity_changed == {"a/one": ("error", "warn")}
    assert diff.breaking and not diff.empty
    assert snap.compare_registries(BASE, dict(BASE)).empty
    assert not snap.compare_registries(
        BASE, {**BASE, "d/four": "info"}).breaking


def test_removal_is_refused_and_nothing_written(tmp_path):
    path = _write_base(tmp_path)
    before = path.read_bytes()
    smaller = {k: v for k, v in BASE.items() if k != "c/three"}
    with pytest.raises(snap.BreakingChangeRefused) as excinfo:
        snap.update_snapshot(path, smaller, "0.87.0")
    assert excinfo.value.diff.removed == ("c/three",)
    assert path.read_bytes() == before


def test_severity_change_is_refused_and_nothing_written(tmp_path):
    path = _write_base(tmp_path)
    before = path.read_bytes()
    changed = {**BASE, "a/one": "warn"}
    with pytest.raises(snap.BreakingChangeRefused) as excinfo:
        snap.update_snapshot(path, changed, "0.87.0")
    assert excinfo.value.diff.severity_changed == {
        "a/one": ("error", "warn")}
    assert path.read_bytes() == before


def test_rename_is_refused(tmp_path):
    # A rename is a removal plus an addition; the addition does not
    # excuse the removal.
    path = _write_base(tmp_path)
    before = path.read_bytes()
    renamed = {"a/one": "error", "b/two": "warn",
               "c/three-renamed": "info"}
    with pytest.raises(snap.BreakingChangeRefused) as excinfo:
        snap.update_snapshot(path, renamed, "0.87.0")
    assert excinfo.value.diff.removed == ("c/three",)
    assert excinfo.value.diff.added == ("c/three-renamed",)
    assert path.read_bytes() == before


def test_addition_is_allowed_and_freeze_version_preserved(tmp_path):
    path = _write_base(tmp_path)
    diff = snap.update_snapshot(
        path, {**BASE, "d/four": "error"}, "0.87.0")
    assert diff.added == ("d/four",) and not diff.breaking
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["codes"] == {**BASE, "d/four": "error"}
    assert list(data["codes"]) == sorted(data["codes"])
    # Non-breaking updates keep the version the freeze began at.
    assert data["frozen_at_version"] == "0.86.0"


def test_no_change_update_is_byte_identical(tmp_path):
    path = _write_base(tmp_path)
    before = path.read_bytes()
    diff = snap.update_snapshot(path, dict(BASE), "0.87.0")
    assert diff.empty
    assert path.read_bytes() == before


def test_allow_breaking_applies_and_refreezes(tmp_path):
    path = _write_base(tmp_path)
    new = {"a/one": "warn", "b/two": "warn"}  # severity + removal
    diff = snap.update_snapshot(path, new, "1.0.0",
                                allow_breaking=True)
    assert diff.breaking
    assert diff.removed == ("c/three",)
    assert diff.severity_changed == {"a/one": ("error", "warn")}
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["codes"] == new
    # A breaking update is a new freeze baseline.
    assert data["frozen_at_version"] == "1.0.0"


def test_invalid_snapshot_or_registry_is_rejected(tmp_path):
    path = tmp_path / "registry-snapshot.json"
    path.write_text("{not json", encoding="utf-8", newline="\n")
    with pytest.raises(snap.SnapshotError):
        snap.update_snapshot(path, dict(BASE), "0.87.0",
                             allow_breaking=True)
    assert path.read_text(encoding="utf-8") == "{not json"
    path.unlink()
    good = _write_base(tmp_path)
    with pytest.raises(snap.SnapshotError):
        snap.update_snapshot(good, {"a/one": "fatal"}, "0.87.0")


# --- CLI semantics (--check / refusal / --allow-breaking) ------------

def test_cli_check_exit_codes(tmp_path, monkeypatch, capsys):
    path = _write_base(tmp_path)
    monkeypatch.setattr(snap, "current_registry",
                        lambda: dict(BASE))
    assert snap.main(["--check", "--snapshot", str(path)]) == 0
    # Even a pure addition makes --check fail: the snapshot must be
    # regenerated in the same change that adds a code.
    monkeypatch.setattr(snap, "current_registry",
                        lambda: {**BASE, "d/four": "info"})
    assert snap.main(["--check", "--snapshot", str(path)]) == 1
    assert "added: d/four" in capsys.readouterr().err
    # --check never writes.
    assert json.loads(path.read_text(
        encoding="utf-8"))["codes"] == BASE


def test_cli_refusal_and_allow_breaking(tmp_path, monkeypatch,
                                        capsys):
    path = _write_base(tmp_path)
    before = path.read_bytes()
    monkeypatch.setattr(snap, "current_registry",
                        lambda: {"a/one": "warn", "b/two": "warn"})
    monkeypatch.setattr(snap, "current_version", lambda: "1.0.0")
    assert snap.main(["--snapshot", str(path)]) == 1
    err = capsys.readouterr().err
    assert "refusing" in err and "removed: c/three" in err
    assert "severity changed: a/one: error -> warn" in err
    assert path.read_bytes() == before
    assert snap.main(["--allow-breaking",
                      "--snapshot", str(path)]) == 0
    out = capsys.readouterr().out
    # --allow-breaking must print what changed.
    assert "BREAKING" in out and "removed: c/three" in out
    assert "severity changed: a/one: error -> warn" in out
    assert json.loads(path.read_text(
        encoding="utf-8"))["frozen_at_version"] == "1.0.0"
