"""v0.93.0 audit-fix regressions (helium xhigh 2026-12-26 +
2026-12-25 three-way audit still-standing items).

Each test failed before the fix: trust manifest guide writes /
LANG env / dynamic-import allowlist, ci_formats bug cluster,
evidence grade in GitHub annotations, generate
self_validated_only marker, --allow-breaking major gate.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ai_proxy_doctor.checks import Finding, Severity  # noqa: E402
from ai_proxy_doctor.ci_formats import (  # noqa: E402
    _artifact_uri, github_annotations, sarif_payload)
from ai_proxy_doctor.trust import MANIFEST  # noqa: E402


def _finding(code="dns/example", message="problem one",
             hint="fix one", grade=""):
    return Finding(severity=Severity.WARN, code=code,
                   message=message, path="dns", hint=hint,
                   title="Example title", evidence_grade=grade)


# --- trust honesty pack -------------------------------------------

def test_guide_entrypoint_declares_writes_with_output_flag():
    guide = MANIFEST["entrypoints"]["guide"]
    assert guide["writes"] == "only to the -o path the caller supplied"


def test_trust_env_list_includes_lang_vars():
    os_module = MANIFEST["static_audit"]["os_module"]
    assert "LANG" in os_module and "LC_ALL" in os_module


def test_dynamic_import_sites_no_secrets_hack():
    sites = MANIFEST["static_audit"]["dynamic_import_sites"]
    assert not any("secrets" in s for s in sites)
    assert len(sites) == 2


def test_hashes_cover_agent_instruction_files():
    cover = MANIFEST["source_binding"]["hashes_cover"]
    assert "AGENTS.md" in cover and "SKILL.md" in cover
    data = json.loads((ROOT / "agent-trust-hashes.json").read_text(
        encoding="utf-8"))
    assert "AGENTS.md" in data["files"]
    assert "SKILL.md" in data["files"]


def test_entrypoint_writes_consistent_with_write_call_sites():
    """No entrypoint may claim writes=False while the manifest's
    own write_call_sites text names it as an atomic-writer caller."""
    sites = MANIFEST["static_audit"]["write_call_sites"]
    callers = {"guide": "clients.py (guide -o)",
               "generate": "generate.py (-o",
               "check": "fix.py (--fix=apply)"}
    for name, marker in callers.items():
        if marker in sites:
            assert MANIFEST["entrypoints"][name]["writes"] is not False, name


# --- ci_formats bug cluster ---------------------------------------

def test_artifact_uri_keeps_dotfile_name():
    assert _artifact_uri("./.hidden.json") == ".hidden.json"
    assert _artifact_uri(".hidden.json") == ".hidden.json"
    assert _artifact_uri("./config.json") == "config.json"
    assert _artifact_uri("a/./b.json") == "a/./b.json"


def test_artifact_uri_cross_drive_relpath_does_not_crash():
    with mock.patch("os.path.relpath",
                    side_effect=ValueError("different drive")):
        assert _artifact_uri("/elsewhere/config.json") == "config.json"


def test_sarif_rule_descriptor_not_polluted_by_first_instance():
    findings = [
        _finding(message="instance secret-ish detail A",
                 hint="instance fix A"),
        _finding(message="instance detail B", hint="instance fix B"),
    ]
    payload = sarif_payload("config.json", findings)
    rule = payload["runs"][0]["tool"]["driver"]["rules"][0]
    blob = json.dumps(rule)
    assert "instance secret-ish" not in blob and "instance fix" not in blob
    # instance detail still present in result messages
    results = payload["runs"][0]["results"]
    assert "instance secret-ish detail A" in results[0]["message"]["text"]


def test_sarif_unreadable_rule_is_defined():
    payload = sarif_payload("config.json", [], error="cannot read")
    run = payload["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    notif = run["invocations"][0]["toolExecutionNotifications"][0]
    assert notif["associatedRule"]["id"] in rule_ids


def test_sarif_automation_id_distinguishes_same_basename():
    a = sarif_payload("/one/config.json", [])
    b = sarif_payload("/two/config.json", [])
    ida = a["runs"][0]["automationDetails"]["id"]
    idb = b["runs"][0]["automationDetails"]["id"]
    assert ida != idb
    # deterministic for the same source
    again = sarif_payload("/one/config.json", [])
    assert again["runs"][0]["automationDetails"]["id"] == ida


def test_github_annotation_carries_evidence_grade():
    out = github_annotations("config.json",
                             [_finding(grade="B")])
    assert "evidence" in out.lower() and "B" in out


# --- generate self_validated_only ---------------------------------

def test_generate_summary_marks_self_validated_only(capsys, tmp_path):
    from ai_proxy_doctor.generate import generate_main
    out = tmp_path / "config.json"
    rc = generate_main([
        "--from",
        "vless://11111111-1111-1111-1111-111111111111@"
        "example.com:443?security=reality&pbk="
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=example.com"
        "#node",
        "--core", "sing-box", "-o", str(out)])
    assert rc == 0
    err = capsys.readouterr().err
    assert "self_validated_only=true" in err


# --- allow-breaking major gate ------------------------------------

def _load_snapshot_script():
    spec = importlib.util.spec_from_file_location(
        "update_registry_snapshot",
        ROOT / "scripts" / "update_registry_snapshot.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_allow_breaking_refused_without_major_bump(tmp_path):
    script = _load_snapshot_script()
    snap = tmp_path / "registry-snapshot.json"
    snap.write_text(json.dumps({
        "schema": 1, "frozen_at_version": "0.86.0",
        "codes": {"a/b": "warn"}}), encoding="utf-8", newline="\n")
    # removing a code at same major (0.x -> 0.y) must refuse
    # even with allow_breaking
    try:
        script.update_snapshot(snap, {}, "0.93.0",
                               allow_breaking=True)
    except Exception as exc:  # SnapshotError or refusal subclass
        assert "major" in str(exc).lower()
    else:
        raise AssertionError("breaking change allowed without major bump")
    # snapshot untouched
    assert json.loads(snap.read_text(encoding="utf-8"))["codes"] == {"a/b": "warn"}


def test_allow_breaking_allowed_with_major_bump(tmp_path):
    script = _load_snapshot_script()
    snap = tmp_path / "registry-snapshot.json"
    snap.write_text(json.dumps({
        "schema": 1, "frozen_at_version": "0.86.0",
        "codes": {"a/b": "warn"}}), encoding="utf-8", newline="\n")
    script.update_snapshot(snap, {}, "1.0.0", allow_breaking=True)
    assert json.loads(snap.read_text(encoding="utf-8"))["codes"] == {}
