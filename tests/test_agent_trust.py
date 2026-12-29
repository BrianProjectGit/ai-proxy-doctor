"""Agent-trust manifest enforcement (v0.84.0, evidence layer v0.85.0).

An agent that will not run unfamiliar code can read the static
``agent-trust.json`` manifest without executing anything.  These tests
make every claim in that manifest mechanically true, so the manifest
cannot silently drift from the code:

- the check path must not even *load* network/subprocess modules
  (previously ``import ai_proxy_doctor.cli`` pulled in socket/ssl/
  http.client through the package ``__init__`` -> convert -> generate
  chain, even though checking never touches the network);
- network-capable imports exist only in the two modules whose
  entrypoints declare network use (generate: explicit subscription
  URL; live: explicit opt-in probes), subprocess only in live;
- no eval/exec/os.system anywhere in the package;
- zero runtime dependencies, manifest version in sync.
"""
import ast
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "ai_proxy_doctor"

NETWORK_MODULES = {"socket", "ssl", "http.client", "urllib.request",
                   "ftplib", "smtplib", "telnetlib", "webbrowser"}
NETWORK_ALLOWED = {"generate.py", "live.py"}
SUBPROCESS_ALLOWED = {"live.py"}


def _imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                and node.module:
            names.add(node.module)
    return names


def _manifest():
    return json.loads((ROOT / "agent-trust.json").read_text(
        encoding="utf-8"))


def test_manifest_exists_and_version_in_sync():
    from ai_proxy_doctor import __version__
    manifest = _manifest()
    assert manifest["tool"] == "ai-proxy-doctor"
    assert manifest["version"] == __version__
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in pyproject
    assert manifest["runtime_dependencies"] == []
    assert "dependencies = []" in pyproject


def test_manifest_declares_entrypoint_capabilities():
    manifest = _manifest()
    entry = manifest["entrypoints"]
    assert entry["check"]["network"] is False
    assert entry["check"]["subprocess"] is False
    assert entry["check"]["writes"] == "only with --fix=apply"
    assert entry["generate"]["network"] == \
        "only when --from is an http(s) URL the caller supplied"
    assert entry["live"]["network"] is True
    assert entry["mcp"]["network"] is False
    assert manifest["audit_first"]  # instructions for a cautious agent


def test_network_imports_only_where_declared():
    for path in sorted(SRC.glob("*.py")):
        bad = {n for n in _imports(path)
               if n in NETWORK_MODULES
               or n.split(".")[0] in {"socket", "ssl", "ftplib",
                                      "smtplib", "telnetlib"}}
        if path.name in NETWORK_ALLOWED:
            continue
        assert not bad, f"{path.name} imports network modules {bad}"


def test_subprocess_only_in_live():
    for path in sorted(SRC.glob("*.py")):
        if path.name in SUBPROCESS_ALLOWED:
            continue
        assert "subprocess" not in _imports(path), path.name


def test_no_dynamic_code_execution():
    for path in sorted(SRC.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile"}, \
                    f"{path.name}: {node.func.id}()"
            if isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Attribute):
                assert node.func.attr not in {"system", "popen"}, \
                    f"{path.name}: os.{node.func.attr}()"


def test_check_path_loads_no_network_or_subprocess_modules():
    code = (
        "import sys\n"
        "import ai_proxy_doctor.cli\n"
        "bad = [m for m in ('socket', 'ssl', 'http.client',"
        " 'urllib.request', 'subprocess',"
        " 'ai_proxy_doctor.generate', 'ai_proxy_doctor.live')"
        " if m in sys.modules]\n"
        "print(bad)\n"
        "raise SystemExit(1 if bad else 0)\n")
    # Minimal env, but host-shaped: a POSIX PATH and no SystemRoot
    # cannot start Python on Windows at all.
    import os
    env = {"PYTHONPATH": str(ROOT / "src"),
           "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for var in ("SystemRoot", "TEMP", "TMP", "USERPROFILE"):
        if var in os.environ:
            env[var] = os.environ[var]
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_public_api_still_importable():
    import ai_proxy_doctor as pkg
    for name in pkg.__all__:
        assert hasattr(pkg, name), name
    assert pkg.audit_config is not None
    assert pkg.convert_config is not None


def test_trust_subcommand_prints_manifest():
    from ai_proxy_doctor.cli import main
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(["trust"])
    assert rc == 0
    assert json.loads(buf.getvalue()) == _manifest()


# --- v0.85.0 evidence layer -------------------------------------------
# An external agent review of the v0.84.0 manifest concluded it was
# declaration, not evidence: no binding to exact code, no pointers
# to re-checkable verification, an import audit too narrow to cover
# importlib/__import__/os/urllib/write paths, and no sandbox recipe.
# The tests below re-derive each new manifest section mechanically.

def test_manifest_has_evidence_sections():
    manifest = _manifest()
    assert manifest["schema_version"] == 2
    binding = manifest["source_binding"]
    assert binding["hashes_file"] == "agent-trust-hashes.json"
    assert binding["hash_algorithm"] == "sha256"
    assert "full commit SHA" in binding["pinning"]
    assert manifest["verification"]
    assert manifest["static_audit"]["dynamic_import_sites"]
    assert manifest["sandbox_first_run"]["recipe"]


def test_verification_evidence_references_exist():
    """Every tests/...::test_name the manifest cites must be a real
    test function in that file -- the manifest is an index into
    evidence, and a dangling pointer fails here."""
    manifest = _manifest()
    cited = 0
    for item in manifest["verification"]:
        for ref in item["evidence"].split(" + "):
            ref = ref.strip()
            if "::" not in ref:
                continue
            file_part, func = ref.split("::", 1)
            func = func.split(" ")[0].strip()
            path = ROOT / file_part
            assert path.is_file(), ref
            tree = ast.parse(path.read_text(encoding="utf-8"))
            names = {n.name for n in ast.walk(tree)
                     if isinstance(n, ast.FunctionDef)}
            assert func in names, ref
            cited += 1
    assert cited >= 7


def test_ci_workflow_matches_verification_claim():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8")
    assert "python -m pytest -q" in workflow
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert version in workflow


def test_dynamic_import_sites_are_exactly_the_allowlist():
    """AST-enumerate every importlib/__import__ call site in the
    package; the set must equal the manifest's declared sites, so a
    new dynamic-import path cannot appear silently."""
    sites = set()
    for path in sorted(SRC.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id == "__import__":
                arg = node.args[0] if node.args else None
                assert isinstance(arg, ast.Constant), \
                    f"{path.name}: __import__ with non-literal arg"
                sites.add((path.name, f"__import__({arg.value!r})"))
            elif isinstance(func, ast.Attribute) \
                    and func.attr == "import_module":
                sites.add((path.name, "import_module"))
            elif isinstance(func, ast.Name) \
                    and func.id == "import_module":
                sites.add((path.name, "import_module"))
    assert sites == {
        ("__init__.py", "import_module"),
        ("mcp_server.py", "import_module"),
    }, sites
    declared = " ".join(
        _manifest()["static_audit"]["dynamic_import_sites"])
    for name in ("__init__.py", "mcp_server.py"):
        assert name in declared


# .replace is excluded: str.replace is everywhere and Path.replace
# would be os.replace's twin, which OS_WRITE_FUNCS covers.
WRITE_ATTRS = {"write_text", "write_bytes", "unlink", "rename",
               "mkdir", "rmdir", "touch"}
OS_WRITE_FUNCS = {"remove", "unlink", "rename", "replace", "mkdir",
                  "rmdir", "chmod", "chown", "truncate", "symlink",
                  "link", "makedirs", "removedirs"}


def test_write_call_sites_confined_to_atomic_write():
    """Filesystem-mutation call sites (Path.write_*, os.remove/
    replace/..., open() in a writing mode) exist only in
    atomic_write.py, apart from os.open(os.devnull, O_WRONLY) in
    cli.py.  This is the write half of the static audit: the check
    path cannot write except through the declared atomic writer."""
    for path in sorted(SRC.glob("*.py")):
        if path.name == "atomic_write.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute):
                if func.attr in WRITE_ATTRS and not (
                        path.name == "generate.py"
                        and func.attr == "unlink"):
                    raise AssertionError(
                        f"{path.name}: .{func.attr}() write site")
                if isinstance(func.value, ast.Name) \
                        and func.value.id == "os" \
                        and func.attr in OS_WRITE_FUNCS and not (
                        path.name == "generate.py"
                        and func.attr == "unlink"):
                    raise AssertionError(
                        f"{path.name}: os.{func.attr}() write site")
                if isinstance(func.value, ast.Name) \
                        and func.value.id == "shutil":
                    assert func.attr == "which", \
                        f"{path.name}: shutil.{func.attr}()"
            if isinstance(func, ast.Name) and func.id == "open":
                mode = ""
                if len(node.args) > 1 and isinstance(
                        node.args[1], ast.Constant):
                    mode = str(node.args[1].value)
                assert not any(c in mode for c in "wax+"), \
                    f"{path.name}: open() mode {mode!r}"


def test_urllib_is_parse_only():
    for path in sorted(SRC.glob("*.py")):
        for name in _imports(path):
            if name.startswith("urllib"):
                assert name == "urllib.parse", \
                    f"{path.name}: imports {name}"


def test_hashes_file_matches_source_tree():
    """agent-trust-hashes.json must describe the exact source tree
    shipped with it: every src module plus pyproject.toml,
    action.yml, scripts/* and agent-trust.json, sha256, no
    missing and no extra entries."""
    import hashlib
    data = json.loads((ROOT / "agent-trust-hashes.json").read_text(
        encoding="utf-8"))
    from ai_proxy_doctor import __version__
    assert data["tool"] == "ai-proxy-doctor"
    assert data["version"] == __version__
    assert data["algorithm"] == "sha256"
    expected = {f"src/ai_proxy_doctor/{p.name}"
                for p in SRC.glob("*.py")}
    expected.add("pyproject.toml")
    # v0.88.0: the executable surface beyond src/ is bound too
    expected.add("action.yml")
    expected.add("agent-trust.json")
    # v0.93.0: agent instruction files are bound too
    expected.add("AGENTS.md")
    expected.add("SKILL.md")
    for p in (ROOT / "scripts").iterdir():
        if p.suffix in (".sh", ".py"):
            expected.add(f"scripts/{p.name}")
    assert set(data["files"]) == expected
    for rel, digest in data["files"].items():
        actual = hashlib.sha256(
            (ROOT / rel).read_bytes()).hexdigest()
        assert actual == digest, f"stale hash for {rel}"


def test_trust_hashes_subcommand_matches_static_file():
    from ai_proxy_doctor.cli import main
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(["trust", "--hashes"])
    assert rc == 0
    runtime = json.loads(buf.getvalue())
    static = json.loads((ROOT / "agent-trust-hashes.json").read_text(
        encoding="utf-8"))
    for rel, digest in runtime["files"].items():
        assert static["files"][rel] == digest, rel
