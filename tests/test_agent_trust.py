"""Agent-trust manifest enforcement (v0.84.0).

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
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True,
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"})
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
