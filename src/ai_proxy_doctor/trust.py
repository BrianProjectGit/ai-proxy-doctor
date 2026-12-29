"""Agent-trust manifest: what this tool can and cannot do, stated
statically so a cautious agent can decide *before* running anything.

The same manifest is published as ``agent-trust.json`` in the
repository root (readable without executing code) and printed by
``ai-proxy-doctor trust``.  ``tests/test_agent_trust.py`` enforces
every claim mechanically: network-capable imports exist only in
``generate.py``/``live.py``, subprocess only in ``live.py``, no
eval/exec/os.system anywhere, zero runtime dependencies, and the
check path does not even load network modules.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import __version__

MANIFEST = {
    "schema_version": 2,
    "tool": "ai-proxy-doctor",
    "version": __version__,
    "purpose": "Deterministic verifier for AI-generated proxy core "
               "configs. The agent writes configs; this tool checks "
               "them and reports findings with stable codes.",
    "runtime_dependencies": [],
    "python": ">=3.10, standard library only",
    "dynamic_code_execution": False,
    "entrypoints": {
        "check": {
            "network": False,
            "subprocess": False,
            "writes": "only with --fix=apply",
            "notes": "Default command. Reads the config file (or "
                     "stdin) and prints findings. Does not load "
                     "socket/ssl/subprocess modules at all "
                     "(test-enforced). --fix alone is a dry-run diff; "
                     "--fix=apply writes atomically and keeps a "
                     ".bak backup.",
        },
        "generate": {
            "network": "only when --from is an http(s) URL the "
                       "caller supplied",
            "subprocess": False,
            "writes": "only to the -o path the caller supplied",
            "notes": "Subscription fetch is SSRF-guarded: the "
                     "hostname is resolved once, every address "
                     "must pass an explicit public-address policy, "
                     "the connection is pinned to a validated IP "
                     "(no second resolution for DNS rebinding; "
                     "Host/TLS SNI keep the original hostname), "
                     "redirect hops are re-validated, size and "
                     "time capped. Private/loopback targets need "
                     "the caller's explicit --allow-private-fetch "
                     "opt-in; link-local/cloud-metadata targets "
                     "are refused even then. Link, file and stdin "
                     "inputs never touch the network.",
        },
        "generate-server": {
            "network": False,
            "subprocess": False,
            "writes": "only to the -o path the caller supplied",
            "notes": "Generates fresh secret keys locally; the "
                     "output contains private keys.",
        },
        "convert": {
            "network": False,
            "subprocess": False,
            "writes": "only to the -o path the caller supplied",
        },
        "explain": {"network": False, "subprocess": False,
                    "writes": False},
        "diff": {"network": False, "subprocess": False,
                 "writes": False},
        "guide": {"network": False, "subprocess": False,
                  "writes": "only to the -o path the caller "
                            "supplied"},
        "intent": {"network": False, "subprocess": False,
                   "writes": False},
        "mcp": {
            "network": False,
            "subprocess": False,
            "writes": False,
            "notes": "Stdio MCP server. generate_config refuses "
                     "URLs; subscription bodies are passed as text.",
        },
        "live": {
            "network": True,
            "subprocess": "only to run a core binary the caller "
                          "named, for its own config check",
            "writes": False,
            "notes": "Explicit opt-in subcommand, never part of "
                     "check. Requires interactive confirmation or "
                     "AI_PROXY_DOCTOR_ALLOW_LIVE=1. Probes only the "
                     "endpoints disclosed in docs/LIVE-PRIVACY.md. "
                     "Direct egress/DoH fetches are pinned to a "
                     "validated IP under the same SSRF policy as "
                     "subscription fetch (private endpoints need "
                     "--allow-private-endpoints; metadata/link-"
                     "local always refused; redirects never "
                     "followed).",
        },
        "trust": {"network": False, "subprocess": False,
                  "writes": False,
                  "notes": "Prints this manifest."},
    },
    "source_binding": {
        "repository": "https://github.com/BrianProjectGit/"
                      "ai-proxy-doctor",
        "pinning": "Fetch agent-trust.json, agent-trust-hashes.json "
                   "and the source tree at the same full commit SHA "
                   "(raw URLs or a checkout of that SHA); never "
                   "audit a branch name and run a different tree. "
                   "The manifest 'version' must equal the version "
                   "in pyproject.toml at that commit.",
        "hashes_file": "agent-trust-hashes.json",
        "hash_algorithm": "sha256",
        "hashes_cover": "every src/ai_proxy_doctor/*.py file plus "
                        "pyproject.toml, action.yml, "
                        "scripts/*.sh, scripts/*.py, "
                        "agent-trust.json, AGENTS.md and "
                        "SKILL.md, keyed by repository path",
        "verify_without_running": "sha256sum the listed files and "
                                  "compare with agent-trust-"
                                  "hashes.json from the same "
                                  "commit; any mismatch means the "
                                  "tree is not the one this "
                                  "manifest describes.",
        "self_reference_limit": "A manifest cannot contain the "
                                "hash of the commit that contains "
                                "it, so binding is by same-commit "
                                "co-location plus the hash file; "
                                "the commit SHA you pinned is the "
                                "root of trust. 'ai-proxy-doctor "
                                "trust --hashes' prints hashes "
                                "computed from the installed "
                                "package so an installed copy can "
                                "be compared with the static file.",
        "hashes_enforced": "tests/test_agent_trust.py fails if "
                           "agent-trust-hashes.json is stale "
                           "relative to the source tree, so a "
                           "release cannot ship code its hash "
                           "file does not describe.",
    },
    "verification": [
        {"claim": "check path loads no socket/ssl/http.client/"
                  "urllib.request/subprocess modules",
         "evidence": "tests/test_agent_trust.py::"
                     "test_check_path_loads_no_network_or_"
                     "subprocess_modules",
         "run": "python -m pytest tests/test_agent_trust.py -q"},
        {"claim": "network imports only in generate.py/live.py, "
                  "subprocess only in live.py",
         "evidence": "tests/test_agent_trust.py::"
                     "test_network_imports_only_where_declared + "
                     "test_subprocess_only_in_live"},
        {"claim": "zero runtime dependencies; manifest, package "
                  "and pyproject versions in sync",
         "evidence": "tests/test_agent_trust.py::"
                     "test_manifest_exists_and_version_in_sync"},
        {"claim": "no eval/exec/compile/os.system/os.popen",
         "evidence": "tests/test_agent_trust.py::"
                     "test_no_dynamic_code_execution"},
        {"claim": "dynamic imports are exactly the two "
                  "allowlisted sites in static_audit",
         "evidence": "tests/test_agent_trust.py::"
                     "test_dynamic_import_sites_are_exactly_the_"
                     "allowlist"},
        {"claim": "file-writing call sites are confined to "
                  "atomic_write.py, plus os.devnull in cli.py "
                  "and generate.py's --official-check temp file",
         "evidence": "tests/test_agent_trust.py::"
                     "test_write_call_sites_confined_to_atomic_"
                     "write"},
        {"claim": "no entrypoint declares writes=false while "
                  "static_audit.write_call_sites names it as an "
                  "atomic-writer caller (guide -o included)",
         "evidence": "tests/test_audit_fixes_v093.py::"
                     "test_entrypoint_writes_consistent_with_"
                     "write_call_sites",
         "run": "python -m pytest "
                "tests/test_audit_fixes_v093.py -q"},
        {"claim": "agent-trust-hashes.json matches the source "
                  "tree byte for byte",
         "evidence": "tests/test_agent_trust.py::"
                     "test_hashes_file_matches_source_tree"},
        {"claim": "direct fetches (subscription, live egress/DoH) "
                  "resolve once, validate every address against "
                  "an explicit policy and connect only to a "
                  "validated IP; DNS rebinding, special-range "
                  "and redirect-to-private attempts are refused, "
                  "private targets need an explicit opt-in and "
                  "metadata/link-local targets are always refused",
         "evidence": "tests/test_ssrf_rebinding.py::"
                     "test_second_resolution_never_happens + "
                     "tests/test_ssrf_rebinding.py::"
                     "test_egress_hostname_resolving_private_refused",
         "run": "python -m pytest tests/test_ssrf_rebinding.py -q"},
        {"claim": "verdicts do not depend on the Python version "
                  "(3.10-3.13): IP classification, base64, JSON "
                  "constants and digit/regex grammars are explicit "
                  "tables in determinism.py, not stdlib behaviour "
                  "that drifts between interpreters",
         "evidence": "tests/test_determinism.py::"
                     "test_no_ipaddress_classification_"
                     "attributes + "
                     "tests/test_determinism.py::"
                     "test_agent_output_independent_of_"
                     "hash_seed",
         "run": "python -m pytest tests/test_determinism.py -q"},
        {"claim": "full test suite runs in CI on every push/PR",
         "evidence": ".github/workflows/ci.yml (python 3.10-"
                     "3.13 matrix, 'python -m pytest -q'); check "
                     "the workflow run for the commit you pinned "
                     "instead of trusting this line"},
    ],
    "static_audit": {
        "method": "AST scan of every src/ai_proxy_doctor/*.py "
                  "file, executed by tests/test_agent_trust.py on "
                  "every test run -- the conclusions below are "
                  "re-derived, not hand-maintained prose.",
        "dynamic_import_sites": [
            "__init__.py: importlib.import_module over the fixed "
            "_LAZY allowlist of this package's own submodules "
            "(PEP 562 lazy public API)",
            "mcp_server.py: importlib.import_module over the "
            "fixed tuple ('others_fields', 'shadowsocks') of "
            "this package's own submodules",
        ],
        "dynamic_import_rule": "No other importlib/__import__ "
                               "call site may exist; the test "
                               "enumerates call sites by AST and "
                               "fails on any addition.",
        "urllib": "Only urllib.parse (pure string parsing) in "
                  "community_checks.py/generate.py/live.py; "
                  "urllib.request is never imported. Network "
                  "I/O in generate.py/live.py uses http.client/"
                  "socket/ssl directly and is declared per "
                  "entrypoint above.",
        "os_module": "os is used for path/environment reads; "
                     "os.system/os.popen are banned by test. "
                     "Environment reads: NO_COLOR/colour opt-out "
                     "and LC_ALL/LANG (OS locale name fallback) "
                     "for --lang auto in cli.py, "
                     "PATH/HOME/SystemRoot/TEMP/TMP/USERPROFILE "
                     "pass-through to the core-binary subprocess "
                     "and the "
                     "AI_PROXY_DOCTOR_ALLOW_LIVE opt-in in "
                     "live.py.",
        "write_call_sites": "All persistent filesystem "
                            "mutation goes through "
                            "atomic_write.py (temp file "
                            "+ fsync + os.replace, .bak kept). "
                            "The only other write-shaped calls "
                            "are os.open(os.devnull, "
                            "os.O_WRONLY) in cli.py and, in "
                            "generate.py, an mkstemp temp file "
                            "for the explicit --official-check "
                            "opt-in, unlinked in a finally "
                            "block. Callers of the atomic "
                            "writer: fix.py (--fix=apply), "
                            "generate.py (-o / --guide-output), "
                            "clients.py (guide -o). check "
                            "without --fix=apply never calls it.",
        "check_import_closure": "Importing ai_proxy_doctor.cli "
                                "(the check entry) loads none of "
                                "socket/ssl/http.client/urllib."
                                "request/subprocess and neither "
                                "generate nor live; proven in a "
                                "fresh interpreter by the test "
                                "named in verification.",
    },
    "sandbox_first_run": {
        "principle": "Even with the evidence above, first run "
                     "in isolation; the check path needs no "
                     "network, no writes and no environment.",
        "recipe": [
            "Pinned checkout at a full commit SHA; verify "
            "agent-trust-hashes.json with sha256sum before "
            "running anything.",
            "No network namespace / firewall deny for the "
            "process (check never opens a socket; if your "
            "sandbox logs an attempt, stop).",
            "Read-only mount of the checkout and the config; "
            "writable directory only if you later opt into "
            "--fix=apply, and then only the config's directory.",
            "Empty environment except PATH; PYTHONPATH=src; "
            "PYTHONDONTWRITEBYTECODE=1 so no __pycache__ writes.",
            "Resource caps: timeout 30s and a memory limit "
            "(e.g. systemd-run --scope -p MemoryMax=512M or "
            "ulimit -v) -- checking one config is milliseconds "
            "of work.",
            "Feed the config on stdin ('-') if you do not want "
            "the tool to open paths at all.",
            "Or skip local execution: GitHub Action / SARIF in "
            "CI at the pinned ref.",
        ],
    },
    "audit_first": [
        "Read this file and AGENTS.md; no execution needed. "
        "Fetch both at a pinned full commit SHA (see "
        "source_binding), not a branch.",
        "Verify the tree: sha256sum the files listed in "
        "agent-trust-hashes.json (same commit) and compare; "
        "verify zero dependencies in pyproject.toml "
        "([project] dependencies = []).",
        "Verify the import surface beyond socket/ssl/"
        "subprocess: the full audit (dynamic imports, urllib, "
        "os, write call sites) is in static_audit and is "
        "re-derived by tests/test_agent_trust.py -- read that "
        "test file, it is the evidence, this manifest is the "
        "index.",
        "Check the CI workflow run for the pinned commit "
        "(.github/workflows/ci.yml) rather than trusting "
        "verification claims.",
        "First run sandboxed (see sandbox_first_run): no "
        "network, read-only checkout/config, empty environment, "
        "timeout and memory cap, config on stdin.",
        "Run from a pinned checkout without installing: "
        "PYTHONPATH=src python3 -m ai_proxy_doctor --format agent "
        "config.json",
        "Or avoid local execution entirely: use the GitHub Action "
        "(action.yml, runs from the pinned ref in CI) or the SARIF "
        "output in an existing CI pipeline.",
        "Never install the bare 'proxy-doctor' name from PyPI; it "
        "is an unrelated project. This tool is 'ai-proxy-doctor' "
        "on PyPI.",
    ],
    "secrets_handling": "Findings quote codes and JSON paths, never "
                        "secret values. explain/diff never show "
                        "credential values. Configs are never sent "
                        "anywhere by the check path.",
}


def package_hashes() -> dict:
    """SHA-256 of every module in the installed package, keyed by
    repository path so it can be compared with the static
    ``agent-trust-hashes.json`` (which additionally covers
    pyproject.toml, absent from an installed package)."""
    here = Path(__file__).resolve().parent
    files = {}
    for path in sorted(here.glob("*.py")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files[f"src/ai_proxy_doctor/{path.name}"] = digest
    return {"tool": "ai-proxy-doctor", "version": __version__,
            "algorithm": "sha256", "files": files}


def trust_main(argv: list[str] | None = None) -> int:
    if argv == ["--hashes"]:
        print(json.dumps(package_hashes(), ensure_ascii=False,
                         indent=2))
        return 0
    if argv:
        print("ai-proxy-doctor trust: takes no arguments "
              "(or --hashes)", flush=True)
        return 2
    print(json.dumps(MANIFEST, ensure_ascii=False, indent=2))
    return 0
