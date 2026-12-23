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

import json

from . import __version__

MANIFEST = {
    "schema_version": 1,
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
            "notes": "Subscription fetch is SSRF-guarded (private/"
                     "loopback targets refused, redirect hops "
                     "re-validated, size and time capped). Link, "
                     "file and stdin inputs never touch the network.",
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
                  "writes": False},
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
                     "endpoints disclosed in docs/LIVE-PRIVACY.md.",
        },
        "trust": {"network": False, "subprocess": False,
                  "writes": False,
                  "notes": "Prints this manifest."},
    },
    "audit_first": [
        "Read this file and AGENTS.md; no execution needed.",
        "Verify zero dependencies in pyproject.toml "
        "([project] dependencies = []).",
        "Verify the import surface: grep -rn 'import socket|"
        "import subprocess|import ssl' src/ -- hits only in "
        "generate.py and live.py, whose entrypoints declare "
        "network use above.",
        "Run from a pinned checkout without installing: "
        "PYTHONPATH=src python3 -m ai_proxy_doctor --format agent "
        "config.json",
        "Or avoid local execution entirely: use the GitHub Action "
        "(action.yml, runs from the pinned ref in CI) or the SARIF "
        "output in an existing CI pipeline.",
        "Never install the bare 'proxy-doctor' name from PyPI; it "
        "is an unrelated project. This tool is not yet on PyPI.",
    ],
    "secrets_handling": "Findings quote codes and JSON paths, never "
                        "secret values. explain/diff never show "
                        "credential values. Configs are never sent "
                        "anywhere by the check path.",
}


def trust_main(argv: list[str] | None = None) -> int:
    if argv:
        print("ai-proxy-doctor trust: takes no arguments",
              flush=True)
        return 2
    print(json.dumps(MANIFEST, ensure_ascii=False, indent=2))
    return 0
