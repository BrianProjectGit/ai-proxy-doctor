"""ai-proxy-doctor: deterministic verifier for AI-generated proxy configs.

Multi-core (14 engines): sing-box, mihomo (Clash.Meta), Xray,
Hysteria2, TUIC, WireGuard, Shadowsocks, V2Ray, Quantumult X,
Surge, Loon, Shadowrocket, Stash, Egern. Renamed to ai-proxy-doctor /
ai_proxy_doctor on 2026-12-15 (the bare proxy-doctor name on PyPI
belongs to an unrelated project); no old-name shim is kept.

Public names are loaded lazily (PEP 562): importing the package or
the check CLI must not pull in the generate/live modules, so the
offline check path never even loads socket/ssl/subprocess.  This is
part of the agent-trust surface (agent-trust.json) and is enforced
by tests/test_agent_trust.py.
"""

__version__ = "0.91.0"

_LAZY = {
    "Finding": "checks", "Severity": "checks",
    "audit_config": "checks", "score_findings": "checks",
    "sub_scores": "hardening",
    "AppliedFix": "fix", "FixResult": "fix", "SkippedFix": "fix",
    "apply_fix": "fix", "fix_text": "fix",
    "CORES": "cores", "detect_core": "cores",
    "ConvertError": "convert", "ConvertResult": "convert",
    "convert_config": "convert", "convert_text": "convert",
    "extract_nodes": "convert",
    "diff_configs": "diff", "render_diff": "diff",
    "explain_config": "explain", "summarize_config": "explain",
    "INTENT_SCHEMA_VERSION": "intent", "Intent": "intent",
    "IntentError": "intent", "IntentPlan": "intent",
    "IntentQuestion": "intent", "apply_answers": "intent",
    "audit_intent_drift": "intent", "intent_json_schema": "intent",
    "intent_to_dict": "intent", "parse_intent": "intent",
    "questions_for_intent": "intent", "resolve_intent": "intent",
}

__all__ = ["Finding", "Severity", "audit_config", "score_findings",
           "sub_scores",
           "detect_core", "CORES", "__version__",
           "fix_text", "apply_fix", "FixResult", "AppliedFix",
           "SkippedFix",
           "convert_config", "convert_text", "extract_nodes",
           "ConvertError", "ConvertResult",
           "explain_config", "summarize_config",
           "diff_configs", "render_diff",
           "Intent", "IntentError", "IntentPlan",
           "resolve_intent", "parse_intent", "intent_to_dict",
           "INTENT_SCHEMA_VERSION", "audit_intent_drift",
           "IntentQuestion", "questions_for_intent",
           "apply_answers", "intent_json_schema"]


def __getattr__(name: str):
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(
            f"module {__name__!r} has no attribute {name!r}")
    from importlib import import_module
    value = getattr(import_module(f".{module_name}", __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)
