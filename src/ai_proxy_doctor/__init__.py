"""ai-proxy-doctor: deterministic verifier for AI-generated proxy configs.

Multi-core: sing-box, mihomo (Clash.Meta), Xray, Hysteria2, TUIC,
WireGuard, Shadowsocks, V2Ray, Quantumult X. Renamed to ai-proxy-doctor /
ai_proxy_doctor on 2026-12-15 (the bare proxy-doctor name on PyPI
belongs to an unrelated project); no old-name shim is kept.
"""

__version__ = "0.63.0"

from .checks import Finding, Severity, audit_config, score_findings
from .hardening import sub_scores
from .fix import AppliedFix, FixResult, SkippedFix, apply_fix, fix_text
from .cores import CORES, detect_core
from .convert import ConvertError, ConvertResult, convert_config, convert_text, extract_nodes
from .diff import diff_configs, render_diff
from .explain import explain_config, summarize_config
from .intent import (INTENT_SCHEMA_VERSION, Intent, IntentError,
                     IntentPlan, IntentQuestion, apply_answers,
                     audit_intent_drift, intent_json_schema, intent_to_dict,
                     parse_intent, questions_for_intent,
                     resolve_intent)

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
