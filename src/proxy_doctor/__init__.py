"""ai-proxy-doctor: deterministic verifier for AI-generated proxy configs.

Multi-core: sing-box, mihomo (Clash.Meta), Xray. Renamed from
sing-box-doctor in v0.6.0; the sing_box_doctor package remains as a
compatibility shim.
"""

__version__ = "0.16.0"

from .checks import Finding, Severity, audit_config, score_findings
from .hardening import sub_scores
from .fix import AppliedFix, FixResult, SkippedFix, apply_fix, fix_text
from .cores import CORES, detect_core
from .convert import ConvertError, ConvertResult, convert_config, convert_text, extract_nodes
from .diff import diff_configs, render_diff
from .explain import explain_config, summarize_config

__all__ = ["Finding", "Severity", "audit_config", "score_findings",
           "sub_scores",
           "detect_core", "CORES", "__version__",
           "fix_text", "apply_fix", "FixResult", "AppliedFix",
           "SkippedFix",
           "convert_config", "convert_text", "extract_nodes",
           "ConvertError", "ConvertResult",
           "explain_config", "summarize_config",
           "diff_configs", "render_diff"]
