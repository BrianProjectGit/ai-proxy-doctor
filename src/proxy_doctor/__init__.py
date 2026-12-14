"""proxy-doctor: deterministic verifier for AI-generated proxy configs.

Multi-core: sing-box, mihomo (Clash.Meta), Xray. Renamed from
sing-box-doctor in v0.6.0; the sing_box_doctor package remains as a
compatibility shim.
"""

__version__ = "0.10.0"

from .checks import Finding, Severity, audit_config, score_findings
from .fix import AppliedFix, FixResult, SkippedFix, apply_fix, fix_text
from .cores import CORES, detect_core

__all__ = ["Finding", "Severity", "audit_config", "score_findings",
           "detect_core", "CORES", "__version__",
           "fix_text", "apply_fix", "FixResult", "AppliedFix",
           "SkippedFix"]
