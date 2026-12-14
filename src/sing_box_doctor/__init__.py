"""sing-box-doctor: deterministic verifier for AI-generated sing-box configs."""

__version__ = "0.5.0"

from .checks import Finding, Severity, audit_config, score_findings

__all__ = ["Finding", "Severity", "audit_config", "score_findings", "__version__"]
