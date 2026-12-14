"""sing-box-doctor: audit sing-box configs for DNS leaks and routing mistakes."""

__version__ = "0.4.3"

from .checks import Finding, Severity, audit_config, score_findings

__all__ = ["Finding", "Severity", "audit_config", "score_findings", "__version__"]
