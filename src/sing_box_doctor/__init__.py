"""sing-box-doctor: audit sing-box configs for DNS leaks and routing mistakes."""

__version__ = "0.1.0"

from .checks import Finding, Severity, audit_config

__all__ = ["Finding", "Severity", "audit_config", "__version__"]
