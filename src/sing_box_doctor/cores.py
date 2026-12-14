"""Compatibility shim -> proxy_doctor.cores (renamed in v0.6.0)."""
import sys as _sys
from proxy_doctor import cores as _real
_sys.modules[__name__] = _real
