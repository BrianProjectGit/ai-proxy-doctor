"""Compatibility shim -> proxy_doctor.present (renamed in v0.6.0)."""
import sys as _sys
from proxy_doctor import present as _real
_sys.modules[__name__] = _real
