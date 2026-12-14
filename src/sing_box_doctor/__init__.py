"""Compatibility shim: sing-box-doctor was renamed to ai-proxy-doctor in v0.6.0.

Old imports keep working; new code should import proxy_doctor.
"""
from proxy_doctor import *  # noqa: F401,F403
from proxy_doctor import __all__, __version__  # noqa: F401
