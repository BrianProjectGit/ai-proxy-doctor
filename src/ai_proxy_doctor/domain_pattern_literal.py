"""mihomo domain-pattern literal grammar (v0.70.0).

Kernel-measured against official mihomo 1.19.35 ``-t`` with
placeholder configs. One validator backs dns.fake-ip-filter
(blacklist/whitelist mode), dns.nameserver-policy and
dns.proxy-server-nameserver-policy keys, dns.fallback-filter.domain
and sniffer skip-domain/force-domain; a bad entry refuses the whole
config load. Measured grammar:

- ``geosite:`` / ``rule-set:`` selectors (case-insensitive) bypass
  the domain grammar, but an empty selector name is rejected;
- empty entries, leading/trailing whitespace and a trailing dot
  are rejected;
- an empty label is rejected, except a single leading dot
  (``.example.com`` loads);
- ``*`` and ``+`` must occupy an entire label (``*foo.com``,
  ``a*b.com``, ``foo+.com`` reject; ``*.example.com``,
  ``foo.*.com`` load);
- ``+`` is only allowed as the first label and must be followed by
  another label (``+.example.com`` loads; ``+``, ``foo.+.com``
  reject).

Everything else loads, including underscores, hyphens at label
edges, uppercase, IDN text and other punctuation inside a label.
hosts keys are load-lazy in the kernel and are not checked here.
"""

from __future__ import annotations


def domain_pattern_error(entry: str) -> str | None:
    """Return why mihomo rejects this domain pattern, or None."""
    if not isinstance(entry, str):
        return None
    lowered = entry.lower()
    for prefix in ("geosite:", "rule-set:"):
        if lowered.startswith(prefix):
            if not entry[len(prefix):].strip():
                return f"the {prefix} selector name is empty"
            return None
    if entry == "":
        return "the entry is empty"
    if entry[0].isspace():
        return "leading whitespace is not allowed"
    if entry[-1].isspace():
        return "trailing whitespace is not allowed"
    if entry.endswith("."):
        return "a trailing dot is not allowed"
    labels = entry.split(".")
    for i, label in enumerate(labels):
        if label == "":
            if i == 0 and len(labels) > 1:
                continue
            return f"label {i + 1} is empty"
        for wild in ("*", "+"):
            if wild in label and label != wild:
                return (f'the "{wild}" wildcard must occupy the '
                        f"entire label {i + 1}")
        if label == "+":
            if i != 0:
                return ('the "+" wildcard is only allowed in the '
                        "first label")
            if len(labels) == 1:
                return ('the "+" wildcard must be followed by '
                        "another label")
    return None
