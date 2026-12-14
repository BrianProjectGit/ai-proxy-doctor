#!/usr/bin/env python3
"""Content-audit every Quantumult X list this project references.

Referencing a URL requires verifying its *contents*, not just that
it returns HTTP 200: a ``.list`` full of ip-cidr rules re-opens the
resolve-to-test DNS leak the domain catch-all exists to close.

Downloads each list in ``quantumultx.QX_LIST_AUDIT``, counts rule
types, and prints a Markdown table. With ``--check`` it exits 1 if
any count drifted from the registry or any generator-referenced
list gained IP rules. Live/network tool -- never run in CI tests
(tests mock ``count_rules`` on fixtures).

Usage: python3 scripts/audit_qx_lists.py [--check]
"""
from __future__ import annotations

import collections
import pathlib
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                       / "src"))
from ai_proxy_doctor.quantumultx import QX_LIST_AUDIT, qx_list_url

IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP6-CIDR", "GEOIP", "IP-ASN"}
# Lists the generator may reference: must stay at 0 IP rules.
GENERATOR_LISTS = {"ChinaMaxNoIP", "Microsoft"}


def count_rules(text: str) -> tuple[int, int, collections.Counter]:
    """(total rules, IP rules, per-type counts) for .list text."""
    counts: collections.Counter = collections.Counter()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        counts[line.split(",")[0].strip().upper()] += 1
    total = sum(counts.values())
    ip = sum(v for k, v in counts.items() if k in IP_TYPES)
    return total, ip, counts


def fetch(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "ai-proxy-doctor-audit"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url}: HTTP {resp.status}")
        return resp.read().decode("utf-8", "replace")


def main(argv: list[str]) -> int:
    check = "--check" in argv
    drift = []
    print("| list | rules | IP rules | registry (rules/IP/date) |")
    print("|---|---|---|---|")
    for name, (reg_total, reg_ip, reg_date) in QX_LIST_AUDIT.items():
        total, ip, _counts = count_rules(fetch(qx_list_url(name)))
        print(f"| {name} | {total} | {ip} | "
              f"{reg_total}/{reg_ip}/{reg_date} |")
        if (total, ip) != (reg_total, reg_ip):
            drift.append(f"{name}: live {total}/{ip} != registry "
                         f"{reg_total}/{reg_ip} (update "
                         "QX_LIST_AUDIT + docs table)")
        if name in GENERATOR_LISTS and ip:
            drift.append(f"{name}: generator-referenced list now "
                         f"has {ip} IP rules -- stop referencing it")
    if drift:
        print("\nDRIFT:", file=sys.stderr)
        for item in drift:
            print(f"- {item}", file=sys.stderr)
        return 1 if check else 0
    print("\nAll lists match the registry.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
