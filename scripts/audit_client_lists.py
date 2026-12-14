#!/usr/bin/env python3
"""Content-audit remote rule lists for Surge/Loon/Shadowrocket/Stash.

Referencing a URL requires verifying its contents, not just HTTP
200. Downloads each list in native_clients registries, counts
rules / IP rules / IP rules carrying no-resolve, prints a table.
--check exits 1 on drift or if a generator-referenced list gained
IP rules without no-resolve. Live tool; never run in CI tests.

Usage: python3 scripts/audit_client_lists.py [--check]
"""
from __future__ import annotations

import pathlib
import re
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                       / "src"))
from ai_proxy_doctor.native_clients import (  # noqa: E402
    LOON_LIST_AUDIT, SHADOWROCKET_LIST_AUDIT, STASH_LIST_AUDIT,
    SURGE_LIST_AUDIT, client_list_url)

IP_TYPES = {"IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"}


def count_list(text: str) -> tuple[int, int, int]:
    """(rules, IP rules, IP rules with no-resolve) for .list text.
    Bare-domain lines count as rules, never IP rules."""
    total = ip = ip_noresolve = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        total += 1
        parts = [p.strip() for p in line.split(",")]
        if parts[0].upper() in IP_TYPES:
            ip += 1
            if any(p.lower() == "no-resolve" for p in parts):
                ip_noresolve += 1
    return total, ip, ip_noresolve


def count_yaml_payload(text: str) -> tuple[int, int, int]:
    total = ip = ip_noresolve = 0
    for line in text.splitlines():
        m = re.match(r"\s*-\s*['\"]?([^'\"]+)['\"]?\s*$", line)
        if not m:
            continue
        total += 1
        parts = [p.strip() for p in m.group(1).split(",")]
        if parts[0].upper() in IP_TYPES:
            ip += 1
            if any(p.lower() == "no-resolve" for p in parts):
                ip_noresolve += 1
    return total, ip, ip_noresolve


def fetch(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "ai-proxy-doctor-audit"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url}: HTTP {resp.status}")
        return resp.read().decode("utf-8", "replace")


def main(argv: list[str]) -> int:
    check = "--check" in argv
    drift: list[str] = []
    print("| client/list | rules | IP | IP no-resolve | registry |")
    print("|---|---|---|---|---|")
    for client, audit in (("surge", SURGE_LIST_AUDIT),
                          ("loon", LOON_LIST_AUDIT),
                          ("shadowrocket", SHADOWROCKET_LIST_AUDIT)):
        for name, entry in audit.items():
            total, ip, nr = count_list(
                fetch(client_list_url(client, name)))
            reg = entry[:3]
            print(f"| {client}/{name} | {total} | {ip} | {nr} | "
                  f"{reg} |")
            if (total, ip, nr) != reg:
                drift.append(f"{client}/{name}: {(total, ip, nr)} "
                             f"!= registry {reg}")
            if client in ("loon", "shadowrocket") and entry[3]:
                dtotal, _dip, _dnr = count_list(fetch(
                    client_list_url(client, name, domain=True)))
                if dtotal != entry[3]:
                    drift.append(f"{client}/{name}_Domain: {dtotal} "
                                 f"!= registry {entry[3]}")
    for stem, entry in STASH_LIST_AUDIT.items():
        folder = stem.split("_")[0]
        url = ("https://raw.githubusercontent.com/blackmatrix7/"
               "ios_rule_script/release/rule/Clash/"
               f"{folder}/{stem}.yaml")
        total, ip, nr = count_yaml_payload(fetch(url))
        print(f"| stash/{stem} | {total} | {ip} | {nr} | "
              f"{entry[:3]} |")
        if (total, ip, nr) != entry[:3]:
            drift.append(f"stash/{stem}: {(total, ip, nr)} != "
                         f"registry {entry[:3]}")
    if drift:
        print("\nDRIFT:")
        for line in drift:
            print("-", line)
        return 1 if check else 0
    print("\nAll counts match registry.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
