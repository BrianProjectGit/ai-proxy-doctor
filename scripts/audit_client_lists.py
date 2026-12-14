#!/usr/bin/env python3
"""Content-audit remote rule lists referenced by generator/clients.

Referencing a URL requires verifying its contents, not just HTTP
200. This script keeps one registry for every list URL the
generator emits (extracted from generated configs for all
generator cores/profiles, so a new generator reference cannot
slip in unregistered) plus every list the native-client/QX
checkers know about:

* audited entries carry counts + audit date and are re-counted
  live (drift = counts changed since the registry date);
* flagged entries are acknowledged but not content-audited
  (binary .srs rule-sets, ACL4SSR lists never counted, Repcz
  Egern YAML whose counter format is undocumented, URLs counted
  but not recorded) -- they print as FLAGGED, never silently pass;
* a generator-referenced URL missing from the registry is a
  coverage failure.

Usage:
  python3 scripts/audit_client_lists.py [--check]
      Live re-count + coverage. --check exits 1 on drift or
      missing coverage (flagged entries do not fail the check;
      they are printed so the gap stays visible).
  python3 scripts/audit_client_lists.py --coverage-only
      Offline: generator-referenced URLs vs registry only.

Live tool; tests mock fetch() on fixtures, no network in tests.
QX lists also have scripts/audit_qx_lists.py (same registry).
"""
from __future__ import annotations

import pathlib
import re
import sys
import urllib.request
from typing import Any, Callable

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                       / "src"))
from ai_proxy_doctor.native_clients import (  # noqa: E402
    EGERN_LIST_AUDIT, EGERN_LIST_URLS, LOON_LIST_AUDIT,
    SHADOWROCKET_LIST_AUDIT, STASH_LIST_AUDIT, SURGE_LIST_AUDIT,
    client_list_url, stash_list_url)
from ai_proxy_doctor.quantumultx import (  # noqa: E402
    QX_LIST_AUDIT, qx_list_url)

IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP6-CIDR", "GEOIP", "IP-ASN"}

# ACL4SSR lists the mihomo acl4ssr profile references via jsDelivr.
# Only ChinaDomain was content-counted (643 rules / 9 IP,
# 2026-12-15, via the Egern audit); ProxyGFWlist is known to carry
# 84 IP rules (docs/QUANTUMULTX-GEOSITE.md) but was never fully
# counted. The rest are flagged, not assumed safe.
_ACL4SSR = "https://cdn.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash"
ACL4SSR_FLAGGED = {
    "LocalAreaNetwork": "never content-counted",
    "BanAD": "never content-counted",
    "BanProgramAD": "never content-counted",
    "ProxyMedia": "never content-counted",
    "GoogleCN": "never content-counted",
    "ProxyGFWlist": "84 IP rules known, total never counted",
}
# SagerNet binary rule-sets referenced by sing-box profiles.
# .srs is binary; counts cannot be verified by text counting.
SRS_FLAGGED = (
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
    "rule-set/geosite-cn.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/"
    "rule-set/geoip-cn.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
    "rule-set/geosite-category-ads-all.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
    "rule-set/geosite-apple.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
    "rule-set/geosite-microsoft.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/"
    "rule-set/geosite-telegram.srs",
)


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


_COUNTERS = {"list": count_list, "yaml": count_yaml_payload}


def build_registry() -> dict[str, dict[str, Any]]:
    """url -> {label, counts, date, status, note, kind}.

    status: "audited" (counts+date, live drift-checked when kind
    has a counter) or "flagged" (acknowledged, not audited).
    counts is (total, ip, ip_no_resolve); a 2-tuple means the
    no-resolve count was never recorded.
    """
    reg: dict[str, dict[str, Any]] = {}

    def put(url: str, label: str, counts: tuple, date: str,
            status: str = "audited", note: str = "",
            kind: str = "list") -> None:
        reg[url] = {"label": label, "counts": counts, "date": date,
                    "status": status, "note": note, "kind": kind}

    for client, audit in (("surge", SURGE_LIST_AUDIT),
                          ("loon", LOON_LIST_AUDIT),
                          ("shadowrocket", SHADOWROCKET_LIST_AUDIT)):
        for name, entry in audit.items():
            put(client_list_url(client, name), f"{client}/{name}",
                entry[:3], entry[-1])
            if client in ("loon", "shadowrocket") and entry[3]:
                put(client_list_url(client, name, domain=True),
                    f"{client}/{name}_Domain",
                    (entry[3], 0, 0), entry[-1])
    # Shadowrocket _Resolve variants: checker-known, derived from
    # the plain audit (identical except no-resolve stripped, docs/
    # CLIENT-RULE-LISTS.md) -- flagged, not independently counted.
    for name, entry in SHADOWROCKET_LIST_AUDIT.items():
        if entry[1]:
            put(client_list_url("shadowrocket", name, resolve=True),
                f"shadowrocket/{name}_Resolve",
                (entry[0], entry[1], 0), entry[-1],
                status="flagged",
                note="derived from plain-list audit, not "
                     "independently counted", kind="flagged")
    for stem, entry in STASH_LIST_AUDIT.items():
        put(stash_list_url(stem), f"stash/{stem}", entry[:3],
            entry[3], kind="yaml")
    for name, (total, ip, date) in QX_LIST_AUDIT.items():
        put(qx_list_url(name), f"quantumultx/{name}",
            (total, ip, 0), date)
    # Egern Repcz China: counts+date recorded, but the YAML rule
    # format has no documented counter here -> flagged for drift.
    total, ip, no_resolve, date = EGERN_LIST_AUDIT["China"]
    put(EGERN_LIST_URLS["China"], "egern/China", (total, ip),
        date, status="flagged",
        note=f"no_resolve={no_resolve} in file at audit; YAML "
             "counter format undocumented, drift not checked",
        kind="flagged")
    # ACL4SSR ChinaDomain (mihomo generator + Egern audit share
    # the same Clash/ChinaDomain.list content).
    total, ip, _nr, date = EGERN_LIST_AUDIT["ChinaDomain"]
    put(f"{_ACL4SSR}/ChinaDomain.list", "acl4ssr/ChinaDomain",
        (total, ip), date)
    for name, note in ACL4SSR_FLAGGED.items():
        put(f"{_ACL4SSR}/{name}.list", f"acl4ssr/{name}", (),
            "", status="flagged", note=note, kind="flagged")
    for url in SRS_FLAGGED:
        put(url, "sing-box/" + url.rsplit("/", 1)[-1], (), "",
            status="flagged",
            note="binary .srs, text counting cannot verify",
            kind="flagged")
    return reg


# Counted in EGERN_LIST_AUDIT but URL never recorded in the repo;
# flagged by name instead of guessing a Repcz URL pattern.
FLAGGED_UNRECORDED = tuple(
    (f"egern/{name}", EGERN_LIST_AUDIT[name][:2],
     EGERN_LIST_AUDIT[name][3],
     "counted 2026-12-15 but URL not recorded in repo")
    for name in ("Google", "Apple"))


def generator_referenced_urls() -> set[str]:
    """Every list URL in generated configs (all generator cores
    x profiles). Extracted from real generator output so new
    references are caught by the coverage check."""
    from ai_proxy_doctor.generate import (
        PROFILES, GenerateError, Node, generate_and_verify)
    node = Node(protocol="vless", server="203.0.113.5", port=443,
                name="Tokyo",
                uuid="00000000-0000-4000-8000-000000000000",
                flow="xtls-rprx-vision", security="reality",
                sni="www.sony.jp", reality_public_key="A" * 43,
                reality_short_id="0123abcd")
    cores = ("sing-box", "mihomo", "xray", "quantumultx", "surge",
             "loon", "shadowrocket", "stash", "egern")
    urls: set[str] = set()
    for core in cores:
        for profile in PROFILES:
            try:
                text, _findings = generate_and_verify(
                    [node], core=core, profile=profile,
                    platform="ios")
            except GenerateError:
                continue
            for url in re.findall(r"https?://[^\s\"',\]]+", text):
                url = url.rstrip(").")
                if url.endswith((".list", ".yaml", ".yml",
                                 ".srs")):
                    urls.add(url)
    return urls


def coverage_report(referenced: set[str],
                    registry: dict[str, dict[str, Any]]
                    ) -> tuple[list[str], list[str], list[str]]:
    """(audited, flagged, missing) referenced URLs, sorted."""
    audited, flagged, missing = [], [], []
    for url in sorted(referenced):
        entry = registry.get(url)
        if entry is None:
            missing.append(url)
        elif entry["status"] == "flagged":
            flagged.append(url)
        else:
            audited.append(url)
    return audited, flagged, missing


def drift_entries(registry: dict[str, dict[str, Any]]
                  ) -> list[tuple[str, str, tuple, str]]:
    """(label, url, expected counts, kind) for live re-counting."""
    return [(e["label"], url, e["counts"], e["kind"])
            for url, e in sorted(registry.items(),
                                 key=lambda kv: kv[1]["label"])
            if e["kind"] in _COUNTERS and e["counts"]]


def check_drift(entries: list[tuple[str, str, tuple, str]],
                fetch_fn: Callable[[str], str]
                ) -> tuple[list[str], list[str]]:
    """Re-count each entry via fetch_fn; return (rows, drift).

    Pure apart from fetch_fn, so tests inject fixtures (mock,
    no network). Expected counts may be a 2-tuple when the
    no-resolve count was never recorded; only recorded fields
    are compared.
    """
    rows: list[str] = []
    drift: list[str] = []
    for label, url, expected, kind in entries:
        counted = _COUNTERS[kind](fetch_fn(url))
        rows.append(f"| {label} | {counted[0]} | {counted[1]} | "
                    f"{counted[2]} | {expected} |")
        if counted[:len(expected)] != tuple(expected):
            drift.append(f"{label}: {counted[:len(expected)]} "
                         f"!= registry {tuple(expected)} ({url})")
    return rows, drift


def fetch(url: str) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": "ai-proxy-doctor-audit"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url}: HTTP {resp.status}")
        return resp.read().decode("utf-8", "replace")


def main(argv: list[str],
         fetch_fn: Callable[[str], str] = fetch) -> int:
    check = "--check" in argv
    registry = build_registry()
    referenced = generator_referenced_urls()
    audited, flagged, missing = coverage_report(referenced,
                                                registry)
    print(f"Generator-referenced list URLs: {len(referenced)} "
          f"({len(audited)} audited, {len(flagged)} flagged, "
          f"{len(missing)} missing from registry)")
    for url in flagged:
        entry = registry[url]
        print(f"FLAGGED {entry['label']}: {entry['note']} ({url})")
    for label, counts, date, note in FLAGGED_UNRECORDED:
        print(f"FLAGGED {label}: counts={counts} date={date}; "
              f"{note}")
    for url in missing:
        print(f"MISSING from registry: {url}")
    if "--coverage-only" in argv:
        return 1 if missing else 0
    print("| client/list | rules | IP | IP no-resolve | registry |")
    print("|---|---|---|---|---|")
    rows, drift = check_drift(drift_entries(registry), fetch_fn)
    for row in rows:
        print(row)
    problems = drift + [f"missing from registry: {u}"
                        for u in missing]
    if problems:
        print("\nDRIFT / COVERAGE:")
        for line in problems:
            print("-", line)
        return 1 if check else 0
    print("\nAll counts match registry; coverage complete "
          "(flagged entries above remain unaudited).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
