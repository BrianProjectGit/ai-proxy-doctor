"""Semantic diff: what changed between two configs, not text diff.

``ai-proxy-doctor diff a b`` compares the secret-free semantic summaries
from :mod:`ai_proxy_doctor.explain`: nodes/groups/inbounds added, removed
or changed field-by-field; routing/DNS rules added, removed or merely
reordered (order is meaning in a rule list, so a pure reorder is
reported as such); final/mode/DNS-server changes. Reformatting,
reordering keys, or moving a node in the list is not a difference.

Credentials are compared by fingerprint and reported only as
"credentials changed" — neither value is ever printed. Exit code:
0 identical, 1 differences, 2 unreadable.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any

from .explain import read_config_arg, summarize_config

_MAX_SHOWN = 20


def _entity_key(item: dict[str, Any]) -> str:
    return str(item.get("name") or "<unnamed>")


def _diff_entities(before: list[dict[str, Any]],
                   after: list[dict[str, Any]]) -> dict[str, Any]:
    """Added/removed/changed by name; duplicates match by occurrence."""
    def indexed(items: list[dict[str, Any]]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for item in items:
            out.setdefault(_entity_key(item), []).append(item)
        return out

    old, new = indexed(before), indexed(after)
    added, removed, changed = [], [], []
    for name in sorted(set(old) | set(new)):
        olds, news = old.get(name, []), new.get(name, [])
        for extra in news[len(olds):]:
            added.append(extra)
        for extra in olds[len(news):]:
            removed.append(extra)
        for old_item, new_item in zip(olds, news):
            changes = _diff_fields(old_item, new_item)
            if changes:
                changed.append({"name": name, "changes": changes})
    return {"added": added, "removed": removed, "changed": changed}


def _diff_fields(old: dict[str, Any],
                 new: dict[str, Any]) -> list[dict[str, Any]]:
    changes = []
    fields = sorted((set(old) | set(new)) - {"name", "details",
                                             "credential"})
    for field_name in fields:
        if old.get(field_name) != new.get(field_name):
            changes.append({"field": field_name,
                            "from": old.get(field_name),
                            "to": new.get(field_name)})
    old_details = old.get("details") or {}
    new_details = new.get("details") or {}
    for field_name in sorted(set(old_details) | set(new_details)):
        if old_details.get(field_name) != new_details.get(field_name):
            changes.append({"field": field_name,
                            "from": old_details.get(field_name),
                            "to": new_details.get(field_name)})
    if old.get("credential") != new.get("credential"):
        # Fingerprints differ; values are never shown.
        changes.append({"field": "credentials",
                        "from": "(hidden)", "to": "(hidden)"})
    return changes


def _diff_list(before: list[str], after: list[str]) -> dict[str, Any]:
    """Multiset diff of an ordered string list (rules, DNS servers)."""
    old_counts, new_counts = Counter(before), Counter(after)
    added, removed = [], []
    seen: Counter = Counter()
    for item in after:
        seen[item] += 1
        if seen[item] > old_counts.get(item, 0):
            added.append(item)
    seen = Counter()
    for item in before:
        seen[item] += 1
        if seen[item] > new_counts.get(item, 0):
            removed.append(item)
    return {
        "added": added,
        "removed": removed,
        "reordered": not added and not removed and before != after,
        "count_from": len(before),
        "count_to": len(after),
    }


def _scalar_change(before: Any, after: Any) -> dict[str, Any] | None:
    if before == after:
        return None
    return {"from": before, "to": after}


def diff_summaries(before: dict[str, Any],
                   after: dict[str, Any]) -> dict[str, Any]:
    """Semantic diff of two summaries from summarize_config()."""
    diff: dict[str, Any] = {
        "core": _scalar_change(before.get("core"), after.get("core")),
        "nodes": _diff_entities(before.get("nodes", []),
                                after.get("nodes", [])),
        "groups": _diff_entities(before.get("groups", []),
                                 after.get("groups", [])),
        "inbounds": _diff_entities(before.get("inbounds", []),
                                   after.get("inbounds", [])),
        "routing": {
            "final": _scalar_change(
                before["routing"].get("final"),
                after["routing"].get("final")),
            "mode": _scalar_change(
                before["routing"].get("mode"),
                after["routing"].get("mode")),
            "rules": _diff_list(before["routing"].get("rules", []),
                                after["routing"].get("rules", [])),
        },
        "dns": {
            "final": _scalar_change(before["dns"].get("final"),
                                    after["dns"].get("final")),
            "mode": _scalar_change(before["dns"].get("mode"),
                                   after["dns"].get("mode")),
            "fakeip": _scalar_change(before["dns"].get("fakeip"),
                                     after["dns"].get("fakeip")),
            "fakeip_range": _scalar_change(
                before["dns"].get("fakeip_range"),
                after["dns"].get("fakeip_range")),
            "servers": _diff_list(before["dns"].get("servers", []),
                                  after["dns"].get("servers", [])),
            "rules": _diff_list(before["dns"].get("rules", []),
                                after["dns"].get("rules", [])),
        },
        "modes": _diff_list(before.get("modes", []),
                            after.get("modes", [])),
        "features": {
            key: _scalar_change(
                bool(before.get("features", {}).get(key)),
                bool(after.get("features", {}).get(key)))
            for key in sorted(set(before.get("features", {}))
                              | set(after.get("features", {})))
            if bool(before.get("features", {}).get(key))
            != bool(after.get("features", {}).get(key))
        },
    }
    diff["identical"] = not _has_changes(diff)
    diff["summary"] = {
        section: {
            "added": len(diff[section]["added"]),
            "removed": len(diff[section]["removed"]),
            "changed": len(diff[section]["changed"]),
        }
        for section in ("nodes", "groups", "inbounds")
    }
    diff["summary"]["route_rules"] = {
        "added": len(diff["routing"]["rules"]["added"]),
        "removed": len(diff["routing"]["rules"]["removed"]),
        "reordered": diff["routing"]["rules"]["reordered"],
    }
    diff["summary"]["dns_rules"] = {
        "added": len(diff["dns"]["rules"]["added"]),
        "removed": len(diff["dns"]["rules"]["removed"]),
        "reordered": diff["dns"]["rules"]["reordered"],
    }
    return diff


def _has_changes(diff: dict[str, Any]) -> bool:
    if diff.get("core"):
        return True
    for section in ("nodes", "groups", "inbounds"):
        part = diff[section]
        if part["added"] or part["removed"] or part["changed"]:
            return True
    for section in ("routing", "dns"):
        for value in diff[section].values():
            if isinstance(value, dict) and (
                    value.get("added") or value.get("removed")
                    or value.get("reordered")
                    or ("from" in value and "to" in value)):
                return True
    modes = diff["modes"]
    if modes["added"] or modes["removed"]:
        return True
    return bool(diff["features"])


def diff_configs(before: Any, after: Any, core_before: str = "auto",
                 core_after: str = "auto") -> dict[str, Any]:
    """Semantic diff of two parsed configs. Never raises."""
    return diff_summaries(
        summarize_config(before, core=core_before),
        summarize_config(after, core=core_after))


# --------------------------------------------------------------------------- #
# Rendering (en / 简体中文)
# --------------------------------------------------------------------------- #

_T = {
    "en": {
        "identical": "No semantic differences.",
        "title": "Semantic differences",
        "core": "core: {from} -> {to}",
        "added": "added", "removed": "removed", "changed": "changed",
        "reordered": "reordered only (same rules, different order — "
                     "order matters)",
        "more": "  ... and {n} more",
        "nodes": "Nodes", "groups": "Groups", "inbounds": "Inbounds",
        "routing": "Routing", "dns": "DNS", "modes": "Modes",
        "features": "Features",
        "route_rules": "route rules", "dns_rules": "dns rules",
        "dns_servers": "dns servers",
        "credentials": "credentials changed (values hidden)",
    },
    "zh": {
        "identical": "没有语义差异。",
        "title": "语义差异",
        "core": "核心：{from} -> {to}",
        "added": "新增", "removed": "删除", "changed": "变更",
        "reordered": "仅顺序变化（规则相同、顺序不同——顺序有意义）",
        "more": "  ……还有 {n} 条",
        "nodes": "节点", "groups": "分组", "inbounds": "入站",
        "routing": "路由", "dns": "DNS", "modes": "模式",
        "features": "功能",
        "route_rules": "路由规则", "dns_rules": "DNS 规则",
        "dns_servers": "DNS 服务器",
        "credentials": "凭据已变更（不显示具体值）",
    },
}


def _entity_label(item: dict[str, Any]) -> str:
    bits = [str(item.get("name", "?"))]
    if item.get("protocol"):
        bits.append(str(item["protocol"]))
    if item.get("type"):
        bits.append(str(item["type"]))
    if item.get("server"):
        bits.append(str(item["server"])
                    + (f":{item['port']}" if item.get("port") else ""))
    return " ".join(bits)


def _shown(lines: list[str], items: list[str], t: dict[str, str],
           prefix: str) -> None:
    lines.extend(f"  {prefix} {item}" for item in items[:_MAX_SHOWN])
    if len(items) > _MAX_SHOWN:
        lines.append(t["more"].format(n=len(items) - _MAX_SHOWN))


def render_diff(diff: dict[str, Any], lang: str = "en") -> str:
    t = _T.get(lang, _T["en"])
    if diff.get("identical"):
        return t["identical"] + "\n"
    lines = [t["title"] + ":"]
    if diff.get("core"):
        lines.append("  " + t["core"].format(**diff["core"]))
    for section in ("nodes", "groups", "inbounds"):
        part = diff[section]
        if not (part["added"] or part["removed"] or part["changed"]):
            continue
        lines.append(f"{t[section]}:")
        _shown(lines, [_entity_label(i) for i in part["added"]], t, "+")
        _shown(lines, [_entity_label(i) for i in part["removed"]], t, "-")
        for entry in part["changed"][:_MAX_SHOWN]:
            lines.append(f"  ~ {entry['name']}")
            for change in entry["changes"]:
                if change["field"] == "credentials":
                    lines.append(f"      {t['credentials']}")
                else:
                    lines.append(
                        f"      {change['field']}: "
                        f"{change['from']!r} -> {change['to']!r}")
        if len(part["changed"]) > _MAX_SHOWN:
            lines.append(t["more"].format(
                n=len(part["changed"]) - _MAX_SHOWN))
    for section, list_keys in (("routing", ("rules",)),
                               ("dns", ("servers", "rules"))):
        part = diff[section]
        scalar_lines = [
            f"  {key}: {part[key]['from']!r} -> {part[key]['to']!r}"
            for key in part
            if key not in list_keys and isinstance(part[key], dict)]
        list_parts = [(key, part[key]) for key in list_keys
                      if part[key]["added"] or part[key]["removed"]
                      or part[key]["reordered"]]
        if not scalar_lines and not list_parts:
            continue
        lines.append(f"{t[section]}:")
        lines.extend(scalar_lines)
        for key, list_diff in list_parts:
            label = t.get(f"{section}_{key}", key) \
                if section == "dns" else t["route_rules"]
            lines.append(f"  {label}: "
                         f"{list_diff['count_from']} -> "
                         f"{list_diff['count_to']}")
            if list_diff["reordered"]:
                lines.append(f"    {t['reordered']}")
            _shown(lines, list_diff["added"], t, "  +")
            _shown(lines, list_diff["removed"], t, "  -")
    modes = diff["modes"]
    if modes["added"] or modes["removed"]:
        lines.append(f"{t['modes']}:")
        _shown(lines, modes["added"], t, "+")
        _shown(lines, modes["removed"], t, "-")
    if diff["features"]:
        lines.append(f"{t['features']}:")
        for key, change in diff["features"].items():
            lines.append(f"  {key}: {change['from']} -> {change['to']}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# CLI: ai-proxy-doctor diff a b [--lang] [--format]  (0 same / 1 diff / 2 bad)
# --------------------------------------------------------------------------- #

def build_diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor diff",
        description="Semantic diff of two proxy configs: nodes, "
                    "groups, inbounds, routing/DNS rules and modes. "
                    "Formatting and key order are ignored; credential "
                    "values are never shown. Exit 0 = identical, "
                    "1 = differences, 2 = unreadable.")
    parser.add_argument("before", help="first config path, or -")
    parser.add_argument("after", help="second config path, or -")
    parser.add_argument(
        "--core", default="auto",
        choices=["auto", "sing-box", "mihomo", "xray", "hysteria2",
                 "tuic", "wireguard", "shadowsocks", "v2ray"],
        help="force this core for both configs (default auto-detect "
             "each; cross-core diffs are allowed)")
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto", help="output language")
    parser.add_argument("--format", choices=["text", "json"],
                        default="text", help="text (default) or JSON")
    return parser


def diff_main(argv: list[str] | None = None) -> int:
    from .cli import resolve_lang

    args = build_diff_parser().parse_args(argv)
    if args.before == "-" and args.after == "-":
        print("ai-proxy-doctor diff: only one config can come from stdin",
              file=sys.stderr)
        return 2
    before, error, core_before = read_config_arg(args.before, args.core)
    if error is None:
        after, error, core_after = read_config_arg(args.after, args.core)
    if error is not None:
        if args.format == "json":
            print(json.dumps({"ok": False, "error": error},
                             ensure_ascii=False))
        else:
            print(f"ai-proxy-doctor diff: {error}", file=sys.stderr)
        return 2
    diff = diff_configs(before, after, core_before=core_before,
                        core_after=core_after)
    if args.format == "json":
        # Node entities in added/removed carry credential fingerprints
        # only (see explain.summarize_config), never values.
        print(json.dumps(diff, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(render_diff(diff, lang=resolve_lang(args.lang)))
    return 0 if diff["identical"] else 1
