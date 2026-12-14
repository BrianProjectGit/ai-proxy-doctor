#!/usr/bin/env python3
"""Derive a field inventory from a JSON Schema and diff it against ours.

Sources (ideas / denominator only -- schema files are NOT bundled here):
  sing-box : https://sing-box.sagernet.org/schema.json  (official; core GPL-3.0)
  mihomo   : https://raw.githubusercontent.com/dongchengjie/meta-json-schema/main/schemas/meta-json-schema.json
             (meta-json-schema, MIT; describes Clash.Meta/mihomo, GPL-3.0 core)

Field names, types, enums and required flags are facts about a config
format; this script extracts those facts at run time from a schema the
user fetches themselves and compares them with ai-proxy-doctor's own field
inventories.  No upstream schema file or code is copied into this repo.

Usage:
  python3 scripts/derive_from_schema.py --core sing-box <url-or-file>
  python3 scripts/derive_from_schema.py --core mihomo <url-or-file> --format json
  python3 scripts/derive_from_schema.py --core sing-box <file> --emit-registry

Coverage口径 (denominator definitions, also in docs/COVERAGE.md):
  * path-fields: distinct (parent path, field) pairs after resolving
    $ref/allOf/anyOf/oneOf and collapsing array items to ``[]`` and
    map values to ``.*``.  Variant objects sharing a path (e.g. every
    outbound type at ``outbounds[]``) merge into one entry, with enum
    values unioned and ``required`` = required in any variant.
  * leaves: distinct field names ignoring context.  Our sing-box
    checkers are largely context-generic (dial/TLS/transport run in
    every context), so leaf coverage is the primary gap metric; the
    path-field number is reported alongside and labelled as
    "leaf-known", never as per-context semantic coverage.
  * "known" for sing-box = field tokens in
    docs/field-inventory-singbox.md + field-name string literals in
    checks.py/field_defs.py/community_checks.py + keys of
    schema_fields.SINGBOX_SCHEMA_FIELDS.  For mihomo = SPECS fields +
    TOP_LEVEL_KEYS + section container keys in mihomo_fields.py.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path


def load_schema(source: str) -> dict:
    if re.match(r"https?://", source):
        req = urllib.request.Request(
            source, headers={"User-Agent": "ai-proxy-doctor-derive/1"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))
    return json.loads(Path(source).read_text(encoding="utf-8"))


def extract_inventory(schema: dict) -> list[dict]:
    """Return [{path,parent,field,types,enum,required}] from a schema."""
    defs = {}
    defs.update(schema.get("definitions") or {})
    defs.update(schema.get("$defs") or {})
    out: dict[tuple[str, str], dict] = {}

    def resolve_ref(ref: str):
        """Resolve a local JSON-pointer $ref (nested definitions too)."""
        if ref.startswith("#/"):
            node = schema
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if not isinstance(node, dict) or part not in node:
                    return None
                node = node[part]
            return node if isinstance(node, dict) else None
        return defs.get(ref.rsplit("/", 1)[-1])

    def types_enums(node: dict, seen=frozenset()) -> tuple[set, set, bool]:
        types, enums = set(), set()
        has_enum = False
        if "$ref" in node:
            ref = str(node["$ref"])
            target = resolve_ref(ref)
            if ref not in seen and target is not None:
                return types_enums(target, seen | {ref})
            return types, enums, has_enum
        if isinstance(node.get("type"), str):
            types.add(node["type"])
        elif isinstance(node.get("type"), list):
            types.update(str(t) for t in node["type"])
        if isinstance(node.get("enum"), list):
            has_enum = True
            enums.update(node["enum"])
        if "const" in node:
            has_enum = True
            enums.add(node["const"])
        for key in ("anyOf", "oneOf", "allOf"):
            for sub in node.get(key) or []:
                if isinstance(sub, dict):
                    t, e, h = types_enums(sub, seen)
                    types |= t
                    enums |= e
                    has_enum = has_enum or h
        return types, enums, has_enum

    def walk(node, path: str, seen: frozenset) -> None:
        if not isinstance(node, dict):
            return
        if "$ref" in node:
            name = str(node["$ref"])
            if name in seen:
                return
            merged = dict(resolve_ref(name) or {})
            merged.update({k: v for k, v in node.items() if k != "$ref"})
            walk(merged, path, seen | {name})
            return
        for key in ("allOf", "anyOf", "oneOf"):
            for sub in node.get(key) or []:
                walk(sub, path, seen)
        if isinstance(node.get("items"), dict):
            walk(node["items"], path + "[]", seen)
        required = set(node.get("required") or [])
        for field, sub in (node.get("properties") or {}).items():
            if not isinstance(sub, dict):
                continue
            full = f"{path}.{field}" if path else field
            types, enums, has_enum = types_enums(sub)
            entry = out.setdefault((path, field), {
                "path": full, "parent": path, "field": field,
                "types": set(), "enum": set(), "required": False,
                "_enum_everywhere": True, "_occurrences": 0})
            entry["types"] |= types
            entry["enum"] |= {str(e) for e in enums}
            entry["required"] = entry["required"] or field in required
            entry["_enum_everywhere"] = entry["_enum_everywhere"] and has_enum
            entry["_occurrences"] += 1
            walk(sub, full, seen)
        for sub in (node.get("patternProperties") or {}).values():
            walk(sub, path + ".*", seen)
        additional = node.get("additionalProperties")
        if isinstance(additional, dict) and additional.get("properties"):
            walk(additional, path + ".*", seen)

    walk(schema, "", frozenset())
    result = []
    for entry in sorted(out.values(), key=lambda e: e["path"]):
        result.append({
            "path": entry["path"], "parent": entry["parent"],
            "field": entry["field"],
            "types": sorted(entry["types"]),
            "enum": sorted(entry["enum"]),
            "enum_everywhere": entry["_enum_everywhere"],
            "required": entry["required"],
        })
    return result


def our_known_fields(core: str, repo: Path,
                     exclude_registry: bool = False) -> set[str]:
    src = repo / "src"
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    if core == "mihomo":
        from ai_proxy_doctor.mihomo_fields import SECTIONS, SPECS, TOP_LEVEL_KEYS
        known = {s.field for s in SPECS} | set(TOP_LEVEL_KEYS)
        # container keys whose fields live in a named section
        known |= {"dns", "tun", "sniffer", "profile", "experimental",
                  "ntp", "iptables", "hosts", "geox-url", "tls",
                  "external-controller-cors", "proxies", "proxy-groups",
                  "proxy-providers", "rule-providers", "rules",
                  "sub-rules", "listeners", "tunnels", "tuic-server",
                  "ss-config", "vmess-config"}
        known |= {v[0].rstrip(".").split(".")[-1]
                  for v in SECTIONS.values() if v[0]}
        if not exclude_registry:
            try:
                from ai_proxy_doctor.schema_fields import MIHOMO_SCHEMA_FIELDS
                known |= set(MIHOMO_SCHEMA_FIELDS)
            except Exception:  # noqa: BLE001
                pass
        return known
    known: set[str] = set()
    inventory = repo / "docs" / "field-inventory-singbox.md"
    if inventory.exists():
        for token in re.findall(r"`([^`]+)`",
                                inventory.read_text(encoding="utf-8")):
            for part in re.split(r"[/,{} ]", token):
                if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.-]*", part or ""):
                    known.add(part)
    for name in ("checks.py", "field_defs.py", "community_checks.py"):
        path = src / "ai_proxy_doctor" / name
        if path.exists():
            known |= set(re.findall(r'"([a-z][a-z0-9_]{2,})"',
                                    path.read_text(encoding="utf-8")))
    if not exclude_registry:
        try:
            from ai_proxy_doctor.schema_fields import SINGBOX_SCHEMA_FIELDS
            known |= set(SINGBOX_SCHEMA_FIELDS)
        except Exception:  # noqa: BLE001 - registry may not exist yet
            pass
    return known


def gap_report(inventory: list[dict], known: set[str]) -> dict:
    leaves = {e["field"] for e in inventory}
    covered = leaves & known
    gap = sorted(leaves - known)
    path_known = sum(1 for e in inventory if e["field"] in known)
    return {
        "path_fields": len(inventory),
        "distinct_leaves": len(leaves),
        "required_path_fields": sum(1 for e in inventory if e["required"]),
        "enum_path_fields": sum(1 for e in inventory if e["enum"]),
        "known_leaves": len(covered),
        "leaf_coverage_pct": round(100 * len(covered) / len(leaves), 1)
        if leaves else 0.0,
        "path_fields_leaf_known": path_known,
        "path_field_leaf_known_pct":
            round(100 * path_known / len(inventory), 1) if inventory else 0.0,
        "gap_leaves": gap,
        "gap_paths": [e for e in inventory if e["field"] in set(gap)],
    }


def emit_registry(inventory: list[dict], known: set[str],
                  name: str = "SINGBOX_SCHEMA_FIELDS") -> str:
    """Python literal for schema_fields.SINGBOX_SCHEMA_FIELDS (gap leaves).

    Enum is kept only when every schema occurrence of the leaf carries
    an enum/const and the union is small -- otherwise the same name in
    a freer context would false-positive.
    """
    by_leaf: dict[str, list[dict]] = {}
    for entry in inventory:
        by_leaf.setdefault(entry["field"], []).append(entry)
    lines = [f"{name} = {{"]
    for field in sorted(set(by_leaf) - known):
        entries = by_leaf[field]
        types = sorted({t for e in entries for t in e["types"]})
        enum: list[str] = []
        if all(e["enum_everywhere"] for e in entries):
            union = sorted({v for e in entries for v in e["enum"]})
            if 0 < len(union) <= 12:
                enum = union
                if not types:
                    types = ["string"]
        lines.append(f"    {field!r}: ({tuple(types)!r}, {tuple(enum)!r}),")
    lines.append("}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("schema", help="schema URL or local file")
    parser.add_argument("--core", choices=("sing-box", "mihomo"),
                        required=True)
    parser.add_argument("--repo", default=".",
                        help="ai-proxy-doctor repo root (default: .)")
    parser.add_argument("--format", choices=("text", "json", "markdown"),
                        default="text")
    parser.add_argument("--emit-registry", action="store_true",
                        help="print SINGBOX_SCHEMA_FIELDS for gap leaves "
                             "(registry itself excluded from 'known')")
    args = parser.parse_args(argv)

    inventory = extract_inventory(load_schema(args.schema))
    known = our_known_fields(args.core, Path(args.repo),
                             exclude_registry=args.emit_registry)
    if args.emit_registry:
        print(emit_registry(inventory, known,
                            "MIHOMO_SCHEMA_FIELDS" if args.core == "mihomo"
                            else "SINGBOX_SCHEMA_FIELDS"))
        return 0
    report = gap_report(inventory, known)
    if args.format == "json":
        print(json.dumps({"core": args.core, "source": args.schema,
                          **report}, ensure_ascii=False, indent=2))
        return 0
    head = (f"{args.core} schema denominator: {report['path_fields']} "
            f"path-fields, {report['distinct_leaves']} distinct leaves, "
            f"{report['required_path_fields']} required path-fields, "
            f"{report['enum_path_fields']} enum path-fields\n"
            f"known leaves {report['known_leaves']}/"
            f"{report['distinct_leaves']} = "
            f"{report['leaf_coverage_pct']}% leaf coverage; "
            f"path-fields with known leaf "
            f"{report['path_fields_leaf_known']}/{report['path_fields']} "
            f"= {report['path_field_leaf_known_pct']}%\n"
            f"gap leaves: {len(report['gap_leaves'])}")
    print(head)
    if args.format == "markdown":
        print("\n| gap field | example paths | types | enum | required |")
        print("|---|---|---|---|---|")
        by_leaf: dict[str, list[dict]] = {}
        for entry in report["gap_paths"]:
            by_leaf.setdefault(entry["field"], []).append(entry)
        for field in report["gap_leaves"]:
            entries = by_leaf[field]
            paths = ", ".join(f"`{e['path']}`" for e in entries[:3])
            types = "/".join(sorted({t for e in entries
                                     for t in e["types"]})) or "-"
            enum = "/".join(sorted({v for e in entries
                                    for v in e["enum"]})) or "-"
            req = "yes" if any(e["required"] for e in entries) else ""
            print(f"| `{field}` | {paths} | {types} | {enum} | {req} |")
    else:
        for field in report["gap_leaves"]:
            paths = [e["path"] for e in report["gap_paths"]
                     if e["field"] == field]
            print(f"  {field}: {', '.join(paths[:3])}"
                  f"{' ...' if len(paths) > 3 else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
