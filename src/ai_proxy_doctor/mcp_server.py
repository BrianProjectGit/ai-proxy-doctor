"""MCP server (stdio, zero-dependency): ai-proxy-doctor as agent tools.

Implements the Model Context Protocol over newline-delimited JSON-RPC
2.0 on stdin/stdout (the stdio transport): ``initialize`` handshake,
``notifications/initialized``, ``ping``, ``tools/list`` and
``tools/call``.  Nothing but JSON-RPC messages is ever written to
stdout; diagnostics, if any, go to stderr.

Tools (all read-only, offline, deterministic):

* ``check_config``   -- config text (+ core/lang) -> agent-format JSON
  (same schema as ``ai-proxy-doctor --format agent``).
* ``generate_config`` -- share-link / subscription *text* (+
  core/profile/platform) -> generated config + audit score.  URLs are
  never fetched here: pass the subscription body as text, so the MCP
  server makes no network requests and cannot be used for SSRF.
* ``list_checks``    -- check codes, optionally filtered by core.
* ``explain_check``  -- one code -> title/problem/fix/example in
  English and Simplified Chinese.
* ``convert_config`` -- config text + target core -> converted config
  (sing-box/mihomo/Xray via the unified node model, 0 audit errors or
  nothing) plus skipped/warning notes.
* ``explain_config`` -- config text -> plain-language summary of what
  it does (nodes/routing/DNS/modes, en/zh) + semantic summary JSON.
  Credentials are never shown.
* ``diff_configs``   -- two config texts -> semantic diff (nodes,
  rules, DNS), credential values hidden.

Malformed input never crashes the server: JSON parse errors get
-32700, invalid requests -32600, unknown methods -32601, invalid
params -32602, and tool execution failures come back as tool results
with ``isError: true`` (per the MCP tools spec), so the model can
read the problem and retry.  Notifications (no ``id``) never get a
response.  Batch arrays are rejected (removed from MCP in 2025-06-18).
"""

from __future__ import annotations

import difflib
import json
import sys
from typing import Any, TextIO

from . import __version__
from .checks import Severity, audit_config, score_findings
from .cores import CORES

# Protocol revisions this server can speak.  The initialize result
# echoes the client's version when supported, otherwise offers the
# newest supported revision and lets the client decide.
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18",
                               "2025-11-25")
LATEST_PROTOCOL_VERSION = "2025-06-18"

_MAX_LINE = 16 * 1024 * 1024        # one JSON-RPC message
_MAX_TEXT = 10 * 1024 * 1024        # config / subscription text argument

_GENERATE_CORES = ("sing-box", "mihomo", "xray", "quantumultx",
                   "surge", "loon", "shadowrocket", "stash",
                   "egern")
_PROFILES = ("split", "global", "minimal", "acl4ssr",
             "robust", "anti-leak", "stealth")
_PLATFORMS = ("ios", "android", "desktop", "windows", "macos",
              "linux", "router")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "check_config",
        "title": "Check a proxy config",
        "description": (
            "Audit a proxy core config (sing-box, mihomo, Xray, "
            "Hysteria2, TUIC, WireGuard, Shadowsocks, V2Ray) given as "
            "text. Returns the ai-proxy-doctor agent JSON: ok, score "
            "0-100, summary with next_actions, and findings with "
            "stable codes, problem, fix and example. Treat error "
            "findings as failing tests; fix and re-check until "
            "summary.errors is 0. Core is auto-detected unless given."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string",
                         "description": "Full config file contents "
                                        "(JSON/JSONC, YAML or WireGuard "
                                        ".conf text)."},
                "core": {"type": "string",
                         "enum": ["auto", *CORES],
                         "default": "auto",
                         "description": "Proxy core; auto detects from "
                                        "structure. Ambiguous "
                                        "VMess/VLESS detects as xray; "
                                        "force v2ray if needed."},
                "lang": {"type": "string", "enum": ["en", "zh", "auto"],
                         "default": "en",
                         "description": "Finding text language: en or "
                                        "zh (Simplified Chinese)."},
                "strict": {"type": "boolean", "default": False,
                           "description": "Treat warnings as failure "
                                          "(ok=false)."},
                "source": {"type": "string", "default": "<mcp>",
                           "description": "Label echoed as source in "
                                          "the result."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "ok": {"type": "boolean"},
                             "core": {"type": "string"},
                             "score": {"type": "integer"},
                             "summary": {"type": "object"},
                             "findings": {"type": "array"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "generate_config",
        "title": "Generate a verified proxy config",
        "description": (
            "Generate a sing-box, mihomo or Xray config from share "
            "link(s) or subscription text (base64 link list, Clash "
            "YAML, sing-box JSON, Surge/Quantumult X/Loon node lines) "
            "and self-verify it with the doctor "
            "audit. Returns the config text plus score and findings; "
            "nothing is emitted unless the audit has 0 errors. The "
            "input and output contain node secrets. Subscription "
            "URLs are NOT fetched: pass the subscription body text."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string",
                         "description": "Share link(s) or subscription "
                                        "body text (not a URL)."},
                "core": {"type": "string", "enum": list(_GENERATE_CORES),
                         "default": "sing-box"},
                "profile": {"type": "string", "enum": list(_PROFILES),
                            "default": "split",
                            "description": "split: CN/Apple/LAN direct "
                                           "+ strict split DNS + "
                                           "FakeIP; global: everything "
                                           "via proxy; minimal: local "
                                           "inbound + proxy; acl4ssr: "
                                           "ACL4SSR-style groups + "
                                           "rule-providers "
                                           "(mihomo/sing-box)."},
                "platform": {"type": "string",
                             "enum": list(_PLATFORMS),
                             "default": "desktop"},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "ok": {"type": "boolean"},
                             "config": {"type": "string"},
                             "score": {"type": "integer"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "list_checks",
        "title": "List check codes",
        "description": (
            "List ai-proxy-doctor check codes (stable IDs such as "
            "dns/plaintext-via-direct or shadowsocks/method-unknown), "
            "optionally filtered by core or code prefix. Use "
            "explain_check for the full text of one code."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "core": {"type": "string",
                         "enum": ["all", *CORES], "default": "all"},
                "prefix": {"type": "string",
                           "description": "Only codes starting with "
                                          "this prefix, e.g. dns/."},
            },
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "count": {"type": "integer"},
                             "codes": {"type": "array"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "explain_check",
        "title": "Explain one check code",
        "description": (
            "Explain one check code: title, problem, fix and example "
            "in English and Simplified Chinese, plus its core and "
            "severity when known."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string",
                         "description": "Check code, e.g. "
                                        "shadowsocks/ss2022-password-length."},
            },
            "required": ["code"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "code": {"type": "string"},
                             "en": {"type": "object"},
                             "zh": {"type": "object"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "convert_config",
        "title": "Convert a config to another core",
        "description": (
            "Convert a sing-box/mihomo/Xray config (given as text) to "
            "another of those cores via the unified node model "
            "(vless/vmess/trojan/ss/hysteria2/tuic). Nodes are "
            "preserved; routing/DNS/inbounds are regenerated from the "
            "verified template for the profile, not translated "
            "rule-by-rule. Emitted only when the self-audit has 0 "
            "errors; unsupported nodes/fields are reported in "
            "skipped/warnings, never dropped silently. Input and "
            "output contain node secrets."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string",
                         "description": "Full source config contents."},
                "to": {"type": "string", "enum": list(_GENERATE_CORES),
                       "description": "Target core."},
                "from": {"type": "string",
                         "enum": ["auto", *_GENERATE_CORES],
                         "default": "auto",
                         "description": "Source core; auto detects."},
                "profile": {"type": "string", "enum": list(_PROFILES),
                            "default": "split"},
                "platform": {"type": "string",
                             "enum": list(_PLATFORMS),
                             "default": "desktop"},
            },
            "required": ["text", "to"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "ok": {"type": "boolean"},
                             "config": {"type": "string"},
                             "score": {"type": "integer"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "explain_config",
        "title": "Explain what a config does",
        "description": (
            "Plain-language summary of what a proxy config does: "
            "nodes, groups, inbounds, routing, DNS and modes, in "
            "English or Simplified Chinese, plus the secret-free "
            "semantic summary as JSON. Credentials are never shown. "
            "Not an audit; use check_config for problems."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string",
                         "description": "Full config contents."},
                "core": {"type": "string",
                         "enum": ["auto", *CORES], "default": "auto"},
                "lang": {"type": "string", "enum": ["en", "zh", "auto"],
                         "default": "en"},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "ok": {"type": "boolean"},
                             "explanation": {"type": "string"},
                             "summary": {"type": "object"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "diff_configs",
        "title": "Semantic diff of two configs",
        "description": (
            "Semantic difference between two proxy configs given as "
            "text: nodes/groups/inbounds added, removed or changed; "
            "routing/DNS rules added, removed or reordered; final/"
            "mode changes. Formatting is ignored and credential "
            "values are never shown (only 'credentials changed')."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "before": {"type": "string",
                           "description": "First config contents."},
                "after": {"type": "string",
                          "description": "Second config contents."},
                "core": {"type": "string",
                         "enum": ["auto", *CORES], "default": "auto",
                         "description": "Force for both; auto "
                                        "detects each (cross-core "
                                        "diffs allowed)."},
                "lang": {"type": "string", "enum": ["en", "zh", "auto"],
                         "default": "en"},
            },
            "required": ["before", "after"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object",
                         "properties": {
                             "ok": {"type": "boolean"},
                             "identical": {"type": "boolean"},
                             "diff": {"type": "object"}},
                         "additionalProperties": True},
        "annotations": {"readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
]
TOOL_NAMES = tuple(tool["name"] for tool in TOOLS)


class _InvalidParams(ValueError):
    """JSON-RPC -32602."""


# --------------------------------------------------------------------------- #
# Check catalog (explain_check / list_checks)
# --------------------------------------------------------------------------- #

_PREFIX_CORE = {
    "mihomo": "mihomo", "xray": "xray", "hysteria2": "hysteria2",
    "tuic": "tuic", "wireguard": "wireguard",
    "shadowsocks": "shadowsocks", "v2ray": "v2ray",
    # Cross-core families keep their own name instead of inflating
    # the sing-box count (audit 2026-12-15).
    "leak": "cross-core", "censor": "cross-core",
    "client": "cross-core", "live": "cross-core",
    "clash": "mihomo",
}
_CATALOG: dict[str, dict[str, Any]] | None = None


def core_for_code(code: str) -> str:
    """Core a check code belongs to ('config/*' is shared -> sing-box
    here, but list_checks includes it for every core; leak/censor/
    client/live are cross-core)."""
    return _PREFIX_CORE.get(code.split("/", 1)[0], "sing-box")


def _catalog() -> dict[str, dict[str, Any]]:
    global _CATALOG
    if _CATALOG is not None:
        return _CATALOG
    from .present import (EVIDENCE_GRADES, EXAMPLES, EXAMPLES_ZH, FIXES,
                          SEVERITIES, TITLES, ZH)

    catalog: dict[str, dict[str, Any]] = {}
    for code, title in TITLES.items():
        zh_title, zh_problem, zh_fix = ZH.get(code, (title, "", ""))
        catalog[code] = {
            "code": code,
            "core": core_for_code(code),
            "severity": SEVERITIES.get(code),
            "evidence_grade": EVIDENCE_GRADES.get(code, ""),
            "en": {"title": title,
                   "problem": title.rstrip(".") + ".",
                   "fix": FIXES.get(code, ""),
                   "example": EXAMPLES.get(code, "")},
            "zh": {"title": zh_title, "problem": zh_problem,
                   "fix": zh_fix,
                   "example": EXAMPLES_ZH.get(code, EXAMPLES.get(code, ""))},
        }

    def put(code, severity, en, zh):
        entry = catalog.setdefault(code, {"code": code,
                                          "core": core_for_code(code),
                                          "severity": None,
                                          "en": {}, "zh": {}})
        if severity:
            entry["severity"] = severity
        for lang, values in (("en", en), ("zh", zh)):
            for field_name, value in values.items():
                if value:
                    entry[lang][field_name] = value

    try:
        from .field_defs import DEFS as field_defs
        for d in field_defs:
            put(d.code, d.severity,
                {"title": d.title, "problem": d.problem, "fix": d.fix,
                 "example": d.example},
                {"title": d.zh_title, "problem": d.zh_problem,
                 "fix": d.zh_fix, "example": d.example})
    except Exception:  # noqa: BLE001 - catalog must never break the server
        pass
    for module_name in ("others_fields", "shadowsocks"):
        try:
            import importlib
            module = importlib.import_module(f".{module_name}",
                                             __package__)
            for code, row in module.DEFS.items():
                sev, title, zh_title, problem, zh_problem, fix, zh_fix, \
                    example = row
                put(code, sev,
                    {"title": title, "problem": problem, "fix": fix,
                     "example": example},
                    {"title": zh_title, "problem": zh_problem,
                     "fix": zh_fix, "example": example})
        except Exception:  # noqa: BLE001
            pass
    try:
        from .mihomo_fields import CHECK_DEFS
        for code, d in CHECK_DEFS.items():
            zh_title, zh_problem, zh_fix = d["zh"]
            put(code, d["severity"],
                {"title": d["title_en"],
                 "problem": d["problem_en"].replace("{detail}", "").strip(),
                 "fix": d["fix_en"], "example": d["example"]},
                {"title": zh_title,
                 "problem": zh_problem.replace("{detail}", "").strip(),
                 "fix": zh_fix, "example": d["example"]})
    except Exception:  # noqa: BLE001
        pass
    try:
        from .xray_checks import CROSS_CATALOG
        for row in CROSS_CATALOG:
            suffix, sev, title, zh_title, problem, fix, zh_problem, \
                zh_fix, example = row
            put(f"xray/{suffix}", sev.value,
                {"title": title, "problem": problem, "fix": fix,
                 "example": example},
                {"title": zh_title, "problem": zh_problem,
                 "fix": zh_fix, "example": example})
    except Exception:  # noqa: BLE001
        pass
    from .present import fill_placeholders
    for entry in catalog.values():
        for lang in ("en", "zh"):
            for field_name in ("title", "problem", "fix"):
                if entry[lang].get(field_name):
                    entry[lang][field_name] = fill_placeholders(
                        entry[lang][field_name], lang)
            for field_name in ("title", "problem", "fix", "example"):
                entry[lang].setdefault(field_name, "")
            if not entry[lang]["fix"]:
                entry[lang]["fix"] = (
                    "Fix the flagged setting; see the example and the "
                    "core's official documentation."
                    if lang == "en" else
                    "改掉被标记的设置；看示例和该核心的官方文档。")
    _CATALOG = catalog
    return catalog


# --------------------------------------------------------------------------- #
# Tool implementations.  Each returns (structured_content, is_error).
# Argument shape problems raise _InvalidParams; execution problems
# return is_error=True with a secret-free explanation.
# --------------------------------------------------------------------------- #

def _arg_text(args: dict, names: tuple[str, ...]) -> str:
    for name in names:
        if name in args:
            value = args[name]
            if not isinstance(value, str):
                raise _InvalidParams(f"argument '{names[0]}' must be a string")
            if len(value) > _MAX_TEXT:
                raise _InvalidParams(
                    f"argument '{names[0]}' is too large "
                    f"(limit {_MAX_TEXT} characters)")
            return value
    raise _InvalidParams(f"missing required argument '{names[0]}'")


def _arg_enum(args: dict, name: str, choices: tuple[str, ...],
              default: str) -> str:
    value = args.get(name, default)
    if not isinstance(value, str) or value not in choices:
        raise _InvalidParams(
            f"argument '{name}' must be one of: {', '.join(choices)}")
    return value


def _arg_bool(args: dict, name: str, default: bool = False) -> bool:
    value = args.get(name, default)
    if not isinstance(value, bool):
        raise _InvalidParams(f"argument '{name}' must be true or false")
    return value


def _tool_check_config(args: dict) -> tuple[dict, bool]:
    from .cli import agent_payload, parse_config_text, resolve_lang

    text = _arg_text(args, ("text", "config", "config_text", "input"))
    core = _arg_enum(args, "core", ("auto", *CORES), "auto")
    lang = resolve_lang(_arg_enum(args, "lang", ("en", "zh", "auto"), "en"))
    strict = _arg_bool(args, "strict")
    source = args.get("source", "<mcp>")
    if not isinstance(source, str) or len(source) > 500:
        raise _InvalidParams("argument 'source' must be a short string")
    config, error, resolved = parse_config_text(text, core, source=source)
    if error is not None:
        payload = agent_payload(source, [], ok=False, lang=lang,
                                error=error,
                                core=resolved if resolved != "auto"
                                else "sing-box")
        return payload, True
    findings = audit_config(config, core=resolved)
    failed = any(f.severity is Severity.ERROR for f in findings) or (
        strict and any(f.severity is Severity.WARN for f in findings))
    return agent_payload(source, findings, ok=not failed, lang=lang,
                         core=resolved), False


def _tool_generate_config(args: dict) -> tuple[dict, bool]:
    from .cli import agent_payload
    from .generate import GenerateError, generate_and_verify, \
        parse_subscription_text

    text = _arg_text(args, ("text", "source", "input", "link",
                            "subscription"))
    core = _arg_enum(args, "core", _GENERATE_CORES, "sing-box")
    profile = _arg_enum(args, "profile", _PROFILES, "split")
    platform = _arg_enum(args, "platform", _PLATFORMS, "desktop")
    stripped = text.strip()
    if "\n" not in stripped and stripped.lower().startswith(
            ("http://", "https://")):
        return {"ok": False,
                "error": "generate_config does not fetch URLs; pass the "
                         "subscription body as text instead"}, True
    try:
        nodes = parse_subscription_text(text)
        config_text, findings = generate_and_verify(
            nodes, core=core, profile=profile, platform=platform)
    except GenerateError as exc:
        # GenerateError messages never contain secret values by design.
        return {"ok": False, "core": core, "profile": profile,
                "platform": platform, "error": str(exc)}, True
    payload = agent_payload("<generated>", findings, ok=True, core=core)
    return {
        "ok": True,
        "core": core,
        "profile": profile,
        "platform": platform,
        "nodes": len(nodes),
        "config": config_text,
        "score": score_findings(findings),
        "summary": {k: payload["summary"][k]
                    for k in ("errors", "warnings", "info")},
        "findings": payload["findings"],
    }, False


def _tool_list_checks(args: dict) -> tuple[dict, bool]:
    core = _arg_enum(args, "core", ("all", *CORES), "all")
    prefix = args.get("prefix", "")
    if not isinstance(prefix, str) or len(prefix) > 200:
        raise _InvalidParams("argument 'prefix' must be a short string")
    catalog = _catalog()
    codes = sorted(
        code for code in catalog
        if (core == "all" or core_for_code(code) == core
            or code.startswith("config/"))
        and code.startswith(prefix))
    return {
        "core": core,
        "prefix": prefix,
        "count": len(codes),
        "codes": codes,
        "checks": [{"code": code,
                    "core": core_for_code(code),
                    "severity": catalog[code]["severity"],
                    "title_en": catalog[code]["en"]["title"],
                    "title_zh": catalog[code]["zh"]["title"]}
                   for code in codes],
    }, False


def _tool_explain_check(args: dict) -> tuple[dict, bool]:
    code = _arg_text(args, ("code",)).strip()
    if len(code) > 200:
        raise _InvalidParams("argument 'code' must be a short string")
    catalog = _catalog()
    entry = catalog.get(code)
    if entry is None:
        return {"ok": False, "code": code,
                "error": f"unknown check code: {code}",
                "suggestions": difflib.get_close_matches(
                    code, sorted(catalog), n=5, cutoff=0.5)}, True
    return {"ok": True, **entry}, False


def _tool_convert_config(args: dict) -> tuple[dict, bool]:
    from .convert import ConvertError, convert_text

    text = _arg_text(args, ("text", "config", "config_text", "input"))
    target = _arg_enum(args, "to", _GENERATE_CORES, "")
    if not target:
        raise _InvalidParams(
            "argument 'to' must be one of: " + ", ".join(_GENERATE_CORES))
    source = _arg_enum(args, "from", ("auto", *_GENERATE_CORES), "auto")
    profile = _arg_enum(args, "profile", _PROFILES, "split")
    platform = _arg_enum(args, "platform", _PLATFORMS, "desktop")
    try:
        result = convert_text(text, target, source_core=source,
                              profile=profile, platform=platform)
    except ConvertError as exc:
        return {"ok": False, "to": target, "error": str(exc)}, True
    payload = result.summary()
    payload["config"] = result.text
    return payload, False


def _parse_for_tool(text: str, core: str):
    from .cli import parse_config_text

    return parse_config_text(text, core, source="<mcp>")


def _tool_explain_config(args: dict) -> tuple[dict, bool]:
    from .cli import resolve_lang
    from .explain import render_explanation, summarize_config

    text = _arg_text(args, ("text", "config", "config_text", "input"))
    core = _arg_enum(args, "core", ("auto", *CORES), "auto")
    lang = resolve_lang(_arg_enum(args, "lang", ("en", "zh", "auto"),
                                  "en"))
    config, error, resolved = _parse_for_tool(text, core)
    if error is not None:
        return {"ok": False, "error": error}, True
    summary = summarize_config(config, core=resolved)
    return {"ok": True, "core": resolved, "lang": lang,
            "explanation": render_explanation(summary, lang=lang),
            "summary": summary}, False


def _tool_diff_configs(args: dict) -> tuple[dict, bool]:
    from .cli import resolve_lang
    from .diff import diff_configs, render_diff

    before_text = _arg_text(args, ("before",))
    after_text = _arg_text(args, ("after",))
    core = _arg_enum(args, "core", ("auto", *CORES), "auto")
    lang = resolve_lang(_arg_enum(args, "lang", ("en", "zh", "auto"),
                                  "en"))
    before, error, core_before = _parse_for_tool(before_text, core)
    if error is not None:
        return {"ok": False, "error": error}, True
    after, error, core_after = _parse_for_tool(after_text, core)
    if error is not None:
        return {"ok": False, "error": error}, True
    diff = diff_configs(before, after, core_before=core_before,
                        core_after=core_after)
    return {"ok": True, "identical": diff["identical"],
            "text": render_diff(diff, lang=lang), "diff": diff}, False



_TOOL_FUNCS = {
    "check_config": _tool_check_config,
    "generate_config": _tool_generate_config,
    "list_checks": _tool_list_checks,
    "explain_check": _tool_explain_check,
    "convert_config": _tool_convert_config,
    "explain_config": _tool_explain_config,
    "diff_configs": _tool_diff_configs,
}


def call_tool(name: str, arguments: Any) -> tuple[dict, bool]:
    """Run one tool; raises _InvalidParams for shape problems."""
    if name not in _TOOL_FUNCS:
        raise _InvalidParams(f"unknown tool: {name}")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise _InvalidParams("tool arguments must be an object")
    return _TOOL_FUNCS[name](arguments)


# --------------------------------------------------------------------------- #
# JSON-RPC 2.0 / MCP protocol layer
# --------------------------------------------------------------------------- #

def _result(request_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message}}


def _initialize(request_id: Any, params: Any) -> dict:
    if not isinstance(params, dict):
        raise _InvalidParams("initialize params must be an object")
    version = params.get("protocolVersion")
    if not isinstance(version, str) or not version:
        raise _InvalidParams(
            "initialize params.protocolVersion (string) is required")
    negotiated = version if version in SUPPORTED_PROTOCOL_VERSIONS \
        else LATEST_PROTOCOL_VERSION
    return _result(request_id, {
        "protocolVersion": negotiated,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "ai-proxy-doctor", "version": __version__},
        "instructions": (
            "Deterministic verifier for proxy configs. After writing "
            "or editing a config, call check_config and fix error "
            "findings (summary.next_actions first) until "
            "summary.errors is 0. generate_config builds a verified "
            "config from share-link/subscription text. "
            "convert_config converts between sing-box/mihomo/Xray, "
            "explain_config summarises what a config does, and "
            "diff_configs shows the semantic difference between two "
            "configs. Configs contain secrets: do not share them."),
    })


def _tools_call(request_id: Any, params: Any) -> dict:
    if not isinstance(params, dict):
        raise _InvalidParams("tools/call params must be an object")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise _InvalidParams("tools/call params.name (string) is required")
    structured, is_error = call_tool(name, params.get("arguments", {}))
    text = json.dumps(structured, ensure_ascii=False)
    return _result(request_id, {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": is_error,
    })


def handle_message(message: Any) -> dict | None:
    """Handle one parsed JSON-RPC message; None means no response."""
    if isinstance(message, list):
        return _error(None, -32600,
                      "batch requests are not supported by MCP")
    if not isinstance(message, dict):
        return _error(None, -32600, "invalid request: not an object")
    is_notification = "id" not in message
    if is_notification:
        # Notifications never get a response, even malformed ones or
        # unknown methods (notifications/initialized, cancelled, ...).
        return None
    request_id = message.get("id")
    if isinstance(request_id, bool) \
            or not isinstance(request_id, (str, int)):
        return _error(None, -32600,
                      "invalid request: id must be a string or integer")
    if message.get("jsonrpc") != "2.0":
        return _error(request_id, -32600,
                      "invalid request: jsonrpc must be \"2.0\"")
    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _error(request_id, -32600,
                      "invalid request: method must be a string")
    params = message.get("params")
    try:
        if method == "initialize":
            return _initialize(request_id, params)
        if method == "ping":
            return _result(request_id, {})
        if method == "logging/setLevel":
            return _result(request_id, {})
        if method == "tools/list":
            if params is not None and not isinstance(params, dict):
                raise _InvalidParams("tools/list params must be an object")
            return _result(request_id, {"tools": TOOLS})
        if method == "tools/call":
            return _tools_call(request_id, params)
        return _error(request_id, -32601,
                      f"method not found: {method[:100]}")
    except _InvalidParams as exc:
        return _error(request_id, -32602, str(exc))
    except Exception as exc:  # noqa: BLE001 - never crash the server
        print(f"ai-proxy-doctor mcp: internal error: {type(exc).__name__}",
              file=sys.stderr)
        return _error(request_id, -32603, "internal error")


def handle_line(line: str | bytes) -> dict | None:
    """Handle one newline-delimited message; None means no response."""
    if isinstance(line, bytes):
        line = line.decode("utf-8", "replace")
    if len(line) > _MAX_LINE:
        return _error(None, -32600, "invalid request: message too large")
    stripped = line.strip()
    if not stripped:
        return None
    try:
        message = json.loads(stripped)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return _error(None, -32700, "parse error")
    return handle_message(message)


def serve(in_stream: Any = None, out_stream: Any = None) -> int:
    """Run the stdio server until EOF.  Returns 0."""
    if in_stream is None:
        in_stream = getattr(sys.stdin, "buffer", sys.stdin)
    if out_stream is None:
        out_stream = sys.stdout
    while True:
        try:
            line = in_stream.readline(_MAX_LINE + 1)
            if len(line) > _MAX_LINE and not line.endswith(b"\n") \
                    and not (isinstance(line, str)
                             and line.endswith("\n")):
                # Oversized line: drain to the newline (bounded) so
                # the next message stays in sync, then report error.
                drained = 0
                while drained <= 64 * 1024 * 1024:
                    chunk = in_stream.readline(1024 * 1024)
                    if not chunk:
                        break
                    drained += len(chunk)
                    if chunk.endswith(b"\n") or chunk.endswith("\n"):
                        break
        except (OSError, ValueError, TypeError):
            return 0
        if not line:
            return 0
        try:
            response = handle_line(line)
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            print(f"ai-proxy-doctor mcp: internal error: "
                  f"{type(exc).__name__}", file=sys.stderr)
            response = _error(None, -32603, "internal error")
        if response is None:
            continue
        text = json.dumps(response, ensure_ascii=False,
                          separators=(",", ":"))
        try:
            out_stream.write(text + "\n")
            out_stream.flush()
        except (BrokenPipeError, OSError):
            return 0
        except UnicodeEncodeError:
            # Lone surrogates from config text: re-emit as \uXXXX.
            try:
                out_stream.write(json.dumps(response, ensure_ascii=True,
                                            separators=(",", ":")) + "\n")
                out_stream.flush()
            except (BrokenPipeError, OSError, UnicodeEncodeError):
                return 0


_USAGE = """usage: ai-proxy-doctor mcp

Run the ai-proxy-doctor MCP server on stdio (newline-delimited JSON-RPC
2.0). Tools: check_config, generate_config, convert_config, explain_config,
diff_configs, list_checks, explain_check.
Point an MCP client at this command, e.g.:

  {"mcpServers": {"ai-proxy-doctor": {"command": "ai-proxy-doctor",
                                   "args": ["mcp"]}}}
"""


def mcp_main(argv: list[str] | None = None) -> int:
    args = list(argv or [])
    if args in (["-h"], ["--help"]):
        sys.stdout.write(_USAGE)
        return 0
    if args:
        print(f"ai-proxy-doctor mcp: unexpected arguments: "
              f"{' '.join(args)}", file=sys.stderr)
        sys.stderr.write(_USAGE)
        return 2
    try:
        return serve()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(mcp_main())
