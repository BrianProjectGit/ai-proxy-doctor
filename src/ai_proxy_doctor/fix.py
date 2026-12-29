"""Safe auto-fix for ai-proxy-doctor findings (``--fix``).

Only mechanical, unambiguous fixes are implemented, each tied to an
existing check code: a fixer runs only when its finding is present
(and passes any --only/--ignore/--min-severity filter), and only when
the replacement is fully determined by the config itself. Anything
that needs a human decision (which outbound is "final" among several,
removing ``tls.insecure`` with no SNI to verify against, a MATCH
target among several groups, ...) is reported as skipped, never
guessed.

Formats:
* JSON (sing-box/Xray/TUIC, mihomo/Hysteria2 in JSON form) is edited
  structurally: parse, mutate the object, re-serialize preserving key
  order and the detected indent. Comments/duplicate keys are not
  preserved by re-serialization; that is noted and visible in the
  dry-run diff, and ``--fix=apply`` keeps a ``.bak`` backup.
* YAML (mihomo/Hysteria2) and INI (WireGuard) are edited line-wise so
  comments, ordering and formatting survive. Shapes the line editor
  cannot locate unambiguously (flow mappings, anchors, block scalars,
  quoted/duplicate keys in the way) are skipped with a note.

Safety net, applied to every result before it is returned: the fixed
text is re-parsed and re-audited. If it introduces any new error
(code+path multiset), if an applied fix's code does not decrease, or
if running the fixer on the fixed text would change it again
(idempotence), the whole fix is aborted and the original text is
returned unchanged with an explanatory note. ``fix(fix(x)) == fix(x)``
therefore holds for every returned result.
"""

from __future__ import annotations

import copy
import difflib
import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .atomic_write import atomic_write_bytes
from .determinism import (is_ascii_digits, is_link_local_ip,
                          is_loopback_ip,
                          is_private_ip, loads_strict_json)
from .checks import (DNS_ACTION_FIELDS, PRIVATE_V4, PRIVATE_V6,
                     ROUTE_ACTION_FIELDS, Finding, Severity,
                     audit_config)

FAKEIP_V4 = "198.18.0.0/15"
FAKEIP_V6 = "2001:2::/48"
_MIHOMO_PRIVATE_V4 = [ipaddress.ip_network(x) for x in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_SNI_KEYS = ("server_name", "serverName", "servername", "sni",
             "verifyPeerCertByName")
_PIN_KEYS = ("pinSHA256", "certificate_public_key_sha256", "fingerprint")
_INSECURE_CODES = {
    "outbound/tls-insecure", "xray/tls-allow-insecure",
    "mihomo/proxy-skip-cert-verify", "hysteria2/tls-insecure",
    "hysteria2/resolver-insecure", "tuic/tls-skip-verify",
}
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


@dataclass(frozen=True)
class AppliedFix:
    code: str
    path: str
    description: str


@dataclass(frozen=True)
class SkippedFix:
    code: str
    path: str
    reason: str


@dataclass
class FixResult:
    text: str
    core: str
    format: str  # "json" | "yaml" | "ini"
    fixes: list[AppliedFix] = field(default_factory=list)
    skipped: list[SkippedFix] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    before: list[Finding] = field(default_factory=list)
    after: list[Finding] = field(default_factory=list)
    changed: bool = False
    aborted: bool = False

    def counts(self, findings: list[Finding]) -> dict[str, int]:
        return {
            "errors": sum(1 for f in findings
                          if f.severity is Severity.ERROR),
            "warnings": sum(1 for f in findings
                            if f.severity is Severity.WARN),
            "info": sum(1 for f in findings
                        if f.severity is Severity.INFO),
        }

    def diff(self, source: str = "config") -> str:
        """Unified diff of original -> fixed (empty when unchanged).

        The original text is recovered from the stored ``_original``
        attribute set by :func:`fix_text`.
        """
        original = getattr(self, "_original", self.text)
        if original == self.text:
            return ""
        label = source.replace("\\", "/")
        # Absolute paths (POSIX, drive-letter, UNC) collapse to the
        # basename: the header must be a stable relative a/<name>
        # form, never the machine's directory layout (a long temp
        # path also trips the secret redactor below and mangles
        # the header).  Relative paths are kept as given.
        if label.startswith("/") or (
                len(label) > 2 and label[1] == ":"
                and label[2] == "/"):
            label = label.rstrip("/").rsplit("/", 1)[-1]
        while label.startswith("./"):
            label = label[2:]
        label = re.sub(r"[\x00-\x1f\x7f]", "", label) or "config"
        old = original.lstrip("﻿").splitlines(keepends=True)
        new = self.text.lstrip("﻿").splitlines(keepends=True)
        # splitlines(keepends=True) keeps \r\n; difflib handles it, but
        # a missing final newline would glue the next diff line on.
        old = [ln if ln.endswith(("\n", "\r")) else ln + "\n" for ln in old]
        new = [ln if ln.endswith(("\n", "\r")) else ln + "\n" for ln in new]
        diff = "".join(difflib.unified_diff(
            old, new, fromfile=f"a/{label}", tofile=f"b/{label}"))
        # Context lines can carry neighbouring passwords/keys into
        # agent logs; redact secret-typed values, keep the structure.
        from .checks import sanitize_text
        return "\n".join(
            line if line.startswith(("--- ", "+++ "))
            else sanitize_text(line, limit=500)
            if line[:1] in "+- " else line
            for line in diff.split("\n"))


# --------------------------------------------------------------------------- #
# Parsing (mirrors cli._load_config, but also reports the format)
# --------------------------------------------------------------------------- #

def _strip_json_comments(text: str) -> str:
    from .cli import strip_json_comments
    return strip_json_comments(text)


def _parse(text: str, core: str) -> tuple[Any, str, str, list[str]]:
    """Return (config, resolved_core, format, notes). Raises ValueError."""
    from .cores import (detect_core, looks_like_hysteria2_yaml,
                        looks_like_mihomo_yaml, looks_like_wireguard_ini,
                        parse_wireguard_ini, parse_yaml_subset)

    notes: list[str] = []

    def _yaml(resolved: str) -> tuple[Any, str, str, list[str]]:
        parsed = parse_yaml_subset(text)
        if resolved == "auto-yaml":
            resolved = detect_core(parsed)
            if resolved == "sing-box":
                resolved = ("hysteria2"
                            if looks_like_hysteria2_yaml(text)
                            and not looks_like_mihomo_yaml(text)
                            else "mihomo")
        return parsed, resolved, "yaml", notes

    if core == "wireguard" or (core == "auto"
                               and looks_like_wireguard_ini(text)):
        return parse_wireguard_ini(text), "wireguard", "ini", notes
    from .quantumultx import looks_like_quantumultx, parse_quantumultx
    if core == "quantumultx" or (core == "auto"
                                 and looks_like_quantumultx(text)):
        return parse_quantumultx(text), "quantumultx", "quantumultx", notes
    from .native_clients import looks_like_ini_client, parse_ini_client
    ini_client = core if core in ("surge", "loon", "shadowrocket") \
        else (looks_like_ini_client(text) if core == "auto" else None)
    if ini_client:
        return parse_ini_client(text, ini_client), ini_client, \
            "ini-client", notes
    if core in ("mihomo", "hysteria2", "stash", "egern") \
            and not text.lstrip().startswith("{"):
        return _yaml(core)

    duplicates: list[str] = []

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj and key not in duplicates:
                duplicates.append(key)
            obj[key] = value
        return obj

    stripped = _strip_json_comments(text)
    try:
        config = loads_strict_json(stripped, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        if core == "auto" and (looks_like_mihomo_yaml(text)
                               or looks_like_hysteria2_yaml(text)):
            return _yaml("auto-yaml")
        raise ValueError(f"invalid JSON: {exc}") from exc
    if stripped != text:
        notes.append("JSON comments are not preserved by the structured "
                     "edit (visible in the diff; --fix=apply keeps a "
                     ".bak backup)")
    if duplicates:
        notes.append("duplicate JSON keys are collapsed by the "
                     "structured edit: " + ", ".join(duplicates[:5]))
    resolved = detect_core(config) if core == "auto" else core
    return config, resolved, "json", notes


def _matches(code: str, patterns: str | None) -> bool:
    if not patterns:
        return False
    return any(code == pat.strip()
               or (pat.strip().endswith("/")
                   and code.startswith(pat.strip()))
               for pat in patterns.split(",") if pat.strip())


class _Ctx:
    """Fixer context: findings, filters, accumulated fixes/skips."""

    def __init__(self, findings: list[Finding], only: str | None,
                 ignore: str | None, min_severity: str):
        self.findings = findings
        rank = {Severity.ERROR: 0, Severity.WARN: 1, Severity.INFO: 2}
        floor = rank[Severity(min_severity)]
        self.allowed_codes = {
            f.code for f in findings
            if rank[f.severity] <= floor
            and (not only or _matches(f.code, only))
            and not _matches(f.code, ignore)
        }
        self.fixes: list[AppliedFix] = []
        self.skipped: list[SkippedFix] = []
        self.notes: list[str] = []

    def allowed(self, code: str) -> bool:
        return code in self.allowed_codes

    def applied(self, code: str, path: str, description: str) -> None:
        self.fixes.append(AppliedFix(code, path, description))

    def skip(self, code: str, path: str, reason: str) -> None:
        entry = SkippedFix(code, path, reason)
        if entry not in self.skipped:
            self.skipped.append(entry)


# --------------------------------------------------------------------------- #
# Shared value helpers
# --------------------------------------------------------------------------- #

def _valid_sni(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    value = value.strip()
    if not value or not _HOSTNAME_RE.match(value):
        return False
    try:
        ipaddress.ip_address(value)
        return False  # an IP literal is not a name to verify against
    except ValueError:
        return True


def _sni_of(node: dict) -> str | None:
    for key in _SNI_KEYS:
        if _valid_sni(node.get(key)):
            return str(node[key]).strip()
    return None


def _pinned(node: dict) -> bool:
    return any(node.get(key) for key in _PIN_KEYS)


def _bind_loopback(value: Any, all_interfaces_only: bool) -> str | None:
    """'0.0.0.0:9090' -> '127.0.0.1:9090'; None when not safely fixable."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("[") and "]" in text:
        host, rest = text[1:text.index("]")], text[text.index("]") + 1:]
        port = rest[1:] if rest.startswith(":") else ""
    elif ":" in text:
        host, port = text.rsplit(":", 1)
    else:
        return None
    host = host.strip().strip("[]")
    if not is_ascii_digits(port) or not 1 <= int(port) <= 65535:
        return None
    if host in ("", "0.0.0.0", "::", "*"):
        return f"127.0.0.1:{port}"
    if all_interfaces_only:
        return None
    # mihomo: the check also fires for a specific public host/IP.
    try:
        ip = ipaddress.ip_address(host)
        if is_loopback_ip(ip) or is_private_ip(ip) \
                or is_link_local_ip(ip):
            return None
    except ValueError:
        if host == "localhost" or not _HOSTNAME_RE.match(host):
            return None
    return f"127.0.0.1:{port}"


def _overlaps(value: Any, privates: list) -> bool:
    if not isinstance(value, str):
        return False
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    return any(net.version == p.version and net.overlaps(p)
               for p in privates)


def _dicts(value: Any) -> list[dict]:
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return []


def _remove_insecure(ctx: _Ctx, code: str, node: dict, key: str,
                     path: str) -> None:
    """Remove an insecure flag only with an SNI name to verify against."""
    if node.get(key) is not True or not ctx.allowed(code):
        return
    if _pinned(node):
        ctx.skip(code, path, "certificate pinning is configured next to "
                             f"{key}; removing it could break a pinned "
                             "self-signed setup")
        return
    sni = _sni_of(node)
    if sni is None and isinstance(node.get("tls"), dict):
        sni = _sni_of(node["tls"])
    if sni is None:
        ctx.skip(code, path, f"no server_name/SNI next to {key} to "
                             "verify the certificate against; not "
                             "removing it blindly")
        return
    del node[key]
    ctx.applied(code, path, f"removed {key} (server_name/SNI "
                            f"'{sni}' is present to verify against)")


# --------------------------------------------------------------------------- #
# JSON fixers (structured edit)
# --------------------------------------------------------------------------- #

def _json_singbox(ctx: _Ctx, cfg: dict) -> None:
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    servers = _dicts(dns.get("servers"))

    # Misplaced action fields (strict decoding rejects the config;
    # the field cannot take effect under the written action, so
    # removing it restores the action as written). Top-level rules
    # only; nested logical sub-rules need a human restructure.
    for section, table, generic, special in (
            ("dns", DNS_ACTION_FIELDS, "dns/rule-action-field-misplaced",
             {("reject", "server"): "dns/rule-server-on-reject",
              ("reject", "rewrite_ttl"): "dns/rewrite-ttl-on-reject"}),
            ("route", ROUTE_ACTION_FIELDS,
             "route/rule-action-field-misplaced",
             {("hijack-dns", "outbound"):
              "route/hijack-dns-with-outbound"})):
        container = cfg.get(section) \
            if isinstance(cfg.get(section), dict) else {}
        universe = set().union(*table.values())
        for i, rule in enumerate(_dicts(container.get("rules"))):
            action = str(rule.get("action", "")).lower() or "route"
            if action not in table:
                continue
            for field_name in sorted(universe - table[action]):
                if field_name not in rule or rule[field_name] == []:
                    continue
                code = special.get((action, field_name), generic)
                if not ctx.allowed(code):
                    continue
                del rule[field_name]
                ctx.applied(
                    code, f"{section}.rules[{i}].{field_name}",
                    f"removed {field_name} from the {action} rule "
                    "(field belongs to a different action; current "
                    "sing-box rejects it as an unknown field)")

    # dns/fakeip-ttl-long: add rewrite_ttl to a FakeIP rule lacking one.
    if ctx.allowed("dns/fakeip-ttl-long"):
        fakeip_tags = {s.get("tag") for s in servers
                       if str(s.get("type", "")).lower() == "fakeip"
                       or str(s.get("address", "")).lower() == "fakeip"}
        for i, rule in enumerate(_dicts(dns.get("rules"))):
            if rule.get("server") not in fakeip_tags:
                continue
            path = f"dns.rules[{i}]"
            if "rewrite_ttl" in rule:
                ctx.skip("dns/fakeip-ttl-long", path,
                         "rewrite_ttl is already set explicitly; not "
                         "overwriting it")
            elif str(rule.get("action", "")).lower() in ("reject", "block"):
                ctx.skip("dns/fakeip-ttl-long", path,
                         "reject rule has no answer TTL to rewrite")
            else:
                rule["rewrite_ttl"] = 1
                ctx.applied("dns/fakeip-ttl-long", path,
                            "added \"rewrite_ttl\": 1 to the FakeIP rule")

    # fakeip/overlaps-lan: move the range out of LAN space.
    if ctx.allowed("fakeip/overlaps-lan"):
        for i, server in enumerate(servers):
            if not (str(server.get("type", "")).lower() == "fakeip"
                    or str(server.get("address", "")).lower() == "fakeip"):
                continue
            if _overlaps(server.get("inet4_range"), PRIVATE_V4):
                server["inet4_range"] = FAKEIP_V4
                ctx.applied("fakeip/overlaps-lan", f"dns.servers[{i}]",
                            f"set inet4_range to {FAKEIP_V4} (was "
                            "overlapping a private LAN range)")
            if _overlaps(server.get("inet6_range"), PRIVATE_V6):
                server["inet6_range"] = FAKEIP_V6
                ctx.applied("fakeip/overlaps-lan", f"dns.servers[{i}]",
                            f"set inet6_range to {FAKEIP_V6} (was "
                            "overlapping a private LAN range)")

    # exposure/clash-api-*: bind the controller to loopback.
    for code in ("exposure/clash-api-public", "exposure/clash-api-no-secret"):
        if not ctx.allowed(code):
            continue
        exp = cfg.get("experimental") \
            if isinstance(cfg.get("experimental"), dict) else {}
        clash = exp.get("clash_api") \
            if isinstance(exp.get("clash_api"), dict) else {}
        new = _bind_loopback(clash.get("external_controller"), True)
        path = "experimental.clash_api.external_controller"
        if new is None:
            ctx.skip(code, path, "external_controller has no parseable "
                                 "host:port to rebind safely")
        else:
            clash["external_controller"] = new
            ctx.applied(code, path, f"bound external_controller to {new}")

    # log/verbose-level: debug -> info (trace is left alone).
    if ctx.allowed("log/verbose-level"):
        log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
        if str(log.get("level", "")).lower() == "debug":
            log["level"] = "info"
            ctx.applied("log/verbose-level", "log.level",
                        "set log.level from debug to info")

    # outbound/tls-insecure: tls.insecure in known sections, plus the
    # generic allow_insecure/skip-*-verify keys the audit walks for.
    code = "outbound/tls-insecure"
    if ctx.allowed(code):
        for section in ("outbounds", "endpoints", "inbounds", "services",
                        "http_clients"):
            for i, item in enumerate(_dicts(cfg.get(section))):
                tls = item.get("tls")
                if isinstance(tls, dict):
                    _remove_insecure(ctx, code, tls, "insecure",
                                     f"{section}[{i}].tls.insecure")
        for i, server in enumerate(servers):
            tls = server.get("tls")
            if isinstance(tls, dict):
                _remove_insecure(ctx, code, tls, "insecure",
                                 f"dns.servers[{i}].tls.insecure")
        stack: list[tuple[str, Any]] = [("", cfg)]
        seen = 0
        while stack and seen < 200_000:
            path, node = stack.pop()
            seen += 1
            if isinstance(node, dict):
                for key in ("allow_insecure", "skip-cert-verify",
                            "skip_cert_verify"):
                    if key in node:
                        _remove_insecure(
                            ctx, code, node, key,
                            f"{path}.{key}" if path else key)
                for key, value in node.items():
                    stack.append((f"{path}.{key}" if path else key, value))
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    stack.append((f"{path}[{i}]", value))

    # route/no-final: add route.final only when the target is obvious.
    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else None
    if route is not None and not route.get("final"):
        if ctx.allowed("route/no-final"):
            candidates: list[tuple[str, str]] = []
            for section in ("outbounds", "endpoints"):
                for item in _dicts(cfg.get(section)):
                    tag, typ = item.get("tag"), \
                        str(item.get("type", "")).lower()
                    if isinstance(tag, str) and tag \
                            and typ not in ("direct", "block", "dns") \
                            and tag != "direct":
                        candidates.append((tag, typ))
            groups = [t for t, typ in candidates
                      if typ in ("selector", "urltest")]
            proxies = [t for t, _ in candidates if t.lower() == "proxy"]
            choice = None
            if len(groups) == 1:
                choice = groups[0]
            elif len(candidates) == 1:
                choice = candidates[0][0]
            elif len(proxies) == 1:
                choice = proxies[0]
            if choice is None:
                ctx.skip("route/no-final", "route.final",
                         "no single obvious final outbound (expected "
                         "one selector/urltest group, one proxy "
                         "outbound, or one outbound tagged 'proxy'); "
                         "choose route.final manually")
            else:
                route["final"] = choice
                ctx.applied("route/no-final", "route.final",
                            f"added \"final\": \"{choice}\" (the obvious "
                            "final outbound)")
    # route/rule-set-download-conflict: http_client + deprecated
    # download_detour prevents sing-box startup; drop the deprecated field.
    if route is not None and ctx.allowed("route/rule-set-download-conflict"):
        for i, rs in enumerate(_dicts(route.get("rule_set"))):
            if rs.get("download_detour") and (
                    rs.get("http_client")
                    or route.get("default_http_client")):
                del rs["download_detour"]
                ctx.applied("route/rule-set-download-conflict",
                            f"route.rule_set[{i}].download_detour",
                            "removed deprecated download_detour "
                            "(conflicts with http_client; sing-box "
                            "refuses to start with both)")
    elif route is not None and route.get("final") \
            and ctx.allowed("route/final-undefined"):
        ctx.skip("route/final-undefined", "route.final",
                 "route.final references an undefined outbound; not "
                 "guessing a replacement")


def _json_xray(ctx: _Ctx, cfg: dict) -> None:
    if ctx.allowed("xray/log-debug"):
        log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
        for key in ("logLevel", "loglevel"):
            if str(log.get(key, "")).lower() == "debug":
                log[key] = "info"
                ctx.applied("xray/log-debug", f"log.{key}",
                            f"set log.{key} from debug to info")
    code = "xray/tls-allow-insecure"
    if ctx.allowed(code):
        for section in ("outbounds", "inbounds"):
            for i, item in enumerate(_dicts(cfg.get(section))):
                stream = item.get("streamSettings")
                tls = stream.get("tlsSettings") \
                    if isinstance(stream, dict) else None
                if isinstance(tls, dict):
                    _remove_insecure(
                        ctx, code, tls, "allowInsecure",
                        f"{section}[{i}].streamSettings.tlsSettings"
                        ".allowInsecure")
    if ctx.allowed("xray/fakedns-pool-overlaps-lan"):
        pools = cfg.get("fakedns")
        pool_list = pools if isinstance(pools, list) else [pools]
        for i, pool in enumerate(pool_list):
            if not isinstance(pool, dict) \
                    or not _overlaps(pool.get("ipPool"), _MIHOMO_PRIVATE_V4):
                continue
            path = f"fakedns[{i}].ipPool" if isinstance(pools, list) \
                else "fakedns.ipPool"
            size = pool.get("poolSize")
            if isinstance(size, int) and not isinstance(size, bool) \
                    and size > 131072:  # addresses in 198.18.0.0/15
                ctx.skip("xray/fakedns-pool-overlaps-lan", path,
                         "poolSize exceeds the 198.18.0.0/15 pool; "
                         "shrinking the pool would break it")
                continue
            pool["ipPool"] = FAKEIP_V4
            ctx.applied("xray/fakedns-pool-overlaps-lan", path,
                        f"set fakedns ipPool to {FAKEIP_V4}")


def _match_target(cfg: dict) -> str | None:
    """The obvious MATCH target for mihomo, or None when ambiguous."""
    groups = [g.get("name") for g in _dicts(cfg.get("proxy-groups"))
              if isinstance(g.get("name"), str) and g.get("name")
              and "," not in g.get("name")]
    if len(groups) == 1:
        return groups[0]
    if groups.count("PROXY") == 1:
        return "PROXY"
    if not groups:
        proxies = [p.get("name") for p in _dicts(cfg.get("proxies"))
                   if isinstance(p.get("name"), str) and p.get("name")
                   and "," not in p.get("name")]
        if len(proxies) == 1:
            return proxies[0]
    return None


_DOMAIN_PAYLOAD_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$")


def _fix_domain_suffix_rule(rule: str) -> str | None:
    """'DOMAIN-SUFFIX,.example.com,X' -> without the dot, else None.

    Mihomo rejects a leading dot in DOMAIN-SUFFIX payloads (sing-box
    wants it, so this never runs for sing-box). Only the exact
    leading-dot shape with an otherwise plain domain is touched.
    """
    parts = rule.split(",")
    if len(parts) < 3 or parts[0].strip().upper() != "DOMAIN-SUFFIX":
        return None
    payload = parts[1].strip()
    if not payload.startswith(".") \
            or not _DOMAIN_PAYLOAD_RE.match(payload[1:]):
        return None
    parts[1] = parts[1].replace(".", "", 1)
    return ",".join(parts)


def _json_mihomo(ctx: _Ctx, cfg: dict) -> None:
    if ctx.allowed("mihomo/log-debug") \
            and str(cfg.get("log-level", "")).lower() == "debug":
        cfg["log-level"] = "info"
        ctx.applied("mihomo/log-debug", "log-level",
                    "set log-level from debug to info")
    for code in ("mihomo/controller-public",
                 "mihomo/controller-public-no-secret"):
        if ctx.allowed(code):
            new = _bind_loopback(cfg.get("external-controller"), False)
            if new is None:
                ctx.skip(code, "external-controller",
                         "external-controller has no parseable "
                         "host:port to rebind safely")
            else:
                cfg["external-controller"] = new
                ctx.applied(code, "external-controller",
                            f"bound external-controller to {new}")
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    if ctx.allowed("mihomo/fake-ip-range-overlap") \
            and _overlaps(dns.get("fake-ip-range"), _MIHOMO_PRIVATE_V4):
        dns["fake-ip-range"] = FAKEIP_V4
        ctx.applied("mihomo/fake-ip-range-overlap", "dns.fake-ip-range",
                    f"set fake-ip-range to {FAKEIP_V4}")
    tun = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    if ctx.allowed("mihomo/tun-no-dns-hijack") and tun \
            and not tun.get("dns-hijack") and not tun.get("dns-mode"):
        tun["dns-hijack"] = ["any:53", "tcp://any:53"]
        ctx.applied("mihomo/tun-no-dns-hijack", "tun.dns-hijack",
                    "added dns-hijack [\"any:53\", \"tcp://any:53\"] "
                    "to tun")
    code = "mihomo/proxy-skip-cert-verify"
    if ctx.allowed(code):
        for i, proxy in enumerate(_dicts(cfg.get("proxies"))):
            _remove_insecure(ctx, code, proxy, "skip-cert-verify",
                             f"proxies[{i}].skip-cert-verify")
    if ctx.allowed("mihomo/rule-domain-payload-invalid"):
        rules = cfg.get("rules")
        if isinstance(rules, list):
            for i, rule in enumerate(rules):
                if isinstance(rule, str) \
                        and (fixed := _fix_domain_suffix_rule(rule)):
                    rules[i] = fixed
                    ctx.applied("mihomo/rule-domain-payload-invalid",
                                f"rules[{i}]",
                                "removed the leading dot from the "
                                "DOMAIN-SUFFIX payload (mihomo "
                                "rejects it)")
        sub = cfg.get("sub-rules")
        if isinstance(sub, dict):
            for name, sub_rules in sub.items():
                if isinstance(sub_rules, list):
                    for i, rule in enumerate(sub_rules):
                        if isinstance(rule, str) and (
                                fixed := _fix_domain_suffix_rule(rule)):
                            sub_rules[i] = fixed
                            ctx.applied(
                                "mihomo/rule-domain-payload-invalid",
                                f"sub-rules.{name}[{i}]",
                                "removed the leading dot from the "
                                "DOMAIN-SUFFIX payload")
    for code in ("mihomo/rules-no-match", "mihomo/rules-empty"):
        if not ctx.allowed(code):
            continue
        rules = cfg.get("rules")
        if not isinstance(rules, list) or any(
                isinstance(r, str)
                and r.split(",", 1)[0].strip().upper() == "MATCH"
                for r in rules):
            continue
        target = _match_target(cfg)
        if target is None:
            ctx.skip(code, "rules",
                     "no single obvious MATCH target (expected one "
                     "proxy-group, a group named PROXY, or one "
                     "proxy); add MATCH,<group> manually")
        else:
            rules.append(f"MATCH,{target}")
            ctx.applied(code, "rules", f"appended MATCH,{target} as "
                                       "the final rule")


def _json_tuic(ctx: _Ctx, cfg: dict) -> None:
    if ctx.allowed("tuic/log-level-verbose") \
            and str(cfg.get("log_level", "")).lower() == "debug":
        cfg["log_level"] = "info"
        ctx.applied("tuic/log-level-verbose", "log_level",
                    "set log_level from debug to info")
    code = "tuic/tls-skip-verify"
    if ctx.allowed(code):
        relay = cfg.get("relay") if isinstance(cfg.get("relay"), dict) \
            else None
        nodes = [(relay, "relay")] if relay is not None else [(cfg, "")]
        for node, base in nodes:
            for key in ("skip_cert_verify", "skip-cert-verify", "insecure"):
                _remove_insecure(ctx, code, node, key,
                                 f"{base}.{key}" if base else key)


def _json_hysteria2(ctx: _Ctx, cfg: dict) -> None:
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
    if tls:
        _remove_insecure(ctx, "hysteria2/tls-insecure", tls, "insecure",
                         "tls.insecure")
    resolver = cfg.get("resolver") \
        if isinstance(cfg.get("resolver"), dict) else {}
    for kind in ("https", "tls"):
        sub = resolver.get(kind)
        if isinstance(sub, dict):
            _remove_insecure(ctx, "hysteria2/resolver-insecure", sub,
                             "insecure", f"resolver.{kind}.insecure")


_JSON_FIXERS: dict[str, Callable[[_Ctx, dict], None]] = {
    "sing-box": _json_singbox,
    "xray": _json_xray,
    "mihomo": _json_mihomo,
    "tuic": _json_tuic,
    "hysteria2": _json_hysteria2,
}


def _dump_json(cfg: dict, original: str) -> str:
    indent: Any = 2
    for line in original.splitlines()[1:]:
        match = re.match(r"^([ ]+|\t+)[^ \t\n\r\f\v]", line)
        if match:
            indent = "\t" if match.group(1).startswith("\t") \
                else len(match.group(1))
            break
    text = json.dumps(cfg, ensure_ascii=False, indent=indent) + "\n"
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates from \udXXX escapes
        text = json.dumps(cfg, ensure_ascii=True, indent=indent) + "\n"
    if "\r\n" in original:
        text = text.replace("\n", "\r\n")
    return text


# --------------------------------------------------------------------------- #
# YAML line edits (mihomo / hysteria2)
# --------------------------------------------------------------------------- #

_KEY_LINE = re.compile(
    r"^(?P<indent>[ ]*)(?P<key>[A-Za-z0-9_.\-]+|\"[^\"]+\"|'[^']+')"
    r"[ ]*:(?P<rest>(?:[ ].*)?)$")


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        if value[0] == '"':
            try:
                return json.loads(value)
            except ValueError:
                return value[1:-1]
        return value[1:-1].replace("''", "'")
    return value


def _scalar_and_comment(rest: str) -> tuple[str, str] | None:
    """Split a YAML ' value # comment' tail; None for flow/block/anchor."""
    rest = rest.strip()
    if not rest:
        return "", ""
    if rest[0] in "[{&*|>":
        return None
    match = re.match(r"^(\"[^\"]*\"|'[^']*'|[^# \t\n\r\f\v]+)([ ]+(?:#.*)?)?$", rest)
    if not match:
        return None
    comment = (match.group(2) or "").strip()
    return match.group(1), comment


class _Yaml:
    def __init__(self, text: str):
        self.eol = "\r\n" if "\r\n" in text else "\n"
        self.mixed_eol = "\r\n" in text and bool(
            re.search(r"(?<!\r)\n", text))
        self.trailing = text.endswith(("\n", "\r"))
        self.lines = text.splitlines()

    def text(self) -> str:
        out = self.eol.join(self.lines)
        if self.trailing and self.lines:
            out += self.eol
        return out

    def top_sections(self, name: str) -> list[tuple[int, int, str]]:
        """[(start, end_exclusive, inline_rest)] for top-level `name:`."""
        starts = []
        for i, line in enumerate(self.lines):
            match = _KEY_LINE.match(line)
            if match and not match.group("indent") \
                    and _unquote(match.group("key")) == name:
                starts.append((i, match.group("rest")))
        sections = []
        for start, rest in starts:
            end = len(self.lines)
            for j in range(start + 1, len(self.lines)):
                line = self.lines[j]
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                match = _KEY_LINE.match(line)
                if match and not match.group("indent"):
                    end = j
                    break
                if re.match(r"^(---|\.\.\.)[ ]*$", line):
                    end = j
                    break
            sections.append((start, end, rest))
        return sections

    def one_section(self, ctx: _Ctx, code: str, path: str, name: str):
        sections = self.top_sections(name)
        if len(sections) != 1:
            ctx.skip(code, path, f"expected exactly one top-level "
                                 f"'{name}:' section, found "
                                 f"{len(sections)}; not editing YAML "
                                 "by line")
            return None
        start, end, rest = sections[0]
        if rest.strip() and not rest.strip().startswith("#"):
            ctx.skip(code, path, f"'{name}:' uses flow/anchor style "
                                 f"({rest.strip()[:40]}); not editing "
                                 "it by line")
            return None
        return start, end

    def content_indent(self, start: int, end: int) -> int | None:
        indents = []
        for line in self.lines[start + 1:end]:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            match = _KEY_LINE.match(line)
            if match and match.group("indent"):
                indents.append(len(match.group("indent")))
        return min(indents) if indents else None

    def key_lines(self, start: int, end: int, indent: int,
                  name: str) -> list[int]:
        out = []
        for i in range(start + 1, end):
            match = _KEY_LINE.match(self.lines[i])
            if match and len(match.group("indent")) == indent \
                    and _unquote(match.group("key")) == name:
                out.append(i)
        return out

    def replace_scalar(self, index: int, new_value: str) -> bool:
        match = _KEY_LINE.match(self.lines[index])
        if not match:
            return False
        split = _scalar_and_comment(match.group("rest"))
        if split is None:
            return False
        _old, comment = split
        line = (f"{match.group('indent')}{match.group('key')}: "
                f"{new_value}")
        if comment:
            line += f"  {comment}"
        self.lines[index] = line
        return True

    def scalar_at(self, index: int) -> str | None:
        match = _KEY_LINE.match(self.lines[index])
        if not match:
            return None
        split = _scalar_and_comment(match.group("rest"))
        return None if split is None else _unquote(split[0])


def _yaml_top_scalar(ctx: _Ctx, y: _Yaml, code: str, key: str,
                     transform: Callable[[str], str | None],
                     description: str) -> None:
    sections = y.top_sections(key)
    if len(sections) != 1:
        ctx.skip(code, key, f"expected exactly one top-level '{key}:' "
                            "line; not editing YAML by line")
        return
    index = sections[0][0]
    value = y.scalar_at(index)
    new = transform(value) if value is not None else None
    if new is None or not y.replace_scalar(index, new):
        ctx.skip(code, key, f"'{key}:' value is not a plain scalar "
                            "that can be rewritten safely")
        return
    ctx.applied(code, key, description)


def _yaml_section_scalar(ctx: _Ctx, y: _Yaml, code: str, section: str,
                         key: str, path: str,
                         transform: Callable[[str], str | None],
                         description: str) -> None:
    found = y.one_section(ctx, code, path, section)
    if found is None:
        return
    start, end = found
    indent = y.content_indent(start, end)
    lines = y.key_lines(start, end, indent, key) if indent else []
    if len(lines) != 1:
        ctx.skip(code, path, f"expected exactly one '{key}:' line "
                             f"under '{section}:'; not editing YAML "
                             "by line")
        return
    value = y.scalar_at(lines[0])
    new = transform(value) if value is not None else None
    if new is None or not y.replace_scalar(lines[0], new):
        ctx.skip(code, path, f"'{key}:' value is not a plain scalar "
                             "that can be rewritten safely")
        return
    ctx.applied(code, path, description)


def _yaml_delete_key(ctx: _Ctx, y: _Yaml, code: str, section: str,
                     key: str, path: str, sni: str | None,
                     pinned: bool) -> None:
    """Delete `section.key: true` (insecure) when an SNI is present."""
    if pinned:
        ctx.skip(code, path, "certificate pinning is configured next "
                             f"to {key}; not removing it")
        return
    if sni is None:
        ctx.skip(code, path, f"no server_name/SNI next to {key} to "
                             "verify the certificate against; not "
                             "removing it blindly")
        return
    found = y.one_section(ctx, code, path, section)
    if found is None:
        return
    start, end = found
    indent = y.content_indent(start, end)
    lines = y.key_lines(start, end, indent, key) if indent else []
    if len(lines) != 1 or (y.scalar_at(lines[0]) or "").lower() != "true":
        ctx.skip(code, path, f"could not locate a plain '{key}: true' "
                             f"line under '{section}:'; not editing "
                             "YAML by line")
        return
    index = lines[0]
    match = _KEY_LINE.match(y.lines[index])
    split = _scalar_and_comment(match.group("rest")) if match else None
    comment = split[1] if split else ""
    if comment:
        y.lines[index] = " " * indent + comment
    else:
        del y.lines[index]
    ctx.applied(code, path, f"removed {key} (server_name/SNI '{sni}' "
                            "is present to verify against)")


def _yaml_mihomo(ctx: _Ctx, cfg: dict, y: _Yaml) -> None:
    if ctx.allowed("mihomo/log-debug"):
        _yaml_top_scalar(
            ctx, y, "mihomo/log-debug", "log-level",
            lambda v: "info" if v.lower() == "debug" else None,
            "set log-level from debug to info")
    for code in ("mihomo/controller-public",
                 "mihomo/controller-public-no-secret"):
        if ctx.allowed(code):
            _yaml_top_scalar(
                ctx, y, code, "external-controller",
                lambda v: _bind_loopback(v, False),
                "bound external-controller to 127.0.0.1 (port kept)")
    if ctx.allowed("mihomo/fake-ip-range-overlap"):
        _yaml_section_scalar(
            ctx, y, "mihomo/fake-ip-range-overlap", "dns",
            "fake-ip-range", "dns.fake-ip-range",
            lambda v: FAKEIP_V4 if _overlaps(v, _MIHOMO_PRIVATE_V4)
            else None,
            f"set fake-ip-range to {FAKEIP_V4}")
    if ctx.allowed("mihomo/tun-no-dns-hijack"):
        _yaml_tun_hijack(ctx, y)
    if ctx.allowed("mihomo/proxy-skip-cert-verify"):
        _yaml_proxy_skip_cert(ctx, cfg, y)
    if ctx.allowed("mihomo/rule-domain-payload-invalid"):
        _yaml_domain_suffix(ctx, cfg, y)
    for code in ("mihomo/rules-no-match", "mihomo/rules-empty"):
        if ctx.allowed(code):
            _yaml_match(ctx, cfg, y, code)


def _yaml_tun_hijack(ctx: _Ctx, y: _Yaml) -> None:
    code, path = "mihomo/tun-no-dns-hijack", "tun.dns-hijack"
    found = y.one_section(ctx, code, path, "tun")
    if found is None:
        return
    start, end = found
    if any(re.search(r":[ ]*[|>][+-]?[ ]*(#.*)?$", y.lines[i])
           for i in range(start + 1, end)):
        ctx.skip(code, path, "'tun:' contains a block scalar; not "
                             "inserting lines into it")
        return
    indent = y.content_indent(start, end)
    if indent is None:
        ctx.skip(code, path, "'tun:' has no mapping content to extend")
        return
    pad, item_pad = " " * indent, " " * (indent + 2)
    block = [f"{pad}dns-hijack:", f'{item_pad}- "any:53"',
             f'{item_pad}- "tcp://any:53"']
    existing = y.key_lines(start, end, indent, "dns-hijack")
    if existing:
        if len(existing) != 1:
            ctx.skip(code, path, "multiple 'dns-hijack:' lines under "
                                 "'tun:'; not editing YAML by line")
            return
        index = existing[0]
        match = _KEY_LINE.match(y.lines[index])
        rest = match.group("rest").strip() if match else ""
        if rest not in ("", "[]", "null", "~") \
                and not rest.startswith("#"):
            ctx.skip(code, path, "'dns-hijack:' already has a value "
                                 "the line editor cannot extend safely")
            return
        y.lines[index:index + 1] = block
    else:
        insert_at = end
        while insert_at > start + 1 and (
                not y.lines[insert_at - 1].strip()
                or y.lines[insert_at - 1].lstrip().startswith("#")):
            insert_at -= 1
        y.lines[insert_at:insert_at] = block
    ctx.applied(code, path, "added dns-hijack [\"any:53\", "
                            "\"tcp://any:53\"] to tun")


def _yaml_proxy_skip_cert(ctx: _Ctx, cfg: dict, y: _Yaml) -> None:
    code = "mihomo/proxy-skip-cert-verify"
    proxies = cfg.get("proxies") if isinstance(cfg.get("proxies"), list) \
        else []
    candidates = [(i, p) for i, p in enumerate(proxies)
                  if isinstance(p, dict)
                  and p.get("skip-cert-verify") is True]
    if not candidates:
        return
    found = y.one_section(ctx, code, "proxies", "proxies")
    if found is None:
        return
    start, end = found
    dash = [i for i in range(start + 1, end)
            if re.match(r"^[ ]*-(?:[ ]|$)", y.lines[i])]
    if not dash:
        ctx.skip(code, "proxies", "could not locate proxy list items; "
                                  "not editing YAML by line")
        return
    item_indent = min(len(y.lines[i]) - len(y.lines[i].lstrip(" "))
                      for i in dash)
    items = [i for i in dash
             if len(y.lines[i]) - len(y.lines[i].lstrip(" "))
             == item_indent]
    if len(items) != len(proxies):
        ctx.skip(code, "proxies",
                 f"found {len(items)} proxy list items for "
                 f"{len(proxies)} parsed proxies (flow/anchor style?); "
                 "not editing YAML by line")
        return
    deletions: list[int] = []
    for i, proxy in candidates:
        path = f"proxies[{i}].skip-cert-verify"
        if _pinned(proxy):
            ctx.skip(code, path, "certificate fingerprint pinning is "
                                 "configured; not removing "
                                 "skip-cert-verify")
            continue
        sni = _sni_of(proxy)
        if sni is None:
            ctx.skip(code, path, "no servername/SNI next to "
                                 "skip-cert-verify to verify the "
                                 "certificate against; not removing "
                                 "it blindly")
            continue
        block_start = items[i]
        block_end = items[i + 1] if i + 1 < len(items) else end
        key_indents = []
        for j in range(block_start + 1, block_end):
            match = _KEY_LINE.match(y.lines[j])
            if match and len(match.group("indent")) > item_indent:
                key_indents.append(len(match.group("indent")))
        content_indent = min(key_indents) if key_indents else None
        lines = y.key_lines(block_start, block_end, content_indent,
                            "skip-cert-verify") \
            if content_indent else []
        if len(lines) != 1 \
                or (y.scalar_at(lines[0]) or "").lower() != "true":
            ctx.skip(code, path, "could not locate a plain "
                                 "'skip-cert-verify: true' line in "
                                 "this proxy block (flow style or on "
                                 "the '-' line?); not editing YAML "
                                 "by line")
            continue
        deletions.append(lines[0])
        ctx.applied(code, path, f"removed skip-cert-verify "
                                f"(servername/SNI '{sni}' is present "
                                "to verify against)")
    for index in sorted(deletions, reverse=True):
        match = _KEY_LINE.match(y.lines[index])
        split = _scalar_and_comment(match.group("rest")) if match else None
        comment = split[1] if split else ""
        if comment:
            indent = len(match.group("indent")) if match else 0
            y.lines[index] = " " * indent + comment
        else:
            del y.lines[index]


def _yaml_domain_suffix(ctx: _Ctx, cfg: dict, y: _Yaml) -> None:
    code = "mihomo/rule-domain-payload-invalid"
    expected: list[tuple[str, str]] = []  # (path, original rule)
    rules = cfg.get("rules") if isinstance(cfg.get("rules"), list) else []
    for i, rule in enumerate(rules):
        if isinstance(rule, str) and _fix_domain_suffix_rule(rule):
            expected.append((f"rules[{i}]", rule))
    sub = cfg.get("sub-rules") if isinstance(cfg.get("sub-rules"), dict) \
        else {}
    for name, sub_rules in sub.items():
        if isinstance(sub_rules, list):
            for i, rule in enumerate(sub_rules):
                if isinstance(rule, str) \
                        and _fix_domain_suffix_rule(rule):
                    expected.append((f"sub-rules.{name}[{i}]", rule))
    if not expected:
        return
    line_ranges: list[tuple[int, int]] = []
    for section in ("rules", "sub-rules"):
        for start, end, _rest in y.top_sections(section):
            line_ranges.append((start, end))
    pattern = re.compile(
        r"^(?P<pre>[ ]*-[ ]*[\"']?[ ]*DOMAIN-SUFFIX[ ]*,[ ]*)"
        r"\.(?=[A-Za-z0-9])", re.IGNORECASE)
    saved = list(y.lines)
    changed = 0
    for start, end in line_ranges:
        for i in range(start + 1, end):
            new, count = pattern.subn(r"\g<pre>", y.lines[i], count=1)
            if count:
                # Re-validate the whole payload before keeping it.
                item = re.sub(r"^[ ]*-[ ]*", "", new).strip()
                if _fix_domain_suffix_rule(_unquote(item)) is None and \
                        _DOMAIN_PAYLOAD_RE.match(
                            _unquote(item).split(",")[1].strip()
                            if "," in _unquote(item) else ""):
                    y.lines[i] = new
                    changed += 1
    if changed != len(expected):
        y.lines = saved
        ctx.skip(code, "rules",
                 f"located {changed} leading-dot DOMAIN-SUFFIX "
                 f"lines for {len(expected)} parsed rules (flow "
                 "style?); not editing YAML by line")
        return
    for path, _rule in expected:
        ctx.applied(code, path, "removed the leading dot from the "
                                "DOMAIN-SUFFIX payload (mihomo "
                                "rejects it)")


def _yaml_match(ctx: _Ctx, cfg: dict, y: _Yaml, code: str) -> None:
    rules = cfg.get("rules")
    if not isinstance(rules, list) or any(
            isinstance(r, str)
            and r.split(",", 1)[0].strip().upper() == "MATCH"
            for r in rules):
        return
    target = _match_target(cfg)
    if target is None:
        ctx.skip(code, "rules",
                 "no single obvious MATCH target (expected one "
                 "proxy-group, a group named PROXY, or one proxy); "
                 "add MATCH,<group> manually")
        return
    rule = f"MATCH,{target}"
    sections = y.top_sections("rules")
    if len(sections) != 1:
        ctx.skip(code, "rules", "expected exactly one top-level "
                                "'rules:' section; not editing YAML "
                                "by line")
        return
    start, end, rest = sections[0]
    rest = rest.strip()
    if rest.startswith("["):
        # Flow list: MATCH,x must be quoted or the comma splits it.
        line = y.lines[start]
        close = line.rfind("]")
        if close == -1 or "&" in rest or "*" in rest:
            ctx.skip(code, "rules", "'rules:' flow list cannot be "
                                    "extended safely by line")
            return
        inner = line[line.index("[") + 1:close].strip()
        quoted = "'" + rule.replace("'", "''") + "'"
        y.lines[start] = (line[:close].rstrip()
                          + (", " if inner else "") + quoted
                          + line[close:])
    elif rest and not rest.startswith("#"):
        ctx.skip(code, "rules", f"'rules:' uses flow/anchor style "
                                f"({rest[:40]}); not editing it by line")
        return
    else:
        items = [i for i in range(start + 1, end)
                 if re.match(r"^[ ]*-(?:[ ]|$)", y.lines[i])]
        quote = bool(re.search(r"[#:'\"\[\]{},&*!|>%@`]", target)) \
            or target != target.strip()
        rendered = "'" + rule.replace("'", "''") + "'" if quote else rule
        if items:
            indent = min(len(y.lines[i]) - len(y.lines[i].lstrip(" "))
                         for i in items)
            last = max(i for i in items
                       if len(y.lines[i])
                       - len(y.lines[i].lstrip(" ")) == indent)
            y.lines.insert(last + 1, f"{' ' * indent}- {rendered}")
        elif any(y.lines[i].strip()
                 and not y.lines[i].lstrip().startswith("#")
                 for i in range(start + 1, end)):
            ctx.skip(code, "rules", "'rules:' has content but no list "
                                    "items the line editor can extend")
            return
        else:
            y.lines.insert(start + 1, f"  - {rendered}")
    ctx.applied(code, "rules", f"appended MATCH,{target} as the "
                               "final rule")


def _yaml_hysteria2(ctx: _Ctx, cfg: dict, y: _Yaml) -> None:
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
    if tls.get("insecure") is True and ctx.allowed("hysteria2/tls-insecure"):
        _yaml_delete_key(ctx, y, "hysteria2/tls-insecure", "tls",
                         "insecure", "tls.insecure", _sni_of(tls),
                         _pinned(tls))
    code = "hysteria2/resolver-insecure"
    resolver = cfg.get("resolver") \
        if isinstance(cfg.get("resolver"), dict) else {}
    for kind in ("https", "tls"):
        sub = resolver.get(kind)
        if not isinstance(sub, dict) or sub.get("insecure") is not True \
                or not ctx.allowed(code):
            continue
        path = f"resolver.{kind}.insecure"
        sni = _sni_of(sub)
        if sni is None:
            ctx.skip(code, path, "no sni next to insecure to verify "
                                 "the resolver certificate against; "
                                 "not removing it blindly")
            continue
        found = y.one_section(ctx, code, path, "resolver")
        if found is None:
            continue
        start, end = found
        indent = y.content_indent(start, end)
        sub_lines = y.key_lines(start, end, indent, kind) if indent \
            else []
        if len(sub_lines) != 1:
            ctx.skip(code, path, f"could not locate 'resolver.{kind}:' "
                                 "by line; not editing YAML")
            continue
        sub_start = sub_lines[0]
        sub_end = end
        for j in range(sub_start + 1, end):
            match = _KEY_LINE.match(y.lines[j])
            if match and len(match.group("indent")) <= indent \
                    and y.lines[j].strip():
                sub_end = j
                break
        sub_indent = y.content_indent(sub_start, sub_end)
        lines = y.key_lines(sub_start, sub_end, sub_indent, "insecure") \
            if sub_indent else []
        if len(lines) != 1 \
                or (y.scalar_at(lines[0]) or "").lower() != "true":
            ctx.skip(code, path, "could not locate a plain "
                                 "'insecure: true' line; not editing "
                                 "YAML by line")
            continue
        index = lines[0]
        match = _KEY_LINE.match(y.lines[index])
        split = _scalar_and_comment(match.group("rest")) if match else None
        comment = split[1] if split else ""
        if comment:
            y.lines[index] = " " * sub_indent + comment
        else:
            del y.lines[index]
        ctx.applied(code, path, f"removed insecure (sni '{sni}' is "
                                "present to verify against)")


# --------------------------------------------------------------------------- #
# INI line edits (WireGuard)
# --------------------------------------------------------------------------- #

def _ini_wireguard(ctx: _Ctx, cfg: dict, text: str) -> str:
    code = "wireguard/ipv6-leak"
    if not ctx.allowed(code):
        return text
    peers = cfg.get("Peer") if isinstance(cfg.get("Peer"), list) else []
    leak_paths = {f.path for f in ctx.findings if f.code == code}

    def allowed(peer: dict) -> list[str]:
        raw = peer.get("AllowedIPs")
        if not isinstance(raw, str):
            return []
        return [p.strip() for p in raw.split(",") if p.strip()]

    def has_v6(peer: dict) -> bool:
        for entry in allowed(peer):
            try:
                if ipaddress.ip_network(entry, strict=False).version == 6:
                    return True
            except ValueError:
                continue
        return False

    eol = "\r\n" if "\r\n" in text else "\n"
    if "\r\n" in text and re.search(r"(?<!\r)\n", text):
        ctx.notes.append("mixed line endings; INI line edits skipped")
        return text
    trailing = text.endswith(("\n", "\r"))
    lines = text.splitlines()
    # Locate [Peer] blocks in order.
    blocks: list[tuple[int, int]] = []
    current: int | None = None
    for i, line in enumerate(lines):
        header = re.match(r"^[ ]*\[([^\]]+)\][ ]*(?:[#;].*)?$", line)
        if header:
            if current is not None:
                blocks.append((current, i))
                current = None
            if header.group(1).strip().lower() == "peer":
                current = i
    if current is not None:
        blocks.append((current, len(lines)))
    if len(blocks) != len(peers):
        ctx.skip(code, "Peer", f"found {len(blocks)} [Peer] sections "
                               f"for {len(peers)} parsed peers; not "
                               "editing INI by line")
        return text
    for i, peer in enumerate(peers):
        if not isinstance(peer, dict):
            continue
        path = f"Peer[{i}].AllowedIPs"
        entries = allowed(peer)
        if "0.0.0.0/0" not in entries or "::/0" in entries:
            continue
        if leak_paths and path not in leak_paths:
            continue
        if any(has_v6(other) for j, other in enumerate(peers)
               if j != i and isinstance(other, dict)):
            ctx.skip(code, path, "another peer already routes IPv6; "
                                 "adding ::/0 here would overlap its "
                                 "AllowedIPs")
            continue
        start, end = blocks[i]
        key_lines = [j for j in range(start + 1, end)
                     if re.match(r"^[ ]*AllowedIPs[ ]*=", lines[j],
                                 re.IGNORECASE)]
        if not key_lines:
            ctx.skip(code, path, "could not locate the AllowedIPs "
                                 "line; not editing INI by line")
            continue
        index = key_lines[-1]
        line = lines[index]
        comment_match = re.search(r"[ \t]+[#;].*$", line)
        comment = comment_match.group(0) if comment_match else ""
        base = line[:comment_match.start()] if comment_match else line
        base = base.rstrip()
        lines[index] = base + (" ::/0" if base.endswith(",")
                               else ", ::/0") + comment
        ctx.applied(code, path, "added ::/0 to AllowedIPs (0.0.0.0/0 "
                                "was present without IPv6 coverage)")
        iface = cfg.get("Interface") \
            if isinstance(cfg.get("Interface"), dict) else {}
        addresses = [p.strip() for p in
                     str(iface.get("Address", "")).split(",") if p.strip()]
        has_v6_addr = False
        for addr in addresses:
            try:
                has_v6_addr |= ipaddress.ip_interface(addr).version == 6
            except ValueError:
                continue
        if addresses and not has_v6_addr:
            ctx.notes.append("[Interface] has no IPv6 Address; add one "
                             "(e.g. fd00::2/128) so IPv6 traffic has a "
                             "tunnel source address")
    out = eol.join(lines)
    if trailing and lines:
        out += eol
    return out


# --------------------------------------------------------------------------- #
# Entry point + verification
# --------------------------------------------------------------------------- #

def _qx_fix(ctx: _Ctx, body: str) -> str:
    """Safe Quantumult X line fixes: DoH syntax, no-system, catch-all."""
    import re as _re
    lines = body.splitlines()
    out: list[str] = []
    in_dns = False
    catchall_done = False
    has_catchall = any(
        ln.strip().lower().startswith(("host-keyword, .",
                                       "host-keyword,."))
        for ln in lines)
    want_catchall = not has_catchall and (
        ctx.allowed("qx/geoip-dns-leak")
        or ctx.allowed("qx/filter-region-dns-leak")
        or ctx.allowed("qx/remote-ip-rules"))
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_dns = stripped.lower() == "[dns]"
            out.append(line)
            if in_dns and ctx.allowed("qx/no-system-missing"):
                out.append("no-system")
                ctx.applied("qx/no-system-missing", "[dns]",
                            "added no-system")
            continue
        if ctx.allowed("qx/doh-syntax-error"):
            fixed = _re.sub(r"^([ \t\n\r\f\v]*)server([ \t\n\r\f\v]*=[ \t\n\r\f\v]*https?://)",
                            r"\1doh-server\2", line)
            if fixed != line:
                ctx.applied("qx/doh-syntax-error", "[dns]",
                            "server=https:// -> doh-server=https://")
                line = fixed
        if want_catchall and not catchall_done and \
                stripped.lower().startswith("final"):
            out.append("host-keyword, ., proxy")
            ctx.applied("qx/geoip-dns-leak", "[filter_local]",
                        "added host-keyword catch-all before final")
            catchall_done = True
        out.append(line)
    if want_catchall and not catchall_done:
        out += ["", "[filter_local]", "host-keyword, ., proxy",
                "final, proxy"]
        ctx.applied("qx/geoip-dns-leak", "[filter_local]",
                    "added filter_local catch-all + final")
    return "\n".join(out) + ("\n" if body.endswith("\n") else "")


def _ini_client_fix(ctx: _Ctx, body: str, client: str) -> str:
    """Safe Surge/Loon/Shadowrocket line fix: append no-resolve to
    IP rules that lack it (stops resolve-to-test DNS leak)."""
    prefix = {"surge": "surge", "loon": "loon",
              "shadowrocket": "sr"}[client]
    if not (ctx.allowed(f"{prefix}/ip-rule-resolve-leak")
            or ctx.allowed(f"{prefix}/geoip-resolve-leak")):
        return body
    out = []
    in_rule = False
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_rule = stripped.lower() == "[rule]"
            out.append(line)
            continue
        if in_rule and stripped and not stripped.startswith(
                ("#", ";", "//")):
            parts = [p.strip() for p in stripped.split(",")]
            if parts and parts[0].upper() in (
                    "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN") \
                    and "no-resolve" not in [p.lower()
                                             for p in parts]:
                code = (f"{prefix}/geoip-resolve-leak"
                        if parts[0].upper() == "GEOIP"
                        else f"{prefix}/ip-rule-resolve-leak")
                if ctx.allowed(code):
                    line = line.rstrip() + ",no-resolve"
                    ctx.applied(code, "[Rule]",
                                "appended no-resolve")
        out.append(line)
    return "\n".join(out) + ("\n" if body.endswith("\n") else "")


def fix_text(text: str, core: str = "auto", only: str | None = None,
             ignore: str | None = None, min_severity: str = "info",
             _verify: bool = True) -> FixResult:
    """Apply safe fixes to config text. Raises ValueError if unparsable.

    Dry-run vs apply is the caller's choice: this returns the fixed
    text (and a unified diff via ``result.diff(source)``); nothing is
    written here. See :func:`apply_fix` for the writing half.
    """
    original = text
    bom = text.startswith("﻿")
    body = text[1:] if bom else text
    config, resolved, fmt, notes = _parse(body, core)
    before = audit_config(config, core=resolved)
    ctx = _Ctx(before, only, ignore, min_severity)
    ctx.notes.extend(notes)
    fixed_body = body
    if fmt == "json":
        if not isinstance(config, dict):
            ctx.notes.append("top-level config is not an object; "
                             "nothing to fix")
        elif resolved in _JSON_FIXERS:
            try:
                mutated = copy.deepcopy(config)
                _JSON_FIXERS[resolved](ctx, mutated)
                if ctx.fixes:
                    fixed_body = _dump_json(mutated, body)
            except RecursionError:
                ctx.fixes = []
                fixed_body = body
                ctx.notes.append("config is nested too deeply for a "
                                 "structured edit; nothing fixed")
        else:
            ctx.notes.append(f"no JSON fixers for core {resolved!r}")
    elif fmt == "yaml":
        y = _Yaml(body)
        if y.mixed_eol:
            ctx.notes.append("mixed line endings; YAML line edits "
                             "skipped")
        elif not isinstance(config, dict):
            ctx.notes.append("top-level config is not a mapping; "
                             "nothing to fix")
        elif resolved == "mihomo":
            _yaml_mihomo(ctx, config, y)
            fixed_body = y.text()
        elif resolved == "hysteria2":
            _yaml_hysteria2(ctx, config, y)
            fixed_body = y.text()
        else:
            ctx.notes.append(f"no YAML fixers for core {resolved!r}")
    elif fmt == "quantumultx":
        fixed_body = _qx_fix(ctx, body)
    elif fmt == "ini-client":
        fixed_body = _ini_client_fix(ctx, body, resolved)
    else:  # ini
        if isinstance(config, dict):
            fixed_body = _ini_wireguard(ctx, config, body)
    fixed = ("﻿" if bom else "") + fixed_body
    result = FixResult(
        text=fixed, core=resolved, format=fmt, fixes=ctx.fixes,
        skipped=ctx.skipped, notes=ctx.notes, before=before,
        after=before, changed=fixed != original)
    result._original = original  # type: ignore[attr-defined]
    if not ctx.fixes:
        result.text = original
        result.changed = False
        return result
    # Re-audit the fixed text with the same core.
    try:
        fixed_config, _core, _fmt, _notes = _parse(fixed_body, resolved)
        after = audit_config(fixed_config, core=resolved)
    except ValueError as exc:
        after = []
        ctx.notes.append(f"fixed text no longer parses ({exc}); "
                         "fix aborted, original kept")
        return _abort(result, original)
    result.after = after
    if _verify:
        problems = _verify_fix(result, before, after, only, ignore,
                               min_severity)
        if problems:
            ctx.notes.extend(problems)
            return _abort(result, original)
    return result


def _abort(result: FixResult, original: str) -> FixResult:
    result.text = original
    result.changed = False
    result.aborted = True
    result.fixes = []
    result.after = result.before
    return result


def _verify_fix(result: FixResult, before: list[Finding],
                after: list[Finding], only: str | None,
                ignore: str | None, min_severity: str) -> list[str]:
    problems: list[str] = []
    def _key(f):
        # Line-number paths shift when a fix inserts lines; the same
        # error at a shifted line is not a new error.
        import re as _re
        return (f.code, _re.sub(r"line [0-9]+", "line N", f.path))
    new_errors = Counter(_key(f) for f in after
                         if f.severity is Severity.ERROR) - Counter(
                             _key(f) for f in before
                             if f.severity is Severity.ERROR)
    if new_errors:
        problems.append(
            "fix aborted: it would introduce new error(s) "
            + ", ".join(f"{code} at {path or '-'}"
                        for code, path in sorted(new_errors))
            + "; original kept")
        return problems
    before_codes = Counter(f.code for f in before)
    after_codes = Counter(f.code for f in after)
    for code in sorted({f.code for f in result.fixes}):
        if after_codes[code] >= before_codes[code]:
            problems.append(
                f"fix aborted: {code} did not decrease after fixing "
                f"({before_codes[code]} -> {after_codes[code]}); "
                "original kept")
            return problems
    again = fix_text(result.text, core=result.core, only=only,
                     ignore=ignore, min_severity=min_severity,
                     _verify=False)
    if again.text != result.text or again.fixes:
        problems.append("fix aborted: not idempotent (a second pass "
                        "would change the config again); original kept")
    return problems


def apply_fix(path: str | Path, result: FixResult) -> Path | None:
    """Write ``result.text`` to ``path`` with a ``.bak`` backup.

    Returns the backup path, or None when there is nothing to write.
    The original file mode is preserved on the rewritten config (the
    backup is never wider than the original and keeps its
    timestamps); a symlinked config is written through to its
    target (the symlink itself is kept and re-verified before the
    rename). A hard-linked config is refused: the atomic rename
    would split the links and leave the old content under the other
    name. An existing ``.bak`` is never clobbered: ``.bak.1``,
    ``.bak.2``, ... are used instead. The write is
    render->check->atomic apply (see atomic_write): temp file in the
    same directory, fsync, atomic rename, directory fsync; a failure
    leaves the original byte-for-byte intact, never a partial file.

    The text the fix was computed from is passed as ``expected`` so
    the check-then-write race is closed inside the atomic write
    itself: if the file changed since it was read -- at any point up
    to the rename -- the apply is refused instead of clobbering the
    newer edit. (Previously this function resolved the symlink and
    read the file itself, leaving a window between that read and
    the rename in which a concurrent edit, or a swapped symlink,
    would have been silently overwritten.)
    """
    if not result.changed:
        return None
    expected = getattr(result, "_original", None)
    return atomic_write_bytes(
        path, result.text.encode("utf-8"), backup=True,
        preserve_mode=True,
        expected=expected.encode("utf-8")
        if expected is not None else None)
