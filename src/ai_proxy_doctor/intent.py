"""Intent layer: plain-language request -> professional spec -> config.

Design (maintainer-approved 2026-12-18, docs/EVOLUTION.md): users say
"no leaks, domestic sites direct"; the professional spec (dual-stack
FakeIP pools, qtype 65 rejection, strict-route, split DNS) is this
tool's asset and is derived by rules, never asked. Three levels:

1. Intent level (ask the user; they can answer): platform, main use,
   domestic-direct or not, node information.
2. Spec level (never ask): FakeIP pools, qtype 65, strict-route, DNS
   split shape -- derived from intent by the rules below.
3. Trade-off level (ask, in consequence language, not mechanism):
   e.g. Apple services via proxy (push more reliable, domestic Apple
   services slower), WebRTC allowed (video calls work, the real
   interface address can be exposed to call peers).

Guard rule: anything whose removal leaks (QUIC/STUN rejection, strict
split DNS) is on by default and is not a free option. Turning it off
requires an explicit acknowledgement; the plan records the warning.
Generation and verification stay independent: the derived config still
goes through the full doctor audit and is emitted only at 0 errors.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_VERSION_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,3}$")

USES = ("general", "browsing", "gaming", "video-call")
INTENT_SCHEMA_VERSION = 1
# Fields accepted by the versioned JSON intent schema (v1). Unknown
# fields are an error, never silently ignored: a typo'd key would
# otherwise produce a config for a different intent than declared.
_INTENT_FIELDS = ("schema_version", "use", "domestic_direct",
                  "apple_via_proxy", "allow_webrtc",
                  "disable_leak_guards", "acknowledge_leak_risk",
                  "fail_closed",
                  "server_version", "platform", "client",
                  "client_version")
_BOOL_FIELDS = ("domestic_direct", "apple_via_proxy", "allow_webrtc",
                "disable_leak_guards", "acknowledge_leak_risk",
                "fail_closed")
# Uses where STUN/WebRTC is load-bearing: hardened profiles reject
# STUN ports, which breaks peer discovery for calls and some games.
_WEBRTC_USES = ("gaming", "video-call")
INTENT_CORES = ("sing-box", "mihomo", "xray", "quantumultx",
                "surge", "loon", "shadowrocket", "stash", "egern")


class IntentError(ValueError):
    """Bad intent input; message is safe to show (no secrets)."""


@dataclass(frozen=True)
class Intent:
    """Structured intent. Defaults are the leak-safe choices."""

    use: str = "general"
    domestic_direct: bool = True
    apple_via_proxy: bool = False
    allow_webrtc: bool = False
    disable_leak_guards: bool = False
    acknowledge_leak_risk: bool = False
    # Fail-closed policy groups: no DIRECT member in the proxy
    # selector, so a dead node means no connection instead of a
    # silent direct fallback that exposes the real address.
    # Default on (leak-safe); turning it off is a trade-off
    # question, not a silent default.
    fail_closed: bool = True
    # Declared server core version (e.g. Xray "26.11.9") when known.
    # It is an intent input, not a config field: knowing it turns
    # version-conditional warnings into deterministic errors
    # (REALITY MLKEM share required since Xray 26.9.8).
    server_version: str | None = None
    # Where it will run. Platform/client are intent-level inputs
    # (the user can answer them); they drive the companion
    # app/OS-settings guide and verified_up_to staleness warnings,
    # because a correct config in the wrong client settings still
    # leaks or breaks.
    platform: str | None = None
    client: str | None = None
    client_version: str | None = None


@dataclass(frozen=True)
class TradeOff:
    """One consequence-language question for the user/agent."""

    key: str
    question_en: str
    question_zh: str
    chosen: str


@dataclass(frozen=True)
class IntentPlan:
    profile: str
    apple_direct: bool
    hardened: bool
    spec_notes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    trade_offs: tuple[TradeOff, ...] = field(default_factory=tuple)
    server_version: str | None = None
    platform: str | None = None
    client: str | None = None
    guide_required: bool = False
    fail_closed: bool = True
    acknowledgements: tuple[dict, ...] = ()
    provenance: tuple[tuple[str, str], ...] = ()

    def summary_lines(self, lang: str = "en") -> list[str]:
        zh = lang == "zh"
        lines = [
            (f"意图解析：profile={self.profile}，"
             f"Apple 服务{'走代理' if not self.apple_direct else '直连'}，"
             f"防泄漏加固{'开' if self.hardened else '关'}")
            if zh else
            (f"intent plan: profile={self.profile} "
             f"apple={'proxy' if not self.apple_direct else 'direct'} "
             f"leak-guards={'on' if self.hardened else 'off'}")]
        lines += [f"  spec: {note}" for note in self.spec_notes]
        lines += [f"  warning: {w}" for w in self.warnings]
        for t in self.trade_offs:
            q = t.question_zh if zh else t.question_en
            lines.append(f"  trade-off [{t.key}] {q} -> {t.chosen}")
        return lines

    def to_dict(self) -> dict:
        """Machine-readable plan (agent JSON, additive schema)."""
        return {
            "profile": self.profile,
            "apple_direct": self.apple_direct,
            "hardened": self.hardened,
            "spec_notes": list(self.spec_notes),
            "warnings": list(self.warnings),
            "trade_offs": [
                {"key": t.key, "question_en": t.question_en,
                 "question_zh": t.question_zh, "chosen": t.chosen}
                for t in self.trade_offs],
            "acknowledgements": [dict(a)
                                  for a in self.acknowledgements],
            "server_version": self.server_version,
            "platform": self.platform,
            "client": self.client,
            "guide_required": self.guide_required,
            "fail_closed": self.fail_closed,
            "provenance": dict(self.provenance),
        }


def resolve_intent(intent: Intent,
                   provenance: dict | None = None) -> IntentPlan:
    """Derive the professional spec from intent by rule (no templates
    per platform x use; platform stays an explicit generator input)."""
    if intent.server_version is not None and not _VERSION_RE.match(
            intent.server_version):
        raise IntentError(
            f"server_version must look like '26.11.9', got "
            f"{intent.server_version!r}")
    if intent.use not in USES:
        raise IntentError(
            f"unknown use '{intent.use}' (expected {', '.join(USES)})")
    if intent.acknowledge_leak_risk and not intent.disable_leak_guards:
        raise IntentError(
            "acknowledge_leak_risk is set but leak guards are not "
            "being disabled; a stale acknowledgement must not carry "
            "over to a later intent -- remove it or set "
            "disable_leak_guards")
    if intent.disable_leak_guards and not intent.acknowledge_leak_risk:
        raise IntentError(
            "disabling leak guards can expose the real address/DNS "
            "path; pass acknowledge_leak_risk=True (CLI: "
            "--intent-acknowledge-leak-risk) to confirm you accept "
            "that consequence")
    warnings: list[str] = []
    trade_offs: list[TradeOff] = []
    platform = intent.platform
    guide_required = False
    if platform is not None or intent.client is not None:
        from .clients import CLIENTS, normalize_platform, \
            version_newer
        if platform is not None:
            platform = normalize_platform(platform)
            if platform is None:
                raise IntentError(
                    f"unknown platform {intent.platform!r} "
                    "(expected ios/android/windows/macos/linux/"
                    "router/desktop)")
        cli = None
        if intent.client is not None:
            cli = CLIENTS.get(intent.client)
            if cli is None:
                raise IntentError(
                    f"unknown client {intent.client!r}; known "
                    f"clients: {', '.join(sorted(CLIENTS))}")
            if platform is not None and platform not in cli.platforms:
                raise IntentError(
                    f"client {intent.client} does not run on "
                    f"{platform} (platforms: "
                    f"{', '.join(cli.platforms)})")
            if platform is None and len(cli.platforms) == 1:
                platform = cli.platforms[0]
        guide_required = True
        if cli is not None and intent.client_version:
            if not _VERSION_RE.match(intent.client_version):
                raise IntentError(
                    "client_version must look like '1.14.12', got "
                    f"{intent.client_version!r}")
            if cli.verified_up_to and version_newer(
                    intent.client_version, cli.verified_up_to):
                warnings.append(
                    f"client {cli.display} {intent.client_version} "
                    f"is newer than the verified knowledge base "
                    f"({cli.verified_up_to}); app/OS settings "
                    f"guidance may be stale -- check the client "
                    f"changelog before trusting toggle names")
    if intent.apple_via_proxy and not intent.domestic_direct:
        warnings.append(
            "apple_via_proxy has no effect when domestic_direct is "
            "off: the global profile already routes Apple services "
            "via proxy")
    if intent.allow_webrtc and intent.disable_leak_guards:
        warnings.append(
            "allow_webrtc is redundant when leak guards are "
            "disabled: QUIC/STUN rejection is already off")
    hardened = not intent.disable_leak_guards
    if intent.disable_leak_guards:
        warnings.append(
            "leak guards off by explicit acknowledgement: QUIC/STUN "
            "are no longer rejected, so WebRTC can expose the real "
            "interface address and QUIC hides SNI from domain rules")
    if intent.use in _WEBRTC_USES and hardened and not intent.allow_webrtc:
        trade_offs.append(TradeOff(
            key="webrtc",
            question_en=(
                f"{intent.use} usually needs WebRTC peer discovery; "
                "keeping leak guards on rejects it, so calls/games "
                "may fail to connect. Allow WebRTC (real interface "
                "address can be exposed to peers)?"),
            question_zh=(
                f"{intent.use} 通常需要 WebRTC 打洞；防泄漏加固会拒绝"
                "它，通话/游戏可能连不上。允许 WebRTC 吗（真实网卡"
                "地址可能暴露给对方）？"),
            chosen="kept leak guards on (allow_webrtc not set)"))
    if intent.allow_webrtc and hardened:
        hardened = False
        warnings.append(
            "WebRTC allowed by trade-off choice: QUIC/STUN rejection "
            "is off, so the real interface address can be exposed to "
            "call/game peers; DNS split and FakeIP guards stay on")
        trade_offs.append(TradeOff(
            key="webrtc",
            question_en="Allow WebRTC peer discovery?",
            question_zh="允许 WebRTC 打洞吗？",
            chosen="allowed (leak guards reduced, see warning)"))
    if intent.apple_via_proxy and intent.domestic_direct:
        trade_offs.append(TradeOff(
            key="apple",
            question_en=(
                "Apple services via proxy: push is usually more "
                "reliable, domestic Apple services get slower. "
                "Keep Apple via proxy?"),
            question_zh=(
                "Apple 服务走代理：推送通常更稳，国内 Apple 服务"
                "会变慢。保持走代理吗？"),
            chosen="apple via proxy"))
    elif intent.domestic_direct:
        trade_offs.append(TradeOff(
            key="apple",
            question_en=(
                "Apple services direct (default): domestic Apple "
                "services stay fast; push can be less reliable on "
                "some networks. Route Apple via proxy instead?"),
            question_zh=(
                "Apple 服务直连（默认）：国内 Apple 服务快；某些"
                "网络下推送可能不稳。要改走代理吗？"),
            chosen="apple direct (default)"))
    if intent.domestic_direct:
        profile = "anti-leak" if hardened else "split"
    else:
        profile = "robust" if hardened else "global"
    spec_notes = [
        "dual-stack FakeIP pools 198.18.0.0/15 + 2001:2::/48 "
        "(never fc00::/7)",
        "HTTPS/SVCB (qtype 65) rejected so ECH hints cannot bypass "
        "domain rules",
        "strict split DNS: remote DoH via proxy, local DoH direct, "
        "no plaintext fallback",
        "strict-route on platforms that support it (Windows/Android)",
    ]
    if hardened:
        spec_notes.append(
            "QUIC (UDP/443) and STUN (UDP/3478,5349) rejected")
    spec_notes.append(
        "fail-closed selectors: no DIRECT fallback member, a dead "
        "node fails instead of going direct"
        if intent.fail_closed else
        "DIRECT fallback allowed in selectors (availability over "
        "fail-closed)")
    if intent.server_version:
        spec_notes.append(
            f"server version {intent.server_version} declared: "
            "version-conditional checks use deterministic severity "
            "(REALITY MLKEM share is an error, not a warning, "
            "against Xray >= 26.9.8)")
    acknowledgements = []
    if intent.disable_leak_guards:
        acknowledgements.append({
            "key": "leak-guards-off", "accepted": True,
            "consequence_en": "QUIC/STUN are not rejected; WebRTC "
                              "can expose the real interface "
                              "address and QUIC hides SNI from "
                              "domain rules",
            "consequence_zh": "不拒绝 QUIC/STUN；WebRTC 可能暴露"
                              "真实网卡地址，QUIC 会让域名规则"
                              "看不到 SNI"})
    if intent.allow_webrtc and not intent.disable_leak_guards:
        acknowledgements.append({
            "key": "webrtc-allowed", "accepted": True,
            "consequence_en": "WebRTC peer discovery is allowed; "
                              "the real interface address can be "
                              "exposed to call/game peers",
            "consequence_zh": "允许 WebRTC 打洞；真实网卡地址"
                              "可能暴露给通话/游戏对方"})
    return IntentPlan(
        profile=profile,
        apple_direct=not (intent.apple_via_proxy
                          and intent.domestic_direct),
        hardened=hardened,
        spec_notes=tuple(spec_notes),
        warnings=tuple(warnings),
        trade_offs=tuple(trade_offs),
        server_version=intent.server_version,
        platform=platform, client=intent.client,
        guide_required=guide_required,
        acknowledgements=tuple(acknowledgements),
        fail_closed=intent.fail_closed,
        provenance=tuple(sorted((provenance or {}).items())))


def parse_intent(data: object) -> Intent:
    """Parse a versioned JSON intent document strictly.

    Unknown fields, wrong types (including 0/1 or "true" for a
    boolean), an unsupported schema_version, or a non-object document
    are errors with the offending field named. Nothing is coerced:
    silent coercion is how a declared intent becomes a different
    config than the user asked for.
    """
    if not isinstance(data, dict):
        raise IntentError(
            f"intent document must be a JSON object, got "
            f"{type(data).__name__}")
    unknown = sorted(set(data) - set(_INTENT_FIELDS))
    if unknown:
        raise IntentError(
            f"unknown intent field(s): {', '.join(unknown)} "
            f"(schema v{INTENT_SCHEMA_VERSION} fields: "
            f"{', '.join(_INTENT_FIELDS)})")
    version = data.get("schema_version", INTENT_SCHEMA_VERSION)
    if isinstance(version, bool) or not isinstance(version, int):
        raise IntentError("schema_version must be an integer")
    if version != INTENT_SCHEMA_VERSION:
        raise IntentError(
            f"unsupported intent schema_version {version} "
            f"(this build supports {INTENT_SCHEMA_VERSION})")
    use = data.get("use", "general")
    if not isinstance(use, str) or use not in USES:
        raise IntentError(
            f"use must be one of {', '.join(USES)}, got {use!r}")
    values: dict[str, bool] = {}
    for name in _BOOL_FIELDS:
        value = data.get(name, name in ("domestic_direct",
                                        "fail_closed"))
        if not isinstance(value, bool):
            raise IntentError(
                f"{name} must be true or false, got {value!r}")
        values[name] = value
    server_version = data.get("server_version")
    if server_version is not None and (
            not isinstance(server_version, str)
            or not _VERSION_RE.match(server_version)):
        raise IntentError(
            f"server_version must look like '26.11.9', got "
            f"{server_version!r}")
    strings: dict[str, str | None] = {}
    for name in ("platform", "client", "client_version"):
        value = data.get(name)
        if value is not None and not isinstance(value, str):
            raise IntentError(f"{name} must be a string, got {value!r}")
        strings[name] = value
    return Intent(use=use, server_version=server_version,
                  **strings, **values)


def intent_to_dict(intent: Intent) -> dict:
    """Serialize intent to the versioned JSON schema (round-trips
    through parse_intent unchanged)."""
    return {
        "schema_version": INTENT_SCHEMA_VERSION,
        "use": intent.use,
        "domestic_direct": intent.domestic_direct,
        "apple_via_proxy": intent.apple_via_proxy,
        "allow_webrtc": intent.allow_webrtc,
        "disable_leak_guards": intent.disable_leak_guards,
        "acknowledge_leak_risk": intent.acknowledge_leak_risk,
        "fail_closed": intent.fail_closed,
        "server_version": intent.server_version,
        "platform": intent.platform,
        "client": intent.client,
        "client_version": intent.client_version,
    }


def intent_json_schema() -> dict:
    """JSON Schema (draft 2020-12) for the intent document.

    Derived from the same field tables parse_intent enforces, so the
    published schema and the parser cannot drift apart: a test
    asserts every schema property is a parser field and vice versa.
    External agents can validate an intent before calling the tool;
    the parser remains the authority (cross-field rules such as the
    leak-guard acknowledgement are expressed where JSON Schema can
    express them and enforced in resolve_intent regardless).
    """
    props: dict[str, dict] = {
        "schema_version": {
            "type": "integer", "const": INTENT_SCHEMA_VERSION,
            "default": INTENT_SCHEMA_VERSION,
            "description": "Intent schema version."},
        "use": {"type": "string", "enum": list(USES),
                "default": "general",
                "description": "Main use; drives trade-off "
                               "questions, never mechanism choices."},
        "domestic_direct": {
            "type": "boolean", "default": True,
            "description": "Domestic sites direct, everything "
                           "else via proxy."},
        "apple_via_proxy": {
            "type": "boolean", "default": False,
            "description": "Trade-off: Apple services via proxy "
                           "(push more reliable, domestic Apple "
                           "services slower)."},
        "allow_webrtc": {
            "type": "boolean", "default": False,
            "description": "Trade-off: allow WebRTC peer "
                           "discovery (real interface address can "
                           "be exposed to peers)."},
        "disable_leak_guards": {
            "type": "boolean", "default": False,
            "description": "Turn off QUIC/STUN rejection. "
                           "Requires acknowledge_leak_risk."},
        "acknowledge_leak_risk": {
            "type": "boolean", "default": False,
            "description": "Explicit acknowledgement of the "
                           "leak-guard-off consequence."},
        "fail_closed": {
            "type": "boolean", "default": True,
            "description": "No DIRECT fallback in proxy "
                           "selectors: a dead node fails closed "
                           "instead of silently going direct."},
        "server_version": {
            "type": ["string", "null"], "default": None,
            "pattern": r"^\d+(\.\d+){1,3}$",
            "description": "Declared server core version; makes "
                           "version-conditional checks "
                           "deterministic."},
        "platform": {
            "type": ["string", "null"], "default": None,
            "description": "Where it runs (ios/android/windows/"
                           "macos/linux/router/desktop)."},
        "client": {
            "type": ["string", "null"], "default": None,
            "description": "Client app name; drives the "
                           "companion settings guide."},
        "client_version": {
            "type": ["string", "null"], "default": None,
            "pattern": r"^\d+(\.\d+){1,3}$",
            "description": "Client version; warns when newer "
                           "than the verified knowledge base."},
    }
    assert set(props) == set(_INTENT_FIELDS)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/BrianProjectGit/ai-proxy-doctor"
               "/blob/main/docs/intent-schema.json",
        "title": "ai-proxy-doctor intent document",
        "description": "Plain-language intent for proxy config "
                       "generation and drift audit. Unknown fields "
                       "are errors; nothing is coerced.",
        "type": "object",
        "additionalProperties": False,
        "properties": props,
        "allOf": [{
            "if": {"properties": {
                "disable_leak_guards": {"const": True}},
                "required": ["disable_leak_guards"]},
            "then": {"properties": {
                "acknowledge_leak_risk": {"const": True}},
                "required": ["acknowledge_leak_risk"]},
        }],
    }


# --------------------------------------------------------------------------- #
# Drift audit: does an existing config still match the declared intent?
# Evidence is rule-level and conservative: only clear rule evidence
# counts, absence of evidence is a warning (another mechanism may
# implement the intent), never an error.
# --------------------------------------------------------------------------- #

def _rule_evidence(config: object, core: str) -> dict[str, bool]:
    ev = {"cn_direct": False, "apple_direct": False,
          "quic_reject": False, "stun_reject": False,
          "direct_fallback": False}
    if not isinstance(config, dict):
        return ev
    if core in ("quantumultx", "surge", "loon", "shadowrocket"):
        # Native INI clients: evidence from raw section lines.
        sections = config.get("sections") or {}
        lines = []
        if isinstance(sections, dict):
            for rows in sections.values():
                for row in rows or []:
                    if isinstance(row, dict):
                        lines.append(str(row.get("raw", "")))
        for raw in lines:
            text = raw.upper()
            direct = "DIRECT" in text
            if direct and ("CHINAMAX" in text or "GEOIP,CN" in text
                           or "RULE-SET,CN" in text
                           or "TAG=CN" in text):
                ev["cn_direct"] = True
            if direct and "APPLE.COM" in text:
                ev["apple_direct"] = True
            if "UDP_DROP_LIST" in text:
                if "QUIC" in text:
                    ev["quic_reject"] = True
                if "STUN" in text:
                    ev["stun_reject"] = True
            if "REJECT" in text and ("QUIC" in text
                                     or "DEST-PORT,443" in text
                                     or "DST-PORT,443" in text):
                ev["quic_reject"] = True
            if "REJECT" in text and ("STUN" in text
                                     or "3478" in text):
                ev["stun_reject"] = True
            if "SELECT" in text and ", DIRECT" in text:
                ev["direct_fallback"] = True
        return ev
    if core == "egern":
        for rule in config.get("rules") or []:
            blob = str(rule).upper()
            direct = "'POLICY': 'DIRECT'" in blob
            if direct and ("'MATCH': 'CN'" in blob
                           or "CHINAMAX" in blob
                           or "CHINA.YAML" in blob
                           or "/CHINA/" in blob):
                ev["cn_direct"] = True
            if direct and "APPLE.COM" in blob:
                ev["apple_direct"] = True
            if "REJECT" in blob and "443" in blob:
                ev["quic_reject"] = True
            if "REJECT" in blob and "3478" in blob:
                ev["stun_reject"] = True
        for group in config.get("policy_groups") or []:
            if "DIRECT" in str(group).upper():
                ev["direct_fallback"] = True
        return ev
    if core in ("mihomo", "stash"):
        for group in config.get("proxy-groups") or []:
            if isinstance(group, dict) and "DIRECT" in [
                    str(m).upper() for m in
                    group.get("proxies") or []]:
                ev["direct_fallback"] = True
        rules = config.get("rules") or []
        for rule in rules if isinstance(rules, list) else []:
            text = str(rule).upper()
            direct = ",DIRECT" in text
            if direct and ("GEOSITE,CN" in text or "GEOIP,CN" in text):
                ev["cn_direct"] = True
            if direct and ("GEOSITE,APPLE" in text
                           or "APPLE.COM" in text):
                ev["apple_direct"] = True
            if "REJECT" in text and "DST-PORT,443" in text:
                ev["quic_reject"] = True
            if "REJECT" in text and "DST-PORT,3478" in text:
                ev["stun_reject"] = True
        return ev
    if core == "xray":
        routing = config.get("routing") or {}
        rules = routing.get("rules") or [] if isinstance(
            routing, dict) else []
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            blob = " ".join(str(v) for v in rule.values()).lower()
            outbound = str(rule.get("outboundTag", "")).lower()
            if outbound == "direct" and ("geosite:cn" in blob
                                         or "geoip:cn" in blob):
                ev["cn_direct"] = True
            if outbound == "direct" and "geosite:apple" in blob:
                ev["apple_direct"] = True
            if outbound in ("block", "blackhole", "reject"):
                if "quic" in blob or str(rule.get("port")) == "443":
                    ev["quic_reject"] = True
                if "3478" in blob:
                    ev["stun_reject"] = True
        return ev
    # sing-box (default shape)
    for outbound in config.get("outbounds") or []:
        if isinstance(outbound, dict) and outbound.get(
                "type") in ("selector", "urltest") and "direct" in [
                str(m).lower() for m in
                outbound.get("outbounds") or []]:
            ev["direct_fallback"] = True
    route = config.get("route") or {}
    rules = route.get("rules") or [] if isinstance(route, dict) else []
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict):
            continue
        blob = " ".join(str(v) for v in rule.values()).lower()
        outbound = str(rule.get("outbound", "")).lower()
        action = str(rule.get("action", "")).lower()
        if outbound == "direct" and ("geosite-cn" in blob
                                     or "geoip-cn" in blob):
            ev["cn_direct"] = True
        if outbound == "direct" and ("apple.com" in blob
                                     or "geosite-apple" in blob):
            ev["apple_direct"] = True
        if action == "reject":
            ports = rule.get("port")
            port_set = {ports} if isinstance(ports, int) else set(
                ports or []) if isinstance(ports, list) else set()
            if 443 in port_set or "quic" in blob:
                ev["quic_reject"] = True
            if 3478 in port_set:
                ev["stun_reject"] = True
    return ev


def audit_intent_drift(config: object, core: str,
                       intent: Intent) -> list:
    """Findings where the config contradicts the declared intent.

    Generation and verification stay independent: this reads rule
    evidence from the config as-is, it does not assume the config
    came from the generator."""
    from .checks import Finding, Severity
    plan = resolve_intent(intent)
    ev = _rule_evidence(config, core)
    findings = []

    def add(code, message, hint):
        findings.append(Finding(Severity.WARN, code, message,
                                "route.rules", hint))

    if intent.domestic_direct and not ev["cn_direct"]:
        add("intent/domestic-direct-missing",
            "Intent declares domestic sites direct, but no CN "
            "geosite/geoip direct rule was found; domestic traffic "
            "likely goes via proxy.",
            "Add a CN direct rule (geosite-cn/geoip-cn or "
            "GEOSITE,cn,DIRECT) before the catch-all, or change "
            "the declared intent.")
    if not intent.domestic_direct and ev["cn_direct"]:
        add("intent/domestic-direct-unexpected",
            "Intent declares everything via proxy, but a CN direct "
            "rule is present; domestic traffic bypasses the proxy.",
            "Remove the CN direct rule, or declare "
            "domestic_direct in the intent.")
    if intent.domestic_direct and intent.apple_via_proxy \
            and ev["apple_direct"]:
        add("intent/apple-direct-mismatch",
            "Intent routes Apple services via proxy, but an Apple "
            "direct rule is present.",
            "Remove the Apple direct rule, or drop "
            "apple_via_proxy from the intent.")
    if intent.domestic_direct and not intent.apple_via_proxy \
            and ev["cn_direct"] and not ev["apple_direct"]:
        add("intent/apple-direct-mismatch",
            "Intent keeps Apple services direct (default), but no "
            "Apple direct rule was found in a split config; Apple "
            "services likely go via proxy.",
            "Add an Apple direct rule, or declare "
            "apple_via_proxy in the intent.")
    if plan.hardened and not (ev["quic_reject"]
                              and ev["stun_reject"]):
        missing = [name for name, ok in
                   (("QUIC UDP/443", ev["quic_reject"]),
                    ("STUN UDP/3478", ev["stun_reject"])) if not ok]
        add("intent/leak-guards-missing",
            "Intent keeps leak guards on, but no reject rule was "
            f"found for {' and '.join(missing)}; WebRTC/QUIC can "
            "bypass domain rules unless another mechanism (full "
            "TUN UDP capture) covers it.",
            "Add QUIC/STUN reject rules before other rules, or "
            "disable leak guards in the intent with the explicit "
            "acknowledgement.")
    if intent.fail_closed and ev["direct_fallback"]:
        add("intent/direct-fallback-present",
            "Intent is fail-closed, but a proxy selector/group "
            "contains a DIRECT member; when nodes fail, traffic "
            "can silently go direct and expose the real address.",
            "Remove DIRECT from proxy selectors/groups, or set "
            "fail_closed=false in the intent as an explicit "
            "availability trade-off.")
    if intent.allow_webrtc and ev["stun_reject"]:
        add("intent/webrtc-blocked",
            "Intent allows WebRTC, but a STUN reject rule is "
            "present; peer discovery for calls/games will fail.",
            "Remove the STUN reject rule, or drop allow_webrtc "
            "from the intent.")
    return findings


# --------------------------------------------------------------------------- #
# Trade-off Q&A: consequence-language questions with explicit answers.
# An agent asks, the user answers in consequence terms, the answers
# fold back into the intent -- never mechanism questions.
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class IntentQuestion:
    key: str
    question_en: str
    question_zh: str
    options: tuple[str, ...]
    current: str
    resolved: bool

    def to_dict(self) -> dict:
        return {"key": self.key, "question_en": self.question_en,
                "question_zh": self.question_zh,
                "options": list(self.options),
                "current": self.current,
                "resolved": self.resolved}


def questions_for_intent(intent: Intent) -> list[IntentQuestion]:
    """Trade-off questions for this intent. ``resolved=False`` means
    the current value is a default the user has not actually chosen
    (e.g. gaming with leak guards silently kept on)."""
    questions = []
    if intent.use in _WEBRTC_USES and not intent.disable_leak_guards:
        questions.append(IntentQuestion(
            key="webrtc",
            question_en=(f"{intent.use} usually needs WebRTC peer "
                         "discovery; keeping leak guards on rejects "
                         "it and calls/games may not connect. "
                         "Allow WebRTC (real interface address can "
                         "be exposed to peers)?"),
            question_zh=(f"{intent.use} 通常需要 WebRTC 打洞；"
                         "防泄漏加固会拒绝它，通话/游戏可能连不上。"
                         "允许 WebRTC 吗（真实网卡地址可能暴露给"
                         "对方）？"),
            options=("allow", "keep-guards"),
            current="allow" if intent.allow_webrtc else "keep-guards",
            resolved=intent.allow_webrtc))
    questions.append(IntentQuestion(
        key="fail-closed",
        question_en=("If every node is down, fail closed (no "
                     "connection, nothing exposed) or fall back "
                     "to direct (sites load, real address "
                     "exposed)?"),
        question_zh=("节点全挂时，断开保安全（连不上但不暴露）"
                     "还是直连兜底（能打开但暴露真实地址）？"),
        options=("fail-closed", "fallback-direct"),
        current="fail-closed" if intent.fail_closed
        else "fallback-direct",
        resolved=intent.fail_closed))
    if intent.domestic_direct:
        questions.append(IntentQuestion(
            key="apple",
            question_en=("Apple services via proxy (push usually "
                         "more reliable, domestic Apple services "
                         "slower) or direct (faster domestic Apple "
                         "services, push can be less reliable)?"),
            question_zh=("Apple 服务走代理（推送通常更稳，国内 "
                         "Apple 服务变慢）还是直连（国内 Apple "
                         "服务快，推送可能不稳）？"),
            options=("proxy", "direct"),
            current="proxy" if intent.apple_via_proxy else "direct",
            resolved=intent.apple_via_proxy))
    return questions


_ANSWER_VALUES = {"webrtc": ("allow", "keep-guards"),
                  "apple": ("proxy", "direct"),
                  "fail-closed": ("fail-closed",
                                  "fallback-direct")}


def apply_answers(intent: Intent, answers: object) -> Intent:
    """Fold consequence-language answers back into the intent.
    Unknown keys/values are errors, never ignored."""
    from dataclasses import replace
    if not isinstance(answers, dict):
        raise IntentError("answers must be a JSON object")
    unknown = sorted(set(answers) - set(_ANSWER_VALUES))
    if unknown:
        raise IntentError(
            f"unknown answer key(s): {', '.join(unknown)} "
            f"(expected {', '.join(sorted(_ANSWER_VALUES))})")
    updates = {}
    for key, value in answers.items():
        if value not in _ANSWER_VALUES[key]:
            raise IntentError(
                f"answer {key} must be one of "
                f"{', '.join(_ANSWER_VALUES[key])}, got {value!r}")
        if key == "webrtc":
            updates["allow_webrtc"] = value == "allow"
        elif key == "apple":
            updates["apple_via_proxy"] = value == "proxy"
        elif key == "fail-closed":
            updates["fail_closed"] = value == "fail-closed"
    return replace(intent, **updates)


# --------------------------------------------------------------------------- #
# Presets: named starting intents with provenance. A preset is a
# design rule, not a measurement: the evidence grade says so, and
# every field records where its value came from (preset / user /
# default) so an agent can explain the config it generated.
# Explicit user values override preset values, but the override is
# recorded and warned about -- never silent.
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class IntentPreset:
    name: str
    description_en: str
    description_zh: str
    fields: tuple[tuple[str, object], ...]
    evidence: str

    def to_dict(self) -> dict:
        return {"name": self.name,
                "description_en": self.description_en,
                "description_zh": self.description_zh,
                "fields": dict(self.fields),
                "evidence": self.evidence}


INTENT_PRESETS: dict[str, IntentPreset] = {p.name: p for p in (
    IntentPreset(
        "domestic-split",
        "Domestic sites direct, everything else via proxy, "
        "leak guards on.",
        "国内站点直连，其余走代理，防泄漏加固开。",
        (("use", "general"), ("domestic_direct", True)),
        "design-rule: intent mapping in docs/EVOLUTION.md; "
        "generated configs kernel-verified"),
    IntentPreset(
        "global-privacy",
        "Everything via proxy (no domestic direct), leak "
        "guards on.",
        "全部走代理（不做国内直连），防泄漏加固开。",
        (("use", "general"), ("domestic_direct", False)),
        "design-rule: intent mapping in docs/EVOLUTION.md; "
        "generated configs kernel-verified"),
    IntentPreset(
        "call-ready",
        "Video calls work: WebRTC allowed, with the exposure "
        "consequence recorded as an acknowledgement.",
        "保证通话可用：允许 WebRTC，暴露后果记入确认记录。",
        (("use", "video-call"), ("allow_webrtc", True)),
        "design-rule: STUN rejection breaks peer discovery "
        "(measured in live STUN split tests)"),
    IntentPreset(
        "gaming",
        "Gaming use; the WebRTC trade-off stays an unresolved "
        "question until the user answers it.",
        "游戏用途；WebRTC 取舍保留为未决问题，等用户回答。",
        (("use", "gaming"),),
        "design-rule: trade-off surfaced, not pre-decided"),
    IntentPreset(
        "apple-push",
        "Apple services via proxy for more reliable push; "
        "domestic Apple services get slower.",
        "Apple 服务走代理，推送更稳；国内 Apple 服务变慢。",
        (("use", "general"), ("domestic_direct", True),
         ("apple_via_proxy", True)),
        "design-rule: consequence stated, not measured per "
        "network"),
)}


def apply_preset(preset_name: str, explicit: dict | None = None,
                 ) -> tuple[Intent, dict, list[str]]:
    """Expand a preset under explicit user values.

    Returns (intent, provenance, warnings). ``explicit`` holds only
    fields the user actually declared (JSON keys present, or CLI
    flags given); everything else falls to the preset, then to
    schema defaults. An explicit value that differs from the
    preset wins, is marked ``user`` in provenance, and produces a
    warning naming the overridden preset field.
    """
    preset = INTENT_PRESETS.get(preset_name)
    if preset is None:
        raise IntentError(
            f"unknown intent preset {preset_name!r} (expected "
            f"{', '.join(sorted(INTENT_PRESETS))})")
    explicit = dict(explicit or {})
    unknown = sorted(set(explicit) - set(_INTENT_FIELDS)
                     - {"schema_version"})
    if unknown:
        raise IntentError(
            f"unknown intent field(s): {', '.join(unknown)}")
    merged: dict[str, object] = {}
    provenance: dict[str, str] = {}
    warnings: list[str] = []
    for name, value in preset.fields:
        merged[name] = value
        provenance[name] = f"preset:{preset_name}"
    for name, value in explicit.items():
        if name == "schema_version":
            continue
        if name in merged and merged[name] != value:
            warnings.append(
                f"explicit {name}={value!r} overrides preset "
                f"{preset_name} value {merged[name]!r}")
        merged[name] = value
        provenance[name] = "user"
    intent = parse_intent(merged)
    for name in _INTENT_FIELDS:
        if name != "schema_version" and name not in provenance:
            provenance[name] = "default"
    return intent, provenance, warnings


# --------------------------------------------------------------------------- #
# Explain / diff: plain-language reading of one intent, and the
# consequence-language difference between two intents. Risk direction
# is explicit: a change that exposes more (guards off, WebRTC on)
# is flagged, never buried in a field list.
# --------------------------------------------------------------------------- #

def explain_intent(intent: Intent, lang: str = "en") -> list[str]:
    zh = lang == "zh"
    plan = resolve_intent(intent)
    lines = []
    use_text = {
        "general": ("general use", "日常使用"),
        "browsing": ("browsing", "浏览"),
        "gaming": ("gaming", "游戏"),
        "video-call": ("video calls", "视频通话"),
    }[intent.use][1 if zh else 0]
    lines.append(f"用途：{use_text}" if zh else f"use: {use_text}")
    if intent.domestic_direct:
        lines.append("国内站点直连，其余走代理" if zh else
                     "domestic sites direct, everything else "
                     "via proxy")
    else:
        lines.append("全部流量走代理" if zh else
                     "all traffic via proxy")
    if plan.apple_direct:
        lines.append("Apple 服务直连（国内服务快，推送可能不稳）"
                     if zh else
                     "Apple services direct (fast domestic "
                     "services; push can be less reliable)")
    else:
        lines.append("Apple 服务走代理（推送更稳，国内服务变慢）"
                     if zh else
                     "Apple services via proxy (push more "
                     "reliable; domestic services slower)")
    if plan.hardened:
        lines.append("防泄漏加固开：拒绝 QUIC/STUN，严格分流 DNS"
                     if zh else
                     "leak guards on: QUIC/STUN rejected, strict "
                     "split DNS")
    elif intent.allow_webrtc and not intent.disable_leak_guards:
        lines.append("允许 WebRTC 打洞（真实网卡地址可能暴露给"
                     "对方）；DNS 分流仍开" if zh else
                     "WebRTC allowed (real interface address can "
                     "be exposed to peers); DNS split stays on")
    else:
        lines.append("防泄漏加固关（已明确确认后果）" if zh else
                     "leak guards off (consequence explicitly "
                     "acknowledged)")
    lines.append("节点全挂时断开（不直连兜底）" if zh else
                 "fails closed when nodes are down (no direct "
                 "fallback)") if intent.fail_closed else lines.append(
                 "节点全挂时直连兜底（暴露真实地址）" if zh else
                 "falls back to direct when nodes are down "
                 "(real address exposed)")
    if plan.platform or plan.client:
        where = "/".join(x for x in (plan.platform, plan.client)
                         if x)
        lines.append(f"运行环境：{where}（需配套设置指南）" if zh
                     else f"runs on: {where} (companion settings "
                     "guide required)")
    if intent.server_version:
        lines.append(f"服务端版本已声明：{intent.server_version}"
                     if zh else
                     f"declared server version: "
                     f"{intent.server_version}")
    lines.append(f"派生 profile：{plan.profile}" if zh else
                 f"derived profile: {plan.profile}")
    for question in questions_for_intent(intent):
        if not question.resolved:
            text = question.question_zh if zh \
                else question.question_en
            lines.append(("未决取舍：" if zh else
                          "unresolved trade-off: ") + text)
    return lines


_FIELD_CONSEQUENCES = {
    "domestic_direct": (
        ("domestic sites stop going direct; all traffic via "
         "proxy (domestic services slower, less local exposure)",
         "国内站点不再直连，全部走代理（国内服务变慢，本地暴露"
         "减少）"),
        ("domestic sites go direct again (faster domestic "
         "services; domestic destinations see the real address)",
         "国内站点恢复直连（国内服务变快；国内目标能看到真实"
         "地址）")),
    "apple_via_proxy": (
        ("Apple services move to proxy (push more reliable, "
         "domestic Apple services slower)",
         "Apple 服务改走代理（推送更稳，国内服务变慢）"),
        ("Apple services move back to direct",
         "Apple 服务改回直连")),
    "allow_webrtc": (
        ("WebRTC allowed: real interface address can be "
         "exposed to call/game peers",
         "允许 WebRTC：真实网卡地址可能暴露给通话/游戏对方"),
        ("WebRTC blocked again by leak guards",
         "WebRTC 恢复被防泄漏加固拒绝")),
    "fail_closed": (
        ("selectors fail closed: no DIRECT fallback, dead nodes "
         "mean no connection instead of silent direct",
         "选择器改为断开保安全：无直连兜底，节点挂了就断开，"
         "不静默直连"),
        ("DIRECT fallback returns to selectors: dead nodes can "
         "silently go direct and expose the real address",
         "选择器恢复直连兜底：节点挂了可能静默直连，暴露"
         "真实地址")),
    "disable_leak_guards": (
        ("leak guards off: QUIC/STUN no longer rejected",
         "防泄漏加固关：不再拒绝 QUIC/STUN"),
        ("leak guards back on", "防泄漏加固恢复开")),
}
_RISK_UP = {("allow_webrtc", True), ("disable_leak_guards", True),
            ("fail_closed", False)}
_RISK_DOWN = {("allow_webrtc", False),
              ("disable_leak_guards", False),
              ("fail_closed", True)}


def diff_intents(before: Intent, after: Intent) -> dict:
    """Consequence-language diff of two declared intents.

    Never raises for an after-intent that would need an
    acknowledgement: that is exactly what the diff must surface.
    """
    changes = []
    risk_increased = False
    for name in _INTENT_FIELDS:
        if name == "schema_version":
            continue
        old, new = getattr(before, name), getattr(after, name)
        if old == new:
            continue
        if name in _FIELD_CONSEQUENCES and isinstance(new, bool):
            en, zh = _FIELD_CONSEQUENCES[name][0 if new else 1]
        else:
            en = zh = f"{name}: {old!r} -> {new!r}"
        if (name, new) in _RISK_UP:
            risk = "increase"
            risk_increased = True
        elif (name, new) in _RISK_DOWN:
            risk = "decrease"
        else:
            risk = "neutral"
        changes.append({"field": name, "from": old, "to": new,
                        "consequence_en": en,
                        "consequence_zh": zh, "risk": risk})
    def _profile(intent):
        try:
            return resolve_intent(intent).profile
        except IntentError as exc:
            return f"invalid: {exc}"
    return {
        "changes": changes,
        "profile_from": _profile(before),
        "profile_to": _profile(after),
        "risk_increased": risk_increased,
        "requires_acknowledgement": bool(
            after.disable_leak_guards
            and not after.acknowledge_leak_risk),
    }


def intent_main(argv: list[str] | None = None) -> int:
    """`ai-proxy-doctor intent plan|questions` -- resolve a declared
    intent to its plan/questions as JSON (agent) or text."""
    import argparse
    import json

    from .determinism import loads_strict_json
    import sys
    from pathlib import Path
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor intent",
        description="Resolve a declared intent to its professional "
                    "plan, or list its consequence-language "
                    "trade-off questions.")
    parser.add_argument("action",
                        choices=("plan", "questions", "presets",
                                 "explain", "diff", "schema"))
    parser.add_argument("--preset", metavar="NAME",
                        help="named intent preset; explicit "
                             "intent fields override it")
    parser.add_argument("--intent-file", metavar="FILE")
    parser.add_argument("--intent-json", metavar="JSON")
    parser.add_argument("--against-json", metavar="JSON",
                        help="diff: the second intent document")
    parser.add_argument("--against-preset", metavar="NAME",
                        help="diff: the second intent as a preset")
    parser.add_argument("--answers", metavar="JSON",
                        help='trade-off answers, e.g. '
                             '\'{"webrtc":"allow","apple":"proxy"}\'')
    parser.add_argument("--lang", choices=("en", "zh"), default="en")
    parser.add_argument("--format", choices=("json", "text"),
                        default="json")
    args = parser.parse_args(argv)
    if args.action == "schema":
        print(json.dumps(intent_json_schema(),
                         ensure_ascii=False, indent=2))
        return 0
    if args.action == "presets":
        presets = [INTENT_PRESETS[n].to_dict()
                   for n in sorted(INTENT_PRESETS)]
        if args.format == "json":
            print(json.dumps({"presets": presets},
                             ensure_ascii=False, indent=2))
        else:
            for preset in presets:
                desc = (preset["description_zh"]
                        if args.lang == "zh"
                        else preset["description_en"])
                print(f"{preset['name']}: {desc} "
                      f"[{preset['evidence']}]")
        return 0
    if not args.preset and \
            bool(args.intent_file) == bool(args.intent_json):
        print("ai-proxy-doctor intent: pass exactly one of "
              "--intent-file / --intent-json, or --preset",
              file=sys.stderr)
        return 2
    if args.intent_file and args.intent_json:
        print("ai-proxy-doctor intent: --intent-file and "
              "--intent-json are mutually exclusive",
              file=sys.stderr)
        return 2
    try:
        explicit = {}
        if args.intent_file or args.intent_json:
            raw = (Path(args.intent_file).read_text(
                encoding="utf-8-sig") if args.intent_file
                else args.intent_json)
            explicit = loads_strict_json(raw)
            if not isinstance(explicit, dict):
                raise IntentError(
                    "intent document must be a JSON object")
        provenance = None
        preset_warnings: list[str] = []
        if args.preset:
            intent, provenance, preset_warnings = apply_preset(
                args.preset, explicit)
        else:
            intent = parse_intent(explicit)
        if args.answers:
            intent = apply_answers(intent, loads_strict_json(args.answers))
        plan = resolve_intent(intent, provenance)
        if preset_warnings:
            from dataclasses import replace as _replace
            plan = _replace(
                plan, warnings=tuple(preset_warnings)
                + plan.warnings)
    except (IntentError, ValueError, OSError) as exc:
        print(f"ai-proxy-doctor intent: {exc}", file=sys.stderr)
        return 2
    if args.action == "explain":
        lines = explain_intent(intent, args.lang)
        if args.format == "json":
            print(json.dumps({"explain": lines},
                             ensure_ascii=False, indent=2))
        else:
            for line in lines:
                print(line)
        return 0
    if args.action == "diff":
        if bool(args.against_json) == bool(args.against_preset):
            print("ai-proxy-doctor intent diff: pass exactly one "
                  "of --against-json / --against-preset",
                  file=sys.stderr)
            return 2
        try:
            if args.against_preset:
                after, _prov, _warn = apply_preset(
                    args.against_preset)
            else:
                after = parse_intent(
                    loads_strict_json(args.against_json))
        except (IntentError, ValueError) as exc:
            print(f"ai-proxy-doctor intent: {exc}",
                  file=sys.stderr)
            return 2
        result = diff_intents(intent, after)
        if args.format == "json":
            print(json.dumps(result, ensure_ascii=False,
                             indent=2))
        else:
            print(f"profile: {result['profile_from']} -> "
                  f"{result['profile_to']}")
            for change in result["changes"]:
                text = (change["consequence_zh"]
                        if args.lang == "zh"
                        else change["consequence_en"])
                print(f"[{change['risk']}] {text}")
            if result["requires_acknowledgement"]:
                print("warning: the new intent disables leak "
                      "guards without the explicit "
                      "acknowledgement")
        return 1 if result["requires_acknowledgement"] else 0
    if args.action == "questions":
        questions = questions_for_intent(intent)
        if args.format == "json":
            print(json.dumps(
                {"questions": [q.to_dict() for q in questions],
                 "unresolved": [q.key for q in questions
                                if not q.resolved]},
                ensure_ascii=False, indent=2))
        else:
            for q in questions:
                text = q.question_zh if args.lang == "zh" \
                    else q.question_en
                print(f"[{q.key}] {text} "
                      f"(options: {'/'.join(q.options)}; "
                      f"current: {q.current})")
        return 0
    if args.format == "json":
        print(json.dumps(
            {"intent": intent_to_dict(intent),
             "plan": plan.to_dict()},
            ensure_ascii=False, indent=2))
    else:
        for line in plan.summary_lines(args.lang):
            print(line)
    return 0
