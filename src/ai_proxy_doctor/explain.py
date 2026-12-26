"""Explain mode: what does this config actually do, in plain language?

``ai-proxy-doctor explain config [--lang en|zh]`` summarises a config's
nodes, groups, inbounds, routing, DNS and modes without auditing it
(use the default check for problems). The same secret-free semantic
summary (:func:`summarize_config`) backs ``ai-proxy-doctor diff``.

Secrets discipline: node credentials (uuid/password/keys) are never
shown. The summary carries only a short SHA-256 fingerprint of the
credential material so diff can report "credentials changed" without
revealing either value. Server addresses are shown — they are what
the config *does* — so treat explain output as config-derived data.

Summarising never raises: malformed shapes degrade to empty sections,
because explaining a broken config is a primary use case.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
from pathlib import Path
from typing import Any

_MAX_SHOWN = 15


# --------------------------------------------------------------------------- #
# Defensive accessors (fuzzed configs must summarise, not crash)
# --------------------------------------------------------------------------- #

def _s(value: Any) -> str:
    if value is None or isinstance(value, (dict, list)):
        return ""
    # Config-derived strings: strip terminal escapes, redact URL
    # credentials/query (legacy DNS address may carry a token).
    from .checks import sanitize_text
    return sanitize_text(value, limit=500).strip()


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def _strs(value: Any) -> list[str]:
    return [_s(v) for v in _list(value) if _s(v)]


def _port(value: Any) -> int | None:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 < port <= 65535 else None


_FINGERPRINT_KEY = secrets.token_bytes(32)


def _fingerprint(*secrets: Any) -> str:
    """Per-process keyed fingerprint: equal within a run (diff can
    compare), useless for offline dictionary attacks afterwards."""
    material = "\x00".join(_s(secret) for secret in secrets if _s(secret))
    if not material:
        return ""
    import hmac
    return hmac.new(_FINGERPRINT_KEY,
                    material.encode("utf-8", "replace"),
                    hashlib.sha256).hexdigest()[:12]


def _node(name: str, protocol: str, server: str, port: Any,
          transport: str = "tcp", security: str = "none",
          credential: str = "", **details: Any) -> dict[str, Any]:
    clean = {k: v for k, v in details.items()
             if v not in ("", None, [], {}, False)}
    return {
        "name": name or "<unnamed>",
        "protocol": protocol or "?",
        "server": server,
        "port": _port(port),
        "transport": transport or "tcp",
        "security": security or "none",
        "credential": credential,
        "details": clean,
    }


def _empty_summary(core: str) -> dict[str, Any]:
    return {
        "core": core,
        "nodes": [],
        "groups": [],
        "inbounds": [],
        "routing": {"final": "", "mode": "", "rules": []},
        "dns": {"servers": [], "final": "", "mode": "",
                "fakeip": False, "fakeip_range": "", "rules": []},
        "modes": [],
        "features": {},
        "notes": [],
    }


# --------------------------------------------------------------------------- #
# Per-core summarisers
# --------------------------------------------------------------------------- #

_PROXY_TYPES = {"vless", "vmess", "trojan", "shadowsocks", "ss",
                "hysteria2", "hy2", "tuic", "wireguard", "socks",
                "http", "ssh", "anytls", "shadowtls", "hysteria",
                "snell", "mieru", "sudoku", "masque", "trusttunnel"}


def _sing_rule_text(rule: dict[str, Any], dns: bool = False) -> str:
    target = _s(rule.get("server") if dns else rule.get("outbound"))
    action = _s(rule.get("action"))
    if action and not target:
        target = action
    matchers = []
    for key in ("clash_mode", "domain", "domain_suffix",
                "domain_keyword", "domain_regex", "rule_set",
                "ip_cidr", "ip_is_private", "geoip", "geosite",
                "port", "port_range", "network", "protocol",
                "process_name", "package_name", "query_type",
                "inbound", "auth_user", "wifi_ssid", "invert"):
        if key in rule and rule[key] not in (None, "", [], False):
            values = ["true" if v is True else "false" if v is False
                      else v for v in _strs(rule[key])]
            matchers.append(f"{key}={','.join(values) if values else 'true'}")
    if _s(rule.get("type")) == "logical":
        matchers.append(
            f"logical={_s(rule.get('mode')) or 'and'}"
            f"({len(_dicts(rule.get('rules')))} sub-rules)")
    left = " ".join(matchers) if matchers else "everything"
    return f"{left} -> {target or '(default action)'}"


def _summarize_singbox(cfg: dict[str, Any], out: dict[str, Any]) -> None:
    for item in _dicts(cfg.get("outbounds")) + _dicts(cfg.get("endpoints")):
        otype = _s(item.get("type")).lower()
        tag = _s(item.get("tag"))
        if otype in ("selector", "urltest"):
            out["groups"].append({
                "name": tag or "<unnamed>", "type": otype,
                "members": _strs(item.get("outbounds")),
                "default": _s(item.get("default"))})
        elif otype in _PROXY_TYPES:
            tls = _dict(item.get("tls"))
            reality = _dict(tls.get("reality"))
            security = ("reality" if reality.get("enabled")
                        else "tls" if tls.get("enabled") else "none")
            if otype in ("trojan", "hysteria2", "tuic") \
                    and security == "none":
                security = "tls"
            transport = _s(_dict(item.get("transport")).get("type")) \
                or "tcp"
            out["nodes"].append(_node(
                tag, "ss" if otype == "shadowsocks" else otype,
                _s(item.get("server")), item.get("server_port"),
                transport, security,
                _fingerprint(item.get("uuid"), item.get("password"),
                             item.get("private_key")),
                sni=_s(tls.get("server_name")), flow=_s(item.get("flow")),
                method=_s(item.get("method")),
                detour=_s(item.get("detour"))))
    for item in _dicts(cfg.get("inbounds")):
        out["inbounds"].append({
            "name": _s(item.get("tag")) or "<unnamed>",
            "type": _s(item.get("type")) or "?",
            "listen": _s(item.get("listen")),
            "port": _port(item.get("listen_port"))})
        if _s(item.get("type")).lower() == "tun":
            out["features"]["tun"] = True
    route = _dict(cfg.get("route"))
    out["routing"]["final"] = _s(route.get("final"))
    out["routing"]["rules"] = [
        _sing_rule_text(rule) for rule in _dicts(route.get("rules"))]
    dns = _dict(cfg.get("dns"))
    for server in _dicts(dns.get("servers")):
        kind = _s(server.get("type")).lower()
        if not kind:                       # legacy address form
            address = _s(server.get("address"))
            kind = address.split("://")[0] if "://" in address else "udp"
            label = f"{_s(server.get('tag'))}: {kind} {address}"
        else:
            label = f"{_s(server.get('tag'))}: {kind}"
            if _s(server.get("server")):
                label += f" {_s(server.get('server'))}"
        if _s(server.get("detour")):
            label += f" via {_s(server.get('detour'))}"
        out["dns"]["servers"].append(label)
        if kind == "fakeip":
            out["dns"]["fakeip"] = True
            out["dns"]["fakeip_range"] = _s(server.get("inet4_range"))
    out["dns"]["final"] = _s(dns.get("final"))
    out["dns"]["rules"] = [
        _sing_rule_text(rule, dns=True)
        for rule in _dicts(dns.get("rules"))]
    modes = {_s(rule.get("clash_mode"))
             for rule in _dicts(route.get("rules"))
             + _dicts(dns.get("rules")) if _s(rule.get("clash_mode"))}
    experimental = _dict(cfg.get("experimental"))
    clash_api = _dict(experimental.get("clash_api"))
    if clash_api:
        out["features"]["clash_api"] = True
        if _s(clash_api.get("default_mode")):
            modes.add(_s(clash_api.get("default_mode")))
    if _dict(experimental.get("cache_file")).get("enabled"):
        out["features"]["cache_file"] = True
    out["modes"] = sorted(modes)


def _summarize_mihomo(cfg: dict[str, Any], out: dict[str, Any]) -> None:
    for item in _dicts(cfg.get("proxies")):
        ptype = _s(item.get("type")).lower()
        if ptype not in _PROXY_TYPES and ptype not in ("ssr",):
            continue
        reality = _dict(item.get("reality-opts"))
        security = ("reality" if reality
                    else "tls" if item.get("tls")
                    or ptype in ("trojan", "hysteria2", "hy2", "tuic")
                    else "none")
        out["nodes"].append(_node(
            _s(item.get("name")), "ss" if ptype == "shadowsocks" else ptype,
            _s(item.get("server")), item.get("port"),
            _s(item.get("network")) or "tcp", security,
            _fingerprint(item.get("uuid"), item.get("password"),
                         item.get("private-key")),
            sni=_s(item.get("servername") or item.get("sni")),
            flow=_s(item.get("flow")), method=_s(item.get("cipher")),
            plugin=_s(item.get("plugin"))))
    for group in _dicts(cfg.get("proxy-groups")):
        out["groups"].append({
            "name": _s(group.get("name")) or "<unnamed>",
            "type": _s(group.get("type")) or "?",
            "members": _strs(group.get("proxies")),
            "default": ""})
    for key, label in (("mixed-port", "mixed"), ("port", "http"),
                       ("socks-port", "socks"), ("redir-port", "redir"),
                       ("tproxy-port", "tproxy")):
        if _port(cfg.get(key)):
            out["inbounds"].append({
                "name": label, "type": label,
                "listen": _s(cfg.get("bind-address")) or "*",
                "port": _port(cfg.get(key))})
    tun = _dict(cfg.get("tun"))
    if tun.get("enable"):
        out["features"]["tun"] = True
        out["inbounds"].append({"name": "tun", "type": "tun",
                                "listen": "", "port": None})
    if _s(cfg.get("external-controller")):
        out["features"]["clash_api"] = True
    out["routing"]["mode"] = _s(cfg.get("mode")).lower() or "rule"
    out["modes"] = [out["routing"]["mode"]]
    out["routing"]["rules"] = [_s(rule) for rule in _list(cfg.get("rules"))
                               if _s(rule)]
    dns = _dict(cfg.get("dns"))
    out["dns"]["mode"] = _s(dns.get("enhanced-mode"))
    out["dns"]["fakeip"] = out["dns"]["mode"] == "fake-ip"
    out["dns"]["fakeip_range"] = _s(dns.get("fake-ip-range"))
    for key in ("nameserver", "default-nameserver",
                "proxy-server-nameserver", "direct-nameserver",
                "fallback"):
        for server in _strs(dns.get(key)):
            out["dns"]["servers"].append(f"{key}: {server}")
    policy = _dict(dns.get("nameserver-policy"))
    for matcher in sorted(policy, key=str):
        servers = ",".join(_strs(policy[matcher]))
        out["dns"]["rules"].append(f"{matcher} -> {servers}")


def _xray_rule_text(rule: dict[str, Any]) -> str:
    target = _s(rule.get("outboundTag")) or (
        f"balancer:{_s(rule.get('balancerTag'))}"
        if _s(rule.get("balancerTag")) else "")
    matchers = []
    for key in ("domain", "ip", "port", "network", "protocol",
                "inboundTag", "user", "process"):
        if rule.get(key) not in (None, "", []):
            values = _strs(rule[key])
            matchers.append(f"{key}={','.join(values)}")
    left = " ".join(matchers) if matchers else "everything"
    return f"{left} -> {target or '(first outbound)'}"


def _summarize_xray(cfg: dict[str, Any], out: dict[str, Any]) -> None:
    for item in _dicts(cfg.get("outbounds")):
        protocol = _s(item.get("protocol")).lower()
        if protocol not in ("vless", "vmess", "trojan", "shadowsocks",
                            "socks", "http", "wireguard"):
            continue
        settings = _dict(item.get("settings"))
        stream = _dict(item.get("streamSettings"))
        security = _s(stream.get("security")).lower() or "none"
        if protocol == "trojan" and security == "none":
            security = "tls"
        entries = _dicts(settings.get("vnext")) \
            or _dicts(settings.get("servers"))
        if not entries and settings.get("address"):
            entries = [settings]
        for entry in entries or [{}]:
            users = _dicts(entry.get("users")) or [{}]
            for user in users:
                out["nodes"].append(_node(
                    _s(item.get("tag")),
                    "ss" if protocol == "shadowsocks" else protocol,
                    _s(entry.get("address")), entry.get("port"),
                    _s(stream.get("network")) or "tcp", security,
                    _fingerprint(user.get("id"), entry.get("password")),
                    sni=_s(_dict(stream.get("tlsSettings"))
                           .get("serverName")
                           or _dict(stream.get("realitySettings"))
                           .get("serverName")),
                    flow=_s(user.get("flow") or entry.get("flow")),
                    method=_s(entry.get("method"))))
    routing = _dict(cfg.get("routing"))
    for balancer in _dicts(routing.get("balancers")):
        out["groups"].append({
            "name": _s(balancer.get("tag")) or "<unnamed>",
            "type": "balancer",
            "members": _strs(balancer.get("selector")),
            "default": _s(balancer.get("fallbackTag"))})
    for item in _dicts(cfg.get("inbounds")):
        out["inbounds"].append({
            "name": _s(item.get("tag")) or "<unnamed>",
            "type": _s(item.get("protocol")) or "?",
            "listen": _s(item.get("listen")),
            "port": _port(item.get("port"))})
        if _dict(item.get("sniffing")).get("enabled"):
            out["features"]["sniff"] = True
    out["routing"]["mode"] = _s(routing.get("domainStrategy"))
    out["routing"]["rules"] = [
        _xray_rule_text(rule) for rule in _dicts(routing.get("rules"))]
    dns = _dict(cfg.get("dns"))
    for server in _list(dns.get("servers")):
        if isinstance(server, dict):
            label = _s(server.get("address"))
            domains = ",".join(_strs(server.get("domains")))
            if domains:
                out["dns"]["rules"].append(f"{domains} -> {label}")
            out["dns"]["servers"].append(label)
        elif _s(server):
            out["dns"]["servers"].append(_s(server))
            if _s(server) == "fakedns":
                out["dns"]["fakeip"] = True
    if cfg.get("fakedns"):
        out["dns"]["fakeip"] = True
        pools = _dicts(cfg.get("fakedns"))
        if pools:
            out["dns"]["fakeip_range"] = _s(pools[0].get("ipPool"))


def _summarize_other(core: str, cfg: dict[str, Any],
                     out: dict[str, Any]) -> None:
    """Basic summary for hysteria2/tuic/wireguard/shadowsocks."""
    if core == "hysteria2":
        if _s(cfg.get("server")):
            out["nodes"].append(_node(
                "hysteria2", "hysteria2", _s(cfg.get("server")).rsplit(
                    ":", 1)[0], _s(cfg.get("server")).rsplit(":", 1)[-1],
                "quic", "tls", _fingerprint(cfg.get("auth")),
                sni=_s(_dict(cfg.get("tls")).get("sni"))))
            for key in ("socks5", "http"):
                section = _dict(cfg.get(key))
                if section.get("listen"):
                    out["inbounds"].append({
                        "name": key, "type": key,
                        "listen": _s(section.get("listen")),
                        "port": _port(_s(section.get("listen"))
                                      .rsplit(":", 1)[-1])})
        else:
            out["notes"].append("server-side hysteria2 config")
            out["inbounds"].append({
                "name": "hysteria2", "type": "hysteria2",
                "listen": _s(cfg.get("listen")),
                "port": _port(_s(cfg.get("listen")).rsplit(":", 1)[-1])})
    elif core == "tuic":
        relay = _dict(cfg.get("relay"))
        if relay:
            out["nodes"].append(_node(
                "tuic", "tuic", _s(relay.get("server")),
                relay.get("port"), "quic", "tls",
                _fingerprint(relay.get("uuid"), relay.get("password")),
                sni=_s(relay.get("server_name"))))
            local = _dict(cfg.get("local"))
            if local:
                out["inbounds"].append({
                    "name": "local", "type": "socks5",
                    "listen": _s(local.get("ip")),
                    "port": _port(local.get("port"))})
        else:
            out["notes"].append("server-side tuic config")
    elif core == "wireguard":
        peers = cfg.get("Peer")
        for peer in _dicts(peers) or ([_dict(peers)] if peers else []):
            endpoint = _s(peer.get("Endpoint"))
            out["nodes"].append(_node(
                "wireguard", "wireguard",
                endpoint.rsplit(":", 1)[0] if ":" in endpoint else endpoint,
                endpoint.rsplit(":", 1)[-1] if ":" in endpoint else None,
                "udp", "wireguard",
                _fingerprint(peer.get("PublicKey")),
                allowed_ips=_s(peer.get("AllowedIPs"))))
        iface = _dict(cfg.get("Interface"))
        if iface:
            out["inbounds"].append({
                "name": "interface", "type": "wireguard",
                "listen": _s(iface.get("Address")),
                "port": _port(iface.get("ListenPort"))})
            if _s(iface.get("DNS")):
                out["dns"]["servers"].append(
                    f"interface DNS: {_s(iface.get('DNS'))}")
    elif core == "shadowsocks":
        servers = _dicts(cfg.get("servers")) or [cfg]
        for server in servers:
            if _s(server.get("server")):
                out["nodes"].append(_node(
                    _s(server.get("remarks")) or "shadowsocks", "ss",
                    _s(server.get("server")), server.get("server_port"),
                    _s(server.get("mode")) or "tcp+udp", "none",
                    _fingerprint(server.get("password")),
                    method=_s(server.get("method"))))
        if _port(cfg.get("local_port")):
            out["inbounds"].append({
                "name": "local", "type": "socks5",
                "listen": _s(cfg.get("local_address")),
                "port": _port(cfg.get("local_port"))})


_SUMMARIZERS = {
    "sing-box": _summarize_singbox,
    "mihomo": _summarize_mihomo,
    "xray": _summarize_xray,
    "v2ray": _summarize_xray,
}


def summarize_config(config: Any, core: str = "auto") -> dict[str, Any]:
    """Secret-free semantic summary of a parsed config. Never raises."""
    if core == "auto":
        try:
            from .cores import detect_core
            core = detect_core(config)
        except Exception:  # noqa: BLE001
            core = "sing-box"
    out = _empty_summary(core)
    if not isinstance(config, dict):
        out["notes"].append("top-level config is not an object")
        return _finish(out)
    try:
        summarizer = _SUMMARIZERS.get(core)
        if summarizer is not None:
            summarizer(config, out)
        else:
            _summarize_other(core, config, out)
    except Exception:  # noqa: BLE001 - explain must not crash
        out["notes"].append("part of this config could not be summarised")
    return _finish(out)


def _finish(out: dict[str, Any]) -> dict[str, Any]:
    out["counts"] = {
        "nodes": len(out["nodes"]),
        "groups": len(out["groups"]),
        "inbounds": len(out["inbounds"]),
        "route_rules": len(out["routing"]["rules"]),
        "dns_servers": len(out["dns"]["servers"]),
        "dns_rules": len(out["dns"]["rules"]),
    }
    return out


# --------------------------------------------------------------------------- #
# Plain-language rendering (en / 简体中文)
# --------------------------------------------------------------------------- #

_T = {
    "en": {
        "title": "What this {core} config does",
        "overview": "{nodes} proxy node(s), {groups} group(s), "
                    "{inbounds} inbound(s), {route_rules} routing "
                    "rule(s), {dns_servers} DNS server(s).",
        "nodes": "Proxy nodes (where proxied traffic goes)",
        "groups": "Groups (pick among nodes)",
        "inbounds": "Inbounds (how traffic enters)",
        "routing": "Routing (which traffic goes where)",
        "dns": "DNS (how names are resolved)",
        "modes": "Modes",
        "notes": "Notes",
        "none": "  (none)",
        "more": "  ... and {n} more",
        "default": "default",
        "members": "members",
        "final_proxy": "Anything no rule matches goes to '{final}' "
                       "(the proxy path).",
        "final_direct": "Anything no rule matches goes DIRECT, "
                        "without the proxy — unmatched traffic leaks "
                        "by default.",
        "final_other": "Anything no rule matches goes to '{final}'.",
        "no_final": "No final/default outbound is set; unmatched "
                    "traffic falls back to the first outbound.",
        "mode_global": "Mode is GLOBAL: everything goes through the "
                       "proxy, rules are ignored.",
        "mode_direct": "Mode is DIRECT: everything bypasses the proxy.",
        "mode_rule": "Mode is RULE: rules decide per destination.",
        "mode_other": "Mode: {mode}.",
        "clash_modes": "Clash modes present: {modes}. Switching mode "
                       "changes routing and DNS together.",
        "fakeip": "FakeIP is on ({range}): DNS answers are placeholder "
                  "addresses, so the real destination is decided at "
                  "connection time and DNS cannot leak the lookup.",
        "fakeip_no_range": "FakeIP is on: DNS answers are placeholder "
                           "addresses, decided at connection time.",
        "no_fakeip": "FakeIP is off: DNS returns real addresses.",
        "dns_final": "Default DNS server: {final}.",
        "dns_encrypted": "DNS servers look encrypted (HTTPS/TLS/QUIC).",
        "dns_plaintext": "At least one DNS server looks like plaintext "
                         "UDP/TCP — lookups may be visible on the wire "
                         "unless it is tunnelled through the proxy.",
        "split": "Split routing is present: some destinations (e.g. "
                 "CN/private/Apple) go direct, the rest via proxy.",
        "tun": "A TUN inbound captures traffic system-wide.",
        "clash_api": "A Clash API controller is exposed for switching "
                     "nodes/modes.",
        "server_side": "This looks like a server-side config.",
    },
    "zh": {
        "title": "这个 {core} 配置是做什么的",
        "overview": "{nodes} 个代理节点、{groups} 个分组、"
                    "{inbounds} 个入站、{route_rules} 条路由规则、"
                    "{dns_servers} 个 DNS 服务器。",
        "nodes": "代理节点（代理流量去哪里）",
        "groups": "分组（在节点之间选择）",
        "inbounds": "入站（流量如何进入）",
        "routing": "路由（哪些流量去哪里）",
        "dns": "DNS（域名如何解析）",
        "modes": "模式",
        "notes": "备注",
        "none": "  （无）",
        "more": "  ……还有 {n} 条",
        "default": "默认",
        "members": "成员",
        "final_proxy": "没有规则命中的流量会去「{final}」（代理路径）。",
        "final_direct": "没有规则命中的流量会直连，不走代理——"
                        "未命中的流量默认会泄漏。",
        "final_other": "没有规则命中的流量会去「{final}」。",
        "no_final": "没有设置最终/默认出站；未命中的流量会落到"
                    "第一个出站。",
        "mode_global": "模式是 GLOBAL（全局）：所有流量都走代理，"
                       "规则被忽略。",
        "mode_direct": "模式是 DIRECT（直连）：所有流量都不走代理。",
        "mode_rule": "模式是 RULE（规则）：按目标逐条决定。",
        "mode_other": "模式：{mode}。",
        "clash_modes": "存在的 Clash 模式：{modes}。切换模式会同时"
                       "改变路由和 DNS。",
        "fakeip": "FakeIP 已开启（{range}）：DNS 返回的是占位地址，"
                  "真实目标在连接时才决定，DNS 查询本身不会泄漏。",
        "fakeip_no_range": "FakeIP 已开启：DNS 返回占位地址，"
                           "真实目标在连接时才决定。",
        "no_fakeip": "FakeIP 未开启：DNS 返回真实地址。",
        "dns_final": "默认 DNS 服务器：{final}。",
        "dns_encrypted": "DNS 服务器看起来是加密的（HTTPS/TLS/QUIC）。",
        "dns_plaintext": "至少有一个 DNS 服务器看起来是明文 "
                         "UDP/TCP——除非它经过代理隧道，查询可能被"
                         "旁观者看到。",
        "split": "存在分流：部分目标（如 CN/内网/Apple）直连，"
                 "其余走代理。",
        "tun": "有 TUN 入站，会接管全系统流量。",
        "clash_api": "暴露了 Clash API 控制器，可切换节点/模式。",
        "server_side": "这看起来是服务端配置。",
    },
}


def _shown(lines: list[str], items: list[str], t: dict[str, str]) -> None:
    if not items:
        lines.append(t["none"])
        return
    lines.extend(f"  - {item}" for item in items[:_MAX_SHOWN])
    if len(items) > _MAX_SHOWN:
        lines.append(t["more"].format(n=len(items) - _MAX_SHOWN))


def explain_config(config: Any, core: str = "auto",
                   lang: str = "en") -> str:
    """Plain-language summary text (en or zh). Never raises."""
    summary = summarize_config(config, core=core)
    return render_explanation(summary, lang=lang)


def render_explanation(summary: dict[str, Any], lang: str = "en") -> str:
    t = _T.get(lang, _T["en"])
    counts = summary.get("counts") or {}
    lines = [t["title"].format(core=summary.get("core", "?")),
             t["overview"].format(
                 nodes=counts.get("nodes", 0),
                 groups=counts.get("groups", 0),
                 inbounds=counts.get("inbounds", 0),
                 route_rules=counts.get("route_rules", 0),
                 dns_servers=counts.get("dns_servers", 0)),
             "", t["nodes"] + ":"]
    _shown(lines, [
        f"{n['name']}: {n['protocol']} -> {n['server']}"
        f"{':' + str(n['port']) if n['port'] else ''} "
        f"({n['transport']}, {n['security']})"
        for n in summary["nodes"]], t)
    lines += ["", t["groups"] + ":"]
    _shown(lines, [
        f"{g['name']} ({g['type']}): {t['members']} "
        f"{', '.join(g['members']) or '-'}"
        + (f"; {t['default']} {g['default']}" if g["default"] else "")
        for g in summary["groups"]], t)
    lines += ["", t["inbounds"] + ":"]
    _shown(lines, [
        f"{i['name']}: {i['type']}"
        + (f" {i['listen']}" if i["listen"] else "")
        + (f":{i['port']}" if i["port"] else "")
        for i in summary["inbounds"]], t)

    lines += ["", t["routing"] + ":"]
    routing = summary["routing"]
    mode = routing.get("mode", "")
    if summary["core"] == "mihomo" and mode:
        key = {"global": "mode_global", "direct": "mode_direct",
               "rule": "mode_rule"}.get(mode, "mode_other")
        lines.append("  " + t[key].format(mode=mode))
    elif mode:
        lines.append("  " + t["mode_other"].format(mode=mode))
    final = routing.get("final", "")
    if final:
        lowered = final.lower()
        if lowered in ("direct", "freedom"):
            lines.append("  " + t["final_direct"])
        elif lowered in ("proxy", "selector", "urltest") or any(
                g["name"] == final for g in summary["groups"]):
            lines.append("  " + t["final_proxy"].format(final=final))
        else:
            lines.append("  " + t["final_other"].format(final=final))
    elif summary["core"] in ("sing-box", "xray", "v2ray") \
            and summary["nodes"]:
        lines.append("  " + t["no_final"])
    rules_text = " ".join(routing["rules"]).lower()
    if any(marker in rules_text for marker in
           ("geosite:cn", "geoip:cn", "geosite-cn", "geoip-cn",
            "ip_is_private", "geoip,private", "apple")) \
            and "direct" in rules_text:
        lines.append("  " + t["split"])
    _shown(lines, routing["rules"], t)

    lines += ["", t["dns"] + ":"]
    dns = summary["dns"]
    if dns["fakeip"]:
        lines.append("  " + (t["fakeip"].format(range=dns["fakeip_range"])
                             if dns["fakeip_range"]
                             else t["fakeip_no_range"]))
    elif dns["servers"]:
        lines.append("  " + t["no_fakeip"])
    if dns["final"]:
        lines.append("  " + t["dns_final"].format(final=dns["final"]))
    if dns["servers"]:
        joined = " ".join(dns["servers"]).lower()
        encrypted = any(marker in joined for marker in
                        ("https", "tls", "quic", "h3", "fakeip",
                         "fakedns", "rcode", "hosts"))
        plaintext = any(marker in joined for marker in
                        (": udp", ": tcp", "udp://", "tcp://")) or (
            # mihomo: bare-IP nameserver/fallback is plaintext;
            # default-nameserver is bootstrap-only and exempt.
            summary["core"] == "mihomo" and any(
                server.split(": ", 1)[0] in ("nameserver", "fallback")
                and "://" not in server
                for server in dns["servers"]))
        if plaintext:
            lines.append("  " + t["dns_plaintext"])
        elif encrypted:
            lines.append("  " + t["dns_encrypted"])
    _shown(lines, dns["servers"], t)
    if dns["rules"]:
        _shown(lines, dns["rules"], t)

    if summary["modes"] and summary["core"] == "sing-box":
        lines += ["", t["modes"] + ":",
                  "  " + t["clash_modes"].format(
                      modes=", ".join(summary["modes"]))]
    notes = list(summary["notes"])
    if summary["features"].get("tun"):
        notes.append(t["tun"])
    if summary["features"].get("clash_api"):
        notes.append(t["clash_api"])
    if notes:
        lines += ["", t["notes"] + ":"]
        _shown(lines, notes, t)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# CLI: ai-proxy-doctor explain config [--core] [--lang] [--format]
# --------------------------------------------------------------------------- #

def build_explain_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor explain",
        description="Explain in plain language what a proxy config "
                    "does: nodes, groups, inbounds, routing, DNS and "
                    "modes. Credentials are never shown. This is not "
                    "an audit; run `ai-proxy-doctor config` for problems.")
    parser.add_argument("config", help="config path, or - for stdin")
    parser.add_argument(
        "--core", default="auto",
        choices=["auto", "sing-box", "mihomo", "xray", "hysteria2",
                 "tuic", "wireguard", "shadowsocks", "v2ray"],
        help="which core the config belongs to (default auto-detect)")
    parser.add_argument("--lang", choices=["en", "zh", "auto"],
                        default="auto",
                        help="explanation language (default auto)")
    parser.add_argument("--format", choices=["text", "json"],
                        default="text",
                        help="text (default) or the semantic summary "
                             "as JSON (credential fingerprints only)")
    return parser


def read_config_arg(source: str, core: str) -> tuple[Any, str | None, str]:
    """Shared explain/diff file loading. Returns (config, error, core)."""
    from .cli import parse_config_text, read_config_bytes

    try:
        raw = read_config_bytes(source)
        text = raw.decode("utf-8-sig")
    except (OSError, ValueError) as exc:
        return None, (f"cannot read {source}: "
                      f"{getattr(exc, 'strerror', None) or exc}"), core
    except UnicodeDecodeError as exc:
        return None, (f"cannot read {source}: not valid UTF-8 "
                      f"({exc.reason} at byte {exc.start})"), core
    return parse_config_text(text, core, source=source)


def explain_main(argv: list[str] | None = None) -> int:
    from .cli import resolve_lang

    args = build_explain_parser().parse_args(argv)
    config, error, resolved = read_config_arg(args.config, args.core)
    if error is not None:
        if args.format == "json":
            print(json.dumps({"ok": False, "error": error},
                             ensure_ascii=False))
        else:
            print(f"ai-proxy-doctor explain: {error}", file=sys.stderr)
        return 2
    summary = summarize_config(config, core=resolved)
    if args.format == "json":
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(
            render_explanation(summary, lang=resolve_lang(args.lang)))
    return 0
