"""Cross-core conversion: sing-box <-> mihomo <-> Xray via the Node model.

``ai-proxy-doctor convert config --to mihomo`` extracts every proxy node
(vless/vmess/trojan/ss/hysteria2/tuic) from a sing-box, mihomo or Xray
config into the unified :class:`~ai_proxy_doctor.generate.Node` model,
regenerates a config for the target core with the generator's verified
template, and emits it only when the doctor audit reports 0 errors.

What conversion means, exactly (no silent loss):

* Nodes are preserved: protocol, server, port, credentials, transport,
  TLS/Reality parameters, and protocol extras (obfs, port hopping,
  congestion control, plugins, ...) round-trip through the model.
* Routing/DNS/inbounds are NOT translated rule-by-rule; the target gets
  the generator template for the chosen profile/platform (split/global/
  minimal), which is the part the doctor can verify. The CLI says so on
  stderr, and ``ConvertResult.warnings`` repeats it.
* Anything that cannot be represented is never dropped quietly:
  unsupported outbounds/proxies (WireGuard, socks, anytls, ...) are
  listed in ``skipped``; fields the target template cannot carry
  (Reality spiderX outside Xray, packet-encoding into Xray, ...) are
  listed in ``warnings``; combinations that would produce a *broken*
  node (hysteria2/tuic into Xray, xhttp into sing-box, ss plugins into
  Xray, insecure TLS anywhere) fail with :class:`ConvertError` and
  nothing is emitted.

The converted config contains node secrets; treat it like the source.
Error/warning text never contains credential values.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .checks import Finding, Severity, score_findings
from .generate import (
    CORES, PLATFORMS, PROFILES, GenerateError, Node, _node_from_clash,
    _node_from_singbox, _nodes_from_xray, _write_output,
    generate_and_verify,
)

TARGET_CORES = CORES                     # sing-box | mihomo | xray | quantumultx
SOURCE_CORES = CORES                     # same, as sources

# Outbound/proxy types that are structure, not nodes: dropping them is
# the template's job, not a loss worth reporting per-item.
_STRUCTURAL = {
    "direct", "block", "reject", "selector", "urltest", "fallback",
    "load-balance", "relay", "freedom", "blackhole", "dns", "loopback",
    "compatible", "pass", "reject-drop",
}
# Fields whose presence means behaviour the Node model does not carry.
_LOSSY_FIELDS = {
    "detour": "detour chain",
    "dialer-proxy": "dialer-proxy chain",
    "multiplex": "multiplex settings",
    "smux": "smux settings",
    "mux": "mux settings",
    "bind_interface": "bind_interface",
    "routing_mark": "routing_mark",
    "domain_resolver": "per-outbound domain_resolver",
    "proxySettings": "proxySettings chain",
    "sockopt": "sockopt settings",
}


class ConvertError(ValueError):
    """Conversion cannot be done faithfully; message is secret-free."""


@dataclass
class ConvertResult:
    text: str
    source_core: str
    target_core: str
    profile: str
    platform: str
    nodes: list[Node]
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return score_findings(self.findings)

    def summary(self) -> dict[str, Any]:
        """Secret-free machine summary (no node credentials)."""
        counts = {sev.value: sum(1 for f in self.findings
                                  if f.severity is sev)
                  for sev in Severity}
        return {
            "ok": counts["error"] == 0,
            "from": self.source_core,
            "to": self.target_core,
            "profile": self.profile,
            "platform": self.platform,
            "nodes": len(self.nodes),
            "node_protocols": [n.protocol for n in self.nodes],
            "score": self.score,
            "summary": counts,
            "warnings": list(self.warnings),
            "skipped": list(self.skipped),
        }


def _dicts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _label(item: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.encode("utf-8", "backslashreplace") \
                .decode("utf-8").strip()[:64]
    return "<unnamed>"


def _lossy_warnings(item: dict[str, Any], label: str,
                    warnings: list[str]) -> None:
    for key, description in _LOSSY_FIELDS.items():
        if item.get(key) not in (None, "", {}, []):
            warnings.append(
                f"{label}: {description} ({key}) is not carried by "
                "conversion and was dropped")
    tls = item.get("tls")
    if isinstance(tls, dict) and any(
            tls.get(k) for k in ("certificate", "certificate_path",
                                 "key", "key_path", "ech")):
        warnings.append(
            f"{label}: custom TLS certificate/ECH settings are not "
            "carried by conversion and were dropped")


def extract_nodes(config: Any, core: str) -> tuple[list[Node], list[str],
                                                   list[str]]:
    """Config dict -> (nodes, skipped, warnings) for a source core.

    Raises ConvertError when a recognised proxy node is malformed or
    no usable nodes exist. Unknown/structural entries are skipped with
    a note, never silently.
    """
    if core not in SOURCE_CORES:
        raise ConvertError(
            f"cannot convert from {core!r} (expected one of: "
            f"{', '.join(SOURCE_CORES)}); other cores have no node "
            "model here — generate from a share link instead")
    if not isinstance(config, dict):
        raise ConvertError("config is not an object; nothing to convert")
    nodes: list[Node] = []
    skipped: list[str] = []
    warnings: list[str] = []
    try:
        if core == "sing-box":
            items = _dicts(config.get("outbounds")) \
                + _dicts(config.get("endpoints"))
            for item in items:
                otype = str(item.get("type", "")).lower()
                node = _node_from_singbox(item)
                if node is None:
                    if otype not in _STRUCTURAL:
                        skipped.append(
                            f"outbound {_label(item, 'tag')} "
                            f"(type {otype or '?'}) is not a convertible "
                            "proxy node")
                    continue
                _lossy_warnings(item, f"node {node.name or otype}",
                                warnings)
                nodes.append(node)
        elif core == "mihomo":
            for item in _dicts(config.get("proxies")):
                ptype = str(item.get("type", "")).lower()
                node = _node_from_clash(item)
                if node is None:
                    if ptype not in _STRUCTURAL:
                        skipped.append(
                            f"proxy {_label(item, 'name')} "
                            f"(type {ptype or '?'}) is not a convertible "
                            "proxy node")
                    continue
                _lossy_warnings(item, f"node {node.name or ptype}",
                                warnings)
                nodes.append(node)
            providers = config.get("proxy-providers")
            if isinstance(providers, dict) and providers:
                skipped.append(
                    "proxy-providers are remote subscriptions and are "
                    "not converted; convert the provider content "
                    "itself, or use generate --from <url>")
        elif core == "quantumultx":
            from .generate import parse_node_line
            for entry in config.get("sections", {}).get(
                    "server_local", []):
                node = parse_node_line(entry.get("raw", ""))
                if node is not None:
                    if node.security == "reality" and not node.sni:
                        node.sni = node.host
                    nodes.append(node)
            if config.get("sections", {}).get("server_remote"):
                skipped.append(
                    "server_remote subscriptions are not converted; "
                    "convert the subscription content itself, or use "
                    "generate --from <url>")
        else:  # xray
            for item in _dicts(config.get("outbounds")):
                protocol = str(item.get("protocol", "")).lower()
                extracted = _nodes_from_xray(item)
                if not extracted:
                    if protocol not in _STRUCTURAL:
                        skipped.append(
                            f"outbound {_label(item, 'tag')} "
                            f"(protocol {protocol or '?'}) is not a "
                            "convertible proxy node")
                    continue
                for node in extracted:
                    _lossy_warnings(item, f"node {node.name or protocol}",
                                    warnings)
                nodes.extend(extracted)
    except GenerateError as exc:
        raise ConvertError(str(exc)) from None
    except Exception:  # noqa: BLE001 - fuzz-proofing boundary
        raise ConvertError(
            f"{core} config could not be read as proxy nodes") from None
    if not nodes:
        raise ConvertError(
            f"no convertible proxy nodes found in {core} config "
            "(expected vless/vmess/trojan/ss/hysteria2/tuic nodes)")
    return nodes, skipped, warnings


def _target_warnings(nodes: list[Node], target: str) -> list[str]:
    """Fields the target template cannot carry (cosmetic, not breaking)."""
    warnings: list[str] = []
    for node in nodes:
        label = f"node {node.name or node.protocol}"
        if node.reality_spider_x and target != "xray":
            warnings.append(
                f"{label}: Reality spiderX is Xray-only and was dropped")
        if node.packet_encoding and target == "xray":
            warnings.append(
                f"{label}: packet-encoding is not carried into Xray "
                "and was dropped")
        if node.header_type and target != "xray":
            warnings.append(
                f"{label}: tcp header camouflage "
                f"({node.header_type}) is Xray-only and was dropped")
        if node.pin_sha256 and target == "xray":
            warnings.append(
                f"{label}: certificate pin is not carried into Xray "
                "and was dropped")
        if node.pin_sha256 and target == "mihomo" \
                and node.protocol != "hysteria2":
            warnings.append(
                f"{label}: certificate pin is only carried for "
                "hysteria2 in mihomo and was dropped")
        if node.hop_interval and node.protocol == "hysteria2" \
                and not node.ports:
            warnings.append(
                f"{label}: hop interval without port hopping has no "
                "effect and was dropped")
    return warnings


def convert_config(config: Any, target: str, source_core: str = "auto",
                   profile: str = "split",
                   platform: str = "desktop") -> ConvertResult:
    """Convert a parsed config to ``target`` core; verify 0 errors.

    ``source_core="auto"`` detects from structure. Raises ConvertError
    (secret-free) when conversion would be unfaithful or the generated
    config fails the doctor audit — nothing is emitted then.
    """
    if target not in TARGET_CORES:
        raise ConvertError(
            f"unknown target core {target!r} (expected one of: "
            f"{', '.join(TARGET_CORES)})")
    if profile not in PROFILES:
        raise ConvertError(f"unknown profile {profile!r} "
                           f"(expected {', '.join(PROFILES)})")
    if platform not in PLATFORMS:
        raise ConvertError(f"unknown platform {platform!r} "
                           f"(expected {', '.join(PLATFORMS)})")
    if source_core == "auto":
        from .cores import detect_core
        source_core = detect_core(config)
    nodes, skipped, warnings = extract_nodes(config, source_core)
    warnings = warnings + _target_warnings(nodes, target)
    warnings.append(
        "routing/DNS/inbounds were regenerated from the verified "
        f"{profile} template, not translated rule-by-rule; review "
        "them before use")
    try:
        text, findings = generate_and_verify(
            nodes, core=target, profile=profile, platform=platform)
    except GenerateError as exc:
        raise ConvertError(str(exc)) from None
    return ConvertResult(
        text=text, source_core=source_core, target_core=target,
        profile=profile, platform=platform, nodes=nodes,
        findings=findings, warnings=warnings, skipped=skipped)


def convert_text(text: str, target: str, source_core: str = "auto",
                 profile: str = "split",
                 platform: str = "desktop") -> ConvertResult:
    """Convert config text (JSON/JSONC or mihomo YAML)."""
    from .cli import parse_config_text

    config, error, resolved = parse_config_text(
        text, source_core, source="<convert>")
    if error is not None:
        raise ConvertError(error)
    return convert_config(config, target, source_core=resolved,
                          profile=profile, platform=platform)


# --------------------------------------------------------------------------- #
# CLI: ai-proxy-doctor convert config --to <core> [...]
# --------------------------------------------------------------------------- #

def build_convert_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-proxy-doctor convert",
        description=(
            "Convert a sing-box/mihomo/Xray config to another core via "
            "the unified node model (vless/vmess/trojan/ss/hysteria2/"
            "tuic). Nodes are preserved; routing/DNS/inbounds are "
            "regenerated from the verified template for the profile "
            "(not translated rule-by-rule). Output is emitted only if "
            "it passes the doctor audit with 0 errors. The output "
            "contains node secrets; treat it as a credential."))
    parser.add_argument("config", help="source config path, or - for stdin")
    parser.add_argument("--to", required=True, choices=TARGET_CORES,
                        help="target core")
    parser.add_argument("--from", dest="source_core", default="auto",
                        choices=("auto", *SOURCE_CORES),
                        help="source core (default auto-detect)")
    parser.add_argument("--profile", choices=PROFILES, default="split",
                        help="template profile (default split)")
    parser.add_argument("--platform", choices=PLATFORMS,
                        default="desktop",
                        help="template platform (default desktop)")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text",
                        help="text: config on stdout, summary on "
                             "stderr; json: one envelope with the "
                             "config text and secret-free summary")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the converted config to FILE "
                             "(mode 0600) instead of stdout")
    return parser


def convert_main(argv: list[str] | None = None) -> int:
    args = build_convert_parser().parse_args(argv)
    try:
        from .cli import read_config_bytes
        raw = read_config_bytes(args.config)
        text = raw.decode("utf-8-sig")
    except (OSError, ValueError) as exc:
        print(f"ai-proxy-doctor convert: cannot read {args.config}: "
              f"{getattr(exc, 'strerror', None) or exc}", file=sys.stderr)
        return 2
    except UnicodeDecodeError as exc:
        print(f"ai-proxy-doctor convert: cannot read {args.config}: not "
              f"valid UTF-8 ({exc.reason} at byte {exc.start})",
              file=sys.stderr)
        return 2
    try:
        result = convert_text(text, args.to,
                              source_core=args.source_core,
                              profile=args.profile,
                              platform=args.platform)
    except ConvertError as exc:
        if args.format == "json":
            print(json.dumps({"ok": False, "error": str(exc)},
                             ensure_ascii=False))
        else:
            print(f"ai-proxy-doctor convert: {exc}", file=sys.stderr)
        return 2
    if args.output:
        try:
            _write_output(args.output, result.text)
        except OSError as exc:
            print(f"ai-proxy-doctor convert: cannot write output "
                  f"({exc.strerror or exc})", file=sys.stderr)
            return 2
    if args.format == "json":
        payload = result.summary()
        if not args.output:
            payload["config"] = result.text
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if not args.output:
            sys.stdout.write(result.text)
        summary = result.summary()
        print(f"ai-proxy-doctor convert: {result.source_core} -> "
              f"{result.target_core} profile={result.profile} "
              f"platform={result.platform} "
              f"nodes={len(result.nodes)} score={result.score}/100 "
              f"errors=0 warnings={summary['summary']['warn']} "
              f"info={summary['summary']['info']}"
              + ("" if args.output
                 else " (config on stdout contains secrets)"),
              file=sys.stderr)
        for skipped in result.skipped:
            print(f"  skipped: {skipped}", file=sys.stderr)
        for warning in result.warnings:
            print(f"  warning: {warning}", file=sys.stderr)
        for finding in result.findings:
            if finding.severity is Severity.WARN:
                print(f"  audit warning {finding.code} at "
                      f"{finding.path or '-'}", file=sys.stderr)
    return 0
