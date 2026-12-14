# False-positive review (v0.4.1 hardening)

Method: for every check, construct a plausible legitimate config (official-doc style, minimal/server-side, airport/subscription style, legacy format) that might trigger it. Where it over-fired, the check was tightened or downgraded, with a regression test in `tests/test_fuzz.py` (FalsePositiveRegressionTest) or the existing suite. Field names/defaults for the riskiest areas were cross-checked against sing-box.sagernet.org (clash-api, dns, dns/rule_action, route/rule_action, inbound/tun, migration) on 2026-12-14.

## Verified against official docs

- `default_mode` has no direct effect; effect comes from `clash_mode` rule items in route/DNS rules. `Rule` is the empty default.
- DNS `strategy` values: prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only.
- `independent_cache` deprecated in 1.14, removed in 1.16; cache always keys by transport. Recommending it was wrong.
- `cache_capacity` below 1024 is ignored.
- `domain_suffix: [".cn"]` is the documented example style — leading dot is correct, not a mistake.
- Route final actions: route, bypass, reject, hijack-dns; non-final: route-options, sniff, resolve. DNS actions include route, reject, predefined, respond, evaluate (non-final).
- Legacy DNS server format deprecated 1.12, removed 1.14; still parsed here for older configs.
- `route.final` empty = first outbound. Listen default 127.0.0.1. Selector with no members is a startup error.

## Unverified assumptions (downgraded, not asserted)

- Clash mode name matching case-sensitivity: docs silent → info only.
- FakeIP inet4_range default when omitted: docs silent → info only.
- FakeIP response TTL default: docs silent → fakeip-ttl-long stays info.
- Outbound server-domain bootstrap resolver when no domain_resolver: message says 'can leak', warn only.
- cache_file enabled default: only noted when FakeIP is in use, info only.

## Removed checks

- `route/domain-suffix-leading-dot` — WRONG: official docs use domain_suffix ".cn" — leading dot is intended style. **Action:** Check removed.
- `dns/domain-suffix-leading-dot` — WRONG: same official ".cn" style in DNS rules. **Action:** Check removed.
- `dns/no-independent-cache` — WRONG for 1.14+: independent_cache deprecated, cache always per-transport; recommending it is bad advice. **Action:** Check removed.
- `dns/independent-cache-single-server` — Moot after deprecation. **Action:** Check removed.

## Per-check verdicts

| Check | Verdict | Action |
|---|---|---|
| `clash/api-no-controller` | Kept. Mode pair/direction logic verified against official clash-api + rule docs; remaining cases are genuine incoherence. | None. |
| `clash/default-direct` | Kept. Mode pair/direction logic verified against official clash-api + rule docs; remaining cases are genuine incoherence. | None. |
| `clash/default-mode-no-rules` | FP: `default_mode: Rule` + no clash_mode rules is the normal selector/dashboard-only setup; official docs say default_mode has no direct effect. | Only flag non-Rule defaults with no rules. |
| `clash/direct-dns-via-proxy` | FP risk: detour is a selector whose current pick may be direct. | Group detour downgraded error→warn. |
| `clash/direct-route-no-dns` | FP risk: dns.final already direct and no split rules. | Suppressed when final is direct and no split DNS rules. |
| `clash/direct-route-proxy` | FP risk: target is a selector that may currently select direct. | Group target downgraded error→warn. |
| `clash/dns-mode-no-route` | FP risk: route.final already matches mode direction and no split route rules. | Suppressed in that case. |
| `clash/fakeip-direct-conflict` | Kept. Mode pair/direction logic verified against official clash-api + rule docs; remaining cases are genuine incoherence. | None. |
| `clash/global-dns-via-direct` | Overstated: DoH/DoT detoured direct is encrypted; only resolver sees IP. | Encrypted-direct downgraded error→warn; plaintext/local stays error. |
| `clash/global-route-direct` | Kept. Mode pair/direction logic verified against official clash-api + rule docs; remaining cases are genuine incoherence. | None. |
| `clash/global-route-no-dns` | FP risk: dns.final is proxied/FakeIP and no split rules. | Suppressed in that case; split rules still warn. |
| `clash/mode-name-case` | Unverified: docs do not state whether mode matching is case-sensitive; lowercase `rule` is widespread. | Downgraded warn→info. |
| `clash/mode-rule-late` | FP: clash_mode combined with other match fields is deliberately scoped. | Only pure clash_mode rules flagged. |
| `clash/mode-rule-shadowed` | FP: scoped clash_mode rule after catch-all may be intentional dead config only if pure. | Only pure clash_mode rules flagged. |
| `clash/unknown-mode` | Kept. Mode pair/direction logic verified against official clash-api + rule docs; remaining cases are genuine incoherence. | None. |
| `config/check-failed` | New hardening guard, not a config judgement. | Per-group isolation; visible error instead of traceback. |
| `config/findings-truncated` | New hardening cap for pathological configs. | Info after 2000 findings. |
| `config/not-object` | Kept. Structural; no legitimate config triggers it. | None. |
| `dns/aaaa-not-handled` | FP: without FakeIP, real AAAA via chosen resolver is intended. | Only when FakeIP present without inet6_range. |
| `dns/cache-capacity-huge` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/cache-capacity-invalid` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/cache-capacity-tiny` | Wrong threshold: official docs say values <1024 are ignored. | Threshold 128→1024, message corrected. |
| `dns/cache-flags-conflict` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/client-subnet-invalid` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/client-subnet-present` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/client-subnet-private` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/client-subnet-too-specific` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/detour-undefined` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/dhcp-as-final` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/dhcp-leak` | FP: defining dhcp server for local names is legitimate. | Downgraded warn→info; final use still warns. |
| `dns/disable-cache` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/disable-expire` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/encrypted-via-direct` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/fakeip-ttl-long` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/final-special-server` | FP: dns.final=fakeip is a deliberate pattern. | FakeIP final downgraded warn→info. |
| `dns/final-undefined` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/hosts-empty` | Wrong: hosts server without path/predefined falls back to system hosts file. | Downgraded warn→info, message corrected. |
| `dns/hosts-invalid-address` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/https-svcb-not-rejected` | FP: without FakeIP, HTTPS/SVCB from chosen resolver is intended. | Only when FakeIP present. |
| `dns/independent-cache-misplaced` | Hint was wrong: independent_cache deprecated in 1.14, cache always per-transport. | Hint now says remove it. |
| `dns/local-resolver` | FP: defining local resolver for local names/captive portals is normal. | Downgraded warn→info. |
| `dns/no-final` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/no-reverse-mapping` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/no-servers` | FP: server-side/minimal configs legitimately omit DNS. | Warn only with tun/mixed inbound, else info. |
| `dns/plaintext` | FP: plaintext inside proxy tunnel or to loopback/LAN stub is legitimate; no-detour follows routing. | Error only explicit direct to public resolver; warn no-detour; info tunneled/private. |
| `dns/plaintext-via-direct` | FP: direct to loopback/LAN stub resolver is fine. | Suppressed for private/loopback hosts. |
| `dns/rcode-as-final` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rcode-detour-useless` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rcode-invalid` | FP risk: numeric rcode values. | Accept integers 0-15. |
| `dns/rewrite-ttl-invalid` | Overstated: TTL >86400 is legal DNS. | Error only negative/non-integer; large handled by too-large warn. |
| `dns/rewrite-ttl-on-reject` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rewrite-ttl-too-large` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rewrite-ttl-zero` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rule-server-undefined` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rule-set-undefined` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/rule-strategy-unknown` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/server-bootstrap` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/server-port-invalid` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/strategy-fakeip-mismatch` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/tag-shadows-outbound` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/unknown-server` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/unknown-strategy` | Kept. Legitimate-config scenario considered (split DNS, legacy format, airport style); severity proportionate to leak/breakage risk. | None. |
| `dns/unreachable-rule` | Same catch-all issues; DNS outbound is a match field, evaluate is non-final, predefined/respond final. | Fixed via shared catch-all logic with dns flag. |
| `exposure/clash-api-no-secret` | Kept. Network-visible control/proxy surface without auth is never the safe default; deliberate LAN sharing can --ignore. | None. |
| `exposure/clash-api-public` | Kept. Network-visible control/proxy surface without auth is never the safe default; deliberate LAN sharing can --ignore. | None. |
| `exposure/clash-default-global` | Kept. Network-visible control/proxy surface without auth is never the safe default; deliberate LAN sharing can --ignore. | None. |
| `exposure/lan-proxy-no-auth` | Kept. Network-visible control/proxy surface without auth is never the safe default; deliberate LAN sharing can --ignore. | None. |
| `exposure/open-proxy-inbound` | Kept. Network-visible control/proxy surface without auth is never the safe default; deliberate LAN sharing can --ignore. | None. |
| `fakeip/invalid-range` | Kept. Range overlap/invalid CIDR breaks routing regardless of style. | None. |
| `fakeip/missing-with-tun` | FP: real-IP TUN is a legitimate design. | Downgraded warn→info. |
| `fakeip/no-inet4-range` | Unverified: inet4_range may default upstream. | Downgraded warn→info. |
| `fakeip/no-inet6-range` | Kept. Range overlap/invalid CIDR breaks routing regardless of style. | None. |
| `fakeip/not-routed` | FN/FP: FakeIP as dns.final or in nested logical rules was missed. | Final + nested rules now recognised. |
| `fakeip/overlaps-lan` | Kept. Range overlap/invalid CIDR breaks routing regardless of style. | None. |
| `inbound/needs-firewall-rules` | Kept. Info-only platform reminder. | None. |
| `log/disabled` | Kept. Opinionated ops note at warn/info; deliberate debug can --ignore. | None. |
| `log/verbose-level` | Kept. Opinionated ops note at warn/info; deliberate debug can --ignore. | None. |
| `outbound/bootstrap-dns` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/detour-cycle` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/group-default-not-member` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/group-empty` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/group-member-undefined` | FP: group member may be a WireGuard endpoint tag. | Endpoints included in tag map. |
| `outbound/reality-no-server-name` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/tls-insecure` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/tls-no-server-name` | FP: with domain server address, SNI fallback is correct. | Only when server is an IP literal. |
| `outbound/urltest-interval-aggressive` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/urltest-no-interval` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/uuid-malformed` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `outbound/uuid-missing` | Kept. Handshake-breaking or leak-risk; deliberate exceptions can --ignore. | None. |
| `platform/cache-in-temp` | Kept. Trade-off note at info/warn. | None. |
| `platform/enforce-routes` | Overstated: legitimate iOS route-scoping option. | Downgraded error→warn. |
| `platform/no-cache-file` | FP noise on configs without FakeIP. | Only when FakeIP present. |
| `route/auto-detect-off` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/final-direct` | FP: direct-default + proxy whitelist is legitimate split. | Downgraded warn→info. |
| `route/final-undefined` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/invalid-cidr` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/no-cn-direct` | FP noise for non-CN split routing. | Only when CN geosite/geoip/rule-set is referenced. |
| `route/no-final` | Documented default is first outbound; relying on it is not a defect. | Downgraded warn→info. |
| `route/outbound-undefined` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/process-rule-platform` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/rule-set-detour-undefined` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/rule-set-no-download-detour` | Download following route rules is by design. | Downgraded warn→info. |
| `route/rule-set-no-url` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/rule-set-undefined` | Kept. Dangling reference/invalid value breaks startup or routing. | None. |
| `route/rule-set-update-too-frequent` | Hourly updates can be intentional for some lists. | Downgraded warn→info. |
| `route/unreachable-rule` | FP: invert:true empty rule matches nothing; newer match fields (wifi_ssid etc.) were misread as catch-all. FN: hijack-dns/bypass are final actions. | Invert excluded, match-field list completed, terminal actions per official rule-action docs. |
| `security/plaintext-secret` | Kept. Info-only credential hygiene reminder. | None. |
| `security/private-key-in-config` | FP: WireGuard clients and Reality servers legitimately hold private keys. | Downgraded warn→info. |
| `tags/duplicate` | Kept. Duplicate tags make references ambiguous; startup error upstream. | None. |
| `tun/auto-route-off` | FP: manual/platform-provided routing is legitimate. | Downgraded warn→info. |
| `tun/mtu-absurd` | FP: mtu 0 = platform auto (4064 on Apple NE); jumbo >9000 can be legitimate. | Only 0<mtu<576 or mtu>65535. |
| `tun/no-address` | FP: graphical clients/platform interfaces supply TUN addresses. | Downgraded warn→info. |
| `tun/strict-route-off` | Kept. Info-only trade-off note. | None. |
