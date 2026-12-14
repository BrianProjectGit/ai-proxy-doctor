# Clash Mode consistency checks — design (v0.3.0)

## Principle
Clash Mode is a *mode switch over two independent rule engines*: route rules
and DNS rules. A mode is only coherent if both engines agree in every mode.
The checker therefore models three modes — Rule, Global, Direct — and
verifies cross-engine consistency, instead of checking fields in isolation.

## Mode semantics assumed
- `experimental.clash_api.default_mode` only sets the initial mode; it has no
  routing effect by itself. Effect comes from `clash_mode` match items in
  route rules and DNS rules.
- Mode names are case-insensitive in the wild ("Rule"/"rule", "Global",
  "Direct"); sing-box matches the configured string. Inconsistent casing
  between default_mode and rule items means the rule may never fire.

## Checks
1. clash/default-mode-no-rules (warn): default_mode set but no clash_mode
   item in route or DNS rules — the switch does nothing.
2. clash/mode-name-case (warn): default_mode casing differs from clash_mode
   rule values, or rule values use mixed casing for the same mode.
3. clash/global-route-no-dns (warn): route has clash_mode=Global -> proxy
   but DNS has no clash_mode=Global rule: in Global mode traffic goes via
   proxy while DNS still follows Rule-mode split (domestic resolver sees
   queries / FakeIP mismatch).
4. clash/direct-route-no-dns (warn): route Direct -> direct but DNS has no
   Direct rule: traffic direct, DNS still via proxy resolver — slow and
   geo-mismatched answers; with FakeIP, direct connections to fake IPs fail.
5. clash/dns-mode-no-route (warn): DNS clash_mode rule exists but no matching
   route clash_mode rule for that mode.
6. clash/direct-dns-via-proxy (error): DNS clash_mode=Direct points to a
   server detoured via a proxy outbound — contradicts Direct.
7. clash/global-dns-via-direct (error): DNS clash_mode=Global points to a
   plaintext/direct-detoured server — DNS leak in Global mode.
8. clash/global-route-direct (error): route clash_mode=Global outbound is
   direct — Global that goes direct.
9. clash/direct-route-proxy (error): route clash_mode=Direct outbound is a
   proxy/group — Direct that goes via proxy.
10. clash/mode-rule-shadowed (warn): clash_mode route rule placed after a
    catch-all rule, or after broad domain/ip rules that match first for most
    traffic (heuristic: any earlier terminal rule with no match fields, or
    clash rule index > first geosite/geoip/domain rule) — mode switch
    partially/fully ineffective. Keep heuristic conservative: only flag
    catch-all shadowing as warn, broad-rule ordering as info
    clash/mode-rule-late.
11. clash/fakeip-direct-conflict (warn): FakeIP enabled + Direct mode route
    rule but no DNS Direct rule bypassing FakeIP: apps get fake IPs, then
    Direct sends them out the real interface — broken.
12. clash/default-global / default-direct already partly covered by
    exposure/clash-default-global; add clash/default-direct (info).
13. clash/api-no-controller (info): clash_mode rules exist but no
    experimental.clash_api.external_controller — mode cannot be switched
    from a dashboard (may still switch in-app on some clients).
14. clash/unknown-mode (info): clash_mode value not in {rule,global,direct}
    — custom mode; remind it needs matching route+DNS rules (checks 3-5
    apply generically to any mode name).

## Generic implementation
Collect modes from route rules and DNS rules (normalized lower-case, keep
original casing). For each mode: route target outbound type, DNS target
server detour type. Apply pair-consistency checks generically, with
Global/Direct special-cased for direction errors. This covers custom modes.

## Evolution plan
See docs/EVOLUTION.md — daily version cadence, themed roadmap covering all
sing-box areas (DNS, FakeIP, route, inbounds, outbounds/protocols, TLS/
Reality, rule-sets, platform quirks iOS/Android/desktop, performance,
security, migration/deprecation across sing-box versions, config generation
helpers, subscription/airport configs, multi-node, observability).
