# v0.4.0 design — DNS deep II

Roadmap Day 1. Scope: the DNS server types and cache/ECS knobs that
v0.1–v0.3 did not look at — `rcode`, `dhcp`, `hosts`, `client_subnet`
(EDNS Client Subnet), `disable_cache` / `disable_expire`,
`independent_cache` placement, `cache_capacity`, and DNS-rule
`rewrite_ttl`.

## Principles

- **Heuristic honesty.** Where a field's support is version-dependent
  (e.g. `independent_cache` placed on a server instead of at `dns`
  level, deprecated upstream in 1.14), the finding says so and stays
  at `info` rather than asserting breakage.
- **No false positives on coherent configs.** `good-config.json` and
  `clash-mode-config.json` must stay at 0 errors / 0 warnings; the new
  `dns-deep-config.json` example demonstrates the correct shape of
  every feature below and also stays clean (one `info` for the
  deliberate `client_subnet`).
- **Legacy + modern.** `rcode://refused` / `dhcp://auto` legacy
  addresses and modern `{"type": "rcode", ...}` are both understood.

## Checks

| Code | Severity | Trigger |
| --- | --- | --- |
| `dns/rcode-invalid` | error | rcode value not a known DNS response code (legacy or modern spelling) |
| `dns/rcode-as-final` | warn | `dns.final` is an rcode server — every unmatched query gets that code |
| `dns/rcode-detour-useless` | info | rcode/hosts server with a `detour` (never touches the network) |
| `dns/dhcp-leak` | warn | `dhcp` server: ISP-assigned resolver, plaintext, follows the LAN |
| `dns/dhcp-as-final` | warn | `dns.final` is a dhcp server |
| `dns/hosts-empty` | warn | `hosts` server with neither `path` nor `predefined` |
| `dns/hosts-invalid-address` | error | `predefined` value is not an IP address |
| `dns/final-special-server` | warn | `dns.final` is fakeip/hosts/local — cannot answer general queries |
| `dns/client-subnet-invalid` | error | `client_subnet` (dns / server / rule level) not an IP or prefix |
| `dns/client-subnet-too-specific` | warn | `/32` or `/128` (or bare IP): ECS discloses the exact address |
| `dns/client-subnet-private` | warn | ECS prefix is private/reserved — leaks LAN shape, useless to CDNs |
| `dns/client-subnet-present` | info | valid ECS: resolver/CDN sees the declared subnet on every query |
| `dns/disable-cache` | warn | `dns.disable_cache: true` — every query hits the network |
| `dns/disable-expire` | warn | `dns.disable_expire: true` — answers never expire |
| `dns/cache-flags-conflict` | info | both cache flags set; `disable_expire` is moot |
| `dns/independent-cache-single-server` | info | `independent_cache` with ≤1 server |
| `dns/independent-cache-misplaced` | info | `independent_cache` on a server/rule, not at `dns` level |
| `dns/cache-capacity-invalid` | error | `cache_capacity` not a positive integer |
| `dns/cache-capacity-tiny` | warn | `cache_capacity` < 128 |
| `dns/cache-capacity-huge` | info | `cache_capacity` > 1,000,000 (memory) |
| `dns/rewrite-ttl-invalid` | error | rule `rewrite_ttl` negative / non-integer / > 86400 |
| `dns/rewrite-ttl-zero` | warn | `rewrite_ttl: 0` — downstream never caches |
| `dns/rewrite-ttl-too-large` | warn | `rewrite_ttl` > 3600 — stale answers, mode-switch lag |
| `dns/rewrite-ttl-on-reject` | info | `rewrite_ttl` on a reject rule (no answer to rewrite) |
| `dns/fakeip-ttl-long` | info | FakeIP rule without `rewrite_ttl`, or > 60s |
| `dns/server-port-invalid` | error | `server_port` outside 1–65535 |
| `dns/server-bootstrap` | warn | encrypted DNS server given as a domain with no resolver for it |
| `dns/rule-strategy-unknown` | warn | per-rule `strategy` not a known value |

## Non-goals

TLS/Reality fields of DoH servers (Day 10), FakeIP range sizing
(Day 2), and any live probing — the tool stays offline.
