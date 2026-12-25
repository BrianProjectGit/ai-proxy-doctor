# Live verification (`ai-proxy-doctor live`)

Opt-in network evidence, separate from the static audit on purpose:
the static audit is offline/deterministic config-logic inference and
gates the generator (0 errors or nothing is emitted); `live` observes
the actual network and is only meaningful once a core may be running.
There is no `--live` flag on check — passing one prints a pointer to
this subcommand.

```bash
ai-proxy-doctor live config [--core X] [--timeout N] [--egress|--egress-url URL]
                         [--dns-test-domain DOMAIN] [--cn-domain DOMAIN]
                         [--foreign-domain DOMAIN] [--max-nodes N]
                         [--skip binary,node,egress,dns,fakeip] [--allow-private-endpoints]
                         [--core-binary PATH] [--strict]
                         [--format text|json|agent] [--lang en|zh|auto] [--yes]
```

## Privacy contract

Before any probe, the exact disclosure is printed: node host:ports,
TLS SNI, system-resolver lookups of node hostnames, egress URL (query
values redacted in print), exact DNS query names, local binary argv.
Without `--yes`, a TTY prompt must be confirmed; non-interactive runs
without `--yes` abort with exit 2 and send nothing. `--yes` skips the
prompt (agents: only after explicit user approval) but disclosure is
still printed — stderr in JSON/agent mode, embedded in the payload.
Config contents/UUIDs/passwords/keys are never sent; no credentials
are used (auth-requiring local inbounds are skipped); binary output
is redacted/truncated and `wg-quick strip` stdout is discarded.
Every probe times out (`--timeout`, default 5s, 0.1–60); failures are
findings (`live/...` codes), never crashes. Exit 0 clean, 1 errors
(warnings with `--strict`), 2 unreadable/bad options/no consent.

## The five checks

1. **binary** — validate-only mode if the core is on PATH:
   `sing-box check -c`, `xray run -test -c`, `mihomo -t -f`
   (also `clash-meta`/`clash`), `v2ray test -c`, `wg-quick strip`
   (parse only, output discarded). Absent = skip (info).
   Hysteria2/TUIC/Shadowsocks have no validate-only mode — their
   binaries start a client/server — so they are skipped with an
   explanation, never started. Stdin configs skip (never written to
   a temp file). `--core-binary PATH` overrides PATH lookup.
2. **node** — TCP connect (+ TLS handshake with config SNI where
   applicable, certificate not verified: reachability only) to each
   node's server:port, with latency. No credentials/application
   data, so auth success is not proven. UDP nodes
   (Hysteria2/TUIC/WireGuard, QUIC/KCP transports) send nothing and
   are reported skipped. At most `--max-nodes` (default 20) probed.
3. **egress** — only with `--egress` (default endpoint
   Cloudflare `https://1.1.1.1/cdn-cgi/trace`, fallback
   `https://cloudflare.com/cdn-cgi/trace`) or `--egress-url URL`
   (http/https, no URL credentials). Fetches direct, then via the
   config's local mixed/http/socks inbound (HTTP CONNECT or SOCKS5
   no-auth; HTTPS certificates verified), compares IPs. Same IP =
   warning; no inbound/auth inbound = direct only, explained.
   Direct egress/DoH fetches resolve the endpoint name once,
   validate every address against the shared explicit
   public-address policy and connect only to a validated IP
   (Host/TLS SNI keep the original hostname; no second resolution
   for DNS rebinding to exploit; redirects are returned, never
   followed). Private/loopback/ULA endpoints — e.g. a LAN DoH
   server from the config, or a LAN `--egress-url` — are refused
   unless you pass `--allow-private-endpoints` for an endpoint
   you control; link-local/cloud-metadata/CGNAT and other
   special-purpose ranges stay refused even then, and the opt-in
   is named in the disclosure. Egress *via* the local proxy
   intentionally lets the core resolve the name (that path is
   what the comparison measures); node probes and the local
   proxy/DNS inbounds are the disclosed purpose of live mode.
4. **dns** — never third-party leak-test sites. With
   `--dns-test-domain DOMAIN` (yours): `pd-<random>.DOMAIN` via the
   config DNS path (local DNS inbound, else first DoH endpoint —
   direct DoH bypassing a proxy detour is flagged) and a different
   `pd-<random>.DOMAIN` via the system resolver; compare source
   resolver IPs in your authoritative logs. Without it: limited
   mode only — config DoH endpoints vs system resolver for the
   foreign domain, labelled as unable to prove/rule out a leak.
5. **fakeip** — with a local DNS inbound (sing-box `dns` inbound,
   mihomo `dns.listen`), query CN (default `www.gov.cn`) and
   foreign (default `en.wikipedia.org`) domains and check answers
   against the configured FakeIP ranges. No inbound = skip;
   silent inbound = warning (core probably not running).

## Agent output

`--format agent` (or `--json`): one JSON document on stdout —
`schema_version`, `mode: "live"`, `tool`, `core`, `ok`, `source`,
`disclosure[]`, `summary {errors, warnings, info, next_actions[],
checks {binary|node|egress|dns|fakeip: pass|fail|warn|skip}}`,
`checks[] {id, status, data, findings[]}`, flattened `findings[]`
(same shape as static: code/severity/path/title/problem/fix/example).
Consent abort and unreadable config also emit parseable JSON with an
`error` field (exit 2).

## Library use

```python
from ai_proxy_doctor.live import LiveOptions, build_plan, run_live
plan = build_plan(config_dict, "sing-box", "config.json", "config.json",
                  LiveOptions(egress=True))
print("\n".join(plan.disclosure))   # show the user first
report = run_live(plan)             # failures are findings
```

All side effects go through `LiveDeps` (which/run/probe_tcp/http_get/
dns_udp/doh_query/system_resolve/token) so tests and embedders can
inject fakes; the test suite runs with no network.

Not exposed via the MCP server: live probes need a human consent step, so MCP tools stay static-only.

## Field notes (real-device, 2026-12-18)

- **Leak-test result interpretation.** Under a DoH + FakeIP + DNS-hijack
  architecture, two common third-party results are expected, not
  failures: an "IPv6-capable resolver" test failing (it grades the
  transport path, while AAAA resolution itself works — verify with an
  IPv6 exit check instead), and an "ISP DNS server uses IPv6" test
  timing out (the query was hijacked/FakeIP-answered and never reached
  the ISP resolver; a pass there would mean leakage). Judge DNS leak
  tests by resolver identity/organisation, never by count: anycast
  DoH pools rotate egress nodes between runs.
- **Measuring DoH latency: use POST wireformat.** Cores speak
  `application/dns-message` POST, not the JSON API. Measured
  2026-12-18 from a Singapore VPS: 8.8.8.8 GET JSON API ~1.02 s vs
  POST wireformat ~21 ms (1.1.1.1 POST ~17-22 ms). Benchmarking a
  resolver with the JSON API can mislead by ~50x and trigger a
  pointless resolver swap.
- **STUN hostname resolution loops.** Repeated "can't resolve
  stun.services.mozilla.com" UDP dial warnings under FakeIP were
  observed in mihomo logs (2026-12-18). This is a runtime resolution
  path issue, not statically decidable from config alone; check
  nameserver-policy/FakeIP-filter handling of STUN hostnames and
  whether only AAAA answers come back before changing rules.
- **Fail-open on proxy death.** A clean stop or failed start of a TUN
  core removes capture and traffic silently falls back to direct
  (real IP/DNS exposed); a crash may instead blackhole. Static audit
  cannot detect this. If the user wants detection, an exit-location
  probe is the signal — but respect a deliberate silent/minimal
  deployment choice: monitoring is a trade-off to offer, not a
  default to impose.
