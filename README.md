# proxy-doctor 🩺

**English** | [简体中文](README.zh-CN.md)

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)

**The deterministic verifier for AI-generated proxy configs — [sing-box](https://sing-box.sagernet.org/), mihomo (Clash.Meta), Xray, Hysteria2, TUIC, and WireGuard.**

> Renamed from sing-box-doctor in v0.6.0 as it grew beyond one core. The old `sing-box-doctor` command and `sing_box_doctor` package still work as aliases. Multi-core plan: [docs/MULTI-CORE-PLAN.md](docs/MULTI-CORE-PLAN.md).

AI agents write configs now. They don't make typos — they invent fields that don't exist, use last version's syntax, and pair DNS rules with route rules that contradict each other, confidently. `sing-box check` only tells you the config *parses*. proxy-doctor is the non-AI check in the loop: same config in, same verdict out, every time — DNS leaks, FakeIP collisions, split-routing mistakes, Clash Mode inconsistency, dangerous defaults.

- 🤖 **Built for AI agents** — stable versioned JSON (`--format agent`), prioritized `next_actions`, [AGENTS.md](AGENTS.md) + [SKILL.md](SKILL.md) so any agent knows how to run the fix loop
- 🔒 **Zero dependencies** — pure Python 3.10+ standard library
- 🕵️ **Offline & read-only** — never touches the network, never rewrites your config, never echoes secrets
- 👤 **Readable by humans too** — colored, beginner-friendly explanations in English and 简体中文， with copy-paste fix examples
- 🧪 **CI-friendly** — meaningful exit codes (0 pass / 1 errors / 2 unreadable)
- 📱 **Client/platform-aware** — config correctness depends on app + OS settings: 42 clients, 99 verified client×platform combos (sing-box MT, Stash, Egern, Clash Mi, Karing, Hiddify, Clash Verge/Party, Sparkle, Bettbox, v2rayN/NG, Throne, Husi, OpenClash/PassWall/Nikki, WireGuard, Amnezia…), `--platform/--client/--client-version` checks, companion setup guide (`proxy-doctor guide`), versioned knowledge base with staleness warnings. Principle: everything settable in the config file is set there explicitly; the guide covers only truly external settings. Docs: [docs/CLIENT-SETTINGS.md](docs/CLIENT-SETTINGS.md) （简体中文）
- 🛡️ **Anti-leak + anti-censorship** — 85 semantic `leak/`+`censor/` checks (DNS/IPv6/UDP leak paths, protocol fingerprintability, Reality/masquerade quality), separate leak-resistance & censorship-resistance sub-scores, hardened generator profiles (`--profile stealth|anti-leak`). Docs: [docs/ANTI-LEAK.md](docs/ANTI-LEAK.md) · [docs/ANTI-CENSORSHIP.md](docs/ANTI-CENSORSHIP.md) · [docs/ROADMAP-STEALTH.md](docs/ROADMAP-STEALTH.md) （简体中文）
- 🧩 **Both config eras** — understands modern (`"type": "https"`) and legacy (`"address": "https://..."`) DNS server formats

## For AI agents

After creating or editing any proxy config (sing-box, mihomo, Xray, Hysteria2, TUIC, or WireGuard — the core is auto-detected, or force it with `--core`), before applying it:

```bash
proxy-doctor --format agent config.json
# no install, from a clone:
PYTHONPATH=src python3 -m proxy_doctor --format agent config.json
```

Read `summary.next_actions` in priority order, apply the fixes, re-run until `summary.errors == 0` (max 5 iterations, then ask the user). Never silence errors to make it pass. Full instructions: [AGENTS.md](AGENTS.md) · schema: [docs/agent-output-schema.md](docs/agent-output-schema.md) · worked example: [examples/agent-workflow.md](examples/agent-workflow.md) · machine summary: [llms.txt](llms.txt).

## For humans

```bash
pip install git+https://github.com/BrianProjectGit/proxy-doctor.git
# or: pipx install git+https://github.com/BrianProjectGit/proxy-doctor.git
proxy-doctor config.json
```

> ⚠️ **Not on PyPI.** The `proxy-doctor` name on PyPI belongs to an
> unrelated project — do **not** install the bare `proxy-doctor` name from PyPI;
> it installs someone else's tool. Install from GitHub as above,
> or clone and run from source.

No install? Clone and run it straight from the source tree:

```bash
git clone https://github.com/BrianProjectGit/proxy-doctor
cd proxy-doctor
PYTHONPATH=src python3 -m proxy_doctor config.json
```

## Example output

Against the deliberately broken [`examples/bad-config.json`](examples/bad-config.json):

```text
proxy-doctor: examples/bad-config.json
  ✗ ERROR Unencrypted DNS goes out directly (leak)  (dns/plaintext-via-direct)
    Where: dns.servers[0]
    Problem: Plaintext DNS server 'dns-plain' goes out via 'direct': classic DNS leak.
    Fix: Use encrypted DNS (type https) and send it via the proxy (see Example).
    Example:
      {
        "tag": "dns-remote", "type": "https",
        "server": "1.1.1.1", "detour": "proxy"
      }
  ✗ ERROR FakeIP range collides with your home network  (fakeip/overlaps-lan)
    Where: dns.servers
    Problem: FakeIP inet4_range 192.168.0.0/16 overlaps private range 192.168.0.0/16; real LAN hosts can be shadowed by fake addresses.
    Fix: Use 198.18.0.0/15 for IPv4 FakeIP; it is reserved for benchmarking and rarely used on LANs.
    Example:
      {
        "tag": "fakeip", "type": "fakeip",
        "inet4_range": "198.18.0.0/15",
        "inet6_range": "2001:2::/48"
      }
Summary: 23 error(s), 19 warning(s), 17 info — score 0/100
```

A healthy config ([`examples/good-config.json`](examples/good-config.json)) reports `0 error(s), 0 warning(s)` with a health score of 98/100 and exits `0`. A coherent Clash Mode setup (Rule/Global/Direct with matching DNS rules) is in [`examples/clash-mode-config.json`](examples/clash-mode-config.json), and rcode/hosts/EDNS/cache settings done right are in [`examples/dns-deep-config.json`](examples/dns-deep-config.json) (0 errors, 0 warnings).

## Usage

```text
usage: proxy-doctor [-h] [--json] [--format {text,json,agent}] [--only CODES]
                       [--ignore CODES] [--min-severity {error,warn,info}]
                       [--strict] [--quiet] [--lang {en,zh,auto}]
                       [--color {auto,always,never}] [--no-color] [--version] config

positional arguments:
  config       path to a proxy config (sing-box/Xray JSON, mihomo YAML; or - for stdin)

options:
  --json       emit findings as JSON (for CI / tooling)
  --format     text (human), json (legacy), or agent (stable schema
               for AI agents; --json is an alias for --format json)
  --only       comma-separated codes/prefixes to keep (e.g. dns/,fakeip/overlaps-lan)
  --ignore     comma-separated codes/prefixes to drop
  --min-severity  only report findings at or above error/warn/info
  --strict     treat warnings as failures (exit 1)
  --quiet      only print errors (and the summary)
  --lang       explanation language: en, zh (Simplified Chinese), or
               auto (default: from LANG/LC_ALL; zh* = Chinese, else English)
  --color      auto (TTY only, default), always, or never; NO_COLOR disables
  --no-color   disable colors (same as --color never)
```

In a terminal, output is colored: errors red, warnings yellow, info cyan, the Fix/Example in green, and the score colored by band. Colors turn off automatically when piped; `NO_COLOR`/`--no-color` force them off, `--color always` forces them on. New to proxy cores? Explanations are available in English and Simplified Chinese, both beginner-friendly with copy-paste fix examples.

Every run ends with a health score (0-100: -15 per error, -5 per warning, -1 per info), also present as `score` in JSON output. Configs with `//` or `/* */` comments (JSONC style) are tolerated.

### Language / 语言

```bash
proxy-doctor config.json              # auto: Chinese on zh* locales, English otherwise
proxy-doctor --lang en config.json    # English
proxy-doctor --lang zh config.json    # 简体中文
```

`--lang auto` (the default) reads `LC_ALL`/`LANG`: a `zh*` locale (e.g. `zh_CN.UTF-8`) selects Simplified Chinese, anything else English. An explicit `--lang en|zh` always wins. Every check is fully translated in both languages — no mixed-language fallback.

Exit codes: `0` clean (warnings allowed unless `--strict`), `1` errors found, `2` config unreadable / invalid JSON.

Gate your dotfiles repo in CI:

```yaml
- run: pip install git+https://github.com/BrianProjectGit/proxy-doctor.git
- run: proxy-doctor --strict config.json
```

### Convert, explain, diff

```bash
proxy-doctor convert config.json --to mihomo -o config.yaml   # sing-box <-> mihomo <-> xray
proxy-doctor explain config.json                             # what does this config do?
proxy-doctor explain --lang zh config.yaml                   # 简体中文说明
proxy-doctor diff old.json new.json                          # semantic diff, not text diff
```

**Convert** extracts every proxy node (vless/vmess/trojan/ss/hysteria2/tuic)
into a unified node model and regenerates the target core from the verified
template (`--profile split|global|minimal`, `--platform ios|android|desktop`).
Nodes are preserved; routing/DNS/inbounds are regenerated, not translated
rule-by-rule — the command says so, and anything it cannot carry (unsupported
outbounds, Xray-only spiderX, ...) is reported as skipped/warning, never
dropped silently. Combinations that would break (hysteria2/tuic into Xray,
xhttp into sing-box, insecure TLS) fail with nothing emitted. Output is
emitted only when it passes the doctor audit with 0 errors.

**Explain** summarises nodes, groups, inbounds, routing, DNS and modes in
plain language (English or 简体中文， `--format json` for the semantic
summary). Credentials are never shown. **Diff** compares two configs
semantically — nodes/groups/inbounds added, removed or changed, routing/DNS
rules added, removed or reordered, final/mode changes — ignoring formatting;
credential changes are reported without values. Exit `0` identical, `1`
differences, `2` unreadable. All three are also MCP tools
(`convert_config`, `explain_config`, `diff_configs`) and library functions
(`convert_config`, `explain_config`, `diff_configs`).

## Live verification (opt-in): static inference vs network evidence

The default audit is **static**: it infers problems from config logic alone, offline and deterministically — same config in, same verdict out. That cannot prove a node is up, that traffic really exits where you think, or which resolver actually answered. For that there is a separate, explicit subcommand:

```bash
proxy-doctor live config.json                 # prints what will leave the machine, asks first
proxy-doctor live config.json --egress        # + egress IP direct vs via local proxy inbound
proxy-doctor live config.json --dns-test-domain example.org   # your authoritative domain
proxy-doctor live config.json --format agent --yes            # agent JSON (only with user approval)
proxy-doctor live config.json --core xray --timeout 3 --lang zh
```

There is deliberately **no `--live` flag on the static check** (passing one just prints a pointer): mixing network probes into the deterministic audit would break its offline guarantee and the generator's gate (below). `live` is its own opt-in decision, every time.

| | Static audit (default) | Live verification (`live`) |
| --- | --- | --- |
| Evidence | Config logic inference | Actual network observations |
| Network | Never | Only the disclosed probes, after consent |
| Deterministic | Yes | No — results depend on the network and whether the core is running |
| Proves | "This config *would* leak / misroute" | "This node answered in 42 ms; egress really differs; the DNS inbound handed out a FakeIP" |
| Cannot prove | Reachability, real egress, real resolver | That every rule is right, or that auth will succeed (no credentials are sent) |

The five live checks:

1. **Core binary validation** — if the core is on `PATH`, run its validate-only mode (`sing-box check -c`, `xray run -test -c`, `mihomo -t -f`, `v2ray test -c`, `wg-quick strip` with output discarded because it contains the private key). Absent binary = skipped, not failed. Hysteria2/TUIC/Shadowsocks have no validate-only mode (their binaries start a client/server), so they are skipped with an explanation rather than started.
2. **Node connectivity/latency** — TCP connect to each node's `server:port` from the config, plus a TLS handshake where the config uses TLS (SNI from the config; certificate deliberately not verified — reachability only). No credentials, no application data. UDP nodes (Hysteria2/TUIC/WireGuard) are not TCP-probed and no packet is sent; their evidence comes from checks 3–5 with the core running.
3. **Egress IP** — only with `--egress` (default endpoint Cloudflare `https://1.1.1.1/cdn-cgi/trace`, fallback `https://cloudflare.com/cdn-cgi/trace`) or `--egress-url URL`: fetch direct, then again through the config's local `mixed`/`http`/`socks` inbound if it has one, and compare. Identical IPs warn. Inbounds requiring auth are skipped — credentials are never sent.
4. **DNS leak** — no third-party leak-test sites, ever, by default. With `--dns-test-domain` (a domain whose authoritative logs you can read), unique random subdomains are queried via the config's DNS path (local DNS inbound, else its DoH endpoint) and via the system resolver; you compare the source resolver IPs in your authoritative logs — that is the evidence, and the tool does not guess it. Without a domain, only a clearly-labelled *limited* comparison runs: the config's DoH endpoints vs the system resolver for one foreign domain. Different answers are normal (CDN/geo) and prove nothing about leaks.
5. **FakeIP/routing spot check** — if the config has a local DNS inbound (sing-box `dns` inbound, mihomo `dns.listen`), ask the running core for a CN domain (default `www.gov.cn`) and a foreign domain (default `en.wikipedia.org`, both overridable) and verify fake-range vs real answers.

**Privacy contract.** Before any probe, `live` prints exactly what will leave the machine: node host:ports and SNI, system-resolver lookups of node hostnames, the egress URL, the exact DNS query names, and the local binary command. Without `--yes` it asks for confirmation; non-interactive runs without `--yes` abort before any network activity (exit 2). `--yes` skips the prompt for agent use but the disclosure is still printed (to stderr in JSON/agent mode, and embedded in the payload). Config contents, UUIDs, passwords and keys are never sent; every probe has a timeout (`--timeout`, default 5s); failures are findings, not crashes. Exit codes match the static audit: 0 clean, 1 errors (warnings too with `--strict`), 2 unreadable/bad options/consent not given. `--skip binary,node,egress,dns,fakeip` disables sections; `--format agent` emits the same style of stable JSON (`mode: "live"`, disclosure, per-check status/data, findings, `summary.next_actions`). Default egress endpoint is Cloudflare `https://1.1.1.1/cdn-cgi/trace` (fallback cloudflare.com; `--egress-url` overrides, self-hosting documented); reference DoH is Cloudflare/Quad9; third-party leak-test sites are never used. Details: [docs/live-verification.md](docs/live-verification.md) · endpoint privacy: [docs/LIVE-PRIVACY.md](docs/LIVE-PRIVACY.md) （简体中文）.

**Generator gate unchanged.** The config generator still emits only configs that pass the static audit with 0 errors. Live verification is an optional step *after* generation, once the core is actually running — it never gates generation, because a not-yet-deployed config has no live path to probe.

## FAQ

## What it checks

| Area | Checks |
| --- | --- |
| DNS servers | Plaintext UDP/TCP DNS, local/system resolver use, encrypted DNS detoured via `direct`, detours pointing at undefined outbounds |
| DNS policy | Missing/undefined `dns.final`, HTTPS/SVCB queries not rejected, AAAA handling vs. FakeIP, DNS rules referencing undefined servers or rule-sets |
| FakeIP | TUN without FakeIP, FakeIP defined but never routed to, FakeIP ranges overlapping RFC1918/ULA LAN space, invalid CIDRs |
| Routing | Missing/undefined `route.final`, `final: direct` leak-by-default, undefined outbound/rule-set references, no CN-direct split rule, `auto_detect_interface` off |
| Exposure | Clash API on `0.0.0.0` with/without secret, unauthenticated `mixed`/`http`/`socks` inbounds on all interfaces |
| Platform | `enforceRoutes: true`, missing `cache_file` (FakeIP/rule-set cache lost on restart), TUN `auto_route`/`strict_route` off |
| Hygiene | Duplicate tags, `tls.insecure: true` (MITM by configuration) |
| Outbounds | Reality/TLS without `server_name`, malformed/missing VLESS/VMess UUID, domain server without `domain_resolver` (bootstrap DNS leak), detour cycles, empty selector/urltest groups, undefined group members, urltest probing faster than 30s |
| Routing (deep) | Unreachable rules shadowed by a catch-all, invalid `ip_cidr`, `process_name` platform limits, remote rule-sets without `download_detour` or updating hourly-or-faster |
| DNS (deep) | Unknown `strategy`, FakeIP missing an address family, shared-cache and reverse-mapping suggestions, DNS tag shadowing an outbound tag, unreachable DNS rules |
| Inbounds | Absurd TUN `mtu`, TUN without `address`, LAN-bound proxy inbounds without auth, tproxy/redirect firewall reminders |
| Ops & secrets | `log.level: debug/trace` in production, cache file in a temp dir, Clash `default_mode: Global`, plaintext passwords/secrets, `private_key` in a client config |
| DNS (deep II) | `rcode`/`dhcp`/`hosts` server misuse, `dns.final` pointing at a special-purpose server, `client_subnet` (EDNS) leaks — invalid, `/32`, private — `disable_cache`/`disable_expire` trade-offs, `independent_cache` placement, `cache_capacity` sanity, rule `rewrite_ttl` sanity, FakeIP rules without a short TTL, encrypted-DNS bootstrap-by-domain |
| Clash Mode | Cross-engine consistency: modes collected from route + DNS rules (custom modes included) and checked as pairs — `default_mode` with no rules, casing mismatches, Global/Direct route without matching DNS rule (or vice versa), Direct DNS via proxy, Global DNS plaintext/direct (leak), Global route → direct, Direct route → proxy, mode rules shadowed/late, FakeIP + Direct conflicts, missing `external_controller` |

Every finding has a plain-language title, a stable code (e.g. `dns/plaintext`), a severity (`error` / `warn` / `info`), the JSON path (Where), the problem in plain words, a concrete Fix, and for common checks a copy-paste Example.

## FAQ

**Does it replace `sing-box check` / `xray run -test` / `mihomo -t`?**
No — run both. The core's own check validates schema; proxy-doctor validates *intent*. A config can be perfectly valid and still leak DNS.

**Will it upload my config anywhere?**
No. It is a local, offline, read-only static analysis. Your UUIDs and server addresses never leave the machine. (Still, don't paste real configs into public issues.)

**I intentionally use plaintext DNS / `final: direct`. How do I silence it?**
Use `--ignore dns/plaintext,route/final-direct` (exact codes, or prefixes ending in `/` like `dns/`), or `--only` to focus on one area. Findings are advisory: exit code only fails on `error` (or warnings with `--strict`).

**Which cores and versions are supported?**
sing-box (deepest, 113 checks), Xray-core (16) and mihomo/Clash.Meta (15) since v0.6.0, Hysteria2 (32), TUIC (18), and WireGuard (21) since v0.7.0 — 215 checks total, growing daily; see [docs/MULTI-CORE-PLAN.md](docs/MULTI-CORE-PLAN.md). Good examples per core: [`examples/hysteria2-config.yaml`](examples/hysteria2-config.yaml), [`examples/tuic-config.json`](examples/tuic-config.json), [`examples/wireguard.conf`](examples/wireguard.conf) (all score 100). For sing-box:
The checks target the config shapes used by sing-box 1.8+ through current releases, including the legacy DNS `address` format that many existing configs still use.

**Can I use it as a library?**
Yes:

```python
from proxy_doctor import audit_config, Severity

findings = audit_config(config_dict)
errors = [f for f in findings if f.severity is Severity.ERROR]
```

## Roadmap

AI-first, in phases: **P1 agent interface** (this release — AGENTS.md, SKILL.md, llms.txt, `--format agent`), **P2 auto-fix loop** (`--fix` dry-run diffs), **P3 MCP server + skill packaging**, **P4 CI/GitHub Action + SARIF**, **P5 ecosystem** (community rule packs, subscription configs). Full plan: [docs/AI-FIRST-PLAN.md](docs/AI-FIRST-PLAN.md) （简体中文）. Config **generator**: `proxy-doctor generate --from <link|subscription|Surge/Quantumult X/Loon node lines> --core sing-box|mihomo|xray --profile split|global|minimal|acl4ssr|stealth|anti-leak` (ACL4SSR-style groups + rule-providers for mihomo/sing-box) and `proxy-doctor generate-server --core sing-box|xray|hysteria2` (Reality/Hysteria2 servers, keys from `secrets`) — template-generated, emitted only if it passes doctor with 0 errors, written atomically (0600, `.bak` kept). Details: [docs/generator-v2.md](docs/generator-v2.md); original plan: [docs/GENERATOR-PLAN.md](docs/GENERATOR-PLAN.md) （简体中文）.

Underneath, checks keep growing one version per day: a themed roadmap covering every area of sing-box, mihomo, Xray, Hysteria2, TUIC, and WireGuard (then Shadowsocks/V2Ray) (DNS, FakeIP, routing, inbounds, protocols, TLS/Reality, Clash Mode, platform quirks, performance, security, migration) on the way to v1.0.0. See [docs/EVOLUTION.md](docs/EVOLUTION.md). The Clash Mode checks are designed in [docs/clash-mode-design.md](docs/clash-mode-design.md) and the DNS-deep checks in [docs/dns-deep-design.md](docs/dns-deep-design.md).

## Contributing

New checks are very welcome — especially real-world leak patterns you have been bitten by. See [CONTRIBUTING.md](CONTRIBUTING.md). If proxy-doctor caught a leak in your config, a ⭐ helps other people find it before their ISP does.

## License

[MIT](LICENSE)
