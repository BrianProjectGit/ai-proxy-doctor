# sing-box-doctor 🩺

[![CI](https://github.com/BrianProjectGit/sing-box-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/BrianProjectGit/sing-box-doctor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)

**Audit your [sing-box](https://sing-box.sagernet.org/) config for DNS leaks, FakeIP mistakes, and dangerous defaults — before your network does it for you.**

`sing-box check` tells you whether a config *parses*. It does not tell you that your plaintext DNS server is detouring straight out of your real connection, that your FakeIP range shadows your LAN, or that your Clash API is listening on `0.0.0.0` with no secret. sing-box-doctor does.

- 🔒 **Zero dependencies** — pure Python 3.10+ standard library
- 🕵️ **Offline & read-only** — never touches the network, never rewrites your config
- 🧪 **CI-friendly** — `--json` output and meaningful exit codes
- 📱 **Mobile-aware** — flags iOS `enforceRoutes` and other platform footguns
- 🧩 **Both config eras** — understands modern (`"type": "https"`) and legacy (`"address": "https://..."`) DNS server formats

[简体中文说明](README.zh-CN.md)

## Quick start

```bash
pip install sing-box-doctor        # or: pipx install sing-box-doctor
sing-box-doctor config.json
```

No install? Clone and run it straight from the source tree:

```bash
git clone https://github.com/BrianProjectGit/sing-box-doctor
cd sing-box-doctor
PYTHONPATH=src python3 -m sing_box_doctor config.json
```

## Example output

Against the deliberately broken [`examples/bad-config.json`](examples/bad-config.json):

```text
sing-box-doctor: examples/bad-config.json
  ✗ ERROR dns/plaintext [dns.servers[0]]
      DNS server 'dns-plain' uses plaintext UDP DNS; queries are visible to the network and easy to hijack.
      → Use DoH (type https), DoT (type tls) or DoQ (type quic) instead.
  ✗ ERROR fakeip/overlaps-lan [dns.servers]
      FakeIP inet4_range 192.168.0.0/16 overlaps private range 192.168.0.0/16; real LAN hosts can be shadowed by fake addresses.
      → Use 198.18.0.0/15 for IPv4 FakeIP; it is reserved for benchmarking and rarely used on LANs.
  ✗ ERROR exposure/clash-api-no-secret [experimental.clash_api.external_controller]
      clash_api external_controller is bound to all interfaces with no secret: anyone on the network can control sing-box.
      → Bind to 127.0.0.1 and/or set a strong secret.
  ⚠ WARN  dns/https-svcb-not-rejected [dns.rules]
      No DNS rule rejects HTTPS/SVCB queries; browsers may resolve ECH/SVCB records outside your FakeIP/split-routing policy.
Summary: 15 error(s), 6 warning(s), 5 info
```

A healthy config ([`examples/good-config.json`](examples/good-config.json)) reports `0 error(s), 0 warning(s)` and exits `0`.

## Usage

```text
usage: sing-box-doctor [-h] [--json] [--strict] [--quiet] [--version] config

positional arguments:
  config       path to a sing-box JSON config (or - for stdin)

options:
  --json       emit findings as JSON (for CI / tooling)
  --strict     treat warnings as failures (exit 1)
  --quiet      only print errors (and the summary)
```

Exit codes: `0` clean (warnings allowed unless `--strict`), `1` errors found, `2` config unreadable / invalid JSON.

Gate your dotfiles repo in CI:

```yaml
- run: pip install sing-box-doctor
- run: sing-box-doctor --strict config.json
```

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

Every finding has a stable code (e.g. `dns/plaintext`), a severity (`error` / `warn` / `info`), the JSON path, and a concrete fix hint.

## FAQ

**Does it replace `sing-box check`?**
No — run both. `sing-box check` validates schema; sing-box-doctor validates *intent*. A config can be perfectly valid and still leak DNS.

**Will it upload my config anywhere?**
No. It is a local, offline, read-only static analysis. Your UUIDs and server addresses never leave the machine. (Still, don't paste real configs into public issues.)

**I intentionally use plaintext DNS / `final: direct`. How do I silence it?**
Findings are advisory: exit code only fails on `error` (or warnings with `--strict`). If a warning describes your deliberate design, ignore it — the code in the output tells you exactly which assumption you are overriding.

**Which sing-box versions are supported?**
The checks target the config shapes used by sing-box 1.8+ through current releases, including the legacy DNS `address` format that many existing configs still use.

**Can I use it as a library?**
Yes:

```python
from sing_box_doctor import audit_config, Severity

findings = audit_config(config_dict)
errors = [f for f in findings if f.severity is Severity.ERROR]
```

## Contributing

New checks are very welcome — especially real-world leak patterns you have been bitten by. See [CONTRIBUTING.md](CONTRIBUTING.md). If sing-box-doctor caught a leak in your config, a ⭐ helps other people find it before their ISP does.

## License

[MIT](LICENSE)
