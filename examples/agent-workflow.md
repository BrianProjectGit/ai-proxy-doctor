# Agent workflow: the fix loop, end to end

A worked example of an AI agent using ai-proxy-doctor the way
[AGENTS.md](../AGENTS.md) prescribes. All output below is real
(v0.5.0, `--format agent --lang en`), trimmed only where marked.
Server addresses and UUIDs are documentation placeholders.

## 1. The agent writes a config

The user asked for a TUN setup with FakeIP and a VLESS+Reality node.
The agent produces `config.json`:

```json
{
  "dns": {
    "servers": [
      { "tag": "dns-plain", "type": "udp", "server": "8.8.8.8", "detour": "direct" },
      { "tag": "fakeip", "type": "fakeip", "inet4_range": "192.168.0.0/16", "inet6_range": "2001:2::/48" }
    ],
    "rules": [ { "query_type": ["A", "AAAA"], "server": "fakeip" } ],
    "final": "dns-plain"
  },
  "inbounds": [ { "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": true, "strict_route": true } ],
  "outbounds": [
    { "type": "vless", "tag": "proxy", "server": "203.0.113.10", "server_port": 443, "uuid": "not-a-uuid",
      "tls": { "enabled": true, "insecure": true, "reality": { "enabled": true, "public_key": "x" } } },
    { "type": "direct", "tag": "direct" }
  ],
  "route": { "rules": [ { "action": "sniff" }, { "protocol": "dns", "action": "hijack-dns" } ], "final": "proxy", "auto_detect_interface": true },
  "experimental": { "cache_file": { "enabled": true } }
}
```

It parses. `sing-box check` would accept the shape. It is still wrong
in six ways that leak or break.

## 2. The agent verifies before applying

```bash
ai-proxy-doctor --format agent config.json
# exit code 1
```

```json
{
  "schema_version": "1.0",
  "tool": { "name": "ai-proxy-doctor", "version": "0.5.0" },
  "ok": false,
  "source": "config.json",
  "score": 3,
  "summary": {
    "errors": 6,
    "warnings": 1,
    "info": 2,
    "next_actions": [
      { "priority": 1, "code": "dns/plaintext", "severity": "error", "path": "dns.servers[0]", "action": "…" },
      { "priority": 2, "code": "dns/plaintext-via-direct", "severity": "error", "path": "dns.servers[0]", "action": "…" },
      { "priority": 3, "code": "fakeip/overlaps-lan", "severity": "error", "path": "dns.servers", "action": "…" },
      { "priority": 4, "code": "outbound/reality-no-server-name", "severity": "error", "path": "outbounds[0].tls.server_name", "action": "…" },
      { "priority": 5, "code": "outbound/tls-insecure", "severity": "error", "path": "outbounds[0].tls", "action": "…" },
      { "priority": 6, "code": "outbound/uuid-malformed", "severity": "error", "path": "outbounds[0].uuid", "action": "…" },
      { "priority": 7, "code": "dns/https-svcb-not-rejected", "severity": "warn", "path": "dns.rules", "action": "…" }
    ]
  },
  "findings": [ "… full detail per finding: title / problem / fix / example …" ]
}
```

Score 3/100, 6 errors. The agent does **not** apply this config and
does **not** tell the user it is done.

## 3. The agent fixes, in priority order

Reading each finding's `fix` and `example`:

| # | Finding | Fix applied |
| --- | --- | --- |
| 1–2 | Plaintext DNS via direct (leak) | Replaced `dns-plain` with encrypted `dns-remote` (https, detour `proxy`) + domestic `dns-local` (https, detour `direct`); `final` → `dns-remote`; `.cn` DNS rule → `dns-local` |
| 3 | FakeIP range = LAN range | `inet4_range` → `198.18.0.0/15` |
| 4 | Reality without server_name | Added `"server_name": "www.example.com"` |
| 5 | `tls.insecure: true` | Deleted the line |
| 6 | UUID malformed | Replaced with a valid UUID (from the server config in real life — never invented) |
| 7 | HTTPS/SVCB not rejected (warn) | Added `{ "query_type": ["HTTPS", "SVCB"], "action": "reject" }` as first DNS rule |

Plus the two info items: FakeIP `rewrite_ttl: 60`, `reverse_mapping: true`,
and a `.cn` direct route rule with `default_domain_resolver` for
bootstrap resolution.

## 4. The agent re-runs (iteration 2)

```bash
ai-proxy-doctor --format agent config.json
# exit code 0
```

```json
{
  "schema_version": "1.0",
  "tool": { "name": "ai-proxy-doctor", "version": "0.5.0" },
  "ok": true,
  "source": "config.json",
  "score": 99,
  "summary": { "errors": 0, "warnings": 0, "info": 1, "next_actions": [ "…" ] },
  "findings": [
    {
      "code": "dns/encrypted-via-direct",
      "severity": "info",
      "path": "dns.servers[1]",
      "title": "Encrypted DNS still reveals your real IP",
      "problem": "Encrypted DNS server 'dns-local' is detoured via 'direct'; queries are encrypted, but the resolver still sees your real IP.",
      "fix": "Fine for domestic resolvers; detour foreign resolvers via the proxy.",
      "example": ""
    }
  ]
}
```

0 errors, score 99. The one remaining info is expected (domestic
resolver deliberately direct) — the agent notes it, does not "fix" it.

## 5. The agent reports to the user

> Config written and verified with ai-proxy-doctor: **99/100, 0 errors**
> (first draft scored 3/100 with 6 errors — plaintext DNS leak, FakeIP
> range colliding with your LAN, Reality missing server_name, TLS
> verification disabled, malformed UUID — all fixed and re-verified).
> One info note remains: the domestic DNS resolver goes direct by
> design, so it sees your real IP; foreign DNS goes through the proxy.

That is the whole point of the tool: the human sees the score and the
summary; the agent did the checking and fixing against a deterministic
verifier instead of its own confidence.
