# MCP server (`ai-proxy-doctor mcp`)

Zero-dependency [Model Context Protocol](https://modelcontextprotocol.io)
server over stdio: newline-delimited JSON-RPC 2.0, nothing but protocol
messages on stdout. It implements `initialize` (protocol-version
negotiation for 2024-11-05 / 2025-03-26 / 2025-06-18 / 2025-11-25),
`notifications/initialized`, `ping`, `tools/list` and `tools/call`.
Batch arrays are rejected (removed from MCP in 2025-06-18);
notifications never get a response; malformed messages get standard
JSON-RPC errors (-32700 parse, -32600 invalid request, -32601 method
not found, -32602 invalid params) and never crash the server.

## Client configuration

```json
{
  "mcpServers": {
    "ai-proxy-doctor": { "command": "ai-proxy-doctor", "args": ["mcp"] }
  }
}
```

From a clone without installing:
`{"command": "python3", "args": ["-m", "ai_proxy_doctor", "mcp"],
"env": {"PYTHONPATH": "src"}}` (run from the repo root).

## Tools

All tools are read-only, offline and deterministic
(`readOnlyHint: true`, `openWorldHint: false`).

| Tool | Arguments | Result (`structuredContent`, mirrored as text) |
|---|---|---|
| `check_config` | `text` (required), `core` (`auto` default; sing-box/mihomo/xray/hysteria2/tuic/wireguard/shadowsocks/v2ray), `lang` (`en`/`zh`/`auto`), `strict`, `source` | Agent-format JSON (see [agent-output-schema.md](agent-output-schema.md)): `ok`, `core`, `score`, `summary.next_actions`, `findings[]`. Unparseable text returns `ok: false` with `error` and `isError: true`. |
| `generate_config` | `text` (share link(s) or subscription body, required), `core`, `profile`, `platform`, or `intent`/`preset`/`answers` (derives profile/platform; explicit profile + intent is an error) | `{ok, core, profile, platform, nodes, config, score, summary, findings}`. Emitted only when the self-audit has 0 errors. **URLs are never fetched** — pass the subscription body as text, so the server makes no network requests. Input and output contain node secrets. |
| `convert_config` | `text` (required), `to` (sing-box/mihomo/xray, required), `from` (`auto` default), `profile`, `platform` | `{ok, from, to, profile, platform, nodes, node_protocols, config, score, summary, warnings, skipped}`. Nodes preserved via the unified model; routing/DNS regenerated from the verified template. Emitted only with 0 audit errors; unrepresentable combinations return `isError: true`. Input and output contain node secrets. |
| `explain_config` | `text` (required), `core` (`auto` default), `lang` (`en`/`zh`/`auto`) | `{ok, core, lang, explanation, summary}` — plain-language summary plus secret-free semantic summary (credential fingerprints only). |
| `diff_configs` | `before`, `after` (both required), `core` (`auto` default; cross-core allowed), `lang` | `{ok, identical, text, diff}` — semantic diff of nodes/groups/inbounds/routing/DNS/modes; credential values never shown. |
| `list_checks` | `core` (`all` default, or one core), `prefix` | `{core, prefix, count, codes[], checks[]}` with en/zh titles and severity where known. Shared `config/*` codes are included for every core filter. |
| `intent_plan` | `intent` (object) and/or `preset`, `answers` | `{ok, intent, plan}` — derived profile/spec, warnings, trade-offs, acknowledgements, provenance. Guard-off without acknowledgement is `isError`. |
| `intent_questions` | `intent` and/or `preset`, `answers` | `{ok, questions[], unresolved[]}` consequence-language trade-offs. |
| `intent_explain` | `intent` and/or `preset`, `answers`, `lang` | `{ok, lang, explain[]}` plain-language reading, unresolved named. |
| `intent_diff` | `before`/`before_preset`, `after`/`after_preset` | Consequence-language diff with risk direction; `requires_acknowledgement` sets `isError`. |
| `intent_schema` | — | `{ok, schema, presets[]}` published JSON Schema (docs/intent-schema.json) + presets with evidence grades. |
| `explain_check` | `code` (required) | `{ok, code, core, severity, en: {title, problem, fix, example}, zh: {...}}`. Unknown codes return `isError: true` with close-match `suggestions`. |

Tool execution failures (bad link, unknown code, unparseable config)
are tool results with `isError: true`, per the MCP tools spec, so the
model can read the problem and retry; argument shape errors are
JSON-RPC -32602. Error messages never echo secret values.

## Shadowsocks / V2Ray detection note

`check_config` auto-detects Shadowsocks from its JSON shape
(`server`/`server_port`/`password`/`method`, rust `servers`/`locals`,
libev `port_password`). V2Ray and Xray share the inbounds/outbounds
shape, so an ambiguous VMess/VLESS config is treated as **Xray**;
only strong V2Ray markers (mtproto protocol, legacy singular
inbound/outbound or `*Detour` keys, QUIC transport, VMess
`alterId > 0`) auto-detect as `v2ray`. Force either with
`core: "v2ray"` / `--core v2ray`; the V2Ray engine reuses the Xray
checks plus V2Ray-specific ones (alterId legacy handshake, mtproto
secret, QUIC transport, and Xray-only REALITY/xtls-flow/xhttp).
