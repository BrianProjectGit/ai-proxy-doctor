# Agent output schema (`--format agent`)

The stable, versioned JSON contract for AI agents. Produced by:

```bash
ai-proxy-doctor --format agent [--lang en|zh] [--strict] config.json
```

Guarantees:

- **One JSON document** on stdout, always parseable — including when the
  config is unreadable (then `ok` is false and `error` explains why).
- **Deterministic**: same config + same flags ⇒ same document.
- **Versioned**: `schema_version` is `"1.0"`. Additive fields do not bump
  it; breaking changes bump the major number and are called out in the
  CHANGELOG. Finding `code` values are never renamed or removed.
- **No secrets**: finding text names paths and types, never password,
  UUID, or server-address values from the config.
- The legacy `--json` format is unchanged and remains supported.

## Fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Schema version, currently `"1.0"` |
| `tool.name` | string | Always `"ai-proxy-doctor"` |
| `tool.version` | string | Tool version, e.g. `"0.5.0"` |
| `ok` | bool | True when no errors (and no warnings under `--strict`) |
| `source` | string | Config path as given (`"-"` for stdin) |
| `score` | int | Health score 0–100 (−15/error, −5/warning, −1/info) |
| `sub_scores` | object | Additive: `{"leak": int, "censorship": int}` leak-resistance / censorship-resistance 0–100, higher safer, same weights counted once per code (docs/ANTI-LEAK.md, docs/ANTI-CENSORSHIP.md) |
| `summary.errors` | int | Error count (after `--only`/`--ignore`/`--min-severity` filters) |
| `summary.warnings` | int | Warning count |
| `summary.info` | int | Info count |
| `summary.next_actions` | array | Top fixes, priority-ordered (see below), max 10 |
| `findings` | array | All findings, audit order |
| `error` | string | Only present when the config could not be read/parsed |

### `findings[]`

| Field | Type | Meaning |
| --- | --- | --- |
| `code` | string | Stable check ID, e.g. `dns/plaintext-via-direct` |
| `severity` | string | `error` \| `warn` \| `info` |
| `path` | string | JSON path of the offending spot, e.g. `dns.servers[0]` (may be `""`) |
| `title` | string | Plain-language one-liner |
| `problem` | string | What is wrong and why it matters |
| `fix` | string | Concrete instruction (may be `""` for info notes) |
| `example` | string | Corrected JSON fragment to copy (may be `""`) |
| `docs_url` | string | Additive: official/core or repo documentation for this code prefix |
| `evidence_grade` | string | Additive: `A` measurement literature, `B` official docs, `C` community/observational, `D` inference for hardening (`leak/`/`censor/`) findings; `""` when the check is not evidence-graded |

### `summary.next_actions[]`

The fix list an agent should work through, in order: errors first, then
warnings, then info; audit order within a severity; de-duplicated by
(`code`, `path`); capped at 10 (re-run after fixing to see the rest).

| Field | Type | Meaning |
| --- | --- | --- |
| `priority` | int | 1-based order |
| `code` / `severity` / `path` | string | As in `findings[]` |
| `action` | string | The fix instruction (falls back to `title`) |
| `example` | string | Corrected fragment, as in `findings[]` |
| `docs_url` | string | As in `findings[]` |
| `evidence_grade` | string | As in `findings[]` |

## Language

Keys are always English. `--lang zh` localizes `title`, `problem`,
`fix`, `example`, and `action` values to Simplified Chinese (Mandarin);
`--lang en` (or auto on non-Chinese locales) keeps English.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Pass (`ok` true) |
| 1 | Errors found, or warnings under `--strict` |
| 2 | Config unreadable / invalid JSON (`error` field set, counts zero) |

## Example

Real output (filtered to two checks for brevity; `tool.version` shown as
released):

```json
{
  "schema_version": "1.0",
  "core": "sing-box | mihomo | xray (detected or --core)",
  "tool": { "name": "ai-proxy-doctor", "version": "0.5.0" },
  "ok": false,
  "source": "examples/bad-config.json",
  "score": 70,
  "summary": {
    "errors": 2,
    "warnings": 0,
    "info": 0,
    "next_actions": [
      {
        "priority": 1,
        "code": "dns/plaintext-via-direct",
        "severity": "error",
        "path": "dns.servers[0]",
        "action": "Use encrypted DNS (type https) and send it via the proxy (see Example).",
        "example": "{\n  \"tag\": \"dns-remote\", \"type\": \"https\",\n  \"server\": \"1.1.1.1\", \"detour\": \"proxy\"\n}"
      }
    ]
  },
  "findings": [
    {
      "code": "dns/plaintext-via-direct",
      "severity": "error",
      "path": "dns.servers[0]",
      "title": "Unencrypted DNS goes out directly (leak)",
      "problem": "Plaintext DNS server 'dns-plain' goes out via 'direct': classic DNS leak.",
      "fix": "Use encrypted DNS (type https) and send it via the proxy (see Example).",
      "example": "{\n  \"tag\": \"dns-remote\", \"type\": \"https\",\n  \"server\": \"1.1.1.1\", \"detour\": \"proxy\"\n}"
    }
  ]
}
```

Agent workflow around this schema: [../AGENTS.md](../AGENTS.md).
Worked fix loop: [../examples/agent-workflow.md](../examples/agent-workflow.md).
