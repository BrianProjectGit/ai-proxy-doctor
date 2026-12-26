---
name: ai-proxy-doctor
description: Verify proxy core configs (sing-box, mihomo/Clash.Meta, Xray, Hysteria2, TUIC, WireGuard, Shadowsocks, V2Ray, Quantumult X, Surge, Loon, Shadowrocket, Stash, Egern) deterministically — DNS leaks, FakeIP mistakes, split-routing errors, mode inconsistency, dangerous defaults. Use after creating, editing, or converting any such config, and before applying or handing it to the user.
---

# ai-proxy-doctor

Deterministic, offline, read-only-by-default verifier for proxy core configs (sing-box/Xray/TUIC JSON, mihomo/Hysteria2 YAML, WireGuard/Quantumult X .conf; core auto-detected, `--core` to force).
Zero dependencies (Python 3.10+ standard library). Verdicts are Python-version independent (3.10-3.13): IP classification, base64, JSON constants and digit/regex grammars use explicit frozen tables (determinism.py, docs/DETERMINISM.md), not stdlib behaviour that drifts between interpreters. Cautious about running unfamiliar code? Read `agent-trust.json` first (per-entrypoint network/subprocess/write claims, test-enforced; check loads no network modules), or use the GitHub Action in CI. You write the config;
this skill checks it. Treat `error` findings as failing tests.

## When to use

- You just created or edited a sing-box, mihomo, Xray, Hysteria2, TUIC, or WireGuard config (any section).
- You converted a subscription / airport config to a core's format.
- The user reports DNS leaks, broken split routing, or Clash Mode
  (Rule/Global/Direct) behaving inconsistently.
- Before restarting the core with a new config or delivering it.

Not a substitute for the core's own schema check (`sing-box check`, `xray run -test`, `mihomo -t`) — run both
when available. This tool validates intent, not just syntax.

## Client/platform settings

Config correctness also depends on app+OS toggles (iOS tunnel settings,
Android per-app, TUN service mode...). When known, add
`--platform ios|android|windows|macos|linux|router --client <name>`
to the audit and give the user `ai-proxy-doctor guide --platform ... --client ... config`
as the companion checklist. `--client-version` warns when the client
is newer than the verified knowledge base. Docs: docs/CLIENT-SETTINGS.md.

## Workflow

1. Run the audit in agent format:

   ```bash
   ai-proxy-doctor --format agent config.json
   # from a clone without installing:
   PYTHONPATH=src python3 -m ai_proxy_doctor --format agent config.json
   # install from PyPI:
   # pip install ai-proxy-doctor  # bare proxy-doctor on PyPI is an unrelated project, never install that name; latest main: pip install git+https://github.com/BrianProjectGit/ai-proxy-doctor.git
   ```

2. If `ok` is true, report the `score` and stop.
3. Otherwise apply fixes from `summary.next_actions` in priority order
   (errors first). Each finding gives `path` (where), `problem` (why),
   `fix` (what to do), and usually `example` (corrected fragment).
4. Re-run. Repeat until `summary.errors == 0`, **maximum 5 iterations**.
   Still failing: stop, show remaining findings, ask the user.
5. Report: final score, changes made, anything left and why.

Generate from plain-language intent (flags, or a versioned JSON document via `--intent-file`/`--intent-json`, schema_version 1, strict: unknown fields and wrong types error out): `ai-proxy-doctor generate --from <link> --intent-use general|browsing|gaming|video-call [--no-intent-domestic-direct] [--intent-apple-via-proxy] [--intent-allow-webrtc]` derives the profile/spec by rule and prints trade-offs in consequence language; declared `server_version` makes version-conditional warnings deterministic errors (MLKEM since Xray 26.9.8); leak guards need `--intent-disable-leak-guards --intent-acknowledge-leak-risk` to turn off. Intent `platform`/`client`/`client_version` validate against the client knowledge base and require the companion settings guide. Audit an existing config against a declared intent with `ai-proxy-doctor --intent-file intent.json config` (drift codes `intent/*`). Ask trade-offs via `ai-proxy-doctor intent questions --intent-json ...` and fold answers back with `--answers`; accepted leak consequences are recorded in the plan's `acknowledgements`. `intent explain` reads an intent back in plain language (EN/简体中文, unresolved trade-offs named); `intent diff --against-json/--against-preset` diffs two intents in consequence language with explicit risk direction and acknowledgement requirements. Named presets (`--intent-preset domestic-split|global-privacy|call-ready|gaming|apple-push`, list via `intent presets`) expand with per-field provenance (preset/user/default) and evidence grades; explicit fields override a preset with a recorded warning. `fail_closed` intent (default on) removes DIRECT fallback from selectors with drift check `intent/direct-fallback-present`. MCP intent tools (`intent_plan/questions/explain/diff/schema`) mirror the CLI and `generate_config` accepts `intent`/`preset`/`answers`; the intent JSON Schema is published at docs/intent-schema.json (`intent schema`). Intent generation covers all nine cores incl. native clients (Quantumult X/Surge/Loon/Shadowrocket/Stash/Egern): hardened profiles emit each client's verified QUIC/STUN reject shape, and Apple-via-proxy removes Apple direct rules there too.

Also: `ai-proxy-doctor convert config --to sing-box|mihomo|xray` converts
between cores via the unified node model (nodes preserved, routing/DNS
regenerated from the verified template; report its skipped/warning
lines), `ai-proxy-doctor explain config` summarises what a config does in
plain language (en/zh, no secrets), and `ai-proxy-doctor diff a b` shows
the semantic difference (exit 0 same / 1 diff / 2 unreadable).

CI output: `--format sarif` (SARIF 2.1.0 for GitHub code scanning;
check codes are stable ruleIds, fingerprints derive from code+path
only) and `--format github` (workflow-command annotations, escaped
so config values cannot inject commands). Exit codes are unchanged.
GitHub Action: `uses: BrianProjectGit/ai-proxy-doctor@<full-commit-sha>`
(pin a SHA for reproducibility; @main tracks latest) with
`paths` (one per line), `format: github|sarif|text|agent`,
`fail-on: error|warn|never`; outputs `exit-code`/`sarif-files`.

Exit codes: `0` pass, `1` errors (warnings too with `--strict`),
`2` unreadable/invalid JSON (output still parses; fix JSON first).
Add `--lang zh` for Simplified Chinese finding text.

Generating instead of hand-writing: `ai-proxy-doctor generate --from
<link|subscription|node-lines> --core sing-box|mihomo|xray
--profile split|global|minimal|acl4ssr -o config` and
`ai-proxy-doctor generate-server --core sing-box|xray|hysteria2 -o
server-config` emit only configs that pass the audit with 0 errors
(atomic writes, mode 0600, `.bak` kept). Subscription URL fetch is SSRF-guarded (resolve once, explicit public-address policy, IP-pinned connect, per-hop redirect re-validation); private/loopback hosts need the user's explicit `--allow-private-fetch` LAN opt-in — never add it yourself — and metadata/link-local targets stay refused. Server configs contain
private keys — never quote them. See docs/generator-v2.md.

Sing-box strict action fields: a field belonging to a different rule action (e.g. `server` on a reject DNS rule, `outbound` on a reject route rule) is rejected by current sing-box strict decoding and the config does not start; the doctor reports these as errors and `--fix` removes them. Before upgrading a client/core, run the new kernel's own check on the current config as well as the doctor audit.

## Rules

- Never silence errors (`--ignore`, deleting sections) to make it pass.
  Intentional-but-flagged settings stay; tell the user and let them decide.
- Never share the config externally — it contains UUIDs, passwords,
  server addresses. Quote codes and paths, not secret values.
- Never invent config fields to satisfy a finding; check the core's
  official docs when `fix`/`example` is not enough.
- Always re-run after fixing. Unverified fixes do not count.

Full instructions: [AGENTS.md](AGENTS.md) ·
Schema: [docs/agent-output-schema.md](docs/agent-output-schema.md) ·
Worked example: [examples/agent-workflow.md](examples/agent-workflow.md)

## Live verification (opt-in only)

`ai-proxy-doctor live config` runs real network probes (core binary validation, node reachability, egress IP, DNS, FakeIP). NEVER run it or pass `--yes` without the user's explicit approval for that run; never use third-party leak-test sites. Direct egress/DoH fetches are IP-pinned under the same SSRF policy; `--allow-private-endpoints` is the user's explicit LAN opt-in, never yours to add. The fix loop stays static/offline. See docs/live-verification.md.

Anti-leak/protocol-robustness checks (`leak/`/`robust/`) and sub-scores are included; use `--profile robust|anti-leak` for hardened generation. See docs/ANTI-LEAK.md and docs/PROTOCOL-ROBUSTNESS.md.

Quantumult X has no geosite: audit with `--core quantumultx`, generate with `generate --core quantumultx` (filter_remote domain lists + `host-keyword, ., proxy` catch-all; geoip/FILTER_REGION without catch-all leaks DNS). See docs/QUANTUMULTX-GEOSITE.md.

Native iOS clients Surge/Loon/Shadowrocket/Stash/Egern: audit with `--core surge|loon|shadowrocket|stash|egern` (Stash needs the explicit flag; its Clash shape auto-detects as mihomo), generate with `generate --core <client>`. Surge/Loon/Shadowrocket/Egern have no geosite (domain lists are the equivalent; split lists need both halves; Shadowrocket `_Resolve` variants and IP rules without `no-resolve` leak via resolve-to-test); Stash geosite is native. Docs: docs/CLIENT-RULE-LISTS.md.
