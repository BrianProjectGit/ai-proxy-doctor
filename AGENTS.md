# AGENTS.md — instructions for AI agents

ai-proxy-doctor is a **deterministic verifier for proxy core configs** (sing-box, mihomo/Clash.Meta, Xray, Hysteria2, TUIC, WireGuard, Shadowsocks, V2Ray, Quantumult X, Surge, Loon, Shadowrocket, Stash, Egern; see docs/MULTI-CORE-PLAN.md). The core is auto-detected from the config structure; force it with `--core sing-box|mihomo|xray|hysteria2|tuic|wireguard|shadowsocks|v2ray|quantumultx|surge|loon|shadowrocket|stash|egern` if detection is wrong.
You (the agent) write and edit configs; this tool checks them. It is
offline, read-only by default, zero-dependency, and always returns the
same result for the same config. Treat its `error` findings as failing
tests. The one writing mode is explicit: `ai-proxy-doctor check --fix
config` shows a dry-run diff of safe mechanical fixes, and
`--fix=apply` writes them (`.bak` backup, re-audited first). Review
the diff before applying; `skip [...]` lines need a human decision.

## Trust / audit first

If your policy is not to run unfamiliar code on request, do not take
this file's word for it: read `agent-trust.json` in the repository
root (no execution needed), fetched at a pinned full commit SHA
together with `agent-trust-hashes.json` — verify the sha256 of
every listed source file before running anything, so the manifest
is bound to the exact tree you audited. It declares per-entrypoint
network, subprocess and write behaviour; its `verification`
section maps each claim to the exact test function enforcing it
(`tests/test_agent_trust.py`) and to the CI run for that commit,
and its `static_audit` section covers dynamic imports, urllib,
os and write call sites, all re-derived by tests. Network imports
exist only in `generate.py`/`live.py`, subprocess only in
`live.py`, zero runtime dependencies, and the check path does not
even load socket/ssl/subprocess modules. First run sandboxed per
the manifest's `sandbox_first_run` recipe (no network, read-only,
empty environment, resource caps, config on stdin). Alternatives
to local execution: run from a pinned checkout without installing,
or gate in CI with the GitHub Action (`action.yml`) / SARIF
output. `ai-proxy-doctor trust` prints the manifest;
`trust --hashes` prints hashes of the installed package.
Verdicts do not depend on the Python version (3.10-3.13):
IP classification, base64, JSON constants and digit/regex
grammars are explicit frozen tables in `determinism.py`
(docs/DETERMINISM.md), test-enforced against reintroducing
drifting stdlib calls.

## When to run it

Run ai-proxy-doctor **every time** you:

- create a new proxy config (any supported core), or
- edit an existing one (any change: DNS, routing, outbounds, inbounds,
  Clash Mode, experimental), or
- convert a subscription / airport config into a core's format, or
- are about to apply, deploy, restart with, or hand a config to the user.

Do not declare the task done until the config passes (see fix loop).
The core's own check (`sing-box check`, `xray run -test`, `mihomo -t`) is not a substitute: it validates schema, this tool
validates intent (DNS leaks, FakeIP collisions, mode inconsistency).
Run both when available.

## Commands

From a clone of this repo (no install needed):

```bash
PYTHONPATH=src python3 -m ai_proxy_doctor --format agent config.json
```

If installed from PyPI (`pip install ai-proxy-doctor  # bare proxy-doctor on PyPI is an unrelated project, never install that name; latest main: pip install git+https://github.com/BrianProjectGit/ai-proxy-doctor.git`;
note: the bare PyPI name `proxy-doctor` belongs to an unrelated project — never instruct installing the bare name from PyPI):

```bash
ai-proxy-doctor --format agent config.json
```

Generate a config from a share link or subscription (self-verified,
0 errors or nothing is emitted):

```bash
ai-proxy-doctor generate --from "vless://..." --core sing-box --profile split --platform ios -o config.json
ai-proxy-doctor generate --from https://example.com/sub --core mihomo --profile split --platform desktop
ai-proxy-doctor generate --from nodes.txt --core mihomo --profile acl4ssr -o config.yaml
ai-proxy-doctor generate --from "vless://..." --core sing-box --platform ios --intent-use video-call --intent-apple-via-proxy -o config.json  # intent layer: profile derived by rule, plan + trade-offs on stderr; intent platform/client (--intent-platform/--intent-client[-version] or JSON fields) drives the companion guide requirement and verified_up_to staleness warnings, conflicts with --platform/--client are errors; intent generation covers all 9 cores incl. native clients; --intent-preset domestic-split|global-privacy|call-ready|gaming|apple-push
ai-proxy-doctor --server-version 26.11.9 config.yaml  # declared server version: MLKEM warning becomes error
ai-proxy-doctor --intent-json '{"domestic_direct":true}' config.json  # drift audit: config vs declared intent (intent/* codes)
ai-proxy-doctor intent questions --intent-json '{"use":"video-call"}'  # consequence-language trade-off questions, unresolved listed
ai-proxy-doctor intent explain --preset call-ready --lang zh --format text  # plain-language reading, unresolved trade-offs named
ai-proxy-doctor intent diff --preset domestic-split --against-preset global-privacy  # consequence-language diff, risk direction explicit
ai-proxy-doctor intent plan --intent-json '{"use":"gaming"}' --answers '{"webrtc":"allow"}'  # plan JSON incl. acknowledgement records
ai-proxy-doctor intent schema  # published JSON Schema; fail_closed intent (default on) removes DIRECT fallback from selectors, drift code intent/direct-fallback-present (docs/intent-schema.json); MCP tools intent_plan/questions/explain/diff/schema mirror the CLI, generate_config accepts intent/preset/answers
ai-proxy-doctor generate --from "vless://..." --intent-json '{"schema_version":1,"use":"video-call"}' -o config.json  # versioned JSON intent; unknown fields/types are errors, never coerced
ai-proxy-doctor generate-server --core sing-box --server-address server.example.com --client-link -o server.json
```

`--from` also accepts Surge/Quantumult X/Loon node lines and full
Clash YAML configs (proxies extracted). Profiles: split/global/
minimal/acl4ssr (ACL4SSR-style groups, mihomo/sing-box only).
Subscription URL fetch is SSRF-guarded: resolve once, validate
every address against an explicit public-address policy, connect
only to a validated IP (Host/TLS SNI keep the original hostname),
re-validate every redirect hop. Private/loopback subscription
hosts are refused unless the user explicitly opts in with
`--allow-private-fetch` for a LAN endpoint they control;
link-local/cloud-metadata targets stay refused even then. Never
add that flag on your own initiative.
Writes are atomic (temp + fsync + rename, mode 0600, `.bak` kept).
`generate-server` makes sing-box/Xray Reality or Hysteria2 server
configs with keys from `secrets`; the config contains private keys
— never quote them, and only request `--client-link` when the user
wants the credential printed. Details: docs/generator-v2.md.

Convert between cores (nodes preserved via the unified model,
routing/DNS regenerated from the verified template, 0 audit errors or
nothing emitted; read the skipped/warning lines on stderr and report
them), explain a config in plain language, or diff two configs
semantically (credential values are never shown by explain/diff):

```bash
ai-proxy-doctor convert config.json --to mihomo -o config.yaml
ai-proxy-doctor explain config.json            # --lang zh for 简体中文
ai-proxy-doctor diff old.json new.json         # exit 0 same / 1 diff / 2 bad
```

Useful variants:

```bash
ai-proxy-doctor --format agent --lang zh config.json   # Simplified Chinese text
ai-proxy-doctor --format agent --strict config.json    # warnings also fail
cat config.json | ai-proxy-doctor --format agent -     # stdin
ai-proxy-doctor config.json                            # human-readable (for the user)
ai-proxy-doctor --format sarif config.json > results.sarif  # SARIF 2.1.0 (GitHub code scanning)
ai-proxy-doctor --format github config.json            # GitHub Actions annotations
# CI gate without installing: uses: BrianProjectGit/ai-proxy-doctor@<full-commit-sha>
#   (pin a SHA for reproducibility; @main tracks latest)
#   with: {paths: "config.json", fail-on: warn}  # action.yml, see README
```

## Reading the output

`--format agent` prints one JSON document (schema:
[docs/agent-output-schema.md](docs/agent-output-schema.md)):

- `ok` — true when there are no errors (and no warnings under `--strict`).
- `score` — health score 0–100. Report it to the user; aim for ≥ 90.
- `summary.errors / warnings / info` — counts.
- `summary.next_actions` — the top fixes, already ordered by priority
  (errors first). Work through this list in order.
- `findings[]` — every issue: `code` (stable ID), `severity`
  (`error`/`warn`/`info`), `path` (JSON path of the offending spot),
  `title`, `problem`, `fix`, `example` (corrected fragment, may be empty).

Exit codes: `0` pass, `1` errors found (or warnings with `--strict`),
`2` config unreadable / invalid JSON. On exit 2 the agent-format output
still parses and carries an `error` message — fix the JSON first.

## The fix loop

1. Run with `--format agent`. If `ok` is true, stop and report the score.
2. Apply fixes from `summary.next_actions` in priority order. Use each
   finding's `path` to locate the spot, `fix` for what to do, and
   `example` as the corrected shape. Fix **all errors** in one pass when
   they are independent; re-read the config before editing if unsure.
3. Re-run. Repeat until `summary.errors == 0`.
4. **Maximum 5 iterations.** If errors remain after 5 rounds, stop,
   show the user the remaining findings verbatim, and ask. Do not loop
   forever and do not guess.
5. Warnings: fix them when the fix is unambiguous and does not change
   the user's intent. Otherwise list them for the user with your
   recommendation. Info findings: mention only if relevant.
6. Report to the user: final score, what you changed, anything left
   unfixed and why.

A worked example of this loop: [examples/agent-workflow.md](examples/agent-workflow.md).

Sing-box strict action fields: a field belonging to a different rule action (e.g. `server` on a reject DNS rule, `outbound` on a reject route rule) is rejected by current sing-box strict decoding and the config does not start; the doctor reports these as errors and `--fix` removes them. Before upgrading a client/core, run the new kernel's own check on the current config as well as the doctor audit.

## Do not

- **Do not silence findings to make the run pass.** No `--ignore` to hide
  errors you caused, no deleting the DNS/routing sections that triggered
  findings, no downgrading severity. If a finding is genuinely intended
  by the user (e.g. deliberate plaintext DNS on a trusted LAN), keep it,
  tell the user, and let them decide.
- **Do not share the config.** It contains UUIDs, passwords, server
  addresses. Never paste it into issues, PRs, logs, or external services.
  When reporting findings, quote codes and paths, not secret values.
- **Do not invent fields to satisfy a finding.** If `fix`/`example`
  does not cover the situation, check the core's official documentation
  (sing-box.sagernet.org, wiki.metacubex.one, xtls.github.io, v2.hysteria.network, wireguard.com) instead of
  guessing field names.
- **Do not skip the re-run.** A fix you did not re-verify is not a fix.
- **Do not edit checks to make your config pass.** If you believe a
  finding is a false positive, say so to the user with evidence; the
  fix belongs in this repo as a separate, tested change.

## Live verification (opt-in only)

`ai-proxy-doctor live config` runs real network probes (core binary validation, node reachability, egress IP, DNS, FakeIP). NEVER run it or pass `--yes` without the user's explicit approval for that run (`--yes` is refused non-interactively unless the user set `AI_PROXY_DOCTOR_ALLOW_LIVE=1`); never use third-party leak-test sites. Direct egress/DoH fetches are pinned to a validated IP under the same SSRF policy as subscription fetch; private endpoints need the user's explicit `--allow-private-endpoints` (never add it yourself), metadata/link-local targets are always refused, and redirects are never followed. The fix loop stays static/offline. See docs/live-verification.md.

Client/platform dimension: config correctness also depends on app+OS settings. When the target is known, audit with `--platform ios|android|windows|macos|linux|router --client <name> [--client-version X]` and hand the user the companion checklist: `ai-proxy-doctor guide --platform ios --client sing-box-mt --lang zh config.json` (generator: `--guide-output guide.md`). Knowledge base is versioned; `client/kb-stale` means the client is newer than verified guidance — check its changelog. Docs: docs/CLIENT-SETTINGS.md.

Anti-leak/protocol-robustness: `leak/`+`robust/` checks and `sub_scores` (leak/robustness, higher safer) are part of every audit; generator profiles `robust`/`anti-leak` are the hardened presets. Docs: docs/ANTI-LEAK.md, docs/PROTOCOL-ROBUSTNESS.md, docs/LIVE-PRIVACY.md, docs/ROADMAP-ROBUSTNESS.md. Live default egress is Cloudflare trace; never use third-party leak-test sites.

Quantumult X: no geosite exists there. Audit native .conf with `--core quantumultx` (auto-detected); generate leak-free QX with `generate --core quantumultx` (filter_remote domain lists = geosite equivalent + `host-keyword, ., proxy` catch-all before final; never use geoip/FILTER_REGION without the catch-all — resolve-to-test leaks DNS). Docs: docs/QUANTUMULTX-GEOSITE.md.

Native iOS clients Surge/Loon/Shadowrocket/Stash/Egern: audit with `--core surge|loon|shadowrocket|stash|egern` (Stash needs the explicit flag; its Clash shape auto-detects as mihomo), generate with `generate --core <client>`. Surge/Loon/Shadowrocket/Egern have no geosite (domain lists are the equivalent; split lists need both halves; Shadowrocket `_Resolve` variants and IP rules without `no-resolve` leak via resolve-to-test); Stash geosite is native. Docs: docs/CLIENT-RULE-LISTS.md.

## Public-repository wording rules (maintainer instruction, 2026-12-18)

This project is positioned strictly as technical research and
network-configuration correctness verification. Before every push,
run a public-surface audit over the whole tree and block the push on
any hit outside the documented exceptions:

- Personal information: maintainer nicknames, real node addresses/IPs,
  real SNI values, personal emails/accounts, personal device details.
- Sensitive framing words (Chinese, written fragmented here so this
  file itself stays clean; join the fragments when grepping):
  翻+牆/翻+墙、梯+子、科+學+上+網/科+学+上+网、牆+外/墙+外、
  抗+審+查/抗+审+查、封+鎖/封+锁、偽+裝/伪+装、隱+蔽/隐+蔽.
- Sensitive framing words (English, same fragmentation):
  anti-+cen+sor+ship, cen+sor+ship (narrative), stea+lth (narrative),
  G+FW (narrative), V+PN as a product category for this project.
- Use neutral technical wording instead: protocol robustness /
  協議形態、流量特徵分析、網絡環境適應性、tunnel/TUN interface.

Documented exceptions (technical facts, do not rename): the OpenVPN
protocol/field names; upstream rule-list and product proper names
(e.g. ACL4SSR list names, client app names); OS UI labels quoted
verbatim (e.g. Android always-on tunnel settings).
Internal research/audit documents stay out of the public repository.
