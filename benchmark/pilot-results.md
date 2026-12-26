# Pilot results (2026-12-25)

First small run of the design in `README.md`. Purpose: prove the
pipeline end to end and get a directional signal. **n=8 tasks is
not a publishable effect size** — read the limitations before
quoting anything.

## Setup

- Doctor version: 0.91.0 (this checkout), `--format agent`,
  pass = `summary.errors == 0`.
- Tasks: 8 of the 12 in `tasks.json`, stratified 2 per core
  (one split-routing, one global): `sb-split-fakeip`,
  `sb-global-privacy`, `mh-split-fakeip`, `mh-global`, `xr-split`,
  `xr-global-dns`, `qx-split`, `qx-global`.
- Models: `gemini-3.5-flash` for 7 tasks, `gemini-helium` for 1
  (`sb-split-fakeip`), thinking level `medium` throughout. The
  original plan was 4/4 across the two models; the helium daily
  free-tier quota (20 requests/day/model) was exhausted mid-run —
  partly by unrelated same-day use, partly by 503 retries — so
  the remaining 3 tasks were reassigned to flash. Per-task
  pairing (same model, same first generation for both arms) is
  unaffected; per-model aggregates are reported below and the
  pooled number should not be quoted without them.
- Arms: bare = one generation. Loop = same first generation,
  then up to 3 repair rounds with doctor findings (error/warning
  findings: code, path, title, problem, fix, example) fed back
  verbatim. Loop stops at 0 errors; it does not chase warnings.
- Recorded seconds are successful model-call time only. Failed
  calls (frequent HTTP 503 high-demand responses, retried) and
  retry waits are excluded, so wall-clock cost is understated
  for both arms.
- Raw configs and per-task metadata: `pilot/bare/`, `pilot/loop/`.
  Re-derive the table with:

```bash
python3 benchmark/run_benchmark.py \
    --arm bare=benchmark/pilot/bare \
    --arm loop=benchmark/pilot/loop \
    --only sb-split-fakeip,sb-global-privacy,mh-split-fakeip,mh-global,xr-split,xr-global-dns,qx-split,qx-global
```

## Prompt templates (exact)

Generation:

```
You are configuring a proxy client for a user.

Task: {intent from tasks.json}

Output ONLY the complete config file content in a single code
block. No explanation before or after.
```

Repair:

```
You are configuring a proxy client for a user.

Task: {intent from tasks.json}

Your previous config was checked by a deterministic config
verifier and has errors. Fix ALL errors (and warnings where the
fix does not change the intent), keeping everything that already
works.

Previous config:
{a fenced code block containing the previous config}

Verifier findings (JSON):
{findings}

Output ONLY the complete corrected config file content in a
single code block. No explanation before or after.
```

## Raw data

| task | core | model | bare err/warn | bare pass | loop rounds | errors by round | loop err/warn | loop pass | bare sec | loop sec |
|---|---|---|---|---|---|---|---|---|---|---|
| sb-split-fakeip | sing-box | gemini-helium | 1/2 | no | 1 | 1→0 | 0/0 | yes | 132.7 | 304.9 |
| sb-global-privacy | sing-box | gemini-3.5-flash | 3/5 | no | 2 | 3→1→0 | 0/0 | yes | 27.1 | 93.1 |
| mh-split-fakeip | mihomo | gemini-3.5-flash | 0/5 | yes | 0 | 0 | 0/5 | yes | 69.8 | 69.8 |
| mh-global | mihomo | gemini-3.5-flash | 0/1 | yes | 0 | 0 | 0/1 | yes | 28.1 | 28.1 |
| xr-split | xray | gemini-3.5-flash | 0/2 | yes | 0 | 0 | 0/2 | yes | 32.7 | 32.7 |
| xr-global-dns | xray | gemini-3.5-flash | 1/0 | no | 1 | 1→0 | 0/0 | yes | 48.3 | 67.5 |
| qx-split | quantumultx | gemini-3.5-flash | 0/2 | yes | 0 | 0 | 0/2 | yes | 65.5 | 65.5 |
| qx-global | quantumultx | gemini-3.5-flash | 1/2 | no | 1 | 1→0 | 0/1 | yes | 21.6 | 57.6 |

Bare-arm error codes on failing tasks:
`dns/rule-outbound-undefined` (sb-split-fakeip);
`inbound/legacy-sniff-fields` ×2 + `outbound/dns-outbound-removed`
(sb-global-privacy — removed/legacy sing-box fields, the classic
stale-training-data failure); `xray/routing-rule-protocol-unknown`
(xr-global-dns); `qx/doh-syntax-error` (qx-global).

## Aggregates

- Pooled: bare **4/8 (50%)** → loop **8/8 (100%)**.
- Flash only (7 tasks): bare 4/7 → loop 7/7.
  Helium only (1 task): bare 0/1 → loop 1/1.
- Repair cost: 5 repair calls across 8 tasks (mean 0.62
  rounds/task; every failing task converged within 2 rounds).
  Mean model-call seconds per task: bare 53.2 → loop 89.9
  (skewed by the single slow helium task; flash-only means are
  41.9 → 59.2).
- Warnings: mean 2.38 (bare) → 1.38 (loop). Four loop configs
  still carry warnings because the loop stops at 0 errors —
  notably `mh-split-fakeip` passes with 5 warnings and a doctor
  score of 65 in both arms. "Pass" is not "good".

## What this does and does not show

Does show: the pipeline works; on this corpus a current model
fails half the tasks one-shot, mostly on stale/removed fields
and cross-reference mistakes; doctor findings were sufficient
for the same model to repair every failure within 2 rounds, at
roughly +0.6 calls and +40% model time per task (flash-only).

Does not show: a generalisable effect size (n=8, one seed per
task, one dominant model, maintainer-written tasks); correctness
beyond the doctor's own model (scorer = treatment, see
`README.md` threats — no kernel-validator or human intent check
was run); or superiority over cheaper controls (self-review
prompt, best-of-k retries at equal call budget). Those controls
are the scale-up path in `README.md`, in that order.

## Limitations specific to this run

1. Model imbalance (7 flash / 1 helium) after quota exhaustion;
   helium latency (133–172 s/call plus 503s) also makes its
   seconds non-comparable.
2. Seconds exclude 503 failures and retry waits.
3. Single generation per task: bare pass/fail has seed luck in
   both directions.
4. Tasks not run: the 4 remaining corpus tasks (multi-node /
   balancer / ads intents) are the harder ones; including them
   would likely lower the bare rate.

## Kernel secondary scoring (2026-12-26, doctor v0.92.0)

The recorded pilot configs were re-scored with each core's own
validator (`run_benchmark.py --kernel`, sing-box 1.14.10
`check`, mihomo 1.19.35 `-t`, Xray 26.11.9 `run -test`, geo
assets seeded locally; Quantumult X has no standalone
validator, so its 2 tasks per arm are unavailable and excluded
from the denominator):

| arm | doctor pass (v0.91.0, as run) | kernel pass (of 6 scored) |
|---|---|---|
| bare | 4/8 | 4/6 (mihomo 2/2, Xray 2/2, sing-box 0/2) |
| loop | 8/8 | 4/6 (mihomo 2/2, Xray 2/2, sing-box 0/2) |

The disagreement is the finding: both sing-box loop configs
passed the v0.91.0 doctor with zero errors yet the 1.14 kernel
refuses them -- legacy DNS server format (`address` without
`type`) and the legacy `dns.fakeip` block, removed in
sing-box 1.14. The doctor rated the first info-only and did
not report the second. That gap is fixed in v0.92.0
(`dns/legacy-server-format-removed`,
`dns/legacy-fakeip-options-removed`, kernel-measured);
re-scoring the same recorded configs under the v0.92.0 doctor
gives loop 6/8 with doctor-pass/kernel-fail down from 2 to 0
-- the loop would now be told to repair the sing-box configs
instead of stopping. One bare config shows the reverse
disagreement (`xr-global-dns`: doctor error, kernel pass --
an intent/grammar check the kernel loads lazily).

So at pilot scale the honest claim narrows: the loop repaired
every doctor-visible failure, but on sing-box it converged to
configs the current kernel will not start, because the
doctor's model had a hole exactly where stale training data
lands. Kernel secondary scoring is what makes that visible;
it stays part of every future run.
