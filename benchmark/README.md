# Agent pass-rate benchmark

This benchmark exists to test one claim with data instead of
assertion: **an agent that runs ai-proxy-doctor in a verify-and-fix
loop produces correct proxy configs more often than the same agent
generating once, unchecked.** Until a run like this exists, the
value of the loop is a hypothesis, and this directory is where the
hypothesis gets measured.

## Experimental design

Two arms, paired per task:

- **bare** — the model receives the task statement once and emits
  one config. No tool feedback, no second chance.
- **loop** — the model starts from *the same first generation* as
  the bare arm (paired design: identical starting point, so the
  only difference between arms is the feedback). The config is
  checked with `ai-proxy-doctor --format agent`; the findings
  (codes, paths, problem, fix, example) are fed back verbatim and
  the model emits a repaired config. Repeat until zero errors or
  **3 repair rounds**, whichever comes first.

Pairing on the same initial generation is deliberate: it removes
generation-to-generation variance from the comparison and halves
the model calls. It also means the loop arm can never do worse
than bare on a task it already passed (0 repair rounds), which is
the correct semantics for "add a verifier to an existing workflow"
but must be remembered when reading the gap: the measured effect
is *repair value conditional on the first attempt*, not the value
of two independent workflows.

Prompts are fixed templates (see `pilot-results.md` for the exact
wording used in the pilot): the task statement from `tasks.json`,
an instruction to output only the config, and — in repair rounds
only — the previous config plus the doctor findings. The bare
prompt contains no hints about what the doctor checks.

## Task corpus

`tasks.json` holds 12 config-generation tasks: 3 each for
sing-box, mihomo, Xray and Quantumult X, spanning split routing,
global-via-node, DNS/FakeIP handling, multi-node selection and
ad-rejection intents. Every node uses `example.com` placeholder
credentials (fixed example UUIDs/passwords/keys); no real server,
account or key appears anywhere in the corpus or in recorded
outputs.

Tasks were written to resemble requests users actually make of an
agent ("split routing, FakeIP, DNS must not leak, here is my
node"), at a difficulty where a capable model sometimes fails:
the interesting region is a bare pass rate strictly between 0%
and 100%. A corpus the model always passes, or never passes,
measures nothing.

## Metrics

Per task and arm, recorded in `<task_id>.meta.json` sidecars and
aggregated by `run_benchmark.py`:

- **0-error pass** (primary): doctor reports `summary.errors == 0`.
- **Repair rounds**: 0 for bare; 0–3 for loop.
- **Wall-clock seconds**: model call time summed over the arm's
  rounds for that task (doctor runs are local and negligible, but
  are not counted — see threats).
- **Warnings** in the final config: a config can pass with
  warnings; the count is reported so "pass" is not read as
  "perfect".
- **Errors by round**: the error count trajectory, which shows
  whether repairs converge or oscillate.

## Scoring

`run_benchmark.py` (zero dependencies) re-scores any arm directory
with the doctor from this checkout, so published numbers can be
re-derived from the recorded configs alone:

```bash
python3 benchmark/run_benchmark.py \
    --arm bare=benchmark/pilot/bare \
    --arm loop=benchmark/pilot/loop \
    --only sb-split-fakeip,sb-global-privacy,... \
    --json results.json
```

Missing or unparseable configs count as failures, never as skips.

Kernel secondary scoring re-scores the same recorded configs
with each core's own validator, an independent scorer:

```bash
python3 benchmark/run_benchmark.py \
    --arm bare=benchmark/pilot/bare \
    --arm loop=benchmark/pilot/loop \
    --kernel sing-box=/path/to/sing-box \
    --kernel mihomo=/path/to/mihomo \
    --kernel xray=/path/to/xray \
    --kernel-asset-dir /path/to/geo-assets
```

Results are pass/fail/unavailable/timeout per task. Unavailable
(no kernel supplied for that core -- Quantumult X has no
standalone validator -- or a missing binary) is never a pass
and never enters the kernel pass-rate denominator;
`--kernel-asset-dir` seeds geo assets (`country.mmdb`,
`geoip.dat`, `geosite.dat`) so mihomo/xray scoring needs no
downloads. Doctor/kernel disagreement counts
(doctor-pass/kernel-fail and the reverse) are reported per
arm: the first is a doctor gap, the second is usually a
doctor intent check the kernel cannot see.

## Threats to validity

Read these before quoting any number from here.

1. **The scorer is the treatment.** Pass means "zero doctor
   errors", and the loop arm optimises exactly that signal. This
   measures convergence to the doctor's model of correctness, not
   ground-truth correctness. Mitigations, in order of strength:
   (a) the doctor's checks are themselves tested against kernel
   behaviour and documented intent failures, so its model is not
   arbitrary; (b) kernel secondary scoring now exists
   (`--kernel`, see Scoring) and the pilot has been re-scored
   with it -- it immediately caught doctor-pass/kernel-fail
   configs (legacy sing-box DNS formats, fixed in v0.92.0);
   a human intent review of a sample is still missing;
   (c) warning counts are reported alongside pass so
   degenerate "delete everything that errors" repairs are visible.
   Claims must still be phrased as "passes the doctor" /
   "passes the kernel validator", never "is correct".
2. **Task selection bias.** Twelve hand-written tasks, chosen by
   the tool's maintainers, skew toward intents the doctor checks
   deeply (DNS, FakeIP, split routing). Real user requests are
   messier and include intents the doctor covers shallowly. The
   corpus should grow from anonymised real-world request patterns,
   and task authorship should rotate.
3. **Model differences.** Results are per-model. A stronger model
   raises the bare rate and shrinks the loop's headroom; a weaker
   one may fail to act on findings. Never pool models into one
   pass rate without also reporting per-model numbers. Thinking
   level / temperature settings are part of the model condition
   and must be recorded.
4. **Prompt fairness.** The bare prompt must not be handicapped
   (no withheld format instructions) and the repair prompt must
   not smuggle in extra task information beyond the findings.
   Both templates are published with each run for inspection.
5. **Small n.** At pilot scale (single-digit tasks per arm) the
   confidence interval on a pass-rate difference is wide; a pilot
   demonstrates the pipeline and gives a directional signal, not
   a publishable effect size. Report raw counts (x/y), not just
   percentages.
6. **Cost asymmetry.** The loop arm spends more model calls and
   wall-clock. Pass rate alone overstates its value; always report
   rounds and seconds next to it. The honest claim shape is
   "pass rate A→B at a cost of N extra calls / S extra seconds
   per task".
7. **Contamination / memorisation.** If tasks or recorded outputs
   enter model training data, later runs inflate. Rotate task
   surface details (node names, ports, intent combinations) on
   re-runs and record the corpus version with each result.

## How to reproduce a run

1. Pick a task subset and a model; record model id, thinking
   level and date.
2. For each task, send the generation prompt (template in
   `pilot-results.md`) once; save the extracted config to
   `bare/<task_id>.<ext>` with a `.meta.json` sidecar
   (`model`, `rounds: 0`, `seconds`).
3. Score it. While errors remain and rounds < 3, send the repair
   prompt (task + previous config + findings) and re-score. Save
   the final config to `loop/<task_id>.<ext>` with its sidecar
   (`rounds`, total `seconds`, `errors_by_round`).
4. Aggregate with `run_benchmark.py` as above; write the raw
   table, not just the aggregate, into the results file.

## How to scale up

- **More tasks first, then more models.** n≥30 tasks per arm is
  the minimum for a pass-rate difference worth quoting; expand
  the corpus across cores/intents before adding models.
- **Independent secondary scoring**: kernel validators are
  implemented (`--kernel`) and the pilot is re-scored; sampled
  human intent review remains.
- **Multiple seeds per task** to separate task difficulty from
  generation luck; report per-task pass fractions.
- **A third arm**: bare with a generic "double-check your config
  carefully" self-review prompt (no doctor), to separate "any
  second look helps" from "doctor findings specifically help".
  This is the most informative control and the first thing to add
  at scale.
- **Cost-normalised reporting**: pass rate per model call, so the
  loop is compared against spending the same calls on independent
  retries (best-of-k bare) — the strongest baseline.

## Pilot

`pilot-results.md` records the first small run: 8 of the 12 tasks
(stratified 2 per core: one split, one global), two models,
paired arms, raw data included. It is a pipeline proof and a
directional signal, not a headline number.
