#!/usr/bin/env python3
"""Score benchmark arms with ai-proxy-doctor. Zero dependencies.

Each arm is a directory holding one generated config per task,
named ``<task_id>.<ext>`` (ext from tasks.json), plus an optional
``<task_id>.meta.json`` sidecar recording how the config was
produced: {"model": ..., "rounds": int, "seconds": float,
"errors_by_round": [int, ...]}. ``rounds`` counts repair rounds
after the first generation (0 for a one-shot bare run).

Usage:
    python3 benchmark/run_benchmark.py \
        --arm bare=benchmark/pilot/bare \
        --arm loop=benchmark/pilot/loop \
        [--tasks benchmark/tasks.json] [--json results.json]

The doctor is invoked from this repository checkout
(``PYTHONPATH=src python3 -m ai_proxy_doctor``) so the score always
matches the tree being benchmarked. A task passes when the doctor
reports zero errors. Missing or unparseable configs count as
failures, never as skips.
"""

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def score_config(path, core):
    """Run the doctor on one config; return a result dict."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "ai_proxy_doctor",
         "--format", "agent", "--core", core, str(path)],
        capture_output=True, text=True, env=env, timeout=120)
    try:
        doc = json.loads(proc.stdout)
    except (ValueError, TypeError):
        return {"pass": False, "errors": None, "warnings": None,
                "score": None, "codes": [],
                "note": "doctor output unparseable: "
                        + (proc.stderr or proc.stdout)[:200]}
    summary = doc.get("summary") or {}
    codes = [f.get("code", "?") for f in doc.get("findings", [])
             if f.get("severity") == "error"]
    note = doc.get("error", "") if proc.returncode == 2 else ""
    return {"pass": bool(doc.get("ok")) and summary.get("errors") == 0,
            "errors": summary.get("errors"),
            "warnings": summary.get("warnings"),
            "score": doc.get("score"),
            "codes": codes, "note": note}


def score_arm(name, directory, tasks):
    directory = pathlib.Path(directory)
    rows = []
    for task in tasks:
        cfg = directory / f"{task['id']}.{task['ext']}"
        meta_path = directory / f"{task['id']}.meta.json"
        meta = {}
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if cfg.exists():
            result = score_config(cfg, task["core"])
        else:
            result = {"pass": False, "errors": None, "warnings": None,
                      "score": None, "codes": [],
                      "note": "config file missing"}
        rows.append({"task": task["id"], "core": task["core"],
                     "model": meta.get("model"),
                     "rounds": meta.get("rounds"),
                     "seconds": meta.get("seconds"),
                     "errors_by_round": meta.get("errors_by_round"),
                     **result})
    passed = sum(1 for r in rows if r["pass"])
    rounds = [r["rounds"] for r in rows if r["rounds"] is not None]
    seconds = [r["seconds"] for r in rows if r["seconds"] is not None]
    warnings = [r["warnings"] for r in rows
                if r["warnings"] is not None]
    return {
        "arm": name,
        "tasks": len(rows),
        "passed": passed,
        "pass_rate": passed / len(rows) if rows else 0.0,
        "mean_rounds": statistics.mean(rounds) if rounds else None,
        "mean_seconds": statistics.mean(seconds) if seconds else None,
        "total_seconds": sum(seconds) if seconds else None,
        "mean_warnings": (statistics.mean(warnings)
                          if warnings else None),
        "rows": rows,
    }


def fmt(value, spec=".2f"):
    return "-" if value is None else format(value, spec)


def print_table(arms):
    for arm in arms:
        print(f"\n== arm: {arm['arm']} ==")
        print(f"{'task':<24} {'core':<13} {'pass':<5} {'err':>4} "
              f"{'warn':>4} {'score':>5} {'rounds':>6} {'sec':>7}")
        for r in arm["rows"]:
            print(f"{r['task']:<24} {r['core']:<13} "
                  f"{'yes' if r['pass'] else 'NO':<5} "
                  f"{fmt(r['errors'], 'd') if r['errors'] is not None else '-':>4} "
                  f"{fmt(r['warnings'], 'd') if r['warnings'] is not None else '-':>4} "
                  f"{fmt(r['score'], 'd') if r['score'] is not None else '-':>5} "
                  f"{fmt(r['rounds'], 'd') if r['rounds'] is not None else '-':>6} "
                  f"{fmt(r['seconds'], '.1f'):>7}"
                  + (f"  {r['note']}" if r["note"] else ""))
        print(f"pass rate: {arm['passed']}/{arm['tasks']} "
              f"= {arm['pass_rate']:.1%} | mean rounds "
              f"{fmt(arm['mean_rounds'])} | mean sec/task "
              f"{fmt(arm['mean_seconds'], '.1f')} | mean warnings "
              f"{fmt(arm['mean_warnings'])}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tasks", default=str(
        pathlib.Path(__file__).parent / "tasks.json"))
    parser.add_argument("--arm", action="append", required=True,
                        metavar="NAME=DIR",
                        help="result directory for one arm; repeat")
    parser.add_argument("--only", default="",
                        help="comma-separated task ids to include")
    parser.add_argument("--json", default="",
                        help="also write the full result JSON here")
    args = parser.parse_args(argv)

    tasks = json.loads(pathlib.Path(args.tasks)
                       .read_text(encoding="utf-8"))["tasks"]
    if args.only:
        wanted = set(args.only.split(","))
        tasks = [t for t in tasks if t["id"] in wanted]

    arms = []
    for spec in args.arm:
        name, _, directory = spec.partition("=")
        if not directory:
            parser.error(f"--arm expects NAME=DIR, got {spec!r}")
        arms.append(score_arm(name, directory, tasks))

    print_table(arms)
    if args.json:
        pathlib.Path(args.json).write_text(
            json.dumps({"arms": arms}, indent=2) + "\n",
            encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
