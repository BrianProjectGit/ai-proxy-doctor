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
        [--tasks benchmark/tasks.json] [--json results.json] \
        [--kernel sing-box=/path/to/sing-box] \
        [--kernel mihomo=/path/to/mihomo] \
        [--kernel xray=/path/to/xray] \
        [--kernel-asset-dir /path/to/geo-assets]

The doctor is invoked from this repository checkout
(``PYTHONPATH=src python3 -m ai_proxy_doctor``) so the score always
matches the tree being benchmarked. A task passes when the doctor
reports zero errors. Missing or unparseable configs count as
failures, never as skips.

Kernel secondary scoring (``--kernel CORE=PATH``, repeatable)
re-scores the same recorded configs with each core's own
validator -- sing-box ``check``, mihomo ``-t``, xray
``run -test`` -- an independent scorer that breaks the
scorer-is-the-treatment circle (see README threats).  Results
are ``pass`` / ``fail`` / ``unavailable`` / ``timeout``;
unavailable (no kernel supplied for that core -- Quantumult X
has no standalone validator -- or a missing binary) is never
a pass and never enters the kernel pass-rate denominator.
``--kernel-asset-dir`` points at a directory holding geo
assets (``country.mmdb`` / ``geoip.dat`` / ``geosite.dat``,
capitalised ``GeoIP.dat`` / ``GeoSite.dat`` also recognised):
mihomo runs in a temporary home seeded with links to them so
it does not try to download MMDB mid-test, and xray gets the
directory as ``XRAY_LOCATION_ASSET`` via a temporary link
farm with the lowercase names it expects.  Kernel binaries
are supplied by the operator and are never downloaded here.
"""

import argparse
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile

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


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_ASSET_NAMES = ("country.mmdb", "geoip.metadb", "geoip.dat",
                "geosite.dat", "GeoIP.dat", "GeoSite.dat")


def _seed_assets(home, asset_dir):
    """Link known geo assets from asset_dir into home.

    Also creates the lowercase geoip.dat/geosite.dat links xray
    expects when only the capitalised names are present.
    """
    if not asset_dir:
        return
    asset_dir = pathlib.Path(asset_dir)
    for name in _ASSET_NAMES:
        src = asset_dir / name
        if src.exists() and not (home / name).exists():
            try:
                (home / name).symlink_to(src.resolve())
            except OSError:
                pass
    for lower, upper in (("geoip.dat", "GeoIP.dat"),
                         ("geosite.dat", "GeoSite.dat")):
        if not (home / lower).exists() and (home / upper).exists():
            try:
                (home / lower).symlink_to((home / upper).resolve())
            except OSError:
                pass


def score_kernel(path, core, kernels, asset_dir=None, timeout=60):
    """Run the core's own validator on one config.

    Returns {"kernel": pass|fail|unavailable|timeout,
    "kernel_note": str}.  Only sing-box/mihomo/xray have a
    standalone validator command; anything else, a missing
    kernel entry or a missing binary is unavailable, never a
    pass.
    """
    binary = (kernels or {}).get(core)
    if core not in ("sing-box", "mihomo", "xray") or not binary:
        return {"kernel": "unavailable",
                "kernel_note": f"no kernel supplied for {core}"}
    if not pathlib.Path(binary).exists():
        return {"kernel": "unavailable",
                "kernel_note": f"kernel binary missing: {binary}"}
    path = pathlib.Path(path).resolve()
    env = dict(os.environ)
    with tempfile.TemporaryDirectory() as home:
        home = pathlib.Path(home)
        _seed_assets(home, asset_dir)
        if core == "sing-box":
            cmd = [binary, "check", "-c", str(path)]
        elif core == "mihomo":
            cmd = [binary, "-t", "-d", str(home), "-f", str(path)]
        else:  # xray
            env["XRAY_LOCATION_ASSET"] = str(home)
            cmd = [binary, "run", "-test", "-c", str(path)]
        try:
            proc = subprocess.run(cmd, capture_output=True,
                                  text=True, env=env,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"kernel": "timeout",
                    "kernel_note": f"kernel exceeded {timeout}s"}
        except OSError as exc:
            return {"kernel": "unavailable",
                    "kernel_note": f"kernel not runnable: {exc}"}
    output = _ANSI_RE.sub("", (proc.stdout or "")
                           + (proc.stderr or "")).strip()
    note = ""
    if proc.returncode != 0 and output:
        # First informative line only, bounded: kernel output
        # can echo config paths/values.
        for line in output.splitlines():
            if line.strip():
                note = line.strip()[:200]
                break
    return {"kernel": "pass" if proc.returncode == 0 else "fail",
            "kernel_note": note}


def score_arm(name, directory, tasks, kernels=None,
              asset_dir=None):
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
            kernel = score_kernel(cfg, task["core"], kernels,
                                  asset_dir=asset_dir)
        else:
            result = {"pass": False, "errors": None, "warnings": None,
                      "score": None, "codes": [],
                      "note": "config file missing"}
            kernel = {"kernel": "unavailable",
                      "kernel_note": "config file missing"}
        rows.append({"task": task["id"], "core": task["core"],
                     "model": meta.get("model"),
                     "rounds": meta.get("rounds"),
                     "seconds": meta.get("seconds"),
                     "errors_by_round": meta.get("errors_by_round"),
                     **result, **kernel})
    passed = sum(1 for r in rows if r["pass"])
    kernel_passed = sum(1 for r in rows if r["kernel"] == "pass")
    kernel_scored = sum(1 for r in rows
                        if r["kernel"] in ("pass", "fail"))
    kernel_unavailable = sum(1 for r in rows
                             if r["kernel"] == "unavailable")
    # The disagreement that matters: doctor passes a config the
    # core itself refuses (and the reverse).
    doctor_pass_kernel_fail = sum(
        1 for r in rows if r["pass"] and r["kernel"] == "fail")
    doctor_fail_kernel_pass = sum(
        1 for r in rows if not r["pass"] and r["kernel"] == "pass")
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
        "kernel_passed": kernel_passed,
        "kernel_scored": kernel_scored,
        "kernel_unavailable": kernel_unavailable,
        "kernel_pass_rate": (kernel_passed / kernel_scored
                             if kernel_scored else None),
        "doctor_pass_kernel_fail": doctor_pass_kernel_fail,
        "doctor_fail_kernel_pass": doctor_fail_kernel_pass,
        "rows": rows,
    }


def fmt(value, spec=".2f"):
    return "-" if value is None else format(value, spec)


def print_table(arms):
    for arm in arms:
        print(f"\n== arm: {arm['arm']} ==")
        print(f"{'task':<24} {'core':<13} {'pass':<5} {'err':>4} "
              f"{'warn':>4} {'score':>5} {'rounds':>6} {'sec':>7} "
              f"{'kernel':<11}")
        for r in arm["rows"]:
            print(f"{r['task']:<24} {r['core']:<13} "
                  f"{'yes' if r['pass'] else 'NO':<5} "
                  f"{fmt(r['errors'], 'd') if r['errors'] is not None else '-':>4} "
                  f"{fmt(r['warnings'], 'd') if r['warnings'] is not None else '-':>4} "
                  f"{fmt(r['score'], 'd') if r['score'] is not None else '-':>5} "
                  f"{fmt(r['rounds'], 'd') if r['rounds'] is not None else '-':>6} "
                  f"{fmt(r['seconds'], '.1f'):>7} "
                  f"{r['kernel']:<11}"
                  + (f"  {r['note']}" if r["note"] else "")
                  + (f"  [{r['kernel_note']}]"
                     if r["kernel"] == "fail"
                     and r["kernel_note"] else ""))
        print(f"pass rate: {arm['passed']}/{arm['tasks']} "
              f"= {arm['pass_rate']:.1%} | mean rounds "
              f"{fmt(arm['mean_rounds'])} | mean sec/task "
              f"{fmt(arm['mean_seconds'], '.1f')} | mean warnings "
              f"{fmt(arm['mean_warnings'])}")
        if arm["kernel_scored"]:
            print(f"kernel pass rate: {arm['kernel_passed']}/"
                  f"{arm['kernel_scored']} scored "
                  f"= {arm['kernel_pass_rate']:.1%} "
                  f"({arm['kernel_unavailable']} unavailable, "
                  f"excluded) | doctor-pass/kernel-fail "
                  f"{arm['doctor_pass_kernel_fail']} | "
                  f"doctor-fail/kernel-pass "
                  f"{arm['doctor_fail_kernel_pass']}")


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
    parser.add_argument("--kernel", action="append", default=[],
                        metavar="CORE=PATH",
                        help="core validator binary for secondary "
                             "scoring (sing-box/mihomo/xray); repeat")
    parser.add_argument("--kernel-asset-dir", default="",
                        help="directory with geo assets "
                             "(country.mmdb/geoip.dat/geosite.dat) "
                             "for kernel scoring")
    args = parser.parse_args(argv)

    kernels = {}
    for spec in args.kernel:
        core, _, binary = spec.partition("=")
        if not binary:
            parser.error(f"--kernel expects CORE=PATH, got {spec!r}")
        kernels[core] = binary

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
        arms.append(score_arm(name, directory, tasks,
                              kernels=kernels,
                              asset_dir=args.kernel_asset_dir
                              or None))

    print_table(arms)
    if args.json:
        pathlib.Path(args.json).write_text(
            json.dumps({"arms": arms}, indent=2) + "\n",
            encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
