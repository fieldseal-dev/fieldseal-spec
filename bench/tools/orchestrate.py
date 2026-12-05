"""Run one benchmark session: interleaved runs, bracketed by the control
(docs/30 §5.1).

A harness measures one configuration once per invocation and never loops
over configurations itself, because then its own order would be the
session's order. This script is the one place that decides the order: it
starts every run as a separate process, alternating configurations, and
collects each run's output into the session's results file.

    python bench/tools/orchestrate.py PLAN.json --runs 5 \
        --machine-class workstation --out bench/<family>/results-....json

A plan is a JSON document a harness prints (its `plan` subcommand):

    {"schema": "fieldseal-bench-plan/1",
     "family": "adapter-overhead", "workload": "W4",
     "harness": "bench/adapter-overhead/django/w4.py",
     "prepare": [argv...] or null,        untimed, run once before the control
     "calibrate": [argv...] or null,      null: bench/tools/calibrate.py
     "configurations": [{"name": ..., "argv": [...], "params": {...}}, ...]}

In an argv, the element "{python}" stands for this interpreter, and paths
are relative to the repository root, where every process starts.

What a run prints: one JSON object on its last stdout line, holding at least
`"checked"`. A run that exits non-zero, or prints no such line, is recorded
with `"checked": false` and its error, and the session goes on: the runs
already finished are worth keeping. The script exits 1 at the end if any run
failed its check, as `bench/backfill-rate/run.py` does.

Rounds: round r runs every configuration once, starting at configuration
r mod n, so that no configuration always runs first after the control or
last before it. The order actually run is recorded.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import calibrate
import machine
from schema import PLAN_SCHEMA, RESULTS_SCHEMA

#: docs/30 §5.1: R is at least 5 for every timing.
MIN_RUNS = 5


def _argv(argv: list[str]) -> list[str]:
    return [sys.executable if a == "{python}" else a for a in argv]


def _invoke(argv: list[str]) -> dict[str, Any]:
    t0 = time.time()
    done = subprocess.run(_argv(argv), check=False, capture_output=True,
                          text=True, cwd=machine.REPO)
    out: dict[str, Any] | None = None
    lines = [ln for ln in done.stdout.splitlines() if ln.strip()]
    if lines:
        try:
            parsed = json.loads(lines[-1])
            out = parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            out = None
    if out is None:
        out = {"checked": False}
    if done.returncode != 0:
        out["checked"] = False
        # The exception's own line: a traceback's last unindented line.
        top = [ln for ln in done.stderr.splitlines()
               if ln.strip() and not ln[0].isspace()]
        out.setdefault("error", top[-1] if top else "(no stderr)")
        out["exit_code"] = done.returncode
    out["wall_seconds"] = round(time.time() - t0, 3)
    return out


def _calibrate(plan: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    argv = plan.get("calibrate") or [
        "{python}", os.path.relpath(os.path.join(HERE, "calibrate.py"),
                                    machine.REPO),
        str(args.control_argon_samples), "20", "2000"]
    got = _invoke(argv)
    got.pop("checked", None)
    return got


def order(n: int, runs: int) -> list[int]:
    """Configuration indices in the order they run: round r is a rotation of
    0..n-1 starting at r mod n."""
    seq: list[int] = []
    for r in range(runs):
        seq += [(r + i) % n for i in range(n)]
    return seq


def draft_reasons(doc: dict[str, Any], runs: int, smoke: bool) -> list[str]:
    """Why this session is a draft under docs/30, if it is. A draft is kept
    and can be read; it is not cited from another document (§2)."""
    m = doc["machine"]
    reasons = []
    if smoke:
        reasons.append("smoke run: a few rows, nothing to compare")
    if m.get("git_dirty") is not False:
        reasons.append("git_dirty is not false (principle 1)")
    if runs < MIN_RUNS:
        reasons.append(f"{runs} runs per configuration, below {MIN_RUNS} (§5.1)")
    if doc.get("drift", {}).get("drifted"):
        reasons.append("the calibration control drifted (§5.1)")
    if m.get("class") == "workstation" and m.get("power_source") != "ac":
        reasons.append("workstation not shown on mains power (§4)")
    if m.get("class") == "shared":
        reasons.append("shared-class machine: ratios only (§4)")
    if any(not r.get("checked") for r in doc["runs"]):
        reasons.append("a run failed its check (§5.3)")
    if any("argon2id" not in doc.get(k, {})
           for k in ("control_start", "control_end")):
        reasons.append("the calibration control did not run (§5.1)")
    return reasons


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("plan", help="The plan file a harness printed.")
    ap.add_argument("--runs", type=int, default=MIN_RUNS,
                    help=f"Runs per configuration (default {MIN_RUNS}).")
    ap.add_argument("--machine-class", required=True,
                    choices=machine.CLASSES,
                    help="docs/30 §4. Stated by whoever runs the session; "
                    "nothing here can tell a quiet workstation from a "
                    "dedicated machine.")
    ap.add_argument("--other-load", default=None,
                    help="What else was running, in a few words (§4).")
    ap.add_argument("--smoke", action="store_true",
                    help="Mark the session a smoke run (CI): it is a draft "
                    "whatever else it is, and its numbers mean nothing.")
    ap.add_argument("--control-argon-samples", type=int, default=30)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.plan) as f:
        plan = json.load(f)
    if plan.get("schema") != PLAN_SCHEMA:
        raise SystemExit(f"plan schema {plan.get('schema')!r} is not "
                         f"{PLAN_SCHEMA!r}")
    configs = plan["configurations"]
    if args.runs < 1 or not configs:
        raise SystemExit("nothing to run")

    doc: dict[str, Any] = {
        "schema": RESULTS_SCHEMA,
        "family": plan["family"], "workload": plan.get("workload"),
        "harness": plan.get("harness"), "smoke": args.smoke,
        "machine": machine.collect(args.machine_class, args.other_load),
        "plan": plan, "runs_per_configuration": args.runs,
        "order": [configs[i]["name"] for i in order(len(configs), args.runs)],
        "runs": [],
    }

    def save() -> None:
        # After every step, through a temporary file, so a failure later in
        # the session (or an interrupted one) keeps what finished.
        tmp = args.out + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.write("\n")
        os.replace(tmp, args.out)

    if plan.get("prepare"):
        print("prepare: " + " ".join(plan["prepare"]), file=sys.stderr,
              flush=True)
        doc["prepare"] = _invoke(plan["prepare"])
        save()
        if not doc["prepare"].get("checked"):
            print(f"prepare failed: {doc['prepare'].get('error')}",
                  file=sys.stderr)
            doc["draft_reasons"] = ["prepare failed"]
            save()
            sys.exit(1)

    print("control (start)", file=sys.stderr, flush=True)
    doc["control_start"] = _calibrate(plan, args)
    save()
    seq = order(len(configs), args.runs)
    for n, i in enumerate(seq, 1):
        cfg = configs[i]
        print(f"[{n}/{len(seq)}] {cfg['name']}", file=sys.stderr, flush=True)
        result = _invoke(cfg["argv"])
        result["configuration"] = cfg["name"]
        result["sequence"] = n
        doc["runs"].append(result)
        print(f"  checked={result.get('checked')} "
              f"{result.get('error', '')}", file=sys.stderr, flush=True)
        save()
    print("control (end)", file=sys.stderr, flush=True)
    doc["control_end"] = _calibrate(plan, args)
    try:
        doc["drift"] = calibrate.drift(doc["control_start"], doc["control_end"])
    except (KeyError, TypeError, ZeroDivisionError):
        doc["drift"] = {"drifted": None, "error": "a control did not run"}
    doc["draft_reasons"] = draft_reasons(doc, args.runs, args.smoke)
    save()
    failed = [r for r in doc["runs"] if not r.get("checked")]
    if failed:
        print(f"{len(failed)} of {len(doc['runs'])} run(s) failed their "
              "check; they carry no numbers.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
