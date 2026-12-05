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
`"checked"`. A run that exits non-zero, times out, or prints no such line, is
recorded with `"checked": false` and its error, and the session goes on: the
runs already finished are worth keeping. A child's stderr is passed through
as it runs, so a long `prepare` shows its progress. The script exits 1 at the
end if any run failed its check, as `bench/backfill-rate/run.py` does.

Rounds: each round runs every configuration once, in the order of one row of
a balanced Latin square (Williams' design), so that no configuration always
follows the same one, and none always runs first after the control or last
before it. The square is balanced for neighbours over n rounds when n is
even and 2n when it is odd; the order actually run is recorded.

The results file is written after every step. Its `draft_reasons` are
written each time, and `finished` only at the end; the summariser works the
reasons out again from the file (`drafts.py`), so an interrupted session
still reads as a draft.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import calibrate
import drafts
import machine
from drafts import MIN_RUNS
from schema import PLAN_SCHEMA, RESULTS_SCHEMA


def _argv(argv: list[str]) -> list[str]:
    return [sys.executable if a == "{python}" else a for a in argv]


def _invoke(argv: list[str], timeout: float | None = None) -> dict[str, Any]:
    """Run one child: stdout to a file (it can be large), stderr passed
    through line by line and its tail kept for the error."""
    t0 = time.time()
    tail: collections.deque[str] = collections.deque(maxlen=50)
    timed_out = threading.Event()
    with tempfile.TemporaryFile(mode="w+") as stdout:
        proc = subprocess.Popen(_argv(argv), stdout=stdout,
                                stderr=subprocess.PIPE, text=True,
                                cwd=machine.REPO)

        def kill() -> None:
            timed_out.set()
            proc.kill()

        timer = threading.Timer(timeout, kill) if timeout else None
        if timer:
            # A daemon, so an interrupted session exits at once rather than
            # waiting out the timeout.
            timer.daemon = True
            timer.start()
        try:
            assert proc.stderr is not None
            for line in proc.stderr:
                sys.stderr.write("  | " + line)
                sys.stderr.flush()
                tail.append(line.rstrip("\n"))
            returncode = proc.wait()
        except BaseException:
            # Interrupted: take the child down too, so no run outlives the
            # session that started it.
            proc.kill()
            proc.wait()
            raise
        finally:
            if timer:
                timer.cancel()
        stdout.seek(0)
        text = stdout.read()
    out: dict[str, Any] | None = None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines:
        try:
            parsed = json.loads(lines[-1])
            out = parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            out = None
    if out is None:
        out = {"checked": False}
    if timed_out.is_set():
        out["checked"] = False
        out["error"] = f"timed out after {timeout:g} s"
    if returncode != 0:
        out["checked"] = False
        # The exception's own line: a traceback's last unindented line.
        top = [ln for ln in tail if ln.strip() and not ln[0].isspace()]
        out.setdefault("error", top[-1] if top else "(no stderr)")
        out["exit_code"] = returncode
    out["wall_seconds"] = round(time.time() - t0, 3)
    return out


def _calibrate(plan: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    argv = plan.get("calibrate") or [
        "{python}", os.path.relpath(os.path.join(HERE, "calibrate.py"),
                                    machine.REPO),
        str(args.control_argon_samples), "20", "2000"]
    got = _invoke(argv, args.timeout)
    got.pop("checked", None)
    return got


def williams(n: int) -> list[list[int]]:
    """The rows of a balanced Latin square on 0..n-1 (Williams' design):
    over all its rows, each configuration follows each other one equally
    often. n rows when n is even, 2n when it is odd."""
    first: list[int] = []
    lo, hi = 0, n - 1
    for k in range(n):
        if k % 2 == 0:
            first.append(lo)
            lo += 1
        else:
            first.append(hi)
            hi -= 1
    rows = [[(x + r) % n for x in first] for r in range(n)]
    if n % 2:
        rows += [list(reversed(row)) for row in rows]
    return rows


def order(n: int, runs: int) -> list[int]:
    """Configuration indices in the order they run: round r is row r of the
    balanced Latin square, cycling when there are more rounds than rows."""
    rows = williams(n)
    return [i for r in range(runs) for i in rows[r % len(rows)]]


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
    ap.add_argument("--machine-name", default=None,
                    help="The machine's short name, as in the results "
                    "file's name (§7); a dedicated machine's spec is "
                    "bench/machines/<name>.md (§4).")
    ap.add_argument("--other-load", default=None,
                    help="What else was running, in a few words (§4).")
    ap.add_argument("--note", default=None,
                    help="Anything a reader would otherwise have to ask "
                    "(§7).")
    ap.add_argument("--settle", type=float, default=30.0,
                    help="Seconds to wait after prepare and before the "
                    "start control, so a machine hot from loading cools "
                    "first (default 30).")
    ap.add_argument("--timeout", type=float, default=3600.0,
                    help="Seconds a run or a control may take before it is "
                    "killed and recorded as failed (default 3600; prepare "
                    "has none).")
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
    if args.machine_name is not None and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]*", args.machine_name):
        raise SystemExit("--machine-name: letters, digits, '.', '_' and '-' "
                         "only, as in a file name")

    doc: dict[str, Any] = {
        "schema": RESULTS_SCHEMA,
        "family": plan["family"], "workload": plan.get("workload"),
        "harness": plan.get("harness"), "smoke": args.smoke,
        "machine": {**machine.collect(args.machine_class, args.other_load),
                    "name": args.machine_name},
        "note": args.note,
        "plan": plan, "runs_per_configuration": args.runs,
        "order": [configs[i]["name"] for i in order(len(configs), args.runs)],
        "runs": [], "finished": False,
    }

    def save() -> None:
        # After every step, through a temporary file, so a failure later in
        # the session (or an interrupted one) keeps what finished, and with
        # the reasons as they stand, so it is never read as a clean session.
        doc["draft_reasons"] = drafts.reasons(doc)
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
            sys.exit(1)
        if args.settle > 0:
            print(f"settling {args.settle:g} s", file=sys.stderr, flush=True)
            time.sleep(args.settle)
        doc["settle_seconds"] = args.settle

    print("control (start)", file=sys.stderr, flush=True)
    doc["control_start"] = _calibrate(plan, args)
    save()
    seq = order(len(configs), args.runs)
    for n, i in enumerate(seq, 1):
        cfg = configs[i]
        print(f"[{n}/{len(seq)}] {cfg['name']}", file=sys.stderr, flush=True)
        result = _invoke(cfg["argv"], args.timeout)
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
    # Read again, so an edit made during a long session is caught.
    doc["git_end"] = machine.git_state()
    doc["finished"] = True
    save()
    failed = [r for r in doc["runs"] if not r.get("checked")]
    if failed:
        print(f"{len(failed)} of {len(doc['runs'])} run(s) failed their "
              "check; they carry no numbers.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
