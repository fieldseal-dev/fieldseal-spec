"""The one summariser (docs/30 §5.1, §6).

Every family's results file is summarised here and nowhere else: three
languages computing three percentile definitions would put a disagreement in
the numbers that no machine caused.

    python bench/tools/summarise.py RESULTS.json [--json SUMMARY.json]

**What a run hands it.** Each run's object in the results file carries
`"unit": "ns"` and either `"samples"` (one value per operation, docs/30 §6's
per-operation timing) or `"batch_means"` (below the 10 µs threshold, a
batched mean), plus `"ops"` and `"elapsed_ns"` for its throughput. A run
whose check failed is listed and carries no number.

**The rules it applies**, all from docs/30 §6:

- Percentiles are nearest-rank: the value at position ceil(q * n) of the
  sorted samples, 1-based. One definition, here.
- A percentile q is reported only when the samples reach 10 / (1 - q):
  20 for p50, 100 for p90, 1,000 for p99, 10,000 for p99.9.
- The spread of a configuration is the range of its runs' medians, reported
  with their median. A tail percentile has a spread only when every run
  reaches its count alone; when only the pooled runs reach it, the pooled
  value is reported as "pooled, no spread"; otherwise "not reached".
- A difference against a baseline is reported as the difference of the two
  medians of run medians, with the widest range the runs allow (the
  encrypted runs' minimum less the baseline's maximum, to the encrypted
  maximum less the baseline minimum), and the ratio the same way. It is
  marked as claimed only when the two configurations' ranges do not
  overlap; otherwise it reads "within the run-to-run spread".
- Throughput is operations completed over the timed loop's wall time, per
  run, summarised like a median.
- No significance test is computed.

It refuses a results file whose `schema` it does not know.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from schema import RESULTS_SCHEMA

PERCENTILES = (0.5, 0.9, 0.99, 0.999)


def needed(q: float) -> int:
    """Samples needed to report percentile q (docs/30 §6)."""
    return math.ceil(10 / (1 - q) - 1e-9)


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile of an ascending list."""
    if not sorted_values:
        raise ValueError("no samples")
    rank = max(1, math.ceil(q * len(sorted_values) - 1e-9))
    return sorted_values[rank - 1]


def label(q: float) -> str:
    return f"p{q * 100:g}"


def run_stats(run: dict[str, Any]) -> dict[str, Any]:
    if "samples" in run:
        values = sorted(run["samples"])
        out: dict[str, Any] = {"kind": "per-op", "n": len(values),
                               "median": statistics.median(values),
                               "max": values[-1]}
        for q in PERCENTILES:
            if len(values) >= needed(q):
                out[label(q)] = percentile(values, q)
    else:
        means = run["batch_means"]
        out = {"kind": "batched-mean", "n": len(means),
               "median": statistics.median(means)}
    if run.get("ops") and run.get("elapsed_ns"):
        out["ops_per_second"] = run["ops"] / (run["elapsed_ns"] / 1e9)
    return out


def _spread(values: list[float]) -> dict[str, float]:
    return {"median": statistics.median(values), "min": min(values),
            "max": max(values)}


def configuration(name: str, runs: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [r for r in runs if r.get("checked")]
    out: dict[str, Any] = {"configuration": name, "runs": len(runs),
                           "runs_checked": len(ok),
                           "failed": [r.get("error") for r in runs
                                      if not r.get("checked")]}
    if not ok:
        return out
    stats = [run_stats(r) for r in ok]
    out["kind"] = stats[0]["kind"]
    out["samples_per_run"] = [s["n"] for s in stats]
    out["run_medians"] = [s["median"] for s in stats]
    out["median"] = _spread(out["run_medians"])
    if out["kind"] == "per-op":
        pooled = sorted(v for r in ok for v in r["samples"])
        tails: dict[str, Any] = {}
        for q in PERCENTILES[1:]:
            if all(label(q) in s for s in stats):
                tails[label(q)] = {"spread": _spread([s[label(q)]
                                                      for s in stats])}
            elif len(pooled) >= needed(q):
                tails[label(q)] = {"pooled_no_spread": percentile(pooled, q)}
            else:
                tails[label(q)] = {"not_reached": True,
                                   "samples": len(pooled), "needed": needed(q)}
        out["tails"] = tails
        out["max"] = pooled[-1]
    rates = [s["ops_per_second"] for s in stats if "ops_per_second" in s]
    if rates:
        out["ops_per_second"] = _spread(rates)
    extra = [r["candidates"] for r in ok if "candidates" in r]
    if extra:
        total = sum(c["sum"] for c in extra)
        count = sum(c["lookups"] for c in extra)
        out["candidates"] = {"mean": total / count if count else None,
                             "max": max(c["max"] for c in extra),
                             "lookups": count}
    return out


def versus(enc: dict[str, Any], base: dict[str, Any]) -> dict[str, Any]:
    e, b = enc["median"], base["median"]
    overlap = not (e["min"] > b["max"] or e["max"] < b["min"])
    return {
        "baseline": base["configuration"],
        "difference": {"median": e["median"] - b["median"],
                       "min": e["min"] - b["max"], "max": e["max"] - b["min"]},
        "ratio": {"median": e["median"] / b["median"],
                  "min": e["min"] / b["max"], "max": e["max"] / b["min"]},
        "claimed": not overlap,
    }


def summarise(doc: dict[str, Any]) -> dict[str, Any]:
    if doc.get("schema") != RESULTS_SCHEMA:
        raise SystemExit(f"results schema {doc.get('schema')!r} is not one "
                         f"this summariser knows ({RESULTS_SCHEMA!r}); "
                         "refusing rather than misreading it")
    configs = doc["plan"]["configurations"]
    by_name = {c["name"]: configuration(
        c["name"], [r for r in doc["runs"] if r.get("configuration") == c["name"]])
        for c in configs}
    for c in configs:
        base = c.get("params", {}).get("baseline")
        if base and "median" in by_name[c["name"]] \
                and "median" in by_name.get(base, {}):
            by_name[c["name"]]["versus"] = versus(by_name[c["name"]],
                                                  by_name[base])
    return {"schema": RESULTS_SCHEMA, "family": doc["family"],
            "workload": doc.get("workload"), "machine_class":
            doc["machine"]["class"], "draft_reasons": doc.get("draft_reasons"),
            "drift": doc.get("drift"), "configurations": list(by_name.values())}


def _ms(ns: float) -> str:
    return f"{ns / 1e6:.3f}"


def _range(s: dict[str, float]) -> str:
    return f"{_ms(s['median'])} ({_ms(s['min'])}–{_ms(s['max'])})"


def table(summary: dict[str, Any]) -> str:
    head = (f"{summary['family']} {summary['workload'] or ''}, machine "
            f"class `{summary['machine_class']}`. Times in ms: median of run "
            "medians (range of run medians).")
    lines = [head, ""]
    if summary.get("draft_reasons"):
        lines += ["**Draft:** " + "; ".join(summary["draft_reasons"]), ""]
    columns = ("| Configuration | Runs | Samples/run | Median | p99 | "
               "Δ vs baseline | Ratio | Candidates (mean, max) |")
    lines += [columns, "|---|---|---|---|---|---|---|---|"]
    for c in summary["configurations"]:
        if "median" not in c:
            lines.append(f"| {c['configuration']} | {c['runs']} | | FAILED: "
                         f"{'; '.join(str(e) for e in c['failed'])} | | | | |")
            continue
        p99 = c.get("tails", {}).get("p99", {})
        if "spread" in p99:
            p99s = _range(p99["spread"])
        elif "pooled_no_spread" in p99:
            p99s = f"{_ms(p99['pooled_no_spread'])} (pooled, no spread)"
        else:
            p99s = "not reached"
        vs = c.get("versus")
        if vs:
            d, r = vs["difference"], vs["ratio"]
            delta = (f"{_range(d)}" + ("" if vs["claimed"]
                                       else ", within the run-to-run spread"))
            ratio = f"{r['median']:.2f} ({r['min']:.2f}–{r['max']:.2f})"
        else:
            delta = ratio = ""
        cand = c.get("candidates")
        cands = f"{cand['mean']:.1f}, {cand['max']}" if cand else ""
        per_run = sorted(set(c["samples_per_run"]))
        lines.append(
            f"| {c['configuration']} | {c['runs_checked']}/{c['runs']} "
            f"| {'/'.join(str(n) for n in per_run)} | {_range(c['median'])} "
            f"| {p99s} | {delta} | {ratio} | {cands} |")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("results")
    ap.add_argument("--json", help="Also write the summary as JSON here.")
    args = ap.parse_args()
    with open(args.results) as f:
        doc = json.load(f)
    summary = summarise(doc)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(summary, f, indent=2)
            f.write("\n")
    print(table(summary))


if __name__ == "__main__":
    main()
