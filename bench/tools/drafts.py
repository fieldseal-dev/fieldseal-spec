"""Why a session is a draft under docs/30, worked out from its results file.

The orchestrator records the reasons when a session ends, and the summariser
works them out again from the file itself, so a session that stopped
part-way (an interrupted control, a killed process) still reads as a draft:
a file with no recorded reasons is not taken for a clean one. A draft is
kept and can be read; it is not cited from another document (docs/30 §2).
"""

from __future__ import annotations

import os
from collections import Counter
from typing import Any

#: docs/30 §5.1: R is at least 5 for every timing.
MIN_RUNS = 5

#: docs/30 §4: a dedicated machine's spec is committed here.
MACHINES = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "machines")


def checked_runs(doc: dict[str, Any]) -> dict[str, int]:
    """Checked runs per configuration, every planned one listed."""
    counts = Counter(r.get("configuration") for r in doc.get("runs", [])
                     if r.get("checked"))
    return {c["name"]: counts.get(c["name"], 0)
            for c in doc.get("plan", {}).get("configurations", [])}


def reasons(doc: dict[str, Any]) -> list[str]:
    m = doc.get("machine", {})
    out: list[str] = []
    if doc.get("smoke"):
        out.append("smoke run: a few rows, nothing to compare")
    prepare = doc.get("prepare")
    if prepare is not None and not prepare.get("checked"):
        out.append("prepare failed")
    # From the content, not a flag: the end control is written only after
    # every run, so a file missing either did not finish.
    if (len(doc.get("runs", [])) < len(doc.get("order", []))
            or "control_end" not in doc):
        out.append("the session did not finish: some runs or the end "
                   "control are missing")
    if m.get("git_dirty") is not False:
        out.append("git_dirty is not false at the start (principle 1)")
    end = doc.get("git_end")
    if end is not None:
        if end.get("git_dirty") is not False:
            out.append("git_dirty is not false at the end (principle 1)")
        if end.get("git_commit") != m.get("git_commit"):
            out.append("the commit changed during the session (principle 1)")
    low = {name: n for name, n in checked_runs(doc).items() if n < MIN_RUNS}
    if low:
        which = ", ".join(f"{k} ({v})" for k, v in sorted(low.items()))
        out.append(f"fewer than {MIN_RUNS} checked runs for {which} (§5.1)")
    if any(not r.get("checked") for r in doc.get("runs", [])):
        out.append("a run failed its check (§5.3)")
    if any("argon2id" not in (doc.get(k) or {})
           for k in ("control_start", "control_end")):
        out.append("the calibration control did not run at both ends (§5.1)")
    elif (doc.get("drift") or {}).get("drifted") is not False:
        out.append("the calibration control drifted, or its drift is "
                   "unknown (§5.1)")
    cls = m.get("class")
    if cls in ("workstation", "dedicated") and m.get("power_source") != "ac":
        out.append(f"{cls} machine not shown on mains power (§4)")
    if cls == "dedicated":
        name = m.get("name")
        if not name or not os.path.exists(os.path.join(MACHINES, f"{name}.md")):
            out.append("dedicated machine with no spec committed under "
                       "bench/machines/<name>.md (§4)")
    if cls == "shared":
        out.append("shared-class machine: ratios only (§4)")
    if cls not in ("dedicated", "workstation", "shared"):
        out.append("no machine class recorded (§4)")
    return out
