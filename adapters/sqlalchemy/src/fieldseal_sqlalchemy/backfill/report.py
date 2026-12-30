"""What the tool prints (PROCEDURE §9).

These are requirements on output, not on documentation. Nothing here ever
prints a plaintext value, an envelope, an index value or key material: counts,
codes, identifiers and the `config` document only.
"""

from __future__ import annotations

import json
from typing import Any

from . import state
from .plan import Limits
from .runner import Outcome
from .sample import METHOD, SampleResult

#: PROCEDURE §9 text 1, verbatim.
PREEXISTING_BACKUPS = """\
This table already holds data. Encrypting it now does not encrypt the copies
that already exist: every backup, snapshot, replica and export made before this
run still holds these values in plaintext, and destroying a key later will not
erase them. Crypto-shredding claims are permanently void for every backup that
predates this migration. NIST SP 800-88r2 section 3.2.2 allows cryptographic
erase only where no sensitive data was previously stored in plaintext form.
Re-run with --acknowledge-preexisting-backups to proceed."""

#: PROCEDURE §9 text 6, verbatim.
IN_PLACE_CONVERSION = """\
This run encrypts the columns listed below in place, from the values they
store now. If the migration that changed a column's type converted its values,
the conversion may have rewritten some of them without an error, and this run
would encrypt and index the rewritten value. The original would not be
recoverable from this table. Confirm that each column was converted by a route
its adapter's documentation says keeps the value, then re-run with
--acknowledge-in-place-conversion to proceed."""

#: PROCEDURE §9 text 7, verbatim.
REINDEX_END = """\
This run is not proof that every row has the new index. Switch lookups to it
only when this run recorded no failure in the column, every writer derived the
index before this run started, and a new reindex run of it writes no value and
records no failure. A sample check should find no mismatch first. Until the
switch the old index serves every lookup; remove it only after the switch."""

NOT_INDEXED = ("The index is NOT complete: this run recorded failures. A row "
               "it failed has no value in the target index, or, under "
               "STALE_INDEX, has one where its column is NULL.")

NOT_CONVERTED = ("The table is NOT fully converted: this run left values it "
                 "did not encrypt.")


def start_lines(run: state.Run, resumed: bool, limits: Limits, *,
                sqlite: bool) -> list[str]:
    """§9 item 3. `sqlite_yield` is named only on SQLite, the one database
    that takes it (§5.2 step 9)."""
    yielding = f" sqlite_yield={limits.sqlite_yield:g}" if sqlite else ""
    return [
        f"run {run.run_id}: job {run.job}, "
        f"{'resumed' if resumed else 'new'}, table {run.table_name}",
        f"config: {run.config}",
        f"limits: batch_size={limits.batch_size} "
        f"rows_per_second={limits.rows_per_second:g} "
        f"max_failures={limits.max_failures} "
        f"batch_seconds={limits.batch_seconds:g}{yielding}",
        "replication-lag throttling: not active (this frontend does not "
        "implement it; throttle with --rows-per-second)",
    ]


def final(outcome: Outcome) -> dict[str, Any]:
    """§9 item 4, as the JSON document."""
    run = outcome.run
    run_seconds = max(0.0, (state.parse_time(run.updated_at)
                            - state.parse_time(run.started_at)).total_seconds())
    doc: dict[str, Any] = {
        "run_id": run.run_id,
        "job": run.job,
        "status": run.status,
        "stopped_by_max_failures": outcome.stopped_by_max_failures,
        "batch_seq": run.batch_seq,
        "rows_scanned": run.rows_scanned,
        "values_written": run.values_written,
        "values_current": run.values_current,
        "values_null": run.values_null,
        "values_anomalous": run.values_anomalous,
        "values_failed": run.values_failed,
        "failures_by_code": outcome.failures_by_code,
        # §3: the five value counts per column, by `column_uuid`.
        "columns": outcome.column_counts,
        "process": {
            "rows_scanned": outcome.process_rows,
            "seconds": round(outcome.process_seconds, 3),
            "rows_per_second": _rate(outcome.process_rows,
                                     outcome.process_seconds),
            # §5.3, §9 item 4: the sizing this process used.
            "batch_rows_min": outcome.batch_rows_min,
            "batch_rows_max": outcome.batch_rows_max,
            "max_batch_seconds": (
                None if outcome.max_batch_seconds is None
                else round(outcome.max_batch_seconds, 3)),
        },
        "run": {
            "seconds": run_seconds,
            "rows_per_second": _rate(run.rows_scanned, run_seconds),
        },
    }
    complete = run.status == "complete" and run.values_failed == 0
    if run.job == "reindex":
        # An anomaly is a value `encrypt` has not converted: a count only.
        doc["index_complete"] = complete
    else:
        doc["fully_converted"] = complete and run.values_anomalous == 0
    return doc


def _rate(rows: int, seconds: float) -> float | None:
    return round(rows / seconds, 3) if seconds > 0 else None


def final_lines(outcome: Outcome) -> list[str]:
    """§9 item 4, human-readable, then the same report as one JSON line."""
    doc = final(outcome)
    lines = []
    reindex = doc["job"] == "reindex"
    if reindex:
        if doc["values_failed"]:
            lines.append(NOT_INDEXED)
    elif doc["values_failed"] or doc["values_anomalous"]:
        lines.append(NOT_CONVERTED)
    if outcome.stopped_by_max_failures:
        lines.append(
            "Stopped: --max-failures was reached. The run is still `running` "
            "and its cursor is past the rows that failed; resume it once the "
            "cause is fixed.")
    lines.append(f"run {doc['run_id']}: status {doc['status']}, "
                 f"{doc['batch_seq']} batch(es)")
    lines.append(
        f"rows scanned {doc['rows_scanned']}; values written "
        f"{doc['values_written']}, current {doc['values_current']}, null "
        f"{doc['values_null']}, anomalous {doc['values_anomalous']}, failed "
        f"{doc['values_failed']}")
    for code, n in doc["failures_by_code"].items():
        lines.append(f"  failed with {code}: {n}")
    for column, c in doc["columns"].items():
        lines.append(
            f"  column {column}: written {c['values_written']}, current "
            f"{c['values_current']}, null {c['values_null']}, anomalous "
            f"{c['values_anomalous']}, failed {c['values_failed']}")
    for label in ("process", "run"):
        part = doc[label]
        rate = part["rows_per_second"]
        lines.append(
            f"{label}: {part['seconds']} s, "
            f"{'n/a' if rate is None else rate} rows/s measured")
    process = doc["process"]
    if process["batch_rows_min"] is not None:
        lines.append(
            f"batches this process: {process['batch_rows_min']} to "
            f"{process['batch_rows_max']} rows, longest hold "
            f"{process['max_batch_seconds']} s")
    if doc["status"] == "complete":
        lines.append(
            "`complete` means the cursor reached the end of the table, not "
            + ("that every row has the index." if reindex
               else "that every value was converted."))
    if reindex:
        lines.append(REINDEX_END)  # §9 item 7
    lines.append(json.dumps(doc, sort_keys=True))
    return lines


def sample_lines(result: SampleResult) -> list[str]:
    """§13.5's report: per target, counts only, with the method and N."""
    lines = [f"sample check: N={result.n}, method: {METHOD}",
             f"rows scanned {result.rows_scanned}"]
    targets: list[dict[str, Any]] = []
    for t in result.targets:
        lines.append(
            f"  {t.column} -> {t.index_id}: sampled {t.sampled} of "
            f"{t.eligible} eligible, over {t.envelopes} envelope(s); "
            f"matched {t.matched}, mismatched {t.mismatched}, failed "
            f"{sum(t.failed.values())}, gone {t.gone}")
        for code, n in sorted(t.failed.items()):
            lines.append(f"    failed with {code}: {n}")
        if not t.envelopes:
            lines.append(
                "    the column holds no envelope, so there is nothing to "
                "compare: switching it to the index loses no lookup.")
        elif t.compared_nothing:
            lines.append(
                "    the column holds envelopes and none has a value in "
                f"{t.index_id}, so nothing was compared: this proves nothing "
                "about the index. Run reindex first.")
        targets.append({
            "column": t.column, "index_id": t.index_id,
            "envelopes": t.envelopes, "eligible": t.eligible,
            "sampled": t.sampled, "matched": t.matched,
            "mismatched": t.mismatched, "failed_by_code": t.failed,
            "gone": t.gone})
    if any(t.mismatched for t in result.targets):
        lines.append(
            "A mismatch is a row whose stored index value is not what the "
            "adapter derives now. Find the cause before the switch, then set "
            "the index column to NULL outside the tool and run reindex "
            "again, or declare the index again under another index_id "
            "(PROCEDURE §13.5).")
    lines.append(json.dumps(
        {"n": result.n, "method": METHOD, "rows_scanned": result.rows_scanned,
         "targets": targets}, sort_keys=True))
    return lines
