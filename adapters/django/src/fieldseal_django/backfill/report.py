"""What the tool prints (PROCEDURE §9).

These are requirements on output, not on documentation. Nothing here ever
prints a plaintext value, an envelope, an index value or key material:
counts, codes, identifiers and the `config` document only.
"""

from __future__ import annotations

import json
from typing import Any

from . import state
from .encrypt import Limits, Outcome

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

#: PROCEDURE §9 text 2, verbatim.
ROTATE_END = """\
This run is not proof that the old key is unused. Run verify: an old key version
may be destroyed only when the census shows no envelope under it in any table
and column it covers. Backups that hold envelopes under a destroyed key become
undecryptable."""

#: PROCEDURE §9 text 7, verbatim.
REINDEX_END = """\
This run is not proof that every row has the new index. Switch lookups to it
only when this run recorded no failure in the column, every writer derived the
index before this run started, and a new reindex run of it writes no value and
records no failure. A sample check should find no mismatch first. Until the
switch the old index serves every lookup; remove it only after the switch."""

#: PROCEDURE §9 text 8, verbatim.
CLEAR_START = """\
This run clears the blind-index values of one scope's rows. Every equality
lookup in the scope stops finding its rows, with nothing raised. No tool here
fills a serving index again: undoing a mistaken clear needs the application to
write the rows again, while the scope's keys still exist. Start it only when
the application no longer reads or writes this scope. It clears the index
columns this adapter declares and nothing else: an index column whose
declaration was removed, and every backup, snapshot, replica and export, keep
the values they hold now. Re-run with --acknowledge-lookups-end to proceed."""

#: PROCEDURE §9 text 9, verbatim.
CLEAR_END = """\
This run is one line of a shred's inventory, not proof that the scope is
shredded. The shred is complete only when the scope's data key and index key
are destroyed, in every version, and a clear check started after that and
after this run's last batch finds no index value and no value that is not an
envelope, in every column the scope covers. Index columns no longer declared,
caches, queues, replicas, exports and backups are outside that check. The
envelopes stay: once the keys are destroyed, delete the scope's rows or set
their values to NULL before reindex, rotate or verify is run on this table
again."""

NOT_CONVERTED = ("The table is NOT fully converted: this run left values it "
                 "did not encrypt.")

#: §9 item 4 for `rotate`: a failed value is still under its old key, and
#: an anomalous one is not an envelope at all.
NOT_ROTATED = ("The table is NOT fully converted: this run left values that "
               "are not envelopes under the write key.")

NOT_INDEXED = ("The index is NOT complete: this run recorded failures. A row "
               "it failed has no value in the target index, or, under "
               "STALE_INDEX, has one where its column is NULL.")

#: §14.5: zero rows is the gate once the scope's rows are deleted, and also
#: what a mistyped tenant gives, so it is said apart from the gate.
NO_ROW_IN_SCOPE = (
    "No row of the table is in this scope. That is the gate if the scope's "
    "rows were deleted. If they were not, the scope names no tenant in this "
    "table: compare the digest above with the SHA-256 of the tenant you "
    "meant, as the tenant column renders it (for text, UTF-8 in the "
    "normalization the rows hold; PROCEDURE §5.5, §14.5).")

NO_STATE_TABLE = (
    "No backfill state table was found on this connection, so the tenant "
    "column was compared with no earlier run (PROCEDURE §14.6). That is "
    "right where no backfill ever ran in this database. If one did, its "
    "state tables are not visible here (another database, or a schema off "
    "the search path): make them visible and check again before the shred "
    "relies on this report.")

NOT_CLEARED = ("The scope is NOT cleared: this run recorded failures, and a "
               "row it failed still holds its index values.")


def start_lines(run: state.Run, resumed: bool, limits: Limits,
                prefilter: str | None = None, *,
                sqlite: bool = False) -> list[str]:
    """§9 item 3; for `clear`, also whether the select is prefiltered and
    how (§14.2). `sqlite_yield` is named only on SQLite, the one database
    that takes it (§5.2 step 9)."""
    yielding = f" sqlite_yield={limits.sqlite_yield:g}" if sqlite else ""
    lines = [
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
    if prefilter is not None:
        lines.append(prefilter)
    return lines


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
    if run.job == "reindex":
        # §9 item 4: for `reindex`, failures alone decide; an anomaly is a
        # value `encrypt` has not converted, reported as a count only.
        doc["index_complete"] = (run.status == "complete"
                                 and run.values_failed == 0)
    elif run.job == "clear":
        # §9 item 4, §14.3: `clear` records no anomaly; failures decide.
        doc["scope_cleared"] = (run.status == "complete"
                                and run.values_failed == 0)
    else:
        doc["fully_converted"] = (run.status == "complete"
                                  and run.values_failed == 0
                                  and run.values_anomalous == 0)
    return doc


def _rate(rows: int, seconds: float) -> float | None:
    return round(rows / seconds, 3) if seconds > 0 else None


def final_lines(outcome: Outcome) -> list[str]:
    """§9 item 4, human-readable, then the same report as one JSON line."""
    doc = final(outcome)
    lines = []
    reindex = doc["job"] == "reindex"
    clear = doc["job"] == "clear"
    rotate = doc["job"] == "rotate"
    if reindex:
        if doc["values_failed"]:
            lines.append(NOT_INDEXED)
    elif clear:
        if doc["values_failed"]:
            lines.append(NOT_CLEARED)
    elif doc["values_failed"] or doc["values_anomalous"]:
        lines.append(NOT_ROTATED if rotate else NOT_CONVERTED)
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
               else "that the scope holds no index value." if clear
               else "that every value is under the write key." if rotate
               else "that every value was converted."))
    if clear and doc["status"] == "complete" and not (
            doc["values_written"] + doc["values_current"]
            + doc["values_null"]):
        # §14.5: a run that found no value of the scope says so too.
        lines.append("This run found no value of the scope. "
                     + NO_ROW_IN_SCOPE.split(". ", 1)[1].replace(
                         "the digest above", "the scope digest in the "
                         "run's configuration"))
    if reindex:
        # §9 item 7, at the end of every `reindex` run: the last of the
        # human-readable report, so that the JSON line stays the last line,
        # as it is for every job.
        lines.append(REINDEX_END)
    if clear:
        # §9 item 9, at the end of every `clear` run, in the same place.
        lines.append(CLEAR_END)
    if rotate:
        # §9 item 2, at the end of every `rotate` run, in the same place.
        lines.append(ROTATE_END)
    lines.append(json.dumps(doc, sort_keys=True))
    return lines


def sample_lines(result: Any) -> list[str]:
    """§13.5's report: per target, counts only, with the method and N."""
    lines = [f"sample check: N={result.n}, method: {result.method}",
             f"rows scanned {result.rows_scanned}"]
    doc: dict[str, Any] = {"n": result.n, "method": result.method,
                           "rows_scanned": result.rows_scanned, "targets": []}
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
        elif not t.eligible:
            lines.append(
                f"    the column holds envelopes and none has a value in "
                f"{t.index_id}, so nothing was sampled: this proves nothing "
                "about the index. Run reindex first.")
        elif t.compared_nothing:
            lines.append(
                "    every sampled row changed or was deleted after the "
                "pass, so nothing was compared: this proves nothing about "
                "the index. Run the check again.")
        doc["targets"].append({
            "column": t.column, "index_id": t.index_id,
            "envelopes": t.envelopes, "eligible": t.eligible,
            "sampled": t.sampled, "matched": t.matched,
            "mismatched": t.mismatched, "failed_by_code": t.failed,
            "gone": t.gone})
    if any(t.mismatched for t in result.targets):
        lines.append(
            "A mismatch is a row whose stored index value is not what the "
            "adapter derives now. Find the cause before the switch, then "
            "clear the target index column outside the tool and run reindex "
            "again, or declare the index again under another index_id "
            "(PROCEDURE §13.5).")
    lines.append(json.dumps(doc, sort_keys=True))
    return lines


def check_lines(result: Any) -> list[str]:
    """§14.5's report: per covered column, counts only. Never the tenant,
    which the operator gave and which is a value (§9 item 5)."""
    scope = "every row" if result.all_rows else "one tenant's rows"
    lines = [f"clear check over {scope}"]
    if result.scope is not None:
        # §14.5: the digest `config.scope` holds, never the tenant.
        lines.append(f"scope: the tenant whose rendering has SHA-256 "
                     f"{result.scope}")
    lines.append(f"rows scanned {result.rows_scanned}; rows in the scope "
                 f"{result.rows_in_scope}")
    doc: dict[str, Any] = {"all_rows": result.all_rows,
                           "scope": result.scope,
                           "rows_scanned": result.rows_scanned,
                           "rows_in_scope": result.rows_in_scope,
                           "at_gate": result.at_gate,
                           "earlier_runs_compared":
                               result.earlier_runs_compared,
                           "columns": []}
    for c in result.columns:
        lines.append(
            f"  column {c.column}: {c.values} value(s) in the scope; null "
            f"{c.null}, envelopes {c.envelopes}, not envelopes "
            f"{c.not_envelopes}")
        for index_id, n in c.index_values.items():
            lines.append(f"    index {index_id}: {n} value(s)")
        if not c.index_values:
            lines.append("    no declared index")
        doc["columns"].append({
            "column": c.column, "values": c.values, "null": c.null,
            "envelopes": c.envelopes, "not_envelopes": c.not_envelopes,
            "index_values": c.index_values, "at_gate": c.at_gate})
    if not result.earlier_runs_compared:
        lines.append(NO_STATE_TABLE)
    if result.rows_in_scope == 0:
        lines.append(NO_ROW_IN_SCOPE)
    if result.at_gate:
        lines.append(
            "At the gate: the scope's rows hold no index value and no value "
            "that is not an envelope in these columns. This counts the "
            "declared index columns only; the rest of the shred is in "
            "PROCEDURE §8 and §14.4.")
    else:
        lines.append(
            "NOT at the gate: the scope's rows still hold index values, or "
            "values that are not envelopes, in the columns above. Run clear "
            "for the index values; a value that is not an envelope is "
            "plaintext or damage, and a key destruction does not erase it "
            "(PROCEDURE §14.5).")
    lines.append(json.dumps(doc, sort_keys=True))
    return lines


#: §8: what the census and sample cannot see, said with every report.
VERIFY_LIMITS = (
    "verify is not a snapshot: it ran while the application could write, so "
    "its counts are exact only for rows no one wrote during the pass, and a "
    "write between the sample's two reads of a row can still show as a "
    "mismatch (PROCEDURE §8). It reads this table only: retiring a key "
    "version or a suite needs the census at zero in every table and column "
    "that key or suite covers, and nothing here sees backups.")

#: §8: the third input of the strict-switch row, said with every report.
VERIFY_PLAINTEXT_READS = (
    "The plaintext-read count is the strict switch's third input: the "
    "adapter's count, summed over every process that reads these columns, "
    "at zero over a window you choose. It is per process, and verify cannot "
    "see it (PROCEDURE §8).")

#: §8, where none of the state tables exists (after §14.6).
VERIFY_NO_STATE_TABLES = (
    "No backfill state table exists in this database, so no run was ever "
    "recorded here and the shape was compared with none: verify refused "
    "nothing and created no table (PROCEDURE §8). Tables it cannot see look "
    "the same.")


def verify_lines(result: Any) -> list[str]:
    """§8's report: shape, census and sample, per column, counts only.

    A `key_id` is the envelope header's key identifier, which §8 asks the
    census to report by; it is not key material (§9 item 5).
    """
    lines = [f"verify of {result.table}: rows scanned {result.rows_scanned}"]
    doc: dict[str, Any] = {
        "table": result.table,
        "rows_scanned": result.rows_scanned,
        "state_tables": result.state_tables,
        "sample": {"n": result.n, "method": result.method,
                   "rows_sampled": result.rows_sampled,
                   "rows_gone": result.rows_gone},
        "sample_clean": result.sample_clean,
        "strict_gate": result.strict_gate,
        "columns": [],
    }
    if not result.state_tables:
        lines.append(VERIFY_NO_STATE_TABLES)
    lines.append("shape (per column):")
    for c in result.columns:
        if c.legacy is not None:
            how = f"two columns, legacy column {c.legacy}"
        elif c.stated:
            how = "in place, as declared with --in-place"
        else:
            how = "in place, shape not stated"
        lines.append(f"  column {c.column}: verified {how}")
        if not c.stated:
            lines.append(
                f"The shape of column {c.column} was not stated, so it was "
                "verified in place. In the two-column shape a row no run has "
                "reached has a NULL target, which counts here as null, and "
                "nothing verify reads tells the two apart: the strict switch "
                f"is NOT DETERMINABLE for {c.column}. State the shape with "
                f"--source {c.column}=LEGACY_FIELD or --in-place {c.column} "
                "(PROCEDURE §8).")
        if c.recorded_source is not None:
            lines.append(
                f"WARNING: column {c.column} was verified in place, and the "
                "most recent encrypt run covering it on this table recorded "
                f"the legacy column {c.recorded_source} for it. In the "
                "two-column shape a row no run has reached has a NULL "
                "target, which counts here as null: the strict switch is NOT "
                f"DETERMINABLE for {c.column}. Run verify again naming the "
                "legacy column with --source (PROCEDURE §8).")
    lines.append("census (every row, from stored bytes, no decrypt; "
                 "PROCEDURE §6.2's classes, as encrypt classifies):")
    for c in result.columns:
        lines.append(
            f"  column {c.column} ({c.column_uuid}): current {c.current}, "
            f"null {c.null}, pending {c.pending}, anomalous {c.anomalous}")
        for (suite_id, key_id), n in sorted(c.by_key.items()):
            lines.append(f"    current under suite_id {suite_id} key_id "
                         f"{key_id}: {n}")
    lines.append(
        f"sample: N={result.n}, method: {result.method}; {result.rows_sampled}"
        f" row(s) sampled of {result.rows_scanned}")
    for c in result.columns:
        failed = sum(c.failed.values())
        line = (f"  column {c.column}: {c.sampled} value(s) sampled; null "
                f"{c.sampled_null}, not current {c.sampled_not_current}, "
                f"decrypted {c.decrypted}, failed {failed}")
        if c.legacy is None:
            line += "; not compared (no legacy column named)"
        else:
            line += (f"; compared with {c.legacy} {c.compared}, mismatched "
                     f"{c.mismatched}")
        lines.append(line)
        for code, n in sorted(c.failed.items()):
            lines.append(f"    failed with {code}: {n}")
        doc["columns"].append({
            "column": c.column, "column_uuid": c.column_uuid,
            "shape": {"verified": c.shape, "legacy": c.legacy,
                      "stated": c.stated,
                      "recorded_source": c.recorded_source,
                      "determinable": c.shape_known},
            "census": {
                "current": c.current, "null": c.null,
                "pending": c.pending, "anomalous": c.anomalous,
                "by_key": [{"suite_id": s, "key_id": k, "current": n}
                           for (s, k), n in sorted(c.by_key.items())]},
            "sample": {
                "legacy": c.legacy, "sampled": c.sampled,
                "null": c.sampled_null,
                "not_current": c.sampled_not_current,
                "decrypted": c.decrypted, "compared": c.compared,
                "mismatched": c.mismatched, "failed_by_code": c.failed}})
    if result.rows_gone:
        lines.append(
            f"{result.rows_gone} sampled row(s) were deleted before the "
            "sample read them again; nothing was decrypted or compared for "
            "them.")
    if any(c.mismatched for c in result.columns):
        lines.append(
            "A mismatch is a value that decrypts to something other than its "
            "row's legacy value as the write path converts it. The two were "
            "read together, but in separate statements: run verify again "
            "before acting on one.")
    covered = ", ".join(c.column for c in result.columns)
    if result.strict_gate:
        lines.append(
            f"The strict switch's requirements verify can see hold for "
            f"{result.table} ({covered}): no pending or anomalous value in "
            "the census, and no failure or mismatch in the sample (PROCEDURE "
            "§8). Switching to strict (docs/04 §11 step 4) also needs the "
            "same result for every encrypted column the client reads, in "
            "every table, and the plaintext-read count at zero: the read "
            "mode is the client's, not a table's or a column's.")
    else:
        unknown = [c.column for c in result.columns if not c.shape_known]
        why = ("pending or anomalous values in the census, or failures or "
               "mismatches in the sample")
        if unknown:
            why += f", or a shape not determinable ({', '.join(unknown)})"
        lines.append(
            f"NOT ready to switch to strict: {why}, in the columns above "
            "(PROCEDURE §8).")
    lines.append(VERIFY_PLAINTEXT_READS)
    lines.append(VERIFY_LIMITS)
    lines.append(json.dumps(doc, sort_keys=True))
    return lines
