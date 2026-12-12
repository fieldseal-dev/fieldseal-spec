/**
 * What the tool prints (PROCEDURE §9), with Django's fields and wording.
 *
 * These are requirements on output, not on documentation. Nothing here ever
 * prints a plaintext value, an envelope, an index value or key material:
 * counts, codes, identifiers and the `config` document only.
 */

import { type CheckResult, atGate, columnAtGate } from "./clear.ts";
import type { Limits } from "./limits.ts";
import type { Outcome } from "./runner.ts";
import * as state from "./state.ts";

/** PROCEDURE §9 text 1, verbatim. */
export const PREEXISTING_BACKUPS = `\
This table already holds data. Encrypting it now does not encrypt the copies
that already exist: every backup, snapshot, replica and export made before this
run still holds these values in plaintext, and destroying a key later will not
erase them. Crypto-shredding claims are permanently void for every backup that
predates this migration. NIST SP 800-88r2 section 3.2.2 allows cryptographic
erase only where no sensitive data was previously stored in plaintext form.
Re-run with --acknowledge-preexisting-backups to proceed.`;

/** PROCEDURE §9 text 6, verbatim. */
export const IN_PLACE_CONVERSION = `\
This run encrypts the columns listed below in place, from the values they
store now. If the migration that changed a column's type converted its values,
the conversion may have rewritten some of them without an error, and this run
would encrypt and index the rewritten value. The original would not be
recoverable from this table. Confirm that each column was converted by a route
its adapter's documentation says keeps the value, then re-run with
--acknowledge-in-place-conversion to proceed.`;

/** PROCEDURE §9 text 2, verbatim. */
export const ROTATE_END = `\
This run is not proof that the old key is unused. Run verify: an old key version
may be destroyed only when the census shows no envelope under it in any table
and column it covers. Backups that hold envelopes under a destroyed key become
undecryptable.`;

/** PROCEDURE §9 text 7, verbatim. */
export const REINDEX_END = `\
This run is not proof that every row has the new index. Switch lookups to it
only when this run recorded no failure in the column, every writer derived the
index before this run started, and a new reindex run of it writes no value and
records no failure. A sample check should find no mismatch first. Until the
switch the old index serves every lookup; remove it only after the switch.`;

/** PROCEDURE §9 text 8, verbatim. */
export const CLEAR_START = `\
This run clears the blind-index values of one scope's rows. Every equality
lookup in the scope stops finding its rows, with nothing raised. No tool here
fills a serving index again: undoing a mistaken clear needs the application to
write the rows again, while the scope's keys still exist. Start it only when
the application no longer reads or writes this scope. It clears the index
columns this adapter declares and nothing else: an index column whose
declaration was removed, and every backup, snapshot, replica and export, keep
the values they hold now. Re-run with --acknowledge-lookups-end to proceed.`;

/** PROCEDURE §9 text 9, verbatim. */
export const CLEAR_END = `\
This run is one line of a shred's inventory, not proof that the scope is
shredded. The shred is complete only when the scope's data key and index key
are destroyed, in every version, and a clear check started after that and
after this run's last batch finds no index value and no value that is not an
envelope, in every column the scope covers. Index columns no longer declared,
caches, queues, replicas, exports and backups are outside that check. The
envelopes stay: once the keys are destroyed, delete the scope's rows or set
their values to NULL before reindex, rotate or verify is run on this table
again.`;

export const NOT_INDEXED =
  "The index is NOT complete: this run recorded failures. A row it failed has no value in the target index, " +
  "or, under STALE_INDEX, has one where its column is NULL.";

export const NOT_CONVERTED =
  "The table is NOT fully converted: this run left values it did not encrypt.";

/** §9 item 4 for `rotate`: a failed value is still under its old key, and an anomalous one is not an envelope at all. */
export const NOT_ROTATED =
  "The table is NOT fully converted: this run left values that are not envelopes under the write key.";

export const NOT_CLEARED =
  "The scope is NOT cleared: this run recorded failures, and a row it failed still holds its index values.";

/** §14.5: zero rows is the gate once the scope's rows are deleted, and also what a mistyped tenant gives. */
export const NO_ROW_IN_SCOPE =
  "No row of the table is in this scope. That is the gate if the scope's rows were deleted. If they were not, the " +
  "scope names no tenant in this table: compare the digest above with the SHA-256 of the tenant you meant, as the " +
  "tenant column renders it (for text, UTF-8 in the normalization the rows hold; PROCEDURE §5.5, §14.5).";

export const NO_STATE_TABLE =
  "No backfill state table was found on this connection, so the tenant column was compared with no earlier run " +
  "(PROCEDURE §14.6). That is right where no backfill ever ran in this database. If one did, its state tables are " +
  "not visible here (another database, or a schema off the search path): make them visible and check again before " +
  "the shred relies on this report.";

/**
 * §9 item 3: the run id, the job, new or resumed, `config`, the limits in force, and whether lag throttling is active;
 * for `clear`, also whether the select is prefiltered and how (§14.2).
 */
export function startLines(
  run: state.Run,
  resumed: boolean,
  limits: Limits,
  extra: readonly string[] = [],
  options: { readonly sqlite?: boolean; readonly prefilter?: string | null } = {},
): string[] {
  const yielding = options.sqlite === true ? ` sqlite_yield=${g(limits.sqliteYield)}` : "";
  return [
    `run ${run.run_id}: job ${run.job}, ${resumed ? "resumed" : "new"}, table ${run.table_name}`,
    `config: ${run.config}`,
    `limits: batch_size=${String(limits.batchSize)} rows_per_second=${g(limits.rowsPerSecond)} ` +
      `max_failures=${String(limits.maxFailures)} batch_seconds=${g(limits.batchSeconds)}${yielding}`,
    "replication-lag throttling: not active (this frontend does not implement it; throttle with --rows-per-second)",
    ...(options.prefilter === undefined || options.prefilter === null ? [] : [options.prefilter]),
    ...extra,
  ];
}

/** Python's `:g`, for the numbers the limits line prints: six significant digits, an exponent below 1e-4 and from 1e6. */
function g(x: number): string {
  if (x === 0 || !Number.isFinite(x)) return String(x);
  const [mantissa = "", exp = "0"] = x.toExponential(5).split("e");
  const e = Number(exp);
  if (e < -4 || e >= 6) {
    const m = mantissa.includes(".") ? mantissa.replace(/\.?0+$/, "") : mantissa;
    return `${m}e${e < 0 ? "-" : "+"}${String(Math.abs(e)).padStart(2, "0")}`;
  }
  return String(Number(x.toFixed(Math.max(0, 5 - e))));
}

function rate(rows: number, seconds: number): number | null {
  return seconds > 0 ? Math.round((rows / seconds) * 1000) / 1000 : null;
}

function round3(x: number): number {
  return Math.round(x * 1000) / 1000;
}

export interface FinalDoc {
  run_id: string;
  job: string;
  status: string;
  stopped_by_max_failures: boolean;
  batch_seq: number;
  rows_scanned: number;
  values_written: number;
  values_current: number;
  values_null: number;
  values_anomalous: number;
  values_failed: number;
  failures_by_code: Record<string, number>;
  columns: Record<string, state.ColumnCounts>;
  process: {
    rows_scanned: number;
    seconds: number;
    rows_per_second: number | null;
    batch_rows_min: number | null;
    batch_rows_max: number | null;
    max_batch_seconds: number | null;
  };
  run: { seconds: number; rows_per_second: number | null };
  /** `encrypt` and `rotate`. */
  fully_converted?: boolean;
  /** `reindex`. */
  index_complete?: boolean;
  /** `clear`. */
  scope_cleared?: boolean;
}

/** §9 item 4, as the JSON document. */
export function final(outcome: Outcome): FinalDoc {
  const run = outcome.run;
  const runSeconds = Math.max(0, (state.parseTime(run.updated_at) - state.parseTime(run.started_at)) / 1000);
  return {
    run_id: run.run_id,
    job: run.job,
    status: run.status,
    stopped_by_max_failures: outcome.stoppedByMaxFailures,
    batch_seq: run.batch_seq,
    rows_scanned: run.rows_scanned,
    values_written: run.values_written,
    values_current: run.values_current,
    values_null: run.values_null,
    values_anomalous: run.values_anomalous,
    values_failed: run.values_failed,
    failures_by_code: outcome.failuresByCode,
    // §3: the five value counts per column, by `column_uuid`.
    columns: outcome.columnCounts,
    process: {
      rows_scanned: outcome.processRows,
      seconds: round3(outcome.processSeconds),
      rows_per_second: rate(outcome.processRows, outcome.processSeconds),
      // §5.3, §9 item 4: the sizing this process used.
      batch_rows_min: outcome.batchRowsMin,
      batch_rows_max: outcome.batchRowsMax,
      max_batch_seconds: outcome.maxBatchSeconds === null ? null : round3(outcome.maxBatchSeconds),
    },
    run: { seconds: runSeconds, rows_per_second: rate(run.rows_scanned, runSeconds) },
    // §9 item 4: for `reindex`, failures alone decide; an anomaly is a value `encrypt` has not converted, reported
    // as a count only.
    // `clear` records no anomaly; failures decide (§14.3).
    ...(run.job === "reindex"
      ? { index_complete: run.status === "complete" && run.values_failed === 0 }
      : run.job === "clear"
        ? { scope_cleared: run.status === "complete" && run.values_failed === 0 }
        : { fully_converted: run.status === "complete" && run.values_failed === 0 && run.values_anomalous === 0 }),
  };
}

/** JSON with sorted keys at every level and Python's default separators, as Django's `json.dumps(sort_keys=True)`. */
export function sortedJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(", ")}]`;
  if (typeof value === "object" && value !== null) {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${JSON.stringify(k)}: ${sortedJson(v)}`)
      .join(", ")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

/** §9 item 4, human-readable, then the same report as one JSON line. */
export function finalLines(outcome: Outcome): string[] {
  const doc = final(outcome);
  const lines: string[] = [];
  const reindex = doc.job === "reindex";
  const clear = doc.job === "clear";
  const rotate = doc.job === "rotate";
  if (reindex) {
    if (doc.values_failed > 0) lines.push(NOT_INDEXED);
  } else if (clear) {
    if (doc.values_failed > 0) lines.push(NOT_CLEARED);
  } else if (doc.values_failed > 0 || doc.values_anomalous > 0) {
    lines.push(rotate ? NOT_ROTATED : NOT_CONVERTED);
  }
  if (outcome.stoppedByMaxFailures) {
    lines.push(
      "Stopped: --max-failures was reached. The run is still `running` and its cursor is past the rows that " +
        "failed; resume it once the cause is fixed.",
    );
  }
  lines.push(`run ${doc.run_id}: status ${doc.status}, ${String(doc.batch_seq)} batch(es)`);
  lines.push(
    `rows scanned ${String(doc.rows_scanned)}; values written ${String(doc.values_written)}, current ` +
      `${String(doc.values_current)}, null ${String(doc.values_null)}, anomalous ${String(doc.values_anomalous)}, ` +
      `failed ${String(doc.values_failed)}`,
  );
  for (const [code, n] of Object.entries(doc.failures_by_code)) lines.push(`  failed with ${code}: ${String(n)}`);
  for (const [column, c] of Object.entries(doc.columns)) {
    lines.push(
      `  column ${column}: written ${String(c.values_written)}, current ${String(c.values_current)}, null ` +
        `${String(c.values_null)}, anomalous ${String(c.values_anomalous)}, failed ${String(c.values_failed)}`,
    );
  }
  for (const label of ["process", "run"] as const) {
    const part = doc[label];
    lines.push(
      `${label}: ${String(part.seconds)} s, ${part.rows_per_second === null ? "n/a" : String(part.rows_per_second)} rows/s measured`,
    );
  }
  const p = doc.process;
  if (p.batch_rows_min !== null) {
    lines.push(
      `batches this process: ${String(p.batch_rows_min)} to ${String(p.batch_rows_max)} rows, longest hold ` +
        `${String(p.max_batch_seconds)} s`,
    );
  }
  if (doc.status === "complete") {
    lines.push(
      "`complete` means the cursor reached the end of the table, not " +
        (reindex
          ? "that every row has the index."
          : clear
            ? "that the scope holds no index value."
            : rotate
              ? "that every value is under the write key."
              : "that every value was converted."),
    );
  }
  if (clear && doc.status === "complete" && doc.values_written + doc.values_current + doc.values_null === 0) {
    // §14.5: a run that found no value of the scope says so too.
    lines.push(
      `This run found no value of the scope. ${NO_ROW_IN_SCOPE.slice(NO_ROW_IN_SCOPE.indexOf(". ") + 2).replace(
        "the digest above",
        "the scope digest in the run's configuration",
      )}`,
    );
  }
  // §9 items 7, 9 and 2, at the end of every `reindex`, `clear` and `rotate` run: the last of the human-readable
  // report, so that the JSON line stays the last line, as it is for every job.
  if (reindex) lines.push(REINDEX_END);
  if (clear) lines.push(CLEAR_END);
  if (rotate) lines.push(ROTATE_END);
  lines.push(sortedJson(doc));
  return lines;
}

/** §14.5's report: per covered column, counts only. Never the tenant, which the operator gave and which is a value (§9 item 5). */
export function checkLines(result: CheckResult): string[] {
  const lines = [`clear check over ${result.allRows ? "every row" : "one tenant's rows"}`];
  // §14.5: the digest `config.scope` holds, never the tenant.
  if (result.scope !== null) lines.push(`scope: the tenant whose rendering has SHA-256 ${result.scope}`);
  lines.push(`rows scanned ${String(result.rowsScanned)}; rows in the scope ${String(result.rowsInScope)}`);
  const gate = atGate(result);
  const columns: Record<string, unknown>[] = [];
  for (const c of result.columns) {
    lines.push(
      `  column ${c.column}: ${String(c.values)} value(s) in the scope; null ${String(c.null)}, envelopes ` +
        `${String(c.envelopes)}, not envelopes ${String(c.not_envelopes)}`,
    );
    const ids = Object.entries(c.index_values);
    for (const [indexId, n] of ids) lines.push(`    index ${indexId}: ${String(n)} value(s)`);
    if (ids.length === 0) lines.push("    no declared index");
    columns.push({
      column: c.column,
      values: c.values,
      null: c.null,
      envelopes: c.envelopes,
      not_envelopes: c.not_envelopes,
      index_values: c.index_values,
      at_gate: columnAtGate(c),
    });
  }
  if (!result.earlierRunsCompared) lines.push(NO_STATE_TABLE);
  if (result.rowsInScope === 0) lines.push(NO_ROW_IN_SCOPE);
  lines.push(
    gate
      ? "At the gate: the scope's rows hold no index value and no value that is not an envelope in these columns. " +
          "This counts the declared index columns only; the rest of the shred is in PROCEDURE §8 and §14.4."
      : "NOT at the gate: the scope's rows still hold index values, or values that are not envelopes, in the " +
          "columns above. Run clear for the index values; a value that is not an envelope is plaintext or damage, " +
          "and a key destruction does not erase it (PROCEDURE §14.5).",
  );
  lines.push(
    sortedJson({
      all_rows: result.allRows,
      scope: result.scope,
      rows_scanned: result.rowsScanned,
      rows_in_scope: result.rowsInScope,
      at_gate: gate,
      earlier_runs_compared: result.earlierRunsCompared,
      columns,
    }),
  );
  return lines;
}
