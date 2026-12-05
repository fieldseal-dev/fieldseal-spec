/**
 * What the tool prints (PROCEDURE §9), with Django's fields and wording.
 *
 * These are requirements on output, not on documentation. Nothing here ever
 * prints a plaintext value, an envelope, an index value or key material:
 * counts, codes, identifiers and the `config` document only.
 */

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

/** PROCEDURE §9 text 7, verbatim. */
export const REINDEX_END = `\
This run is not proof that every row has the new index. Switch lookups to it
only when this run recorded no failure in the column, every writer derived the
index before this run started, and a new reindex run of it writes no value and
records no failure. A sample check should find no mismatch first. Until the
switch the old index serves every lookup; remove it only after the switch.`;

export const NOT_INDEXED =
  "The index is NOT complete: this run recorded failures. A row it failed has no value in the target index, " +
  "or, under STALE_INDEX, has one where its column is NULL.";

export const NOT_CONVERTED =
  "The table is NOT fully converted: this run left values it did not encrypt.";

/** §9 item 3: the run id, the job, new or resumed, `config`, the limits in force, and whether lag throttling is active. */
export function startLines(
  run: state.Run,
  resumed: boolean,
  limits: Limits,
  extra: readonly string[] = [],
  options: { readonly sqlite?: boolean } = {},
): string[] {
  const yielding = options.sqlite === true ? ` sqlite_yield=${g(limits.sqliteYield)}` : "";
  return [
    `run ${run.run_id}: job ${run.job}, ${resumed ? "resumed" : "new"}, table ${run.table_name}`,
    `config: ${run.config}`,
    `limits: batch_size=${String(limits.batchSize)} rows_per_second=${g(limits.rowsPerSecond)} ` +
      `max_failures=${String(limits.maxFailures)} batch_seconds=${g(limits.batchSeconds)}${yielding}`,
    "replication-lag throttling: not active (this frontend does not implement it; throttle with --rows-per-second)",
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
  /** `encrypt`. */
  fully_converted?: boolean;
  /** `reindex`. */
  index_complete?: boolean;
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
    ...(run.job === "reindex"
      ? { index_complete: run.status === "complete" && run.values_failed === 0 }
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
  if (reindex) {
    if (doc.values_failed > 0) lines.push(NOT_INDEXED);
  } else if (doc.values_failed > 0 || doc.values_anomalous > 0) {
    lines.push(NOT_CONVERTED);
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
        (reindex ? "that every row has the index." : "that every value was converted."),
    );
  }
  // §9 item 7, at the end of every `reindex` run: the last of the human-readable report, so that the JSON line stays
  // the last line, as it is for every job.
  if (reindex) lines.push(REINDEX_END);
  lines.push(sortedJson(doc));
  return lines;
}
