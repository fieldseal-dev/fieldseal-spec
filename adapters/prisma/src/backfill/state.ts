/**
 * The three state tables (PROCEDURE §3), through raw SQL.
 *
 * They live in the **target** database, so a batch's data writes and its
 * progress record commit in one transaction. No table ever holds a plaintext
 * value, an envelope, an index value or key material. The DDL is Django's, in
 * the same words: Postgres and SQLite both take these spellings, and a run one
 * frontend starts is resumable by the other.
 */

import { Db, num } from "./db.ts";
import { BackfillError } from "./procedure.ts";

export const RUNS = "fieldseal_backfill_runs";
export const FAILURES = "fieldseal_backfill_failures";
export const COLUMNS = "fieldseal_backfill_columns";

/** PROCEDURE §3, as written. */
const DDL: readonly (readonly [string, string])[] = [
  [
    RUNS,
    `CREATE TABLE ${RUNS} (
    run_id             VARCHAR(36)   NOT NULL PRIMARY KEY,
    procedure_version  INTEGER       NOT NULL,
    job                VARCHAR(16)   NOT NULL,
    table_uuid         CHAR(32)      NOT NULL,
    running_table_uuid CHAR(32),
    table_name         VARCHAR(255)  NOT NULL,
    config_hash        CHAR(64)      NOT NULL,
    config             TEXT          NOT NULL,
    status             VARCHAR(16)   NOT NULL,
    batch_seq          BIGINT        NOT NULL,
    cursor_value       TEXT,
    rows_scanned       BIGINT        NOT NULL,
    values_written     BIGINT        NOT NULL,
    values_current     BIGINT        NOT NULL,
    values_null        BIGINT        NOT NULL,
    values_anomalous   BIGINT        NOT NULL,
    values_failed      BIGINT        NOT NULL,
    started_at         VARCHAR(20)   NOT NULL,
    updated_at         VARCHAR(20)   NOT NULL,
    completed_at       VARCHAR(20),
    frontend           VARCHAR(64)   NOT NULL,
    UNIQUE (running_table_uuid)
)`,
  ],
  [
    FAILURES,
    `CREATE TABLE ${FAILURES} (
    run_id       VARCHAR(36)   NOT NULL,
    row_key      TEXT          NOT NULL,
    column_uuid  CHAR(32)      NOT NULL,
    error_code   VARCHAR(32)   NOT NULL,
    batch_seq    BIGINT        NOT NULL,
    recorded_at  VARCHAR(20)   NOT NULL,
    PRIMARY KEY (run_id, row_key, column_uuid)
)`,
  ],
  [
    COLUMNS,
    `CREATE TABLE ${COLUMNS} (
    run_id            VARCHAR(36)   NOT NULL,
    column_uuid       CHAR(32)      NOT NULL,
    values_written    BIGINT        NOT NULL,
    values_current    BIGINT        NOT NULL,
    values_null       BIGINT        NOT NULL,
    values_anomalous  BIGINT        NOT NULL,
    values_failed     BIGINT        NOT NULL,
    PRIMARY KEY (run_id, column_uuid)
)`,
  ],
];

const RUN_COLUMNS = [
  "run_id", "procedure_version", "job", "table_uuid", "running_table_uuid",
  "table_name", "config_hash", "config", "status", "batch_seq",
  "cursor_value", "rows_scanned", "values_written", "values_current",
  "values_null", "values_anomalous", "values_failed", "started_at",
  "updated_at", "completed_at", "frontend",
] as const;
const FAILURE_COLUMNS = ["run_id", "row_key", "column_uuid", "error_code", "batch_seq", "recorded_at"] as const;

/** The five per-value counts: the run row's, and each column row's (§3). */
export const VALUE_COUNTS = [
  "values_written", "values_current", "values_null", "values_anomalous", "values_failed",
] as const;
export const COUNTS = ["rows_scanned", ...VALUE_COUNTS] as const;
const COLUMN_COLUMNS = ["run_id", "column_uuid", ...VALUE_COUNTS] as const;

export type ValueCount = (typeof VALUE_COUNTS)[number];
export type Count = (typeof COUNTS)[number];
export type Counts = Record<Count, number>;
export type ColumnCounts = Record<ValueCount, number>;

export function zeroCounts(): Counts {
  return { rows_scanned: 0, values_written: 0, values_current: 0, values_null: 0, values_anomalous: 0, values_failed: 0 };
}
export function zeroColumnCounts(): ColumnCounts {
  return { values_written: 0, values_current: 0, values_null: 0, values_anomalous: 0, values_failed: 0 };
}

export interface Run {
  readonly run_id: string;
  readonly procedure_version: number;
  readonly job: string;
  readonly table_uuid: string;
  readonly running_table_uuid: string | null;
  readonly table_name: string;
  readonly config_hash: string;
  readonly config: string;
  readonly status: string;
  readonly batch_seq: number;
  readonly cursor_value: string | null;
  readonly rows_scanned: number;
  readonly values_written: number;
  readonly values_current: number;
  readonly values_null: number;
  readonly values_anomalous: number;
  readonly values_failed: number;
  readonly started_at: string;
  readonly updated_at: string;
  readonly completed_at: string | null;
  readonly frontend: string;
}

const NUMERIC = new Set<string>([
  "procedure_version", "batch_seq", "rows_scanned", "values_written", "values_current",
  "values_null", "values_anomalous", "values_failed",
]);

function toRun(row: Record<string, unknown>): Run {
  const out: Record<string, unknown> = {};
  for (const name of RUN_COLUMNS) {
    const v = row[name];
    out[name] = NUMERIC.has(name) ? num(v) : v === undefined ? null : v;
  }
  return out as unknown as Run;
}

/** Another run is `running` on the table (§3's unique constraint). */
export class RunHeld extends BackfillError {
  readonly holder: string | null;
  constructor(holder: string | null) {
    super(
      `run ${holder ?? "(unknown)"} is already running on this table. Resume it with ` +
        "`fieldseal-prisma-backfill resume`, or mark it abandoned with " +
        "`fieldseal-prisma-backfill abandon`, and start again.",
    );
    this.name = "RunHeld";
    this.holder = holder;
  }
}

/** The run row's insert hit a constraint (internal; the caller reads the holder after the rollback). */
export class RunRowRefused extends Error {
  override readonly cause: unknown;
  constructor(cause: unknown) {
    super("the run row's insert was refused");
    this.name = "RunRowRefused";
    this.cause = cause;
  }
}

/** UTC, `YYYY-MM-DDTHH:MM:SSZ`: text, so every database and frontend stores the same bytes (§3). */
export function now(date: Date = new Date()): string {
  return date.toISOString().slice(0, 19) + "Z";
}

export function parseTime(text: string): number {
  return Date.parse(text);
}

/** The state tables that exist, by name. */
async function existingTables(db: Db): Promise<Set<string>> {
  const rows =
    db.dialect === "sqlite"
      ? await db.query("SELECT name AS n FROM sqlite_master WHERE type = 'table'")
      : await db.query(
          "SELECT table_name AS n FROM information_schema.tables WHERE table_schema = current_schema()",
        );
  return new Set(rows.map((r) => String(r["n"])));
}

async function columnsOf(db: Db, table: string): Promise<Set<string>> {
  const rows =
    db.dialect === "sqlite"
      ? await db.query(`PRAGMA table_info("${table}")`)
      : await db.query(
          "SELECT column_name AS n FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?",
          [table],
        );
  return new Set(rows.map((r) => String(db.dialect === "sqlite" ? r["name"] : r["n"])));
}

/**
 * Create whichever state table is missing; returns the names created. Never
 * alters a table that exists, so a database that has only the two version-2
 * tables gets the columns table and nothing else (§3, §12).
 *
 * `inTransaction` runs the DDL in one transaction, which must begin with a
 * write: `CREATE TABLE` is one.
 */
export async function init(
  db: Db,
  inTransaction: <T>(fn: (db: Db) => Promise<T>) => Promise<T>,
): Promise<string[]> {
  const existing = await existingTables(db);
  const missing = DDL.filter(([name]) => !existing.has(name));
  if (missing.length === 0) return [];
  await inTransaction(async (tx) => {
    for (const [, ddl] of missing) await tx.execute(ddl);
  });
  return missing.map(([name]) => name);
}

/** True when none of the three state tables exists: no run was ever recorded in this database. */
export async function hasNoTables(db: Db): Promise<boolean> {
  const existing = await existingTables(db);
  return ![RUNS, FAILURES, COLUMNS].some((n) => existing.has(n));
}

/** Refuse to run when a table is missing or lacks a column (§3). */
export async function requireTables(db: Db): Promise<void> {
  const existing = await existingTables(db);
  const absent = [RUNS, FAILURES, COLUMNS].filter((n) => !existing.has(n));
  if (absent.length > 0) {
    const many = absent.length > 1;
    throw new BackfillError(
      `the state table${many ? "s" : ""} ${absent.join(", ")} ${many ? "do" : "does"} not exist in this ` +
        `database. Create ${many ? "them" : "it"} with \`fieldseal-prisma-backfill init\` (it creates what is ` +
        "missing and alters nothing that exists), or by your own migration from " +
        "tools/backfill/PROCEDURE.md §3.",
    );
  }
  for (const [name, wanted] of [
    [RUNS, RUN_COLUMNS],
    [FAILURES, FAILURE_COLUMNS],
    [COLUMNS, COLUMN_COLUMNS],
  ] as const) {
    const have = await columnsOf(db, name);
    const missing = wanted.filter((c) => !have.has(c)).sort();
    if (missing.length > 0) {
      throw new BackfillError(
        `the state table ${name} lacks ${missing.join(", ")} (tools/backfill/PROCEDURE.md §3). ` +
          "`fieldseal-prisma-backfill init` does not alter an existing table; add the column by your own migration.",
      );
    }
  }
}

/**
 * Record a new `running` run (call it inside a transaction whose first statement
 * this is). The run row goes in first, so a refused start never reaches the
 * column rows. A refusal of the run row throws `RunRowRefused`; an error from
 * the column rows is what it is, not a held table.
 */
export async function insertRun(db: Db, run: Run, columnUuids: readonly string[]): Promise<void> {
  const marks = RUN_COLUMNS.map(() => "?").join(", ");
  try {
    await db.execute(
      `INSERT INTO ${RUNS} (${RUN_COLUMNS.join(", ")}) VALUES (${marks})`,
      RUN_COLUMNS.map((c) => run[c]),
    );
  } catch (e) {
    // Only a constraint (the unique index on `running_table_uuid`, §3) is the table being held, as Django catches only
    // `IntegrityError`; any other error is what it is.
    if (!isConstraintViolation(e)) throw e;
    throw new RunRowRefused(e);
  }
  for (const uuidHex of columnUuids) {
    await db.execute(
      `INSERT INTO ${COLUMNS} (${COLUMN_COLUMNS.join(", ")}) VALUES (${COLUMN_COLUMNS.map(() => "?").join(", ")})`,
      [run.run_id, uuidHex, ...VALUE_COUNTS.map(() => 0)],
    );
  }
}

/**
 * Whether an error is the database refusing a row for a constraint (unique, foreign key, not null, check): Django's
 * `IntegrityError`. Read from the driver's own code where Prisma carries one (`SQLITE_CONSTRAINT...`; a Postgres
 * SQLSTATE of class 23), and from Prisma's `P2002`/`P2003`/`P2004`/`P2011` otherwise.
 */
export function isConstraintViolation(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false;
  const err = e as {
    code?: unknown;
    meta?: { code?: unknown; driverAdapterError?: { cause?: { originalCode?: unknown; kind?: unknown } } };
  };
  const cause = err.meta?.driverAdapterError?.cause;
  const original = cause?.originalCode;
  if (typeof original === "string" && (original.startsWith("SQLITE_CONSTRAINT") || original.startsWith("23"))) {
    return true;
  }
  if (typeof cause?.kind === "string" && /ConstraintViolation$/.test(cause.kind)) return true;
  if (typeof err.meta?.code === "string" && err.meta.code.startsWith("23")) return true;
  return typeof err.code === "string" && ["P2002", "P2003", "P2004", "P2011"].includes(err.code);
}

/** The `run_id` of the run `running` on the table, if any (§3). */
export async function runningRun(db: Db, tableUuid: string): Promise<string | null> {
  const rows = await db.query(`SELECT run_id FROM ${RUNS} WHERE running_table_uuid = ?`, [tableUuid]);
  return rows.length === 0 ? null : String(rows[0]?.["run_id"]);
}

/** A run's per-column counts (§3), by `column_uuid`. */
export async function loadColumnCounts(db: Db, runId: string): Promise<Record<string, ColumnCounts>> {
  const rows = await db.query(
    `SELECT column_uuid, ${VALUE_COUNTS.join(", ")} FROM ${COLUMNS} WHERE run_id = ? ORDER BY column_uuid`,
    [runId],
  );
  const out: Record<string, ColumnCounts> = {};
  for (const r of rows) {
    const counts = zeroColumnCounts();
    for (const name of VALUE_COUNTS) counts[name] = num(r[name]);
    out[String(r["column_uuid"])] = counts;
  }
  return out;
}

export async function loadRun(db: Db, runId: string): Promise<Run | null> {
  const rows = await db.query(`SELECT ${RUN_COLUMNS.join(", ")} FROM ${RUNS} WHERE run_id = ?`, [runId]);
  const row = rows[0];
  return row === undefined ? null : toRun(row);
}

/**
 * Every `encrypt` or `reindex` run on the table that wrote a value, in any
 * status, oldest first (§4, *On a new `encrypt` or `reindex` run*).
 */
export async function convertingRuns(db: Db, tableUuid: string): Promise<Run[]> {
  const rows = await db.query(
    `SELECT ${RUN_COLUMNS.join(", ")} FROM ${RUNS} WHERE table_uuid = ? AND job IN ('encrypt', 'reindex') ` +
      "AND values_written > 0 ORDER BY started_at, run_id",
    [tableUuid],
  );
  return rows.map(toRun);
}

/** Every `complete` `reindex` run on the table, whatever it wrote (§4). */
export async function completedReindexRuns(db: Db, tableUuid: string): Promise<Run[]> {
  const rows = await db.query(
    `SELECT ${RUN_COLUMNS.join(", ")} FROM ${RUNS} WHERE table_uuid = ? AND job = 'reindex' ` +
      "AND status = 'complete' ORDER BY started_at, run_id",
    [tableUuid],
  );
  return rows.map(toRun);
}

/** When a terminal run ended: `completed_at`, or for an abandoned run the `updated_at` the abandon set. */
export function endedAt(run: Run): string {
  return run.completed_at ?? run.updated_at;
}

/**
 * §5.2 step 3. False when another process owns the run or it has ended. Also
 * locks the run row until commit, and is the batch transaction's first
 * statement, a write (docs/13 §10.4).
 */
export async function claim(db: Db, runId: string, batchSeq: number): Promise<boolean> {
  const changed = await db.execute(
    `UPDATE ${RUNS} SET batch_seq = batch_seq + 1 WHERE run_id = ? AND batch_seq = ? AND status = 'running'`,
    [runId, batchSeq],
  );
  return changed === 1;
}

/** `(row_key, column_uuid, error_code)`. No message text is stored: an error message can carry part of a value (§7.4). */
export type FailureRow = readonly [string, string, string];

export interface RecordInput {
  readonly batchSeq: number;
  readonly counts: Counts;
  readonly columnCounts: Record<string, ColumnCounts>;
  readonly cursorValue: string | null;
  readonly failures: readonly FailureRow[];
  readonly complete: boolean;
}

/** §5.2 step 7: the batch's failure rows, counts, cursor and status. */
export async function record(db: Db, runId: string, input: RecordInput): Promise<void> {
  const at = now();
  for (const [key, column, code] of input.failures) {
    await db.execute(
      `INSERT INTO ${FAILURES} (${FAILURE_COLUMNS.join(", ")}) VALUES (?, ?, ?, ?, ?, ?)`,
      [runId, key, column, code, input.batchSeq, at],
    );
  }
  const sets = COUNTS.map((c) => `${c} = ${c} + ?`);
  const params: unknown[] = COUNTS.map((c) => input.counts[c]);
  sets.push("updated_at = ?");
  params.push(at);
  if (input.cursorValue !== null) {
    sets.push("cursor_value = ?");
    params.push(input.cursorValue);
  }
  if (input.complete) {
    // One statement for the status and the release of the table (§3).
    sets.push("status = 'complete'", "running_table_uuid = NULL", "completed_at = ?");
    params.push(at);
  }
  await db.execute(`UPDATE ${RUNS} SET ${sets.join(", ")} WHERE run_id = ?`, [...params, runId]);
  const columnSets = VALUE_COUNTS.map((c) => `${c} = ${c} + ?`).join(", ");
  for (const [column, added] of Object.entries(input.columnCounts)) {
    const changed = await db.execute(
      `UPDATE ${COLUMNS} SET ${columnSets} WHERE run_id = ? AND column_uuid = ?`,
      [...VALUE_COUNTS.map((c) => added[c]), runId, column],
    );
    if (changed !== 1) {
      // Not a database error, so it is not retried: the run has no row for this column.
      throw new BackfillError(
        `run ${runId} has no ${COLUMNS} row for column ${column}, so the batch's per-column counts cannot ` +
          "be recorded (PROCEDURE §3). Nothing was written by this batch.",
      );
    }
  }
}

/** Mark a `running` run abandoned and release its table, in one statement. */
export async function abandon(db: Db, runId: string): Promise<boolean> {
  const changed = await db.execute(
    `UPDATE ${RUNS} SET status = 'abandoned', running_table_uuid = NULL, updated_at = ? ` +
      "WHERE run_id = ? AND status = 'running'",
    [now(), runId],
  );
  return changed === 1;
}

export async function failuresByCode(db: Db, runId: string): Promise<Record<string, number>> {
  const rows = await db.query(
    `SELECT error_code, COUNT(*) AS n FROM ${FAILURES} WHERE run_id = ? GROUP BY error_code ORDER BY error_code`,
    [runId],
  );
  const out: Record<string, number> = {};
  for (const r of rows) out[String(r["error_code"])] = num(r["n"]);
  return out;
}
