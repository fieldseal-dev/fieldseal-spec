/**
 * The operator settings (PROCEDURE §5.3, §7.4) and the points a test stops or
 * interleaves a run at. Not stored, not hashed, changeable on resume.
 */

import type { Row } from "./cursor.ts";
import type { Db } from "./db.ts";
import { BackfillError } from "./procedure.ts";

/** PROCEDURE §5.3: the least `sqlite_yield`, the default busy handler's longest sleep. */
export const MIN_SQLITE_YIELD = 0.1;

export interface Limits {
  /** The most rows in one batch: the cap on §5.2's `n`. */
  readonly batchSize: number;
  /** Token bucket, capacity `batchSize` rows. */
  readonly rowsPerSecond: number;
  /** Stop, leaving the run `running`, once this process has recorded this many failures (§7.4). */
  readonly maxFailures: number;
  /** SQLite only: seconds between one batch's commit and the next batch's begin (§5.2 step 9). */
  readonly sqliteYield: number;
  /** The hold target: seconds a batch should hold its locks (§5.3). */
  readonly batchSeconds: number;
}

export const DEFAULT_LIMITS: Limits = {
  batchSize: 200,
  rowsPerSecond: 200,
  maxFailures: 100,
  sqliteYield: 0.25,
  batchSeconds: 1,
};

/** The limits, with Django's refusals, in Django's words. */
export function limits(given: Partial<Limits> = {}): Limits {
  const l: Limits = { ...DEFAULT_LIMITS, ...given };
  if (!Number.isInteger(l.batchSize) || l.batchSize < 1) {
    throw new BackfillError("--batch-size must be at least 1");
  }
  if (!(Number.isFinite(l.batchSeconds) && l.batchSeconds > 0)) {
    throw new BackfillError(
      "--batch-seconds must be a finite number greater than 0: it is the time a batch should hold its " +
        "locks, and sizes every batch (PROCEDURE §5.3).",
    );
  }
  if (!(Number.isFinite(l.sqliteYield) && l.sqliteYield >= MIN_SQLITE_YIELD)) {
    throw new BackfillError(
      `--sqlite-yield must be at least ${String(MIN_SQLITE_YIELD)} seconds: a shorter gap between batches can ` +
        "pass without a waiting writer's retry, and the writer then waits out the whole run (PROCEDURE §5.2 step 9).",
    );
  }
  // Infinity is refused with zero and NaN: the bucket would refill to full on
  // every call, which is the unlimited setting by another name.
  if (!(l.rowsPerSecond > 0 && Number.isFinite(l.rowsPerSecond))) {
    throw new BackfillError("--rows-per-second must be greater than 0. There is always a limit (PROCEDURE §5.3).");
  }
  if (!Number.isInteger(l.maxFailures) || l.maxFailures < 1) {
    throw new BackfillError("--max-failures must be at least 1");
  }
  return l;
}

/** Points a test stops or interleaves a run at. Unused in production. */
export interface Hooks {
  /** Before each attempt at a batch, with the size it asks for: a retry after a database error shows as a smaller `n`. */
  readonly beforeBatch?: ((n: number) => void | Promise<void>) | undefined;
  /** After a batch's select, inside its transaction. */
  readonly afterSelect?: ((rows: readonly Row[]) => void | Promise<void>) | undefined;
  /**
   * After a batch's record, before its commit: a throw here is a kill inside the batch. `db` is the batch's own
   * transaction, so a test can read what the batch has recorded so far.
   */
  readonly beforeCommit?: ((batchSeq: number, db: Db) => void | Promise<void>) | undefined;
  /** After a start's run row is inserted, before its comparison with earlier runs, in the same transaction. */
  readonly afterRunInsert?: (() => void | Promise<void>) | undefined;
  /** After a committed batch, before the yield: a throw here is a kill between batches. */
  readonly betweenBatches?: ((batchSeq: number) => void | Promise<void>) | undefined;
  /** After each row a batch takes (§5.2 step 6), so a fake clock can price a row. */
  readonly afterRow?: ((row: Row) => void | Promise<void>) | undefined;
}
