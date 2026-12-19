/**
 * One process's work on one `encrypt`, `rotate`, `reindex` or `clear` run
 * (PROCEDURE §5.2, §5.3, §5.4, §7, §13, §14): the batch loop, sizing, cutoff,
 * rate limit, yield and retry.
 *
 * One batch is one interactive `$transaction` on the frontend's extended
 * client, every statement on the transaction client its callback receives
 * (docs/13 §10.4). It begins with a write, the claim, which on SQLite is what
 * `BEGIN IMMEDIATE` would give. A process killed at any point leaves either the
 * whole batch, with its cursor, or none of it.
 */

import { tenantScope } from "../context.ts";
import type { ExtendedClient, FrontendClient, TxClient } from "./define.ts";
import { clearBatch } from "./clear.ts";
import { type Row, decodeKey, encodeKey, selectBatch, tenantBytes } from "./cursor.ts";
import { classify, errorCode, isDatabaseError, isRecordNotFound, type ValueClass } from "./encrypt.ts";
import { classifyIndex, derive, type IndexClass, writeIndex } from "./reindex.ts";
import { readLegacy, Unreadable } from "./legacy.ts";
import { fromText, REFUSED } from "./legacytypes.ts";
import { type Hooks, type Limits } from "./limits.ts";
import { inScope, type Plan, type TargetPlan } from "./plan.ts";
import { BackfillError } from "./procedure.ts";
import { type Clock, monotonicClock, realSleep, type Sleep, TokenBucket } from "./ratelimit.ts";
import { rotateBatch, type ValueResult } from "./rotate.ts";
import * as state from "./state.ts";

/** PROCEDURE §5.4: consecutive database errors before the process exits. */
export const MAX_DB_ERRORS = 8;

/** docs/13 §10.4: Prisma's own defaults for `maxWait`, passed explicitly; `timeout` is below. */
const MAX_WAIT_MS = 2000;

/** docs/13 §10.4: the transaction's `timeout`, the larger of 30 s and ten times `batch_seconds`, in milliseconds. */
export function transactionTimeoutMs(batchSeconds: number): number {
  // Capped at what a timer takes: past 2^31 - 1 ms Node sets a timer of 1 ms, and the transaction would be rolled
  // back at once (a `--batch-seconds` of 1e9 did exactly that).
  return Math.min(2_147_483_647, Math.max(30_000, 10 * batchSeconds * 1000));
}

/** What one process did, for the final report (PROCEDURE §9 item 4). */
export interface Outcome {
  readonly run: state.Run;
  readonly resumed: boolean;
  readonly stoppedByMaxFailures: boolean;
  readonly processRows: number;
  readonly processSeconds: number;
  /** This process's smallest and largest batch (rows processed) and its longest hold in seconds; null: no batch committed. */
  readonly batchRowsMin: number | null;
  readonly batchRowsMax: number | null;
  readonly maxBatchSeconds: number | null;
  readonly failuresByCode: Record<string, number>;
  /** The run's per-column counts (§3), by `column_uuid`. */
  readonly columnCounts: Record<string, state.ColumnCounts>;
}

/** §5.2 step 3 changed no row. */
export class LostRun extends BackfillError {
  constructor(runId: string) {
    super(
      `run ${runId} is owned by another process, or has ended (PROCEDURE §5.2 step 3). Nothing was written by this batch.`,
    );
    this.name = "LostRun";
  }
}

export interface RunnerOptions {
  readonly resumed?: boolean;
  readonly clock?: Clock;
  readonly sleep?: Sleep;
  readonly hooks?: Hooks;
}

/** The Prisma delegate name of a model: its first letter lowercased. */
export function delegateName(model: string): string {
  return model.charAt(0).toLowerCase() + model.slice(1);
}

type Delegate = {
  findMany(args: unknown): Promise<Record<string, unknown>[]>;
  findUnique(args: unknown): Promise<Record<string, unknown> | null>;
  update(args: unknown): Promise<unknown>;
};

/**
 * This process's smallest and largest batch (rows processed) and its longest hold, for the final report (PROCEDURE
 * §9 item 4). Running values, not a list of every batch: the list grew with the run, and spreading it into
 * `Math.min` threw a `RangeError` past the engine's argument limit, after the last batch had already committed the run
 * `complete` (#479).
 */
export class BatchStats {
  #count = 0;
  #min = Number.POSITIVE_INFINITY;
  #max = 0;
  #maxHold = 0;

  /** One committed batch that processed `rows` rows (at least one) and held its transaction `hold` seconds. */
  add(rows: number, hold: number): void {
    this.#count += 1;
    if (rows < this.#min) this.#min = rows;
    if (rows > this.#max) this.#max = rows;
    if (hold > this.#maxHold) this.#maxHold = hold;
  }

  /** How many batches were added. */
  get count(): number {
    return this.#count;
  }

  /** The smallest batch; null: none was added. */
  get min(): number | null {
    return this.#count > 0 ? this.#min : null;
  }

  /** The largest batch; null: none was added. */
  get max(): number | null {
    return this.#count > 0 ? this.#max : null;
  }

  /** The longest hold in seconds; null: no batch was added. */
  get maxHold(): number | null {
    return this.#count > 0 ? this.#maxHold : null;
  }
}

/** A key as the model's own Prisma type takes it: never a `number` for a `BigInt` (docs/13 §10.4). */
export function prismaKey(prismaType: string, text: string): number | bigint | string {
  if (prismaType === "Int") return Number(text);
  if (prismaType === "BigInt") return BigInt(text);
  return text;
}

export class Runner {
  readonly plan: Plan;
  readonly limits: Limits;
  readonly resumed: boolean;
  readonly #client: FrontendClient;
  readonly #hooks: Hooks;
  readonly #clock: Clock;
  readonly #sleep: Sleep;
  readonly #runId: string;
  /** The `batch_seq` this process last read or wrote (§5.2 step 3). */
  #batchSeq: number;
  #after: string | null;
  #failures = 0;
  #rows = 0;
  readonly #stats = new BatchStats();
  /** §5.2 step 9. Other databases queue their waiters, and need none. */
  readonly sqliteYield: number;

  constructor(client: FrontendClient, plan: Plan, run: state.Run, limits: Limits, options: RunnerOptions = {}) {
    this.#client = client;
    this.plan = plan;
    this.limits = limits;
    this.resumed = options.resumed ?? false;
    this.#hooks = options.hooks ?? {};
    this.#clock = options.clock ?? monotonicClock;
    this.#sleep = options.sleep ?? realSleep;
    this.#runId = run.run_id;
    this.#batchSeq = run.batch_seq;
    this.#after = run.cursor_value === null ? null : decodeKey(run.cursor_value);
    this.sqliteYield = client.db.dialect === "sqlite" ? limits.sqliteYield : 0;
  }

  async run(): Promise<Outcome> {
    const bucket = new TokenBucket(this.limits.rowsPerSecond, this.limits.batchSize, this.#clock, this.#sleep);
    const started = this.#clock();
    let errors = 0;
    let stopped = false;
    let n = 1;
    for (;;) {
      await bucket.take(n);
      await this.#hooks.beforeBatch?.(n);
      let result: { done: boolean; hold: number; processed: number };
      try {
        result = await this.#batch(n);
      } catch (e) {
        if (!isDatabaseError(e)) throw e;
        // §5.4. The rolled-back batch changed nothing, so the retry starts from the same cursor with the same
        // `batch_seq`.
        errors += 1;
        if (errors >= MAX_DB_ERRORS) {
          throw new BackfillError(
            `${String(errors)} consecutive database errors, the last a ${(e as Error).name}. The run is still ` +
              "`running`; resume it when the database is healthy.",
          );
        }
        await this.#sleep(Math.min(60, 2 ** (errors - 1)));
        // §5.4: half the size, and the failed batch's time is not used.
        n = Math.max(1, Math.floor(n / 2));
        continue;
      }
      errors = 0;
      if (result.processed > 0) {
        // An empty select (the end of the table) processed nothing and sizes nothing.
        this.#stats.add(result.processed, result.hold);
        n = this.#nextSize(n, result.hold, result.processed);
      }
      if (result.done) break;
      // §7.4: tested once per batch, and the batch that reached it is committed, so the resume starts beyond the
      // rows that failed.
      if (this.#failures >= this.limits.maxFailures) {
        stopped = true;
        break;
      }
      await this.#hooks.betweenBatches?.(this.#batchSeq);
      // The bucket refills meanwhile, so the gap is the longer of this and the rate limit's wait, not their sum.
      if (this.sqliteYield > 0) await this.#sleep(this.sqliteYield);
    }
    const seconds = this.#clock() - started;
    const final = await state.loadRun(this.#client.db, this.#runId);
    if (final === null) throw new BackfillError(`run ${this.#runId} vanished from the state table.`);
    return {
      run: final,
      resumed: this.resumed,
      stoppedByMaxFailures: stopped,
      processRows: this.#rows,
      processSeconds: seconds,
      batchRowsMin: this.#stats.min,
      batchRowsMax: this.#stats.max,
      maxBatchSeconds: this.#stats.maxHold,
      failuresByCode: await state.failuresByCode(this.#client.db, this.#runId),
      columnCounts: await state.loadColumnCounts(this.#client.db, this.#runId),
    };
  }

  /** §5.3: the next batch's size, from the batch that committed: its hold over the rows it processed is a row's cost. */
  #nextSize(n: number, hold: number, processed: number): number {
    const cap = Math.min(this.limits.batchSize, 2 * n);
    const cost = hold / processed;
    if (cost <= 0) return cap;
    return Math.max(1, Math.min(cap, Math.floor(this.limits.batchSeconds / cost)));
  }

  /**
   * One batch of at most `n` rows (PROCEDURE §5.2 steps 2 to 8). Returns whether the run is done, the batch's hold in
   * seconds (§5.3) and how many rows it processed.
   */
  async #batch(n: number): Promise<{ done: boolean; hold: number; processed: number }> {
    const p = this.plan;
    // The clock starts before the transaction begins, so it includes any wait for the lock (§5.2 step 6).
    const begun = this.#clock();
    const prisma: ExtendedClient = this.#client.prisma;
    const postgres = this.#client.db.dialect === "postgres";
    const out = await prisma.$transaction(
      async (tx) => {
        const db = this.#client.db.over(tx);
        if (!(await state.claim(db, this.#runId, this.#batchSeq))) throw new LostRun(this.#runId);
        const seq = this.#batchSeq + 1;
        const rows = await selectBatch(db, p.spec, { after: this.#after, limit: n, lock: true });
        await this.#hooks.afterSelect?.(rows);
        const batch = await this.#process(tx, rows, begun);
        // Complete only if the select ran dry and every row it returned was processed.
        const done = rows.length < n && batch.processed === rows.length;
        const last = batch.processed > 0 ? rows[batch.processed - 1]!.key : null;
        await state.record(db, this.#runId, {
          batchSeq: seq,
          counts: batch.counts,
          columnCounts: batch.columnCounts,
          cursorValue: last === null ? null : encodeKey(p.key.kind, last),
          failures: batch.failures,
          complete: done,
        });
        await this.#hooks.beforeCommit?.(seq, db);
        return { seq, done, last, processed: batch.processed, failed: batch.failures.length };
      },
      {
        maxWait: MAX_WAIT_MS,
        timeout: transactionTimeoutMs(this.limits.batchSeconds),
        // On Postgres, so that each statement sees every run committed before it began (§4); SQLite takes only
        // Serializable, which still sends a deferred BEGIN, and the claim is what takes its write lock.
        ...(postgres ? { isolationLevel: "ReadCommitted" } : {}),
      },
    );
    const hold = this.#clock() - begun;
    // Committed. Nothing above this line may be kept from a batch that rolled back.
    this.#batchSeq = out.seq;
    if (out.last !== null) this.#after = out.last;
    this.#failures += out.failed;
    this.#rows += out.processed;
    return { done: out.done, hold, processed: out.processed };
  }

  async #process(
    tx: TxClient,
    rows: readonly Row[],
    begun: number,
  ): Promise<{
    counts: state.Counts;
    columnCounts: Record<string, state.ColumnCounts>;
    failures: state.FailureRow[];
    processed: number;
  }> {
    const p = this.plan;
    if (p.job === "rotate" || p.job === "clear") return await this.#eachValue(tx, rows, begun);
    const counts = state.zeroCounts();
    // The same five counts per column (§3): every value counted below is counted once in each, so the sums agree at
    // the commit.
    const columnCounts = Object.fromEntries(p.targets.map((t) => [t.columnUuid, state.zeroColumnCounts()]));
    const failures: state.FailureRow[] = [];
    // §6.2, from the stored bytes alone: no decrypt and no key. Every selected row is classified here only to know
    // which legacy values to read; a row not processed is neither counted nor written.
    const isCiphertext = (b: Uint8Array): boolean => this.#client.internals.client.isCiphertext(b);
    const reindex = p.job === "reindex";
    const kinds: (ValueClass | IndexClass)[][] = rows.map((row) =>
      p.targets.map((t, i) => (reindex ? classifyIndex(row, i, t, isCiphertext) : classify(row, i, t, isCiphertext))),
    );
    const legacy = reindex
      ? new Map<string, Record<string, unknown>>()
      : await this.#legacyValues(tx, rows, kinds as ValueClass[][]);
    let processed = 0;
    for (const [k, row] of rows.entries()) {
      // §5.2 step 6, the cutoff: after a row, if `batch_seconds` has passed since the begin and selected rows
      // remain, no more. A batch always processes at least one row.
      if (k > 0 && this.#clock() - begun >= this.limits.batchSeconds) break;
      processed = k + 1;
      for (const [i, target] of p.targets.entries()) {
        const column = columnCounts[target.columnUuid]!;
        const kind = kinds[k]![i]!;
        if (kind !== "pending" && kind !== "STALE_INDEX") {
          const name = `values_${kind}` as const;
          counts[name] += 1;
          column[name] += 1;
          continue;
        }
        // §13.2: a NULL value with an index value is a failure under its own code, and is left as it is.
        const code =
          kind === "STALE_INDEX"
            ? "STALE_INDEX"
            : reindex
              ? await this.#reindex(tx, row, target)
              : await this.#encrypt(tx, row, i, target, legacy);
        if (code === null) {
          counts.values_written += 1;
          column.values_written += 1;
        } else {
          counts.values_failed += 1;
          column.values_failed += 1;
          failures.push([encodeKey(p.key.kind, row.key), target.columnUuid, code]);
        }
      }
      await this.#hooks.afterRow?.(row);
    }
    counts.rows_scanned = processed;
    return { counts, columnCounts, failures, processed };
  }

  /**
   * `rotate` (§7) and `clear` (§14.3): each processed row's values, one at a time, each to its class or a failure's
   * code. The per-value logic is `rotate.ts`'s and `clear.ts`'s; a `rotate` batch has probes of its own (§7.2). A
   * `clear` row outside the scope is processed, so the cursor passes it, and counts no value (§14.2).
   */
  async #eachValue(
    tx: TxClient,
    rows: readonly Row[],
    begun: number,
  ): Promise<{
    counts: state.Counts;
    columnCounts: Record<string, state.ColumnCounts>;
    failures: state.FailureRow[];
    processed: number;
  }> {
    const p = this.plan;
    const counts = state.zeroCounts();
    const columnCounts = Object.fromEntries(p.targets.map((t) => [t.columnUuid, state.zeroColumnCounts()]));
    const failures: state.FailureRow[] = [];
    const db = this.#client.db.over(tx);
    const value: (row: Row, i: number, target: TargetPlan) => Promise<ValueResult> =
      p.job === "rotate" ? rotateBatch(this.#client, db, p, this.#runId) : clearBatch(db, p);
    let processed = 0;
    for (const [k, row] of rows.entries()) {
      // §5.2 step 6, the cutoff, as above.
      if (k > 0 && this.#clock() - begun >= this.limits.batchSeconds) break;
      processed = k + 1;
      if (p.job === "clear" && !inScope(p, row)) continue;
      for (const [i, target] of p.targets.entries()) {
        const column = columnCounts[target.columnUuid]!;
        const result = await value(row, i, target);
        if (typeof result === "string") {
          counts[`values_${result}`] += 1;
          column[`values_${result}`] += 1;
        } else {
          counts.values_failed += 1;
          column.values_failed += 1;
          failures.push([encodeKey(p.key.kind, row.key), target.columnUuid, result.failed]);
        }
      }
      await this.#hooks.afterRow?.(row);
    }
    counts.rows_scanned = processed;
    return { counts, columnCounts, failures, processed };
  }

  #delegate(tx: TxClient): Delegate {
    const d = tx[delegateName(this.plan.modelName)];
    if (d === undefined || d === null) {
      throw new BackfillError(`the client has no model ${this.plan.modelName}: it was generated from another schema.`);
    }
    return d as Delegate;
  }

  /** The legacy columns of the pending two-column rows, by the ORM's ordinary read (§6.3 step 1), keyed by row key. */
  async #legacyValues(
    tx: TxClient,
    rows: readonly Row[],
    kinds: readonly (readonly ValueClass[])[],
  ): Promise<Map<string, Record<string, unknown>>> {
    const p = this.plan;
    // A legacy column of another type than its field's is not read at all: each of its values is refused (#456).
    const names = p.targets.flatMap((t) => (t.source === null || t.source.refusal === "mismatch" ? [] : [t.source.field]));
    const keys: string[] = [];
    rows.forEach((row, k) => {
      if (p.targets.some((t, i) => t.source !== null && kinds[k]![i] === "pending")) keys.push(row.key);
    });
    if (names.length === 0 || keys.length === 0) return new Map();
    // A value the client cannot convert is an `Unreadable` in its own row and field, not an error for the batch (#420).
    const keyed = keys.map((k) => ({ text: k, value: prismaKey(p.key.prismaType, k) }));
    return await readLegacy(this.#delegate(tx), p.key.field, keyed, names);
  }

  /** §6.3 for one value. Returns null, or the failure's error code. A database error aborts the batch. */
  async #encrypt(
    tx: TxClient,
    row: Row,
    i: number,
    target: TargetPlan,
    legacy: ReadonlyMap<string, Record<string, unknown>>,
  ): Promise<string | null> {
    const p = this.plan;
    try {
      if (!target.decl.tenantBound) return await this.#write(tx, row, i, target, legacy);
      // The row's own tenant, from the row's own column (§5.5). A tenant the process already had bound is never
      // used: one carried over from elsewhere is a guess (§6.3).
      const tenant = p.tenant === null ? null : tenantBytes(p.tenant.kind, row.tenant);
      if (tenant === null) return "CONTEXT_UNAVAILABLE";
      let code: string | null = null;
      // The awaited form: `await tenantScope(t, () => tx.m.update(...))` would run Prisma's lazy promise outside the
      // scope (docs/13 §10.2).
      await tenantScope(tenant, async () => {
        code = await this.#write(tx, row, i, target, legacy);
      });
      return code;
    } catch (e) {
      if (isRecordNotFound(e)) return "INTERNAL";
      if (isDatabaseError(e)) throw e;
      return errorCode(e);
    }
  }

  /** §13.3 for one value. Returns null, or the failure's error code. A database error aborts the batch. */
  async #reindex(tx: TxClient, row: Row, target: TargetPlan): Promise<string | null> {
    const p = this.plan;
    try {
      if (!target.decl.tenantBound) return await this.#deriveAndWrite(tx, row, target);
      // The row's own tenant, from the row's own column (§5.5).
      const tenant = p.tenant === null ? null : tenantBytes(p.tenant.kind, row.tenant);
      if (tenant === null) return "CONTEXT_UNAVAILABLE";
      let code: string | null = null;
      await tenantScope(tenant, async () => {
        code = await this.#deriveAndWrite(tx, row, target);
      });
      return code;
    } catch (e) {
      if (isRecordNotFound(e)) return "INTERNAL";
      if (isDatabaseError(e)) throw e;
      return errorCode(e);
    }
  }

  async #deriveAndWrite(tx: TxClient, row: Row, target: TargetPlan): Promise<string | null> {
    const p = this.plan;
    const internals = this.#client.internals;
    // Step 1: the adapter's own read of that row and column, under the row's tenant, in the batch's transaction,
    // so it reads the bytes this batch selected and locked.
    const found = await this.#delegate(tx).findUnique({
      where: { [p.key.field]: prismaKey(p.key.prismaType, row.key) },
      select: { [p.key.field]: true, [target.decl.field]: true },
    });
    if (found === null) return "INTERNAL";
    const value = found[target.decl.field];
    // An envelope that reads as NULL: nothing to index, and no index value would be right (spec §10.2).
    if (value === null || value === undefined) return "INTERNAL";
    // Step 2: the adapter's own derivation, the one its write path calls.
    const derived = derive(internals, p, target, value);
    // Step 3: that row's target index column alone, as a bound parameter, in the batch's transaction.
    const changed = await writeIndex(this.#client.db.over(tx), p, target, row.key, derived);
    return changed === 1 ? null : "INTERNAL";
  }

  async #write(
    tx: TxClient,
    row: Row,
    i: number,
    target: TargetPlan,
    legacy: ReadonlyMap<string, Record<string, unknown>>,
  ): Promise<string | null> {
    const p = this.plan;
    const delegate = this.#delegate(tx);
    const where = { [p.key.field]: prismaKey(p.key.prismaType, row.key) };
    let value: unknown;
    if (target.source === null) {
      // A value of another storage class than its column's (a TEXT, INTEGER or REAL in a SQLite BLOB column, a BLOB in
      // a TEXT one: the column's type changed and SQLite kept the value's class, #251) is not an envelope, and
      // Prisma cannot read it (`P2023`). It is a value failure and the row is left as it is, as Django records one
      // its inner field cannot read (`RENDERING_REFUSED`, PROCEDURE §7.4); the read below is never made.
      const stored = row.stored[i]!;
      if (stored.cls !== (target.decl.storage === "base64" ? "text" : "blob")) return "RENDERING_REFUSED";
      // In place: the adapter's own permissive read of that row and column, under the row's tenant.
      const found = await delegate.findUnique({
        where,
        select: { [p.key.field]: true, [target.decl.field]: true },
      });
      if (found === null) return "INTERNAL";
      value = found[target.decl.field];
    } else {
      // §7.4: a legacy value stored in a way its Prisma type's read takes as another value (a REAL in an `Int` column
      // reads as its integer part, #435). The batch's select found it; the row is left as it is.
      if (row.legacyRefused[i] === true) return "RENDERING_REFUSED";
      const record = legacy.get(row.key);
      if (record === undefined) return "INTERNAL";
      value = record[target.source.field];
      // §7.4: the read refused the value on the client (#420). The row is left as it is.
      if (value instanceof Unreadable) return value.code;
      // A `String` legacy field feeding an `int`, `decimal`, `date` or `datetime` target: one strict spelling of each
      // value, and every other refused, rather than a lenient parse that seals another value (#456).
      if (target.source.type === "String" && typeof value === "string") {
        value = fromText(target.decl.valueType, value);
        if (value === REFUSED) return "RENDERING_REFUSED";
      }
    }
    // The envelope and every declared index sibling go in this one statement; `select` names the key only, so that
    // a failed read of the result cannot count a written value as failed (docs/13 §10.4).
    await delegate.update({ where, data: { [target.decl.field]: value }, select: { [p.key.field]: true } });
    return null;
  }
}
