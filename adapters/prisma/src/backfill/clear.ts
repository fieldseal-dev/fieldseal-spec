/**
 * The `clear` job (PROCEDURE §14): its per-value write, and its check (§14.5).
 *
 * A clear run sets each declared index column of a scope's rows to NULL, by a
 * raw `UPDATE` of those columns alone, in the batch's transaction: no envelope
 * is read or written and no key is used, so a value never fails on its own.
 *
 * The check reads only: no run row, no lock, no write, under any read mode. One
 * keyset pass over the whole table, with no prefilter, rate-limited as a run is
 * (§5.3). Each row's tenant column is rendered as §5.5 says and compared with
 * the scope byte for byte, as a run's is (§14.2), so a row a run's prefilter
 * missed is counted here. Only counts leave this module: never a value, an
 * envelope, an index value or the tenant (§9 item 5).
 */

import { type Row, keyParam, selectBatch, storedBytes } from "./cursor.ts";
import { Db, quote, quoteTable } from "./db.ts";
import type { FrontendClient } from "./define.ts";
import { checkClearTenant } from "./earlier.ts";
import type { Limits } from "./limits.ts";
import { inScope, type Plan, type TargetPlan } from "./plan.ts";
import { BackfillError } from "./procedure.ts";
import { type Clock, monotonicClock, realSleep, type Sleep, TokenBucket } from "./ratelimit.ts";
import type { ValueResult } from "./rotate.ts";
import * as state from "./state.ts";

/**
 * §14.3 for one value of a row in the scope: the target's declared index columns that hold anything, all set to NULL
 * in one statement; never the envelope column. A database error is not caught: it aborts the batch (§5.2 step 6).
 */
export function clearBatch(db: Db, plan: Plan): (row: Row, i: number, target: TargetPlan) => Promise<ValueResult> {
  return async (row, i, target) => {
    const values = row.cleared[i] ?? [];
    const held = target.clear.filter((_, j) => (values[j]?.cls ?? "null") !== "null");
    if (held.length === 0) return row.stored[i]!.cls === "null" ? "null" : "current";
    const changed = await db.execute(
      `UPDATE ${quoteTable(plan.table)} SET ${held.map((c) => `${quote(c.column)} = NULL`).join(", ")} ` +
        `WHERE ${quote(plan.key.column)} = ${keyParam(db, plan.spec)}`,
      [row.key],
    );
    return changed === 1 ? "written" : { failed: "INTERNAL" };
  };
}

/** One covered column's counts over the scope (§14.5). */
export interface CheckColumn {
  readonly column: string;
  /** The scope's rows: the values of this column the check looked at. */
  values: number;
  null: number;
  envelopes: number;
  /** Stored values that are not envelopes: plaintext, or damage (§6.2). */
  not_envelopes: number;
  /** Per declared index, by `index_id`, the non-NULL values (§14.1). */
  readonly index_values: Record<string, number>;
}

export interface CheckResult {
  /** True for a check over every row (no tenant-bound column), false for one tenant's rows. */
  readonly allRows: boolean;
  readonly rowsScanned: number;
  readonly columns: readonly CheckColumn[];
  /** The scope as `config.scope` records it: the SHA-256 of the tenant's rendering, hex, or null. Never the tenant. */
  readonly scope: string | null;
  readonly rowsInScope: number;
  /** False when no state table was found, so the tenant column was compared with no earlier run (§14.6). */
  readonly earlierRunsCompared: boolean;
}

/** §14.5's gate for a column: no index value and no value that is not an envelope, in the scope. */
export function columnAtGate(c: CheckColumn): boolean {
  return c.not_envelopes === 0 && Object.values(c.index_values).every((n) => n === 0);
}

export function atGate(result: CheckResult): boolean {
  return result.columns.every(columnAtGate);
}

/** §14.5 over `plan`, a `clear` plan built with `check: true`. */
export async function runCheck(
  client: FrontendClient,
  plan: Plan,
  limits: Limits,
  options: { readonly clock?: Clock; readonly sleep?: Sleep } = {},
): Promise<CheckResult> {
  if (plan.job !== "clear") throw new BackfillError("the clear check is a check of a clear scope.");
  const db = client.db;
  // The scope is read through the tenant column: one that differs from the earlier runs' names other rows (§14.6). A
  // database with no state table recorded no run, so there is nothing to compare, and the check stays usable where no
  // backfill ever ran. One with some of the tables gets `init`'s message rather than a database error.
  const compared = !(await state.hasNoTables(db));
  if (compared) {
    await state.requireTables(db);
    await checkClearTenant(db, plan);
  }
  const bucket = new TokenBucket(
    limits.rowsPerSecond,
    limits.batchSize,
    options.clock ?? monotonicClock,
    options.sleep ?? realSleep,
  );
  const isCiphertext = (b: Uint8Array): boolean => client.internals.client.isCiphertext(b);
  const columns: CheckColumn[] = plan.targets.map((t) => ({
    column: t.decl.field,
    values: 0,
    null: 0,
    envelopes: 0,
    not_envelopes: 0,
    index_values: Object.fromEntries(t.clear.map((c) => [c.decl.indexId, 0])),
  }));
  let scanned = 0;
  let rowsInScope = 0;
  let after: string | null = null;
  for (;;) {
    await bucket.take(limits.batchSize);
    // No prefilter (§14.5): the check is what catches the rows a run's prefilter missed.
    const rows = await selectBatch(db, plan.spec, { after, limit: limits.batchSize, lock: false, prefilter: false });
    for (const row of rows) {
      if (!inScope(plan, row)) continue;
      rowsInScope += 1;
      for (const [i, target] of plan.targets.entries()) {
        const c = columns[i]!;
        c.values += 1;
        target.clear.forEach((index, j) => {
          if ((row.cleared[i]?.[j]?.cls ?? "null") !== "null") c.index_values[index.decl.indexId]! += 1;
        });
        const stored = row.stored[i]!;
        if (stored.cls === "null") {
          c.null += 1;
          continue;
        }
        const blob = storedBytes(stored, target.decl.storage);
        if (blob !== null && isCiphertext(blob)) c.envelopes += 1;
        else c.not_envelopes += 1;
      }
    }
    scanned += rows.length;
    if (rows.length < limits.batchSize) break;
    after = rows[rows.length - 1]!.key;
  }
  return {
    allRows: plan.scope === null,
    rowsScanned: scanned,
    columns,
    scope: (plan.config["scope"] as string | null | undefined) ?? null,
    rowsInScope,
    earlierRunsCompared: compared,
  };
}
