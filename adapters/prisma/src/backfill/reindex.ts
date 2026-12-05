/**
 * The `reindex` job's per-value logic (PROCEDURE §13.2, §13.3): classification
 * from stored bytes alone, the derivation through the adapter's own
 * `deriveIndex`, and the write of the target index column alone.
 *
 * The write is a raw `UPDATE` of that one column, never the model API: the
 * extension refuses a write to an index sibling through it, and a write of the
 * encrypted field would re-encrypt the envelope (Django's D-6). The value comes
 * from the adapter's own read of the row, inside the batch's transaction, so
 * the bytes it reads are the bytes the batch selected and locked.
 */

import { type Row, type Stored, keyParam, storedBytes } from "./cursor.ts";
import { Db, quote, quoteTable } from "./db.ts";
import type { ExtensionInternals } from "../internals.ts";
import type { Plan, TargetPlan } from "./plan.ts";

/** §13.2's classes. `STALE_INDEX` is recorded as a failure under that code. */
export type IndexClass = "current" | "null" | "pending" | "anomalous" | "STALE_INDEX";

/**
 * §13.2, from the stored bytes alone: no decrypt and no key. `T` is the target
 * column's stored value, `I` its target index column's.
 */
export function classifyIndex(
  row: Row,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): IndexClass {
  const stored = row.stored[i]!;
  const index = row.index[i] ?? null;
  const hasIndex = index !== null && index.cls !== "null";
  if (stored.cls === "null") return hasIndex ? "STALE_INDEX" : "null";
  const blob = storedBytes(stored, target.decl.storage);
  if (blob === null || !isCiphertext(blob)) return "anomalous";
  return hasIndex ? "current" : "pending";
}

/**
 * Whether a row is one §13.5's sample is drawn from: its value is an envelope
 * and its target index value is not NULL. The same test as `current` above.
 */
export function sampleEligible(
  row: Row,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): boolean {
  return classifyIndex(row, i, target, isCiphertext) === "current";
}

/**
 * §13.3 step 2: the target index of `value`, by the adapter's own derivation,
 * the one its write path calls, under the context its write path builds. The
 * caller has bound the row's tenant where the column is tenant-bound.
 */
export function derive(internals: ExtensionInternals, plan: Plan, target: TargetPlan, value: unknown): Uint8Array {
  const idx = target.target!.decl;
  const fieldCtx = internals.buildContext(plan.model, target.decl, {}, "update", internals.contextOptions);
  return internals.deriveIndex(
    internals.client,
    idx,
    target.decl,
    value,
    fieldCtx,
    `${plan.modelName}.${target.decl.field}`,
    internals.contextOptions,
  );
}

/**
 * §13.3 step 3: the row's target index column alone, as a bound parameter.
 * Returns the number of rows changed. On Postgres the key is cast as the
 * select's is, so a key is never bound as a `number` (docs/13 §10.4).
 */
export async function writeIndex(db: Db, plan: Plan, target: TargetPlan, key: string, value: Uint8Array): Promise<number> {
  const sql =
    `UPDATE ${quoteTable(plan.table)} SET ${quote(target.target!.column)} = ? ` +
    `WHERE ${quote(plan.key.column)} = ${keyParam(db, plan.spec)}`;
  return await db.execute(sql, [Buffer.from(value), key]);
}

/** The stored index value as bytes, or null where it is not a binary value (§13.5 compares bytes). */
export function indexBytes(stored: Stored | null): Uint8Array | null {
  return stored === null ? null : storedBytes(stored, "binary");
}
