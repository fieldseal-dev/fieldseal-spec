/**
 * The `rotate` job's per-value logic (PROCEDURE §7): classification from stored
 * bytes and the write key id, the probe for that key id, the core's own
 * `rotate`, and the write of the envelope column alone.
 *
 * The write is a raw `UPDATE` of that one column, in its storage form, as a
 * bound parameter: never the model API, whose write path would encrypt the
 * envelope again and derive its indexes (§7.3, spec §5.8). The plaintext never
 * leaves the core: `rotate` decrypts and re-encrypts inside it. This is §7.3's
 * direct write, the one Django's frontend makes; D-2 in PROCEDURE §11 is open
 * on whether a frontend may write through the adapter instead (docs/13 §10.8).
 */

import { FieldsealError, type FieldContext, readHeader } from "@fieldseal/core";

import { tenantScope } from "../context.ts";
import { type Row, keyParam, storedBytes, tenantBytes } from "./cursor.ts";
import { Db, quote, quoteTable } from "./db.ts";
import type { FrontendClient } from "./define.ts";
import { errorCode, isDatabaseError } from "./encrypt.ts";
import type { Plan, TargetPlan } from "./plan.ts";
import { BackfillError } from "./procedure.ts";

/** What one value came to: its class, or a failure's error code. */
export type ValueResult = "written" | "current" | "null" | "anomalous" | { readonly failed: string };

/** PROCEDURE §7.3 step 2: a rotated envelope's key id is not the write key id the probe found for its context. */
export class KeyIdMismatch extends BackfillError {
  constructor(runId: string) {
    super(
      `run ${runId} stopped: an envelope this run rotated carries a key id other than the one this batch's ` +
        "encryption under the same context carried (PROCEDURE §7.2, §7.3 step 2). The batch was rolled back and " +
        "nothing was recorded for it; the run is still `running`. There are two causes. If a key version was " +
        "activated while this batch ran, nothing is wrong: `resume` reads the write key id again and carries on. " +
        "If the stop comes back on `resume` with no new version activated, the key provider's key id depends on " +
        "something the context does not carry, and no run could ever find a value current: abandon the run, or " +
        "resume it once the provider's key id depends on the context alone.",
    );
    this.name = "KeyIdMismatch";
  }
}

/**
 * §7.1's first two rows, from the stored bytes alone: `null`, `anomalous`, or `pending`, an envelope that is
 * `current` or rotated once the write key id is known. A reserved-version value (spec §3.4) is not an envelope to
 * `isCiphertext`, so it is `anomalous` and left as it is.
 */
export function rotateClass(
  row: Row,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): "null" | "anomalous" | "pending" {
  const stored = row.stored[i]!;
  if (stored.cls === "null") return "null";
  const blob = storedBytes(stored, target.decl.storage);
  return blob !== null && isCiphertext(blob) ? "pending" : "anomalous";
}

function isKeyUnavailable(e: unknown): boolean {
  return e instanceof FieldsealError && e.code === "KEY_UNAVAILABLE";
}

/**
 * The core call `fn`, and once more after an awaited `warm` of `ctx` if it raised `KEY_UNAVAILABLE`: the backfill
 * calls the core directly, outside the extension's L4 retry, and a provider that serves keys from a cache it fills
 * in `warm` would otherwise fail every value of a cold run (docs/13 §5, §10.8). A miss after the warm is the value's
 * failure. A provider with no `warm` misses twice.
 */
async function warmOnMiss<T>(client: FrontendClient, ctx: FieldContext, fn: () => T): Promise<T> {
  try {
    return fn();
  } catch (e) {
    if (!isKeyUnavailable(e)) throw e;
  }
  await client.internals.client.warm([ctx]);
  return fn();
}

/**
 * One batch's per-value rotation (§7.1 to §7.3), with its own probes: §7.2's write key id at most once per batch
 * for each distinct context, and never carried over from another batch, so a key version activated during the run
 * is picked up at the next batch. Prisma's context has no `rowId`, so a context is the column and the row's tenant.
 * A database error and §7.3 step 2's mismatch are not caught: the first aborts the batch (§5.2 step 6), the second
 * stops the process with the batch rolled back and nothing recorded (§7.4).
 */
export function rotateBatch(
  client: FrontendClient,
  db: Db,
  plan: Plan,
  runId: string,
): (row: Row, i: number, target: TargetPlan) => Promise<ValueResult> {
  const internals = client.internals;
  const core = internals.client;
  const isCiphertext = (b: Uint8Array): boolean => core.isCiphertext(b);
  const probes = new Map<string, Uint8Array | string>();

  /** §7.2: the key id a write under `ctx` carries, from an encryption of the empty plaintext, discarded. */
  const probe = async (ctx: FieldContext): Promise<Uint8Array | string> => {
    try {
      const header = readHeader(await warmOnMiss(client, ctx, () => core.encrypt(new Uint8Array(0), ctx)));
      return header === null ? "INTERNAL" : Buffer.from(header.keyId);
    } catch (e) {
      if (isDatabaseError(e)) throw e;
      return errorCode(e);
    }
  };

  const one = async (row: Row, target: TargetPlan, blob: Uint8Array): Promise<ValueResult> => {
    const header = readHeader(blob);
    if (header === null) return { failed: "INTERNAL" };
    const ctx = internals.buildContext(plan.model, target.decl, {}, "update", internals.contextOptions);
    const tenantId = ctx.tenantId ?? null;
    const key = `${target.columnUuid}:${tenantId === null ? "" : Buffer.from(tenantId).toString("hex")}`;
    let found = probes.get(key);
    if (found === undefined) {
      found = await probe(ctx);
      probes.set(key, found);
    }
    if (typeof found === "string") return { failed: found };
    if (header.suiteId === core.writeSuite && Buffer.from(header.keyId).equals(found)) return "current";
    let out: Uint8Array;
    try {
      // Step 1: the core's own rotate, under the row's context.
      out = await warmOnMiss(client, ctx, () => core.rotate(blob, ctx));
    } catch (e) {
      if (isDatabaseError(e)) throw e;
      return { failed: errorCode(e) };
    }
    // Step 2, through the core's header accessor (`isCiphertext` is true exactly when it returns a header).
    const written = readHeader(out);
    if (written === null) return { failed: "INTERNAL" };
    if (!Buffer.from(written.keyId).equals(found)) throw new KeyIdMismatch(runId);
    // Step 3: that row and column alone, in the column's storage form, as a bound parameter, in the batch's
    // transaction.
    const value = target.decl.storage === "base64" ? Buffer.from(out).toString("base64") : Buffer.from(out);
    const changed = await db.execute(
      `UPDATE ${quoteTable(plan.table)} SET ${quote(target.column)} = ? ` +
        `WHERE ${quote(plan.key.column)} = ${keyParam(db, plan.spec)}`,
      [value, row.key],
    );
    return changed === 1 ? "written" : { failed: "INTERNAL" };
  };

  const guarded = async (row: Row, target: TargetPlan, blob: Uint8Array): Promise<ValueResult> => {
    try {
      return await one(row, target, blob);
    } catch (e) {
      if (isDatabaseError(e) || e instanceof KeyIdMismatch) throw e;
      return { failed: errorCode(e) };
    }
  };

  return async (row, i, target) => {
    const kind = rotateClass(row, i, target, isCiphertext);
    if (kind !== "pending") return kind;
    const blob = storedBytes(row.stored[i]!, target.decl.storage)!;
    if (!target.decl.tenantBound) return await guarded(row, target, blob);
    // The row's own tenant, from the row's own column (§5.5). A tenant the process already had bound is never used.
    const tenant = plan.tenant === null ? null : tenantBytes(plan.tenant.kind, row.tenant);
    if (tenant === null) return { failed: "CONTEXT_UNAVAILABLE" };
    let result: ValueResult = { failed: "INTERNAL" };
    // The awaited form, so that every core call runs inside the scope (docs/13 §10.2).
    await tenantScope(tenant, async () => {
      result = await guarded(row, target, blob);
    });
    return result;
  };
}
