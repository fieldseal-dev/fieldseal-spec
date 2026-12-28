/**
 * The read pass (pipeline step 7) -- decrypt declared columns in the result.
 *
 * On the *awaited result*, not through `result.compute`: a computed field
 * cannot be used in `where` or `orderBy` and cannot replace a stored value
 * (`docs/04` §3), so the `result` component cannot carry the read path.
 *
 * Because `select` / `include` cannot be mutated by an extension, there is no
 * hidden-column problem for values -- the ciphertext lives in the field's own
 * column, so a projection that asked for the field got it. But **index sibling
 * columns do appear in results**, and application code that starts depending on
 * index bytes is depending on something spec §7.8 forbids changing and §7.4
 * guarantees collides. They are stripped unless `exposeIndexColumns` is set --
 * with one exception: a `groupBy` key. Grouping by the index column is the
 * documented alternative to grouping by the encrypted one (`reject.ts`,
 * `docs/13` §4), and a group with its key stripped is a count of nothing
 * (#485). The caller named the column in `by`, so the key is what they asked
 * for, not something they came to depend on by accident.
 */

import type { Fieldseal } from "@fieldseal/core";

import { fromBytes, fromColumn } from "../codec.ts";
import { buildContext, type ContextOptions } from "../context.ts";
import { FieldsealConfigurationError } from "../errors.ts";
import { relationTarget, type ResolvedMap, type ResolvedModel } from "../fieldmap.ts";
import type { Journal } from "../journal.ts";
import { nameTenantFilter } from "../tenantlookup.ts";

export interface ReadCtx {
  readonly client: Fieldseal;
  readonly map: ResolvedMap;
  readonly operation: string;
  readonly rootArgs: unknown;
  readonly context: ContextOptions;
  readonly exposeIndexColumns: boolean;
  /** Every mutation below is recorded before it is applied -- `journal.ts`. */
  readonly journal: Journal;
  /**
   * Reported per value the core passed through (spec §10.3); never in strict.
   * The extension wraps the user's hook (#298), so a throwing or rejecting
   * hook never fails a read the core already counted.
   */
  readonly onPlaintextRead?: ((model: string, field: string) => void) | undefined;
  /**
   * The models whose rows a lookup on a `tenant_bound` field chose (#556). A
   * decrypt that fails in such a row, or in a relation read under it, names the
   * tenant filter.
   */
  readonly tenantLookups?: ReadonlySet<string> | undefined;
}

/** Decrypt in place, recursing through `include`d relations. */
export function applyReads(model: ResolvedModel, result: unknown, ctx: ReadCtx): unknown {
  return readNode(model, result, ctx, groupByKeys(ctx), false);
}

/**
 * The index columns a `groupBy` names in `by`, kept in each group (#485).
 * Empty for every other operation. Only the root model can carry them: a
 * `groupBy` has no `include` or `select`, so no nested row reaches the pass.
 */
function groupByKeys(ctx: ReadCtx): ReadonlySet<string> {
  if (ctx.operation !== "groupBy" || !isRecord(ctx.rootArgs)) return EMPTY;
  const by = ctx.rootArgs["by"];
  const names = (Array.isArray(by) ? by : [by]).filter(
    (f): f is string => typeof f === "string",
  );
  return names.length === 0 ? EMPTY : new Set(names);
}

const EMPTY: ReadonlySet<string> = new Set();

function readNode(
  model: ResolvedModel,
  result: unknown,
  ctx: ReadCtx,
  keep: ReadonlySet<string>,
  underLookup: boolean,
): unknown {
  if (Array.isArray(result)) {
    for (const row of result) readNode(model, row, ctx, keep, underLookup);
    return result;
  }
  if (!isRecord(result)) return result;
  const looked = underLookup || ctx.tenantLookups?.has(model.model) === true;

  for (const enc of model.encrypted) {
    if (!(enc.field in result)) continue;
    const stored = result[enc.field];
    if (stored === null || stored === undefined) continue;

    let envelope = fromColumn(stored, enc);
    if (envelope === null) {
      // The stored value's JS type contradicts the declaration (raw bytes on a
      // base64 column, or the reverse). Passing it through would hand the
      // caller the stored representation as if it were the value -- in every
      // read mode, including strict. Misconfiguration is refused, not served.
      throw new FieldsealConfigurationError(
        `${model.model}.${enc.field}: the stored value is ` +
          `${stored instanceof Uint8Array ? "raw bytes" : `a ${typeof stored}`} but ` +
          `the declaration says storage: "${enc.storage}". Either the schema's ` +
          `storage: annotation changed after rows were written, or the column ` +
          `holds data this adapter did not write. Fix the declaration, or ` +
          `migrate the column; the mismatch is refused rather than returned.`,
      );
    }

    // A base64 column holding a legacy *plaintext* row -- the migration case
    // base64 storage exists for -- must reach the core as the stored string's
    // own bytes. Decoding it as base64 first would mangle the value before the
    // core's read-mode policy (spec §10.3) ever sees it: strict must raise
    // NOT_CIPHERTEXT and permissive must return the actual value, and both
    // judgements are the core's to make, not this visitor's.
    if (enc.storage === "base64" && !ctx.client.isCiphertext(envelope)) {
      // fromColumn already proved `stored` is a string on a base64 column.
      envelope = Buffer.from(stored as string, "utf8");
    }

    const fieldCtx = buildContext(model, enc, ctx.rootArgs, ctx.operation, ctx.context);
    let plain: Uint8Array;
    try {
      plain = ctx.client.decrypt(envelope, fieldCtx);
    } catch (e) {
      if (looked && enc.tenantBound) nameTenantFilter(e);
      throw e;
    }

    // The per-field form of the core's plaintext-read count (spec §10.3): model
    // and field, never the value. It fires at the core's own point, so the two
    // agree read for read (#293). Once `decrypt` has returned, a non-envelope
    // operand is exactly the core's pass-through branch: `strict` raised
    // NOT_CIPHERTEXT, a reserved version raised UNKNOWN_FORMAT_VERSION, and a
    // read `buildContext` refused never reached the core -- none of them
    // counted. It fires before the codec renders the value, as the core counts
    // before the adapter sees it, so a passed-through value the codec then
    // refuses is still a plaintext read. A successful strict read is always an
    // envelope, so strict skips the second recognition.
    // The recognition is also what words a codec refusal: a passed-through
    // value was never decrypted (#299). Strict never passes one through, so it
    // skips the recognition.
    const passedThrough =
      ctx.client.readMode !== "strict" && !ctx.client.isCiphertext(envelope);
    if (passedThrough && ctx.onPlaintextRead !== undefined) {
      ctx.onPlaintextRead(model.model, enc.field);
    }

    ctx.journal.set(
      result,
      enc.field,
      fromBytes(plain, enc, `${model.model}.${enc.field}`, passedThrough),
    );
  }

  if (!ctx.exposeIndexColumns) {
    for (const idx of model.indexes) {
      if (idx.field in result && !keep.has(idx.field)) ctx.journal.remove(result, idx.field);
    }
  }

  // A relation target the map does not carry is refused, not skipped: only a
  // stale or edited map can miss, and skipping would hand the caller raw
  // envelope bytes for that model's columns as if they were values.
  for (const rel of model.relations) {
    const nested = result[rel.field];
    if (nested === null || nested === undefined) continue;
    readNode(relationTarget(ctx.map, model, rel), nested, ctx, EMPTY, looked);
  }

  return result;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}
