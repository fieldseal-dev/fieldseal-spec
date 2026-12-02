/**
 * The one blind-index derivation: the write path calls it for every sibling it
 * stores, and the backfill frontend (`backfill/`, through `internals.ts`) calls
 * the same function to rebuild one, so there is one derivation and not a copy
 * (docs/13 §10.3 item 3).
 */

import type { FieldContext, Fieldseal } from "@fieldseal/core";

import { toBytes } from "./codec.ts";
import { type ContextOptions, indexContext } from "./context.ts";
import type { EncryptedFieldDecl, IndexFieldDecl } from "./fieldmap.ts";
import { unindexableError } from "./unindexable.ts";

export function deriveIndex(
  client: Fieldseal,
  idx: IndexFieldDecl,
  encDecl: EncryptedFieldDecl,
  written: unknown,
  fieldCtx: FieldContext,
  label: string,
  opts: ContextOptions,
): Uint8Array {
  // §7.1/G16 part A: pass the *string*, never its encoding. TextEncoder
  // substitutes U+FFFD for an unpaired surrogate, so a caller who encodes
  // first has already collapsed two distinct values into one before the core
  // is entered -- the exact false match the refusal exists to prevent.
  // `as: "string"` only: a decimal arrives as a JS string too, and its index
  // operand is its canonical §3.6 bytes, as in rewrite.ts's operandOf.
  const operand =
    encDecl.valueType === "string" && typeof written === "string"
      ? written
      : toBytes(written, encDecl, label);
  try {
    return client.blindIndex(operand, indexContext(fieldCtx, idx.indexId, opts));
  } catch (e) {
    throw unindexableError(e, label, encDecl.noun, operand, idx.normalize);
  }
}
