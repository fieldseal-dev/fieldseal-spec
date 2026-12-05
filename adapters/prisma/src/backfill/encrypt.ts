/**
 * The `encrypt` job's per-value logic (PROCEDURE §6, §7.4): classification from
 * stored bytes alone, the write through the adapter, and how an error is
 * recorded.
 */

import { FieldsealError } from "@fieldseal/core";

import { FieldsealNotSupported } from "../errors.ts";
import { FieldsealUnindexable } from "../unindexable.ts";
import { type Row, storedBytes } from "./cursor.ts";
import type { TargetPlan } from "./plan.ts";

export type ValueClass = "current" | "null" | "pending" | "anomalous";

/**
 * PROCEDURE §6.2's class of `row`'s value for its `i`th target, from the stored
 * bytes alone: no decrypt and no key. The one classifier: a run's batch and
 * `verify`'s census both call it, because §8 requires them to classify a row
 * identically. `twoColumn` is the shape the column is read in.
 */
export function classify(
  row: Row,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): ValueClass {
  const stored = row.stored[i]!;
  const twoColumn = target.source !== null;
  if (stored.cls !== "null") {
    const blob = storedBytes(stored, target.decl.storage);
    if (blob !== null && isCiphertext(blob)) return "current";
    // Two columns: the target holds something this tool did not put there. In
    // place: the legacy value.
    return twoColumn ? "anomalous" : "pending";
  }
  if (!twoColumn || row.sourceNull[i] === true) return "null";
  return "pending";
}

/** PROCEDURE §7.4: the codes a core error may be recorded under. */
const CORE_CODES = new Set([
  "KEY_UNAVAILABLE", "SUITE_NOT_ALLOWED", "AAD_MISMATCH", "TAG_INVALID", "COMMITMENT_INVALID",
  "UNKNOWN_FORMAT_VERSION", "NOT_CIPHERTEXT", "LENGTH_EXCEEDED", "SUITE_PROVISIONAL", "MODE_VIOLATION",
  "CONTEXT_LENGTH_EXCEEDED", "INVALID_ARGUMENT",
]);

/** PROCEDURE §7.4. Only ever a code: a message can carry a value. */
export function errorCode(e: unknown): string {
  // A value a blind index refuses (docs/09 §7.2). First: `FieldsealUnindexable` is a `FieldsealNotSupported`.
  if (e instanceof FieldsealUnindexable) return "INVALID_ARGUMENT";
  // The adapter's codec refusal (spec §3.6), on read or on write.
  if (e instanceof FieldsealNotSupported) return "RENDERING_REFUSED";
  if (e instanceof FieldsealError && CORE_CODES.has(e.code)) return e.code;
  return "INTERNAL";
}

interface PrismaLikeError {
  readonly name?: unknown;
  readonly code?: unknown;
  readonly meta?: { readonly driverAdapterError?: { readonly cause?: { readonly originalCode?: unknown } } };
}

/**
 * Prisma codes raised by the client before or after a statement, about the one value or the one request: never a
 * statement the database refused, so the transaction is intact and the batch carries on. `P2023` (inconsistent column
 * data: the result converter refused a stored value of the wrong storage class) is the one a SQLite BLOB column
 * holding text or a number raises on read (#251); the others are the client's input and output conversions.
 */
const CLIENT_SIDE_CODES: ReadonlySet<string> = new Set([
  "P2005", // a stored value invalid for the field's type, on read
  "P2006", // a value provided invalid for the field
  "P2007", // data validation
  "P2009", // query validation
  "P2012", // a required value missing
  "P2013", // a required argument missing
  "P2019", // input error
  "P2023", // inconsistent column data
  "P2033", // a number too large for the client's integer
]);

/**
 * Whether an error is the database's, which aborts the batch (§5.2 step 6, §5.4), and not the core's or the
 * adapter's about one value.
 *
 * The rule: an error is the database's unless it is positively the client's about one value. On Postgres a
 * statement the server refused aborts the whole transaction, so no later statement in the batch can run and the
 * batch must roll back and retry (§5.4); recording such an error as one value's failure would then fail every
 * following value for the same reason. So the database's, which abort the batch, are:
 *
 * - anything carrying a driver-adapter `originalCode` (`meta.driverAdapterError.cause.originalCode`): the driver or
 *   the database raised it, whatever Prisma's own code is (docs/13 §10.4: `SQLITE_BUSY` is `P2010` on a raw
 *   statement and `P1008` on a model operation);
 * - `P1xxx` (the connection, a timeout, `P1008` among them), `P2010` (a raw query failed), `P2024` (the pool),
 *   `P2028` (the transaction's own timeout or state) and `P2034` (a write conflict or deadlock);
 * - every other `P....` code and every other `PrismaClient...` error (engine, connection, initialization, an
 *   unknown request) that is not in `CLIENT_SIDE_CODES`.
 *
 * The client's, which Django also records as the one value's failure and goes on: the codes in `CLIENT_SIDE_CODES`
 * without a driver code, so no statement failed, and `PrismaClientValidationError` (Prisma refused the data before
 * any statement). A `P2025` (no row to update) is an update that changed no row, which Django records as `INTERNAL`,
 * and so is it.
 */
export function isDatabaseError(e: unknown): boolean {
  if (typeof e !== "object" || e === null) return false;
  const err = e as PrismaLikeError;
  const original = err.meta?.driverAdapterError?.cause?.originalCode;
  if (original !== undefined && original !== null && original !== "") return true;
  if (err.code === "P2025") return false;
  if (typeof err.code === "string" && /^P\d{4}$/.test(err.code)) return !CLIENT_SIDE_CODES.has(err.code);
  if (typeof err.name === "string" && err.name.startsWith("PrismaClient")) {
    return err.name !== "PrismaClientValidationError";
  }
  return false;
}

/** An `update` that matched no row (Prisma's `P2025`): Django's `updated != 1`. */
export function isRecordNotFound(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as PrismaLikeError).code === "P2025";
}
