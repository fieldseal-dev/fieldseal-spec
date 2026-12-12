/**
 * The legacy values of the two-column shape, by the ORM's ordinary read (PROCEDURE §6.3 step 1), with a value the
 * client cannot convert pinned on the one row and column that holds it (§5.2 step 6, §7.4, #420).
 *
 * On SQLite a column can hold a value of another storage class than its declared type (TEXT or a BLOB in an `Int`,
 * `BigInt` or `DateTime` column). Prisma's result conversion refuses it for the whole `findMany`: `P2023` ("Expected
 * an integer in column 'x', got string: …"), for a `BigInt` column holding text the `SyntaxError` of `BigInt()`
 * ("Cannot convert … to a BigInt"), and for a `Decimal` column holding text decimal.js's plain `Error` ("[DecimalError]
 * Invalid argument: …"), all raised on the client after the database returned the rows (measured, Prisma 7.10.1,
 * better-sqlite3). Each message quotes the stored value, so none is ever printed or kept: only a code is.
 */

import { isDatabaseError } from "./encrypt.ts";

/** A legacy value the client could not read: its §7.4 code stands where the value would. */
export class Unreadable {
  readonly code: string;
  constructor(code: string) {
    this.code = code;
  }
}

/** The prefix decimal.js, which Prisma's runtime bundles for `Decimal`, puts on every error it raises. */
const DECIMAL_ERROR = "[DecimalError] ";

type Finder = {
  findMany(args: unknown): Promise<Record<string, unknown>[]>;
  findUnique(args: unknown): Promise<Record<string, unknown> | null>;
};

/**
 * PROCEDURE §7.4's `RENDERING_REFUSED` for a read: a conversion of a fetched value made on the client, which leaves the
 * transaction usable. `P2023` (inconsistent column data) and `P2005` (a stored value invalid for the field's type)
 * without a driver code, the `SyntaxError` and `RangeError` JavaScript's `BigInt()` and number conversions raise
 * inside the result mapper, and the plain `Error` decimal.js raises for a `Decimal` column holding text, known by its
 * message's `[DecimalError] ` prefix alone (the rest quotes the value, and is never read). Anything else a one-column
 * read raises without the database is an error this frontend cannot tell is a refusal of the value, and is `INTERNAL`
 * (#418).
 */
export function isConversionRefusal(e: unknown): boolean {
  if (e instanceof SyntaxError || e instanceof RangeError) return true;
  if (e instanceof Error && e.message.startsWith(DECIMAL_ERROR)) return true;
  if (typeof e !== "object" || e === null || isDatabaseError(e)) return false;
  const code = (e as { code?: unknown }).code;
  return code === "P2023" || code === "P2005";
}

/**
 * The legacy `fields` of the rows whose keys are `keys` (each as its text and as the value Prisma's `where` takes),
 * keyed by the key's text. One `findMany` for the batch; if the client cannot convert what it returned, each row is
 * read again alone, and a row that fails alone is read one field at a time, so that an unreadable value is an
 * `Unreadable` in its own row and field and every other value is read. A database error aborts the batch (§5.4): it
 * is thrown, at whichever read raised it.
 */
export async function readLegacy(
  finder: Finder,
  keyField: string,
  keys: readonly { readonly text: string; readonly value: unknown }[],
  fields: readonly string[],
): Promise<Map<string, Record<string, unknown>>> {
  const out = new Map<string, Record<string, unknown>>();
  if (fields.length === 0 || keys.length === 0) return out;
  const select = (names: readonly string[]) => ({ [keyField]: true, ...Object.fromEntries(names.map((f) => [f, true])) });
  try {
    const found = await finder.findMany({ where: { [keyField]: { in: keys.map((k) => k.value) } }, select: select(fields) });
    for (const record of found) out.set(String(record[keyField]), record);
    return out;
  } catch (e) {
    if (isDatabaseError(e)) throw e;
  }
  for (const key of keys) {
    const where = { [keyField]: key.value };
    try {
      const record = await finder.findUnique({ where, select: select(fields) });
      if (record !== null) out.set(key.text, record);
      continue;
    } catch (e) {
      if (isDatabaseError(e)) throw e;
    }
    const record: Record<string, unknown> = { [keyField]: key.value };
    let gone = false;
    for (const field of fields) {
      try {
        const one = await finder.findUnique({ where, select: select([field]) });
        if (one === null) {
          gone = true;
          break;
        }
        record[field] = one[field];
      } catch (e) {
        if (isDatabaseError(e)) throw e;
        record[field] = new Unreadable(isConversionRefusal(e) ? "RENDERING_REFUSED" : "INTERNAL");
      }
    }
    // Deleted between the reads: as absent as it would be from the batch's `findMany`.
    if (!gone) out.set(key.text, record);
  }
  return out;
}
