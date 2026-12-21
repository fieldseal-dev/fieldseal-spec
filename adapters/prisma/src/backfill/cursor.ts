/**
 * The cursor and the batch's select (PROCEDURE §5.1, §5.2 step 4), and how a
 * stored value is read (docs/13 §10.4, *Reading stored bytes on SQLite*).
 *
 * Keyset pagination over the primary key, ascending; never `OFFSET`. Ordering
 * and comparison are the database's: the cursor is only ever compared by the
 * database that produced it.
 *
 * **Stored values are never read through the driver's typing.** The SQLite
 * adapter types a raw result by the column's declared type, not by the value's
 * storage class, which silently turns a TEXT value in a BLOB column into
 * different bytes, fails the query on an INTEGER there, and rounds an integer
 * key past 2^53. So on SQLite the select reads `typeof()` and `hex()` of every
 * target, index and tenant column, and `CAST(key AS TEXT)` for an integer key.
 * `hex()` of an INTEGER or REAL is the hex of its text form, so the digits are
 * exact. On Postgres a `bytea` reads as a `Uint8Array` and a `text` as a
 * string, both exact.
 */

import { Db, quote, quoteTable } from "./db.ts";
import { BackfillError } from "./procedure.ts";

/** §5.1's key types (`int`, `uuid`, `text`) and §5.5's tenant types (adding `binary`). */
export type KeyKind = "int" | "uuid" | "text";
export type TenantKind = "text" | "binary" | "int" | "uuid";

/** A stored value, with the storage class it had. */
export type Stored =
  | { readonly cls: "null" }
  | { readonly cls: "integer" | "real" | "text" | "blob" | "other"; readonly bytes: Uint8Array };

const NULL: Stored = { cls: "null" };

export function storedFromSqlite(typeName: unknown, hex: unknown): Stored {
  switch (typeName) {
    case "integer":
    case "real":
    case "text":
    case "blob":
      return { cls: typeName, bytes: Buffer.from(String(hex ?? ""), "hex") };
    default:
      return NULL;
  }
}

export function storedFromPostgres(value: unknown): Stored {
  if (value === null || value === undefined) return NULL;
  if (value instanceof Uint8Array) return { cls: "blob", bytes: Buffer.from(value) };
  if (typeof value === "string") return { cls: "text", bytes: Buffer.from(value, "utf8") };
  if (typeof value === "bigint" || (typeof value === "number" && Number.isInteger(value))) {
    return { cls: "integer", bytes: Buffer.from(String(value), "ascii") };
  }
  if (typeof value === "number") return { cls: "real", bytes: Buffer.from(String(value), "ascii") };
  return { cls: "other", bytes: new Uint8Array() };
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * `T` of PROCEDURE §6.2: the stored value as bytes, base64 decoded where the
 * column's storage is base64. `null` means "not an envelope whatever it is": a
 * value of another storage class than its column's (§5.5, #251), or a base64
 * value that does not decode. Decoding is strict, as the procedure's is (#245),
 * and the result only ever feeds `isCiphertext`.
 */
export function storedBytes(stored: Stored, storage: "binary" | "base64"): Uint8Array | null {
  if (stored.cls === "null") return null;
  if (storage === "base64") {
    if (stored.cls !== "text") return null;
    const text = Buffer.from(stored.bytes).toString("utf8");
    return BASE64.test(text) ? Buffer.from(text, "base64") : null;
  }
  return stored.cls === "blob" ? stored.bytes : null;
}

const UUID_TEXT = /^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$/;
/** The largest value a 64-bit signed integer column holds: SQLite's INTEGER, Postgres's BIGINT. */
const INT64_MAX = 2n ** 63n - 1n;

/** A UUID in §5.1's rendering: lowercase, hyphenated, 36 characters. */
function canonicalUuid(text: string): string {
  const h = text.replaceAll("-", "").toLowerCase();
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * The `tenant_id` of PROCEDURE §5.5's table, from a stored value. `null` means
 * the row has no tenant, and the caller records `CONTEXT_UNAVAILABLE`: NULL; a
 * stored value that is not of the column's type (SQLite keeps a value's old
 * storage class after a column's type changes, and coercing it would bind a
 * tenant nobody has); and an empty text or binary value, which a provider may
 * map to the same key scope as no tenant at all.
 */
export function tenantBytes(kind: TenantKind, stored: Stored | null): Uint8Array | null {
  if (stored === null || stored.cls === "null") return null;
  switch (kind) {
    case "binary":
      return stored.cls === "blob" && stored.bytes.length > 0 ? stored.bytes : null;
    case "text":
      return stored.cls === "text" && stored.bytes.length > 0 ? stored.bytes : null;
    case "int":
      return stored.cls === "integer" ? stored.bytes : null;
    case "uuid": {
      if (stored.cls !== "text") return null;
      const text = Buffer.from(stored.bytes).toString("utf8");
      return UUID_TEXT.test(text) ? Buffer.from(canonicalUuid(text), "ascii") : null;
    }
  }
}

/**
 * A `clear` run's tenant, as the operator gave it, for the tenant column's §5.5 type (PROCEDURE §14.2), with Django's
 * refusals in Django's words. Returns the tenant's `tenant_id` bytes, as `tenantBytes` renders a row's, and the value
 * the prefilter binds.
 *
 * `binary` takes hex (`--scope-hex`), every other type text (`--scope`). An `int` must be in §5.1's rendering, and a
 * `uuid` in one of the two forms §5.5 takes, so that what the operator typed is the tenant the rows' tenant column
 * renders to, and not a near one.
 */
export function scopeValue(
  kind: TenantKind,
  text: string | null,
  hexText: string | null,
  options: { readonly refuseOutsideInt64?: boolean } = {},
): { readonly bytes: Uint8Array; readonly param: string | Buffer } {
  let stored: Stored;
  let param: string | Buffer;
  if (kind === "binary") {
    if (hexText === null || text !== null) {
      throw new BackfillError(
        "the tenant column is binary: give the tenant as hex with --scope-hex, not --scope (PROCEDURE §5.5, §14.2).",
      );
    }
    // Python's `bytes.fromhex`, as Django's reads it: pairs of hex digits, with whitespace allowed between pairs.
    if (!/^\s*(?:[0-9a-fA-F]{2}\s*)*$/.test(hexText)) throw new BackfillError("--scope-hex is not hexadecimal.");
    param = Buffer.from(hexText.replace(/\s/g, ""), "hex");
    stored = { cls: "blob", bytes: param };
  } else {
    if (text === null || hexText !== null) {
      throw new BackfillError(
        `the tenant column is ${kind}: give the tenant with --scope, not --scope-hex (PROCEDURE §5.5, §14.2).`,
      );
    }
    param = text;
    if (kind === "int") {
      if (!/^-?(?:0|[1-9][0-9]*)$/.test(text) || text === "-0") {
        throw new BackfillError(
          "--scope: the tenant column is int, and the tenant must be written in decimal, with a leading - for a " +
            "negative value and no leading zeros or spaces (PROCEDURE §5.1, §5.5).",
        );
      }
      // No row holds an integer outside 64 bits, so no row is in such a scope. A run is refused here, before its run
      // row: past it, SQLite's CAST clamps the value to the nearest 64-bit integer, so the prefilter lets another tenant
      // through, and Postgres's CAST to BIGINT raises on every batch's select (docs/13 §10.8). The check takes no
      // prefilter, so it reaches no CAST, and reports that no row is in the scope (PROCEDURE §14.5, BF-56).
      const n = BigInt(text);
      if (options.refuseOutsideInt64 === true && (n > INT64_MAX || n < -INT64_MAX - 1n)) {
        throw new BackfillError(
          "--scope: the tenant column is int, and the tenant is outside the 64-bit range, so no row can hold it " +
            "(PROCEDURE §14.2). Nothing was written.",
        );
      }
      stored = { cls: "integer", bytes: Buffer.from(text, "ascii") };
    } else if (kind === "uuid") {
      if (!UUID_TEXT.test(text)) {
        throw new BackfillError(
          "--scope: the tenant column is uuid, and the tenant must be 32 hex digits or the hyphenated form " +
            "(PROCEDURE §5.5).",
        );
      }
      param = canonicalUuid(text);
      stored = { cls: "text", bytes: Buffer.from(param, "ascii") };
    } else {
      stored = { cls: "text", bytes: Buffer.from(text, "utf8") };
    }
  }
  const bytes = tenantBytes(kind, stored);
  if (bytes === null) {
    throw new BackfillError(
      "the tenant is empty. A row whose tenant column is empty has no tenant (PROCEDURE §5.5), so no scope is that " +
        "tenant.",
    );
  }
  return { bytes, param };
}

/** One key value in §5.1's encoding, from the database's text rendering of it. */
export function encode(kind: KeyKind, text: string): string {
  if (kind === "int") return BigInt(text).toString();
  if (kind === "uuid") return canonicalUuid(text);
  return text;
}

/**
 * `cursor_value` / `row_key`: a JSON array of strings, one per key column, written as Django's `json.dumps([...])`
 * writes it, so that the two frontends' state rows are byte-identical for one key and a run is resumable across
 * them. Python's default is `ensure_ascii=True`: every character outside 0x20-0x7E becomes `\uXXXX` in lower-case
 * hex, an astral one as a surrogate pair (a JS string already holds those as two code units). `JSON.stringify` has
 * the same escapes for the controls and the quote and the backslash, and leaves DEL (0x7F) and everything above it as
 * it is, which is all that remains to escape. A one-element array has no separator to differ in.
 */
export function encodeKey(kind: KeyKind, text: string): string {
  return JSON.stringify([encode(kind, text)]).replace(
    /[\u007f-\uffff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

export function decodeKey(text: string): string {
  const parsed: unknown = JSON.parse(text);
  if (!Array.isArray(parsed) || parsed.length !== 1 || typeof parsed[0] !== "string") {
    throw new BackfillError(
      "the stored cursor is not a one-column key. This frontend takes a single-column primary key (PROCEDURE §5.1).",
    );
  }
  return parsed[0];
}

/**
 * On SQLite, a condition on a two-column legacy column that holds when its value is stored in a way its Prisma type's
 * ordinary read (PROCEDURE §6.3 step 1) does not take exactly, or null for a type whose read is always exact or refuses
 * (#435). SQLite keeps whatever storage class a value was written in, and for these Prisma's result conversion reads a
 * value as another one, with no error (measured, Prisma 7.10.1, better-sqlite3):
 *
 * - `Int`, `BigInt` (an INTEGER column): a REAL reads as its integer part (`12.5` as `12`); the empty text as `0`;
 *   the text `'0x10'` as `16`. Only an integer is exact: SQLite stores a REAL with no fraction, and text that is an
 *   integer, as an integer in such a column, so any other class is a value that is not one. This also refuses a
 *   REAL too large to be stored as an integer that would read back exactly, such as `1e20`; Prisma never writes one.
 * - `Float` (a REAL column): the empty text reads as `0`. SQLite stores every number as a REAL there, so only a REAL
 *   is exact.
 * - `Boolean`: an integer other than 0 or 1 reads as `false`, as does a REAL; a BLOB reads as `true`, or as `false`
 *   when it is empty or all zero bytes. Exact are the integers 0 and 1 and the texts `true`, `false`, `TRUE` and
 *   `FALSE`, which read as the value they spell; every other text is refused by the read itself.
 * - `DateTime`: a REAL reads as a count of milliseconds truncated to an integer (`12.5` as 12 ms). An integer is read
 *   as milliseconds exactly. Text is parsed as a date with millisecond precision, which reads some text as another
 *   instant: a fraction past the millisecond is dropped (`05.678123` as `05.678`, as Python and Django write a
 *   DATETIME), and a day the month does not have rolls over (`2020-02-30` as `2020-03-01`). So text is taken only
 *   when it starts with a `YYYY-MM-DD` that is a real day and has no non-zero digit past the third of its fraction;
 *   the fraction, when there is one, starts at the 20th character, as in every layout Prisma parses. Any other text
 *   is refused here, including some the read would take exactly (`2020-01`, an expanded year) or refuse itself.
 *
 * `String`, `Decimal` and `Bytes` read every class exactly or refuse it. A value this condition holds for is the
 * value's `RENDERING_REFUSED` (§7.4), as a value the read itself refuses is (#420): the read is the ORM's own, and
 * the condition is in the batch's select, so no second read is made.
 */
export function legacyRefusedSql(prismaType: string | null, column: string): string | null {
  const is = (cls: string) => `typeof(${column}) = '${cls}'`;
  switch (prismaType) {
    case "Int":
    case "BigInt":
      return `${column} IS NOT NULL AND NOT ${is("integer")}`;
    case "Float":
      return `${column} IS NOT NULL AND NOT ${is("real")}`;
    case "Boolean":
      return (
        `${column} IS NOT NULL AND NOT ((${is("integer")} AND ${column} IN (0, 1)) OR ` +
        `(${is("text")} AND ${column} IN ('true', 'false', 'TRUE', 'FALSE')))`
      );
    case "DateTime": {
      // The fraction's digit run: from the 21st character to the first non-digit (the zone, or the end).
      const fractionDigits = `(length(substr(${column}, 21)) - length(ltrim(substr(${column}, 21), '0123456789')))`;
      return (
        `${is("real")} OR (${is("text")} AND (` +
        `NOT ${column} GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*' OR ` +
        `date(substr(${column}, 1, 10)) IS NOT substr(${column}, 1, 10) OR ` +
        `(substr(${column}, 20, 1) = '.' AND ${fractionDigits} > 3 AND ` +
        `rtrim(substr(${column}, 24, ${fractionDigits} - 3), '0') <> '')))`
      );
    }
    default:
      return null;
  }
}

/**
 * On Postgres, the condition on a two-column legacy column that holds when its value is one the catalog check refuses
 * (#456), or null where it refuses none. `mismatch`: the column's type is not one the field's Prisma type reads as
 * itself (`legacytypes.ts`), so every non-NULL value is refused, the ones Prisma would happen to read correctly
 * included. `microseconds`: a `DateTime` over a `timestamp` or `timestamptz` finer than the millisecond, which Prisma
 * reads to the millisecond and truncates with no error (`03:04:05.678123` as `03:04:05.678`); a value with a non-zero
 * digit past the millisecond is refused.
 */
export function legacyRefusedPgSql(refusal: "mismatch" | "microseconds" | null, column: string): string | null {
  switch (refusal) {
    case "mismatch":
      return `${column} IS NOT NULL`;
    case "microseconds":
      return `${column} IS NOT NULL AND ${column} <> date_trunc('milliseconds', ${column})`;
    default:
      return null;
  }
}

/** What a select needs to know of a plan. */
export interface SelectSpec {
  readonly table: { readonly name: string; readonly schema: string | null };
  readonly key: { readonly column: string; readonly kind: KeyKind; readonly sqlType: string | null };
  readonly targets: readonly {
    readonly column: string;
    readonly storage: "binary" | "base64";
    readonly sourceColumn: string | null;
    /** The legacy column's Prisma type, for `legacyRefusedSql` (#435); null in place. */
    readonly sourceType?: string | null;
    /**
     * On Postgres, what the catalog check found of the legacy column (#456): `mismatch` refuses each non-NULL value,
     * `microseconds` each value with a non-zero digit past the millisecond. Null or absent: nothing is refused.
     */
    readonly sourceRefusal?: "mismatch" | "microseconds" | null;
    /** A `reindex` run's target index column, read as a stored value (PROCEDURE §13.2); null otherwise. */
    readonly indexColumn?: string | null;
    /** A `clear` run's index columns, one per declared index, read as stored values (PROCEDURE §14.1). */
    readonly clearColumns?: readonly string[];
  }[];
  readonly tenant: { readonly column: string; readonly kind: TenantKind } | null;
  /**
   * A `clear` run's prefilter (PROCEDURE §14.2): a condition on the tenant column, with its one parameter, that the
   * batch's select adds. A speed-up only: membership is `inScope`'s byte comparison. Null for every other job, and for
   * a `clear` run over every row.
   */
  readonly where?: { readonly sql: string; readonly params: readonly unknown[] } | null;
}

export interface Row {
  /** The key, in §5.1's encoding (the text, not the JSON array). */
  readonly key: string;
  /** The stored value of each target column. */
  readonly stored: readonly Stored[];
  /** For each target, whether its legacy source column is NULL (null when the target is in place). */
  readonly sourceNull: readonly (boolean | null)[];
  /**
   * For each target, whether its legacy value is one its Prisma type's ordinary read does not take exactly: on SQLite
   * by its storage class (`legacyRefusedSql`, #435); on Postgres any non-NULL value of a column of another type than
   * the field's, and a value with a digit past the millisecond under a `DateTime` (`legacyRefusedPgSql`, #456). Always
   * false in place.
   */
  readonly legacyRefused: readonly boolean[];
  /** The stored value of the tenant column, or null when the run has none. */
  readonly tenant: Stored | null;
  /** For each target, the stored value of its target index column (`reindex`), or null when it has none. */
  readonly index: readonly (Stored | null)[];
  /** For each target, the stored values of its `clear` index columns, in `clearColumns`' order; empty otherwise. */
  readonly cleared: readonly (readonly Stored[])[];
}

/** The key as a parameter of the select's `key > ?`, and of an `UPDATE`'s `key = ?`. A string, never a `number` (docs/13 §10.4). */
export function keyParam(db: Db, spec: SelectSpec): string {
  if (db.dialect === "sqlite") return "?";
  if (spec.key.kind === "int") return "CAST(? AS BIGINT)";
  if (spec.key.kind === "uuid") return "CAST(? AS UUID)";
  return "?";
}

/**
 * Up to `limit` rows with key greater than `after`, in key order. With `lock`,
 * the rows are locked against concurrent writers until commit where the
 * database has `SELECT ... FOR UPDATE`, and locked rows are waited for, never
 * skipped; on SQLite the transaction's write lock, taken by the claim, is the
 * lock (§5.2 step 4).
 */
export async function selectBatch(
  db: Db,
  spec: SelectSpec,
  options: {
    readonly after: string | null;
    readonly limit: number;
    readonly lock: boolean;
    /** Add the spec's prefilter, where it has one (default). `clear --check` selects without it (§14.5). */
    readonly prefilter?: boolean;
  },
): Promise<Row[]> {
  return await select(db, spec, { ...options, only: null });
}

/**
 * The one row whose key is `key`, read as a batch reads it, or null when there is none. The sample check re-reads
 * a sampled row with it (PROCEDURE §13.5).
 */
export async function selectRow(db: Db, spec: SelectSpec, key: string): Promise<Row | null> {
  return (await select(db, spec, { after: null, limit: 1, lock: false, only: [key] }))[0] ?? null;
}

/**
 * The rows whose keys are `keys`, read as a batch reads them, in key order; a key with no row has none. `verify`'s
 * sample re-reads a chunk of sampled rows with it (PROCEDURE §8).
 */
export async function selectRows(db: Db, spec: SelectSpec, keys: readonly string[]): Promise<Row[]> {
  if (keys.length === 0) return [];
  return await select(db, spec, { after: null, limit: keys.length, lock: false, only: keys });
}

async function select(
  db: Db,
  spec: SelectSpec,
  options: {
    readonly after: string | null;
    readonly limit: number;
    readonly lock: boolean;
    readonly only: readonly string[] | null;
    readonly prefilter?: boolean;
  },
): Promise<Row[]> {
  const sqlite = db.dialect === "sqlite";
  const stored = (alias: string, column: string): string =>
    sqlite
      ? `typeof(${quote(column)}) AS ${quote(`t_${alias}`)}, hex(${quote(column)}) AS ${quote(`h_${alias}`)}`
      : `${quote(column)} AS ${quote(`v_${alias}`)}`;
  const keyColumn = quote(spec.key.column);
  const select = [
    `${spec.key.kind === "text" ? keyColumn : `CAST(${keyColumn} AS TEXT)`} AS ${quote("k")}`,
  ];
  spec.targets.forEach((t, i) => {
    select.push(stored(`c${String(i)}`, t.column));
    if (t.sourceColumn !== null) {
      select.push(`CASE WHEN ${quote(t.sourceColumn)} IS NULL THEN 1 ELSE 0 END AS ${quote(`s${String(i)}`)}`);
      const refused = sqlite
        ? legacyRefusedSql(t.sourceType ?? null, quote(t.sourceColumn))
        : legacyRefusedPgSql(t.sourceRefusal ?? null, quote(t.sourceColumn));
      if (refused !== null) select.push(`CASE WHEN ${refused} THEN 1 ELSE 0 END AS ${quote(`r${String(i)}`)}`);
    }
    if (t.indexColumn !== undefined && t.indexColumn !== null) select.push(stored(`x${String(i)}`, t.indexColumn));
    (t.clearColumns ?? []).forEach((c, j) => select.push(stored(`z${String(i)}_${String(j)}`, c)));
  });
  if (spec.tenant !== null) select.push(stored("tenant", spec.tenant.column));
  let sql = `SELECT ${select.join(", ")} FROM ${quoteTable(spec.table)}`;
  const params: unknown[] = [];
  const conditions: string[] = [];
  if (options.only !== null) {
    conditions.push(`${keyColumn} IN (${options.only.map(() => keyParam(db, spec)).join(", ")})`);
    params.push(...options.only);
  } else if (options.after !== null) {
    conditions.push(`${keyColumn} > ${keyParam(db, spec)}`);
    params.push(options.after);
  }
  const where = options.prefilter === false ? null : (spec.where ?? null);
  if (where !== null) {
    conditions.push(`(${where.sql})`);
    params.push(...where.params);
  }
  if (conditions.length > 0) sql += ` WHERE ${conditions.join(" AND ")}`;
  sql += ` ORDER BY ${keyColumn} LIMIT ${String(Math.trunc(options.limit))}`;
  if (options.lock && db.dialect === "postgres") sql += " FOR UPDATE";
  const read = (r: Record<string, unknown>, alias: string): Stored =>
    sqlite ? storedFromSqlite(r[`t_${alias}`], r[`h_${alias}`]) : storedFromPostgres(r[`v_${alias}`]);
  return (await db.query(sql, params)).map((r) => ({
    key: encode(spec.key.kind, String(r["k"])),
    stored: spec.targets.map((_, i) => read(r, `c${String(i)}`)),
    sourceNull: spec.targets.map((t, i) => (t.sourceColumn === null ? null : Number(r[`s${String(i)}`]) === 1)),
    legacyRefused: spec.targets.map((_, i) => Number(r[`r${String(i)}`] ?? 0) === 1),
    tenant: spec.tenant === null ? null : read(r, "tenant"),
    index: spec.targets.map((t, i) =>
      t.indexColumn === undefined || t.indexColumn === null ? null : read(r, `x${String(i)}`),
    ),
    cleared: spec.targets.map((t, i) => (t.clearColumns ?? []).map((_, j) => read(r, `z${String(i)}_${String(j)}`))),
  }));
}

/** Whether the table has a row at all (§9 item 1). */
export async function tableHasRows(db: Db, table: SelectSpec["table"]): Promise<boolean> {
  return (await db.query(`SELECT 1 AS one FROM ${quoteTable(table)} LIMIT 1`)).length > 0;
}
