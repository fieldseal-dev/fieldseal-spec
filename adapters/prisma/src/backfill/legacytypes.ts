/**
 * The legacy column's type, on Postgres (PROCEDURE §6.3 step 1, BF-68; maintainer, 2026-12-16, #456): a legacy field
 * whose Prisma type is not its column's database type is refused, not parsed.
 *
 * Prisma reads a column by the field's Prisma type, whatever the column holds, and for a column of another type its
 * read can return another value with no error (measured, Prisma 7.10.1, `@prisma/adapter-pg`, Postgres 16): an `Int`
 * over `text` reads `'12.5'` as 12, `''` as 0 and `'0x10'` as 16; over `numeric(10,2)` it reads 12.5 as 12; a `Boolean`
 * over `integer` reads 2 as false; a `Float` over `text` reads `''` as 0; a `DateTime` over `text` drops microseconds
 * and rolls `2020-02-30` over to March 1, and over `timetz` drops the offset. So at start each legacy column's type is
 * compared, through the table below, with its field's Prisma type, and a pair the table does not list is a mismatch:
 * every non-NULL value of such a column is `RENDERING_REFUSED` without being read (the batch's select finds it, as it
 * finds #435's values on SQLite), and the run prints one warning for it, naming the field, the column and both types,
 * and no value. The table holds only pairs measured to read every value as itself.
 *
 * Within the table one case is refused value by value: a `DateTime` over a `timestamp` or `timestamptz` column of more
 * than millisecond precision, because Prisma reads a `DateTime` to the millisecond and drops the rest
 * (`03:04:05.678123` as `03:04:05.678`). A value with a non-zero digit past the millisecond is refused there; the
 * others are exact.
 *
 * The supported path for text legacy values is a `String` legacy field over the text column, its own type, feeding an
 * `int`, `decimal`, `date` or `datetime` target: `fromText` converts the text by one strict spelling and refuses every
 * other, so `'12.5'`, `''` and `'0x10'` are refused for an `int` target rather than sealed as another number.
 *
 * SQLite has no such check here: its read is decided by each value's storage class, which the batch's select checks
 * value by value (`legacyRefusedSql`, #435), whatever the column's declared type.
 */

import { DATE, utc } from "../codec.ts";

/** A legacy column as the Postgres catalog describes it (`information_schema.columns`, `pg_type`). */
export interface ColumnType {
  /** `data_type`, lowercased: `text`, `integer`, `timestamp without time zone`, `user-defined`, ... */
  readonly dataType: string;
  /** `udt_name`: the type's own name (`int4`, `timestamptz`, an enum's name). */
  readonly udtName: string;
  /** `datetime_precision`, for a date-time column; null otherwise. */
  readonly datetimePrecision: number | null;
  /** The column's type is a Postgres enum (`pg_type.typtype = 'e'`). */
  readonly isEnum: boolean;
  /** The column's type is a domain (`domain_name` is set): not measured, so refused whatever its base type. */
  readonly isDomain: boolean;
}

/**
 * Each Prisma type and the column types it reads as itself (`data_type`), each measured on Postgres 16, 2026-12-19,
 * with Prisma 7.10.1 and `@prisma/adapter-pg`, by `backfill-legacy-types.test.ts`. An enum field is allowed over a
 * column whose type is a Postgres enum, which is how Prisma declares one.
 */
const ALLOWED: Readonly<Record<string, readonly string[]>> = {
  String: ["text", "character varying", "character", "uuid"],
  Int: ["integer", "smallint"],
  BigInt: ["bigint", "integer", "smallint"],
  Float: ["double precision"],
  Decimal: ["numeric"],
  Boolean: ["boolean"],
  DateTime: ["timestamp without time zone", "timestamp with time zone", "date"],
  Bytes: ["bytea"],
};

/** The date-time column types whose values can hold digits past the millisecond, which Prisma's read drops. */
const FINE_TIMESTAMPS: ReadonlySet<string> = new Set(["timestamp without time zone", "timestamp with time zone"]);

/** The `as:` types the strict text conversion feeds from a `String` legacy field over a text column. */
export const TEXT_TARGETS: ReadonlySet<string> = new Set(["int", "decimal", "date", "datetime"]);

/** The text column types: a `String` over one of them can feed a `TEXT_TARGETS` field. */
const TEXT_COLUMNS: ReadonlySet<string> = new Set(["text", "character varying", "character"]);

/** The Prisma types whose read each `as:` type's write path takes without the text conversion. */
const TAKES: Readonly<Record<string, readonly string[]>> = {
  int: ["Int", "BigInt"],
  decimal: ["Decimal"],
  float: ["Float"],
  boolean: ["Boolean"],
  date: ["DateTime"],
  datetime: ["DateTime"],
  string: ["String"],
  bytes: ["Bytes"],
};

/** How a message names a column's type: `udt_name` where `data_type` is the catalog's catch-all. */
export function describeColumn(column: ColumnType): string {
  if (column.isDomain) return `a domain (${column.dataType} underneath)`;
  if (column.dataType === "user-defined") return column.isEnum ? `the enum type ${column.udtName}` : column.udtName;
  if (column.dataType === "array") return "an array";
  if (column.datetimePrecision !== null && FINE_TIMESTAMPS.has(column.dataType)) {
    return column.dataType.replace("timestamp", `timestamp(${String(column.datetimePrecision)})`);
  }
  return column.dataType;
}

/** Whether the field's Prisma type reads every value of the column as itself (the table above). */
export function fits(prismaType: string, kind: "scalar" | "enum", column: ColumnType): boolean {
  if (column.isDomain) return false;
  if (kind === "enum") return column.dataType === "user-defined" && column.isEnum;
  return (ALLOWED[prismaType] ?? []).includes(column.dataType);
}

/** Whether the read drops digits past the millisecond: a `DateTime` over a finer `timestamp` or `timestamptz`. */
export function dropsMicroseconds(prismaType: string, column: ColumnType): boolean {
  return (
    prismaType === "DateTime" &&
    FINE_TIMESTAMPS.has(column.dataType) &&
    (column.datetimePrecision === null || column.datetimePrecision > 3)
  );
}

/**
 * The note for a `String` over a `character(n)` column feeding a `TEXT_TARGETS` field: the pair reads each value as
 * itself, padding included, and the strict conversion then refuses the padding, so the run says why beforehand.
 */
export function paddingNote(
  model: string,
  legacy: { readonly field: string; readonly column: string },
  target: { readonly field: string; readonly valueType: string },
): string {
  return (
    `note: ${model}.${legacy.field} is a String, and its column ${legacy.column} is character(n), which pads each ` +
    `value to its length. The conversion to ${target.field}'s \`as: "${target.valueType}"\` refuses the padding, so ` +
    "each padded value is RENDERING_REFUSED and left as it is: trim the values into a varchar or text column first " +
    "(#456)."
  );
}

/** Whether a `String` legacy field over this column feeds a target through the strict conversion with padding. */
export function padsTextPath(prismaType: string, valueType: string, column: ColumnType): boolean {
  return prismaType === "String" && column.dataType === "character" && TEXT_TARGETS.has(valueType);
}

/**
 * The start-time warning for a mismatched legacy column, naming the field, the column and both types, and no value,
 * with the one advice that works for the pair.
 */
export function mismatchWarning(
  model: string,
  legacy: { readonly field: string; readonly column: string; readonly type: string; readonly kind: "scalar" | "enum" },
  target: { readonly field: string; readonly valueType: string },
  column: ColumnType,
): string {
  const type = legacy.kind === "enum" ? `the enum ${legacy.type}` : `a ${legacy.type}`;
  return (
    `warning: ${model}.${legacy.field} is ${type}, and its column ${legacy.column} is ${describeColumn(column)} in the ` +
    "database (information_schema). A legacy field whose Prisma type is not its column's is refused, not parsed: " +
    "Prisma's read of a column of another type can return another value with no error (PROCEDURE §6.3 step 1, " +
    `#456). Every non-NULL value of ${legacy.column} is RENDERING_REFUSED and left as it is. ${advice(legacy.field, target, column)}`
  );
}

function advice(legacyField: string, target: { readonly field: string; readonly valueType: string }, column: ColumnType): string {
  if (!column.isDomain && TEXT_COLUMNS.has(column.dataType) && TEXT_TARGETS.has(target.valueType)) {
    const trim =
      column.dataType === "character"
        ? " A character(n) column pads each value to its length, and that conversion refuses the padding: trim the " +
          "values into a varchar or text column first."
        : "";
    return (
      `To convert them, map ${legacyField} as String, its column's own type: the conversion to ${target.field}'s ` +
      `\`as: "${target.valueType}"\` then takes one strict spelling of each value and refuses the rest.${trim}`
    );
  }
  const takes = TAKES[target.valueType] ?? [];
  const readers = Object.keys(ALLOWED).filter((t) => takes.includes(t) && fits(t, "scalar", column));
  if (readers.length > 0) {
    return `To convert them, map ${legacyField} as ${readers.join(" or ")}, a type Prisma reads this column as.`;
  }
  return (
    `No Prisma type of ${legacyField} reads this column as a value ${target.field}'s \`as: "${target.valueType}"\` ` +
    "takes: change the column's type, or the encrypted field's."
  );
}

/** The note for a `DateTime` over a finer `timestamp`, whose values with digits past the millisecond are refused. */
export function microsecondsNote(model: string, legacy: { readonly field: string; readonly column: string }, column: ColumnType): string {
  return (
    `note: ${model}.${legacy.field} is a DateTime, and its column ${legacy.column} is ${describeColumn(column)}, which ` +
    "can hold digits past the millisecond. Prisma reads a DateTime to the millisecond and drops the rest with no " +
    "error, so each value with a non-zero digit past the millisecond is RENDERING_REFUSED and left as it is " +
    "(PROCEDURE §6.3 step 1, #456)."
  );
}

/** A text the strict conversion refuses. */
export const REFUSED: unique symbol = Symbol("refused");

const INTEGER = /^-?[0-9]+$/;
const DECIMAL = /^-?[0-9]+(\.[0-9]+)?$/;
const DATETIME =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})$/;

/**
 * A legacy value as `encrypt` writes it and `verify` compares it, in one place so that the two cannot drift: a
 * `String` legacy field's text through `fromText`, or `REFUSED`; any other value as the read returned it.
 */
export function legacyValue(source: { readonly type: string }, valueType: string, value: unknown): unknown {
  return source.type === "String" && typeof value === "string" ? fromText(valueType, value) : value;
}

/** The legacy fields a batch or a sample reads: a column of another type than its field's is not read at all. */
export function legacyFieldsToRead(
  targets: readonly { readonly source: { readonly field: string; readonly refusal: string | null } | null }[],
): string[] {
  return targets.flatMap((t) => (t.source === null || t.source.refusal === "mismatch" ? [] : [t.source.field]));
}

/**
 * A `String` legacy value converted for a `TEXT_TARGETS` field by one strict spelling, or `REFUSED`; any other target's
 * value is returned as it is, for the write path to take or refuse. Each spelling is the one the type's text has with
 * nothing around it:
 *
 * - `int`: `-?[0-9]+`, as a bigint (the type is unbounded, spec §3.6); `"007"` is 7, since a leading zero changes no
 *   integer's value. `"12.5"`, `"1e1"`, `""`, `" 12 "`, `"+12"` and `"0x10"` are refused.
 * - `decimal`: `-?[0-9]+(\.[0-9]+)?`, passed on as text for the write path to render; `"1e1"`, `"+1"`, `".5"`, `"5."`,
 *   `"NaN"` and `"Infinity"` are refused.
 * - `date`: `YYYY-MM-DD`, a day that exists (`2025-02-29` is refused), as the instant at 00:00:00.000 UTC, this
 *   adapter's convention for a calendar date (docs/13 §2).
 * - `datetime`: RFC 3339 with an uppercase `T`, seconds, up to nine fractional digits and an explicit offset (`Z` or
 *   `±HH:MM`, at most 18 hours), as an instant. A `Date` holds milliseconds, so a non-zero digit past the third of the
 *   fraction is refused, not dropped. No offset, a space for the `T`, `+0200` and a leap second are refused.
 *
 * The write path then applies its own rules (a year outside 0001-9999 is refused there), and a refusal carries no value.
 */
export function fromText(valueType: string, text: string): unknown {
  switch (valueType) {
    case "int":
      return INTEGER.test(text) ? BigInt(text) : REFUSED;
    case "decimal":
      return DECIMAL.test(text) ? text : REFUSED;
    case "date": {
      const m = DATE.exec(text);
      if (m === null) return REFUSED;
      return utc(Number(m[1]), Number(m[2]), Number(m[3]), 0, 0, 0, 0) ?? REFUSED;
    }
    case "datetime": {
      const m = DATETIME.exec(text);
      if (m === null) return REFUSED;
      const fraction = (m[7] ?? "").padEnd(9, "0");
      if (/[1-9]/.test(fraction.slice(3))) return REFUSED;
      const local = utc(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), Number(fraction.slice(0, 3)));
      if (local === null) return REFUSED;
      const zone = m[8]!;
      if (zone === "Z") return local;
      const oh = Number(zone.slice(1, 3));
      const om = Number(zone.slice(4, 6));
      if (om > 59 || oh > 18 || (oh === 18 && om !== 0)) return REFUSED;
      const sign = zone.startsWith("-") ? -1 : 1;
      return new Date(local.getTime() - sign * (oh * 60 + om) * 60_000);
    }
    default:
      return text;
  }
}
