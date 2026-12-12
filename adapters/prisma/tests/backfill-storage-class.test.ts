/**
 * #435: on SQLite, which legacy values Prisma's ordinary read (PROCEDURE §6.3 step 1) takes as another value with no
 * error, and the condition the batch's select uses to refuse them (`legacyRefusedSql`, src/backfill/cursor.ts).
 *
 * Each case is a value as SQLite stores it in a legacy column of one Prisma type, what Prisma's read gives for it, and
 * whether the condition refuses it. The reads are pinned, not only the condition: a Prisma release that reads one of
 * these differently fails here, naming the case, rather than leaving the condition to refuse a value that now reads
 * exactly, or to let through one that no longer does. The run and the sample that act on the condition are in
 * `backfill-encrypt.test.ts` and `backfill-verify.test.ts`. Postgres enforces its column types and holds none of these.
 */

import { afterAll, describe, expect, it } from "vitest";

import { legacyRefusedSql } from "../src/backfill/cursor.ts";
import { baseClient } from "./backfill-helpers.ts";
import { BACKEND, loose } from "./helpers.ts";

const admin = baseClient();

afterAll(async () => {
  await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
  await admin.$disconnect();
});

/** Prisma's read, as text: the value and its JavaScript type, or the kind of error. */
function shown(v: unknown): string {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? "Date(invalid)" : `Date(${v.toISOString()})`;
  if (typeof v === "bigint") return `${String(v)}n`;
  return `${typeof v}(${String(v)})`;
}

type Case = readonly [field: string, column: string, prismaType: string, stored: string, read: string, refused: boolean];

const REFUSED = "error";

// [field, column, Prisma type, the SQL literal stored, Prisma's read, refused by the condition]
const CASES: readonly Case[] = [
  // Int: an INTEGER column. SQLite stores a REAL with no fraction, and text that is an integer, as an integer there,
  // so a value of any other class is not an integer, and the read takes some of them as one.
  ["legacyNum", "legacy_num", "Int", "12", "number(12)", false],
  ["legacyNum", "legacy_num", "Int", "-1", "number(-1)", false],
  ["legacyNum", "legacy_num", "Int", "'12'", "number(12)", false], // stored as the integer 12
  ["legacyNum", "legacy_num", "Int", "12.0", "number(12)", false], // stored as the integer 12
  ["legacyNum", "legacy_num", "Int", "12.5", "number(12)", true],
  ["legacyNum", "legacy_num", "Int", "0.5", "number(0)", true],
  ["legacyNum", "legacy_num", "Int", "''", "number(0)", true],
  ["legacyNum", "legacy_num", "Int", "'0x10'", "number(16)", true],
  ["legacyNum", "legacy_num", "Int", "'abc'", REFUSED, true],
  ["legacyNum", "legacy_num", "Int", "x'616263'", REFUSED, true],
  // BigInt: an INTEGER column too.
  ["legacyBig", "legacy_big", "BigInt", "1152921504606846976", "1152921504606846976n", false],
  ["legacyBig", "legacy_big", "BigInt", "12.5", "12n", true],
  ["legacyBig", "legacy_big", "BigInt", "''", "0n", true],
  ["legacyBig", "legacy_big", "BigInt", "'abc'", REFUSED, true],
  // Float: a REAL column, where SQLite stores every number as a REAL.
  ["legacyRatio", "legacy_ratio", "Float", "1.5", "number(1.5)", false],
  ["legacyRatio", "legacy_ratio", "Float", "2", "number(2)", false],
  ["legacyRatio", "legacy_ratio", "Float", "''", "number(0)", true],
  ["legacyRatio", "legacy_ratio", "Float", "'abc'", REFUSED, true],
  // Boolean: 0, 1 and four texts read as what they hold; every other integer, a REAL and a BLOB read as a value
  // (a BLOB of only zero bytes as `false`).
  ["legacyFlag", "legacy_flag", "Boolean", "0", "boolean(false)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "1", "boolean(true)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "'true'", "boolean(true)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "'TRUE'", "boolean(true)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "'false'", "boolean(false)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "'FALSE'", "boolean(false)", false],
  ["legacyFlag", "legacy_flag", "Boolean", "'1'", "boolean(true)", false], // stored as the integer 1
  ["legacyFlag", "legacy_flag", "Boolean", "2", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "-1", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "7", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "0.5", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "12.5", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "x'616263'", "boolean(true)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "x''", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "x'0000'", "boolean(false)", true],
  ["legacyFlag", "legacy_flag", "Boolean", "'True'", REFUSED, true],
  ["legacyFlag", "legacy_flag", "Boolean", "''", REFUSED, true],
  // DateTime: Prisma writes text, and reads an integer as milliseconds since the epoch, exactly. A REAL it truncates
  // to whole milliseconds. Text it parses with millisecond precision: a fraction past the millisecond is dropped (as
  // Python and Django write a DATETIME) and a day the month lacks rolls over, so text is taken only as a real
  // `YYYY-MM-DD` with no non-zero digit past the millisecond. Other text is refused, also where the read would refuse
  // it (an invalid Date) or take it exactly (`2020-01`). A BLOB the read refuses.
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05.678+00:00'", "Date(2020-01-02T03:04:05.678Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05Z'", "Date(2020-01-02T03:04:05.000Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02 03:04:05.6'", "Date(2020-01-02T03:04:05.600Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05.678000Z'", "Date(2020-01-02T03:04:05.678Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05+05:30'", "Date(2020-01-01T21:34:05.000Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "'2020-02-29'", "Date(2020-02-29T00:00:00.000Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "1577934245678", "Date(2020-01-02T03:04:05.678Z)", false],
  ["legacyAt", "legacy_at", "DateTime", "12.5", "Date(1970-01-01T00:00:00.012Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05.678123Z'", "Date(2020-01-02T03:04:05.678Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02 03:04:05.678912'", "Date(2020-01-02T03:04:05.678Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01-02T03:04:05.6780001+05:30'", "Date(2020-01-01T21:34:05.678Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-02-30T00:00:00Z'", "Date(2020-03-01T00:00:00.000Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2021-02-29'", "Date(2021-03-01T00:00:00.000Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-04-31'", "Date(2020-05-01T00:00:00.000Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'2020-01'", "Date(2020-01-01T00:00:00.000Z)", true],
  ["legacyAt", "legacy_at", "DateTime", "'sekrit'", "Date(invalid)", true],
  ["legacyAt", "legacy_at", "DateTime", "x'616263'", REFUSED, false],
];

describe.skipIf(BACKEND !== "sqlite")("#435: legacy values SQLite stores that Prisma reads as another value", () => {
  it("the condition refuses exactly the values the read takes as another value, among those it does not refuse", async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
    const got: string[] = [];
    const want: string[] = [];
    for (const [n, [field, column, type, stored, read, refused]] of CASES.entries()) {
      const id = n + 1;
      await admin.$executeRawUnsafe(`INSERT INTO "typed_rows" ("id", "${column}") VALUES (${String(id)}, ${stored})`);
      const condition = legacyRefusedSql(type, `"${column}"`);
      const [flag] = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
        `SELECT ${condition === null ? "0" : `CASE WHEN ${condition} THEN 1 ELSE 0 END`} AS r FROM "typed_rows" WHERE "id" = ${String(id)}`,
      );
      let value: string;
      try {
        const row = await loose(admin)["typed"]!["findUnique"]!({ where: { id }, select: { [field]: true } });
        value = shown((row as Record<string, unknown>)[field]);
      } catch {
        value = REFUSED;
      }
      got.push(`${type} ${stored}: read ${value}, ${Number(flag!["r"]) === 1 ? "refused" : "taken"}`);
      want.push(`${type} ${stored}: read ${read}, ${refused ? "refused" : "taken"}`);
    }
    expect(got).toEqual(want);
  });

  it("a NULL is never refused: it is the run's `null`, not a value", async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
    await admin.$executeRawUnsafe(`INSERT INTO "typed_rows" ("id") VALUES (1)`);
    for (const [type, column] of [["Int", "legacy_num"], ["BigInt", "legacy_big"], ["Float", "legacy_ratio"], ["Boolean", "legacy_flag"], ["DateTime", "legacy_at"]]) {
      const [row] = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
        `SELECT CASE WHEN ${legacyRefusedSql(type!, `"${column!}"`)!} THEN 1 ELSE 0 END AS r FROM "typed_rows"`,
      );
      expect(`${type!} ${String(row!["r"])}`).toBe(`${type!} 0`);
    }
  });

  it("String, Decimal and Bytes need no condition: their read takes each class as the value it holds, or refuses it", () => {
    for (const type of ["String", "Decimal", "Bytes", "Json", "SomeEnum"]) expect(legacyRefusedSql(type, `"c"`)).toBeNull();
  });
});
