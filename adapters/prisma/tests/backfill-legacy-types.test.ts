/**
 * #456: a legacy field whose Prisma type is not its column's database type is refused, not parsed (maintainer,
 * 2026-12-16; PROCEDURE §6.3 step 1, BF-68). On Postgres the frontend compares each legacy column's catalog type with
 * its field's Prisma type at start, through the table in `src/backfill/legacytypes.ts`: a mismatched column gets one
 * warning, and every non-NULL value of it is RENDERING_REFUSED without being read, in `encrypt` and in `verify`'s
 * sample. A `DateTime` over a `timestamp` finer than the millisecond refuses each value with a digit past it. The
 * supported path for text legacy values, a `String` legacy field over the text column, converts by one strict spelling
 * on both databases.
 *
 * Prisma never declares a column of another type than its field's, so the Postgres tests change a column's type with
 * `ALTER TABLE` for a case and put it back after.
 */

import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";

import { runBackfill } from "../src/backfill/index.ts";
import { fromText, REFUSED } from "../src/backfill/legacytypes.ts";
import {
  baseClient,
  capture,
  definition,
  dropStateTables,
  Kill,
  reportOf,
  resetFixture,
  runIdOf,
  withoutMeasured,
  withoutUuids,
} from "./backfill-helpers.ts";
import { BACKEND, loose, makeClient } from "./helpers.ts";

const { base, prisma } = makeClient({ readMode: "permissive" });
const app = loose(prisma);
const admin = baseClient();

const RUN = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1", "--acknowledge-preexisting-backups"];

async function backfill(args: readonly string[], readonly = false): Promise<{ code: number; o: ReturnType<typeof capture> }> {
  const o = capture();
  const def = readonly ? definition({ readMode: "readonly" }) : definition();
  const code = await runBackfill(args, { definition: def, ...o });
  return { code, o };
}

/**
 * The output to search for a refused value (BF-16). The values here are short, and `1e1` turned up inside a random run
 * id by chance, so what differs on every run is taken out first: the run id, and the times and rates measured.
 */
const searched = (o: ReturnType<typeof capture>): string => withoutMeasured(withoutUuids(o.all()));

async function fresh(): Promise<void> {
  await dropStateTables(admin);
  const { code } = await backfill(["init"]);
  expect(code).toBe(0);
}

afterAll(async () => {
  await resetFixture(admin);
  await base.$disconnect();
  await admin.$disconnect();
});

describe("the search for a refused value in the output", () => {
  it("passes over a random run id and a measured rate, and still finds the value anywhere else", () => {
    const o = capture();
    o.stdout!("run 3dcc302d-59b6-4da2-9527-b91e11dce2c9: status complete, 3 batch(es)");
    o.stdout!("process: 0.24 s, 12.5 rows/s measured");
    o.stdout!("batches this process: 1 to 3 rows, longest hold 12.5 s");
    o.stdout!('{"process": {"max_batch_seconds": 12.5, "rows_per_second": 12.5, "rows_scanned": 3, "seconds": 0.24}}');
    for (const v of ["1e1", "12.5"]) expect(searched(o)).not.toContain(v);
    expect(searched(o)).toContain('"rows_scanned": 3');
    o.stderr!("row 3: cannot read 1e1 or 12.5 as a number");
    for (const v of ["1e1", "12.5"]) expect(searched(o)).toContain(v);
  });
});

describe("#456: the strict conversion of a String legacy value", () => {
  const iso = (v: unknown) => (v instanceof Date ? v.toISOString() : v);

  it("takes one spelling of an integer and refuses the rest", () => {
    expect(fromText("int", "21")).toBe(21n);
    expect(fromText("int", "007")).toBe(7n);
    expect(fromText("int", "-21")).toBe(-21n);
    expect(fromText("int", "123456789012345678901234567890")).toBe(123456789012345678901234567890n);
    for (const t of ["12.5", "1e1", "", " 21 ", "+21", "21\n", "0x15", "\u0662\u0661", "-", "21.0"]) {
      expect(fromText("int", t), JSON.stringify(t)).toBe(REFUSED);
    }
  });

  it("takes one spelling of a decimal and refuses the rest", () => {
    expect(fromText("decimal", "21.9")).toBe("21.9");
    expect(fromText("decimal", "007.50")).toBe("007.50");
    expect(fromText("decimal", "-3")).toBe("-3");
    for (const t of ["1e1", "", " 21 ", "+21", ".5", "5.", "1,5", "NaN", "Infinity", "-.5", "1.2.3"]) {
      expect(fromText("decimal", t), JSON.stringify(t)).toBe(REFUSED);
    }
  });

  it("takes a date as YYYY-MM-DD of a day that exists, at UTC midnight, and refuses the rest", () => {
    expect(iso(fromText("date", "2024-02-29"))).toBe("2024-02-29T00:00:00.000Z");
    expect(iso(fromText("date", "0001-01-01"))).toBe("0001-01-01T00:00:00.000Z");
    expect(iso(fromText("date", "0099-12-31"))).toBe("0099-12-31T00:00:00.000Z");
    expect(iso(fromText("date", "9999-12-31"))).toBe("9999-12-31T00:00:00.000Z");
    for (const t of ["2025-02-29", "2031-02-30", "2031-13-01", "2031-00-10", "17/05/2031", "20310517", "2031-5-17", "2031-05-17T00:00:00Z", "0000-01-01", ""]) {
      expect(fromText("date", t), JSON.stringify(t)).toBe(REFUSED);
    }
  });

  it("takes a date-time as RFC 3339 with seconds and an offset, to the millisecond, and refuses the rest", () => {
    expect(iso(fromText("datetime", "2020-01-02T03:04:05Z"))).toBe("2020-01-02T03:04:05.000Z");
    expect(iso(fromText("datetime", "2020-01-02T03:04:05.678+05:30"))).toBe("2020-01-01T21:34:05.678Z");
    expect(iso(fromText("datetime", "2020-01-02T03:04:05.678000000-00:00"))).toBe("2020-01-02T03:04:05.678Z");
    expect(iso(fromText("datetime", "2020-01-02T03:04:05.6-18:00"))).toBe("2020-01-02T21:04:05.600Z");
    expect(iso(fromText("datetime", "0050-06-01T00:00:00Z"))).toBe("0050-06-01T00:00:00.000Z");
    for (const t of [
      "2020-01-02T03:04:05.678123Z", "2020-01-02T03:04:05.0001Z", "2020-01-02 03:04:05Z", "2020-01-02T03:04:05",
      "2020-01-02T03:04:05+0200", "2020-01-02T03:04Z", "2020-01-02T03:04:60Z", "2020-01-02T24:00:00Z",
      "2020-02-30T00:00:00Z", "2020-01-02t03:04:05z", "2020-01-02T03:04:05+19:00", "2020-01-02T03:04:05+18:30",
      "2020-01-02T03:04:05+05:60", "2020-01-02T03:04:05.Z", "2020-01-02T03:04:05.1234567890Z", "",
    ]) {
      expect(fromText("datetime", t), JSON.stringify(t)).toBe(REFUSED);
    }
  });

  it("passes any other target's value on as it is, for the write path to take or refuse", () => {
    expect(fromText("string", " 21 ")).toBe(" 21 ");
    expect(fromText("float", "1.5")).toBe("1.5");
    expect(fromText("boolean", "true")).toBe("true");
  });
});

describe("#456, BF-68: a String legacy field over a text column, through encrypt and verify", () => {
  // [id, legacy_num, legacy_amount, legacy_day, legacy_at]: the first two rows convert, the next three are refused in
  // every column but one NULL, and the last is NULL throughout.
  const ROWS: readonly (readonly [number, string | null, string | null, string | null, string | null])[] = [
    [1, "21", "21.9", "2024-02-29", "2020-01-02T03:04:05.678+05:30"],
    [2, "007", "007.50", "0001-01-01", "2020-01-02T03:04:05Z"],
    [3, "12.5", "1e1", "2025-02-29", "2020-01-02T03:04:05.678123Z"],
    [4, "", ".5", "17/05/2031", "2020-01-02 03:04:05Z"],
    [5, "0x10", "+1", null, "2020-01-02T03:04:05"],
    [6, null, null, null, null],
  ];
  const SOURCES = ["--source", "num=legacyNum", "--source", "amount=legacyAmount", "--source", "day=legacyDay", "--source", "at=legacyAt"];

  beforeEach(async () => {
    await fresh();
    await admin.$executeRawUnsafe(`DELETE FROM "texted_rows"`);
    for (const r of ROWS) {
      const lit = (v: string | null) => (v === null ? "NULL" : `'${v}'`);
      await admin.$executeRawUnsafe(
        `INSERT INTO "texted_rows" ("id", "legacy_num", "legacy_amount", "legacy_day", "legacy_at") VALUES (${String(r[0])}, ${r.slice(1).map((v) => lit(v as string | null)).join(", ")})`,
      );
    }
  });

  afterAll(async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "texted_rows"`);
  });

  it("BF-68 (#456): seals one spelling of each value, refuses every other text with RENDERING_REFUSED and leaves it, and prints no value", async () => {
    const { code, o } = await backfill(["encrypt", "Texted", ...SOURCES, ...RUN]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    // A String over a text column is the field's own type: nothing to warn of.
    expect(o.out.filter((l) => l.startsWith("warning:") || l.startsWith("note:"))).toEqual([]);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 6, values_written: 8, values_failed: 11, values_null: 5 });
    expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 11 });
    const read = async (id: number) => (await app["texted"]!["findUnique"]!({ where: { id } }))!;
    expect(await read(1)).toMatchObject({ num: 21, amount: "21.9", day: new Date("2024-02-29T00:00:00.000Z"), at: new Date("2020-01-01T21:34:05.678Z") });
    expect(await read(2)).toMatchObject({ num: 7, amount: "7.5", day: new Date("0001-01-01T00:00:00.000Z"), at: new Date("2020-01-02T03:04:05.000Z") });
    for (const id of [3, 4, 5]) expect(await read(id)).toMatchObject({ num: null, amount: null, day: null, at: null });
    // Each refused text is left as it was.
    const legacy = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id", "legacy_num", "legacy_amount", "legacy_day", "legacy_at" FROM "texted_rows" ORDER BY "id"`,
    );
    expect(legacy.map((r) => [Number(r["id"]), r["legacy_num"], r["legacy_amount"], r["legacy_day"], r["legacy_at"]])).toEqual(ROWS);
    // BF-16: no refused text appears in any output.
    for (const v of ["0x10", "1e1", "17/05/2031", "2025-02-29", "678123", "03:04:05"]) expect(searched(o)).not.toContain(v);
  });

  it("BF-68 (#456): verify's sample counts a refused text as a failure, never a comparison", async () => {
    expect((await backfill(["encrypt", "Texted", ...SOURCES, ...RUN])).code).toBe(0);
    // Row 1's legacy number becomes `21.0`, which a lenient parse would read as the 21 that was sealed.
    await admin.$executeRawUnsafe(`UPDATE "texted_rows" SET "legacy_num" = '21.0' WHERE "id" = 1`);
    const { code, o } = await backfill(["verify", "Texted", "--columns", "num", "--source", "num=legacyNum", "--sample", "100", ...RUN.slice(0, 2)], true);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain("verify's sample found 0 mismatch(es) and 1 failure(s).");
    const json = reportOf(o.out);
    const num = (json["columns"] as Record<string, any>[]).find((c) => c["column"] === "num")!;
    expect(num["sample"]).toMatchObject({ decrypted: 2, compared: 1, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
    expect(searched(o)).not.toContain("21.0");
  });
});

describe.skipIf(BACKEND !== "postgres")("#456, BF-68 on Postgres: a legacy field over a column of another type", () => {
  /** Each legacy column's type as `prisma db push` declares it from the field's own Prisma type. */
  const DECLARED: Readonly<Record<string, string>> = {
    legacy_num: "integer",
    legacy_big: "bigint",
    legacy_amount: "numeric(65,30)",
    legacy_ratio: "double precision",
    legacy_flag: "boolean",
    legacy_at: "timestamp(3)",
    legacy_day: "timestamp(3)",
    legacy_name: "text",
    legacy_blob: "bytea",
    legacy_shade: '"Shade"',
  };
  /** Target field to legacy field and column. */
  const PAIRS: Readonly<Record<string, readonly [string, string]>> = {
    num: ["legacyNum", "legacy_num"],
    big: ["legacyBig", "legacy_big"],
    amount: ["legacyAmount", "legacy_amount"],
    ratio: ["legacyRatio", "legacy_ratio"],
    flag: ["legacyFlag", "legacy_flag"],
    at: ["legacyAt", "legacy_at"],
    day: ["legacyDay", "legacy_day"],
    name: ["legacyName", "legacy_name"],
    blob: ["legacyBlob", "legacy_blob"],
    shade: ["legacyShade", "legacy_shade"],
  };

  async function retype(column: string, type: string, using = "NULL"): Promise<void> {
    await admin.$executeRawUnsafe(`ALTER TABLE "mistyped_rows" ALTER COLUMN "${column}" TYPE ${type} USING ${using}`);
  }

  /** Rows, each `{ column: SQL literal }`, ids from 1. */
  async function plant(rows: readonly Readonly<Record<string, string>>[]): Promise<void> {
    for (const [k, r] of rows.entries()) {
      const cols = Object.keys(r);
      await admin.$executeRawUnsafe(
        `INSERT INTO "mistyped_rows" ("id"${cols.map((c) => `, "${c}"`).join("")}) VALUES (${String(k + 1)}${cols.map((c) => `, ${r[c]!}`).join("")})`,
      );
    }
  }

  async function legacyText(column: string): Promise<unknown[]> {
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT "${column}"::text AS v FROM "mistyped_rows" ORDER BY "id"`);
    return rows.map((r) => r["v"]);
  }

  /** The decrypted target and the legacy value, each as text, for every row. */
  async function pairs(target: string): Promise<[string, string][]> {
    const [legacyField] = PAIRS[target]!;
    const text = (v: unknown): string =>
      v === null || v === undefined
        ? "NULL"
        : v instanceof Date
          ? v.toISOString()
          : v instanceof Uint8Array
            ? Buffer.from(v).toString("hex")
            : typeof v === "object" && typeof (v as { toFixed?: unknown }).toFixed === "function"
              ? (v as { toFixed(): string }).toFixed()
              : String(v);
    const sealed = (await app["mistyped"]!["findMany"]!({ orderBy: { id: "asc" }, select: { id: true, [target]: true } })) as Record<string, unknown>[];
    const legacy = (await loose(admin)["mistyped"]!["findMany"]!({ orderBy: { id: "asc" }, select: { id: true, [legacyField]: true } })) as Record<string, unknown>[];
    return sealed.map((s, i) => [text(s[target]), text(legacy[i]![legacyField])]);
  }

  /** Whether each row's target holds a value: a mismatched column's legacy values are not read, here either. */
  async function sealedIds(target: string): Promise<number[]> {
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id" FROM "mistyped_rows" WHERE "${target}" IS NOT NULL ORDER BY "id"`,
    );
    return rows.map((r) => Number(r["id"]));
  }

  beforeEach(async () => {
    await fresh();
    await admin.$executeRawUnsafe(`DELETE FROM "mistyped_rows"`);
  });

  afterEach(async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "mistyped_rows"`);
    for (const [column, type] of Object.entries(DECLARED)) await retype(column, type);
  });

  // Each configuration is measured with rows: three values of each column, its type's bounds where it has them, sealed
  // and read back equal to what Prisma reads from the legacy column, with no warning.
  const ALLOWED: readonly { readonly name: string; readonly types: Readonly<Record<string, string>>; readonly rows: readonly Readonly<Record<string, string>>[]; readonly note?: string }[] = [
    {
      name: "every field over the column `prisma db push` declares for it",
      types: {},
      rows: [
        { legacy_num: "12", legacy_big: "1152921504606846976", legacy_amount: "'12345678901234567890.5'", legacy_ratio: "0.1", legacy_flag: "true", legacy_at: "'2020-01-02 03:04:05.678'", legacy_day: "'2020-01-02 00:00:00'", legacy_name: "'café'", legacy_blob: "'\\x00ff'", legacy_shade: "'light'" },
        { legacy_num: "-2147483648", legacy_big: "-9223372036854775808", legacy_amount: "'-0.000000000000000000000000000001'", legacy_ratio: "-1.5e300", legacy_flag: "false", legacy_at: "'9999-12-31 23:59:59.999'", legacy_day: "'9999-12-31 00:00:00'", legacy_name: "''", legacy_blob: "'\\x'", legacy_shade: "'dark'" },
        { legacy_num: "2147483647", legacy_big: "9223372036854775807", legacy_amount: "'0'", legacy_ratio: "1e-300", legacy_flag: "true", legacy_at: "'0001-01-01 00:00:00'", legacy_day: "'0001-01-01 00:00:00'", legacy_name: "'x'", legacy_blob: "'\\x41'", legacy_shade: "'light'" },
      ],
    },
    {
      name: "Int over smallint, BigInt over integer, DateTime over timestamptz(3) and date, String over varchar",
      types: { legacy_num: "smallint", legacy_big: "integer", legacy_at: "timestamptz(3)", legacy_day: "date", legacy_name: "varchar(32)" },
      rows: [
        { legacy_num: "-32768", legacy_big: "-2147483648", legacy_at: "'2020-01-02 03:04:05.678+05:30'", legacy_day: "'2020-01-02'", legacy_name: "'café'" },
        { legacy_num: "32767", legacy_big: "2147483647", legacy_at: "'9999-12-31 23:59:59.999+00'", legacy_day: "'9999-12-31'", legacy_name: "''" },
        { legacy_num: "12", legacy_big: "0", legacy_at: "'1970-01-01 00:00:00+00'", legacy_day: "'0001-01-01'", legacy_name: "'x'" },
      ],
    },
    {
      name: "BigInt over smallint, DateTime over timestamp(6), String over char(8)",
      types: { legacy_big: "smallint", legacy_at: "timestamp(6)", legacy_name: "char(8)" },
      rows: [
        { legacy_big: "-32768", legacy_at: "'2020-01-02 03:04:05.678'", legacy_name: "'ab'" },
        { legacy_big: "32767", legacy_at: "'9999-12-31 23:59:59.999'", legacy_name: "'abcdefgh'" },
        { legacy_big: "7", legacy_at: "'0001-01-01 00:00:00'", legacy_name: "''" },
      ],
      note: "legacyAt",
    },
    {
      name: "DateTime over timestamptz(6), String over uuid",
      types: { legacy_at: "timestamptz(6)", legacy_name: "uuid" },
      rows: [
        { legacy_at: "'2020-01-02 03:04:05.678+05:30'", legacy_name: "'0f8fad5b-d9cb-469f-a165-70867728950e'" },
        { legacy_at: "'9999-12-31 23:59:59.999+00'", legacy_name: "'00000000-0000-0000-0000-000000000000'" },
        { legacy_at: "'1970-01-01 00:00:00+00'", legacy_name: "'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF'" },
      ],
      note: "legacyAt",
    },
  ];

  for (const c of ALLOWED) {
    it(`BF-68 (#456): an allowed pair reads each value as itself, with no warning: ${c.name}`, async () => {
      for (const [column, type] of Object.entries(c.types)) await retype(column, type);
      await plant(c.rows);
      const columns = Object.keys(c.rows[0]!);
      const targets = Object.entries(PAIRS).filter(([, [, column]]) => columns.includes(column)).map(([t]) => t);
      const sources = targets.flatMap((t) => ["--source", `${t}=${PAIRS[t]![0]}`]);
      const { code, o } = await backfill(["encrypt", "Mistyped", ...sources, ...RUN]);
      expect(o.err).toEqual([]);
      expect(code).toBe(0);
      expect(o.out.filter((l) => l.startsWith("warning:"))).toEqual([]);
      const notes = o.out.filter((l) => l.startsWith("note:"));
      expect(notes.map((l) => /^note: Mistyped\.(\w+) /.exec(l)?.[1])).toEqual(c.note === undefined ? [] : [c.note]);
      expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 3, values_written: 3 * targets.length, values_failed: 0 });
      for (const t of targets) {
        for (const [sealed, legacy] of await pairs(t)) expect(`${t}: ${sealed}`).toBe(`${t}: ${legacy}`);
      }
    });
  }

  // [target, column, type, three literals, the advice the warning gives]. Every non-NULL value is refused, the ones
  // Prisma would read correctly included, and a fourth row holds NULL.
  const REFUSED_PAIRS: readonly (readonly [string, string, string, readonly [string, string, string], string])[] = [
    ["num", "legacy_num", "text", ["'12'", "'12.5'", "'0x10'"], "map legacyNum as String"],
    ["num", "legacy_num", "bigint", ["12", "1099511627776", "-1"], "map legacyNum as BigInt"],
    ["num", "legacy_num", "numeric(10,2)", ["12.5", "12", "0"], "No Prisma type of legacyNum"],
    ["big", "legacy_big", "numeric(30,0)", ["12", "123456789012345678901234567890", "0"], "No Prisma type of legacyBig"],
    ["big", "legacy_big", "text", ["'12.5'", "'0x10'", "'7'"], "map legacyBig as String"],
    ["amount", "legacy_amount", "text", ["'1e1'", "'12.5'", "'.5'"], "map legacyAmount as String"],
    ["amount", "legacy_amount", "integer", ["1", "2", "3"], "No Prisma type of legacyAmount"],
    ["ratio", "legacy_ratio", "real", ["0.1", "1.5", "-2"], "No Prisma type of legacyRatio"],
    ["ratio", "legacy_ratio", "text", ["'1.5'", "''", "'1e400'"], "No Prisma type of legacyRatio"],
    ["flag", "legacy_flag", "integer", ["0", "1", "2"], "No Prisma type of legacyFlag"],
    ["flag", "legacy_flag", "text", ["'true'", "'false'", "'t'"], "No Prisma type of legacyFlag"],
    ["at", "legacy_at", "text", ["'2020-01-02T03:04:05.678123Z'", "'2020-02-30'", "'not-a-date'"], "map legacyAt as String"],
    ["at", "legacy_at", "time", ["'03:04:05'", "'00:00:00'", "'23:59:59.999'"], "No Prisma type of legacyAt"],
    ["at", "legacy_at", "timetz", ["'03:04:05+02'", "'00:00:00+00'", "'23:59:59-05'"], "No Prisma type of legacyAt"],
    ["day", "legacy_day", "text", ["'2020-01-02'", "'2020-02-30'", "'x'"], "map legacyDay as String"],
    ["day", "legacy_day", "char(10)", ["'2020-01-02'", "'2020-01-03'", "'y'"], "trim the values into a varchar or text column first"],
    ["name", "legacy_name", "integer", ["1", "2", "3"], "No Prisma type of legacyName"],
    ["name", "legacy_name", "xml", ["'<a/>'", "'<b/>'", "'<c/>'"], "No Prisma type of legacyName"],
    ["blob", "legacy_blob", "text", ["'a'", "'b'", "'c'"], "No Prisma type of legacyBlob"],
    ["shade", "legacy_shade", "text", ["'light'", "'dark'", "'light'"], "map legacyShade as String"],
  ];

  for (const [target, column, type, literals, advice] of REFUSED_PAIRS) {
    it(`BF-68 (#456): ${PAIRS[target]![0]} over ${type} is refused: one warning, every non-NULL value RENDERING_REFUSED and left`, async () => {
      await retype(column, type);
      await plant([...literals.map((l) => ({ [column]: l })), {}]);
      const before = await legacyText(column);
      const { code, o } = await backfill(["encrypt", "Mistyped", "--source", `${target}=${PAIRS[target]![0]}`, ...RUN]);
      expect(o.err).toEqual([]);
      expect(code).toBe(0);
      const warnings = o.out.filter((l) => l.startsWith("warning:"));
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(`Mistyped.${PAIRS[target]![0]} is `);
      expect(warnings[0]).toContain(`its column ${column} is `);
      expect(warnings[0]).toContain(advice);
      const report = reportOf(o.out);
      expect(report).toMatchObject({ status: "complete", rows_scanned: 4, values_written: 0, values_failed: 3, values_null: 1 });
      expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 3 });
      expect(await sealedIds(target)).toEqual([]);
      expect(await legacyText(column)).toEqual(before);
    });
  }

  it("BF-68 (#456): the issue's cases, an Int and a DateTime over text, seal nothing and print no value, where Prisma's read would seal 12, 0, 16 and March 1", async () => {
    await retype("legacy_num", "text");
    await retype("legacy_at", "text");
    await plant([
      { legacy_num: "'12.5'", legacy_at: "'2020-01-02T03:04:05.678123Z'" },
      { legacy_num: "''", legacy_at: "'2020-02-30'" },
      { legacy_num: "'0x10'", legacy_at: "'not-a-date-legacy-7c41'" },
    ]);
    // What Prisma's own read takes them as, with no error: the values the run would have sealed before #456.
    const read = (await loose(admin)["mistyped"]!["findMany"]!({ orderBy: { id: "asc" }, select: { legacyNum: true, legacyAt: true } })) as Record<string, unknown>[];
    expect(read.map((r) => r["legacyNum"])).toEqual([12, 0, 16]);
    expect((read[1]!["legacyAt"] as Date).toISOString()).toBe("2020-03-01T00:00:00.000Z");
    const { code, o } = await backfill(["encrypt", "Mistyped", "--source", "num=legacyNum", "--source", "at=legacyAt", ...RUN]);
    expect(code).toBe(0);
    expect(o.out.filter((l) => l.startsWith("warning:"))).toHaveLength(2);
    expect(reportOf(o.out)).toMatchObject({ values_written: 0, values_failed: 6, failures_by_code: { RENDERING_REFUSED: 6 } });
    for (const v of ["12.5", "0x10", "678123", "2020-02-30", "not-a-date-legacy-7c41"]) expect(searched(o)).not.toContain(v);
    const failures = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT * FROM fieldseal_backfill_failures`);
    expect(JSON.stringify(failures, (_k, v: unknown) => (typeof v === "bigint" ? String(v) : v))).not.toContain("0x10");
  });

  it("BF-68 (#456): a mismatched column converts nothing of its own and leaves the run's other columns converting", async () => {
    await retype("legacy_num", "text");
    await plant([
      { legacy_num: "'12'", legacy_big: "7", legacy_name: "'a'" },
      { legacy_num: "'13'", legacy_big: "8", legacy_name: "'b'" },
    ]);
    const { code, o } = await backfill(["encrypt", "Mistyped", "--source", "num=legacyNum", "--source", "big=legacyBig", "--source", "name=legacyName", ...RUN]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 4, values_failed: 2, failures_by_code: { RENDERING_REFUSED: 2 } });
    expect(await pairs("big")).toEqual([["7", "7"], ["8", "8"]]);
    expect(await pairs("name")).toEqual([["a", "a"], ["b", "b"]]);
  });

  it("BF-68 (#456): a resume warns again and goes on refusing the column", async () => {
    await retype("legacy_num", "text");
    await plant([{ legacy_num: "'12'" }, { legacy_num: "'13'" }, { legacy_num: "'14'" }]);
    const killed = capture();
    await expect(
      runBackfill(["encrypt", "Mistyped", "--source", "num=legacyNum", ...RUN], {
        definition: definition(),
        ...killed,
        hooks: { betweenBatches: () => { throw new Kill(); } },
      }),
    ).rejects.toThrow(Kill);
    expect(killed.out.filter((l) => l.startsWith("warning:"))).toHaveLength(1);
    const { code: resumed, o } = await backfill(["resume", runIdOf(killed.out), ...RUN.slice(0, 4)]);
    expect(resumed).toBe(0);
    expect(o.out.filter((l) => l.startsWith("warning:"))).toHaveLength(1);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 0, values_failed: 3 });
  });

  it("BF-68 (#456): a DateTime over timestamp(6) refuses each value with a digit past the millisecond and converts the rest", async () => {
    await retype("legacy_at", "timestamp(6)");
    await plant([
      { legacy_at: "'2020-01-02 03:04:05.678123'" },
      { legacy_at: "'2020-01-02 03:04:05.678'" },
      { legacy_at: "'2020-01-02 03:04:05.6785'" },
      { legacy_at: "'2020-01-02 03:04:05.901234'" },
      {},
    ]);
    const { code, o } = await backfill(["encrypt", "Mistyped", "--source", "at=legacyAt", ...RUN]);
    expect(code).toBe(0);
    const notes = o.out.filter((l) => l.startsWith("note:"));
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain("its column legacy_at is timestamp(6) without time zone");
    expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_failed: 3, values_null: 1, failures_by_code: { RENDERING_REFUSED: 3 } });
    expect((await pairs("at")).map(([s]) => s)).toEqual(["NULL", "2020-01-02T03:04:05.678Z", "NULL", "NULL", "NULL"]);
    for (const v of ["678123", "6785", "901234"]) expect(searched(o)).not.toContain(v);
  });

  it("BF-68 (#456): verify's sample counts a value of a mismatched column as a failure, never a comparison, and a value over its NULL as a mismatch", async () => {
    await plant([{ legacy_num: "12" }, { legacy_num: "13" }, { legacy_num: "14" }, { legacy_num: "15" }]);
    expect((await backfill(["encrypt", "Mistyped", "--source", "num=legacyNum", ...RUN])).code).toBe(0);
    // Row 4's legacy value is removed after the run, so its sealed target sits over a NULL legacy column: a mismatch,
    // whether or not the run reads any legacy field (the review of #537).
    await admin.$executeRawUnsafe(`UPDATE "mistyped_rows" SET "legacy_num" = NULL WHERE "id" = 4`);
    // The legacy column becomes text after the run, with the same values: read through `Int`, each would compare equal.
    await retype("legacy_num", "text", `"legacy_num"::text`);
    const { code, o } = await backfill(["verify", "Mistyped", "--columns", "num", "--source", "num=legacyNum", "--sample", "100", ...RUN.slice(0, 2)], true);
    expect(code).toBe(1);
    expect(o.out.filter((l) => l.startsWith("warning:"))).toHaveLength(1);
    expect(o.err.join("\n")).toContain("verify's sample found 1 mismatch(es) and 3 failure(s).");
    const num = (reportOf(o.out)["columns"] as Record<string, any>[]).find((c) => c["column"] === "num")!;
    expect(num["sample"]).toMatchObject({ sampled: 4, decrypted: 4, compared: 1, mismatched: 1, failed_by_code: { RENDERING_REFUSED: 3 } });
  });

  it("BF-68 (#456): verify's sample counts a DateTime with a digit past the millisecond as a failure, not a match against Prisma's read", async () => {
    await retype("legacy_at", "timestamp(6)");
    await plant([{ legacy_at: "'2020-01-02 03:04:05.678'" }, { legacy_at: "'2020-01-02 03:04:05.679'" }]);
    expect((await backfill(["encrypt", "Mistyped", "--source", "at=legacyAt", ...RUN])).code).toBe(0);
    // Row 1 gains microseconds after the run: Prisma reads it as the millisecond that was sealed.
    await admin.$executeRawUnsafe(`UPDATE "mistyped_rows" SET "legacy_at" = '2020-01-02 03:04:05.678123' WHERE "id" = 1`);
    const { code, o } = await backfill(["verify", "Mistyped", "--columns", "at", "--source", "at=legacyAt", "--sample", "100", ...RUN.slice(0, 2)], true);
    expect(code).toBe(1);
    const at = (reportOf(o.out)["columns"] as Record<string, any>[]).find((c) => c["column"] === "at")!;
    expect(at["sample"]).toMatchObject({ sampled: 2, decrypted: 2, compared: 1, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
  });

  it("BF-68 (#456): a String over character(n) feeding a text-path target says at start why its padded values are refused", async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "texted_rows"`);
    await admin.$executeRawUnsafe(`ALTER TABLE "texted_rows" ALTER COLUMN "legacy_num" TYPE char(8) USING NULL`);
    try {
      await admin.$executeRawUnsafe(`INSERT INTO "texted_rows" ("id", "legacy_num") VALUES (1, '21'), (2, '12345678')`);
      const { code, o } = await backfill(["encrypt", "Texted", "--source", "num=legacyNum", ...RUN]);
      expect(code).toBe(0);
      expect(o.out.filter((l) => l.startsWith("warning:"))).toEqual([]);
      const notes = o.out.filter((l) => l.startsWith("note:"));
      expect(notes).toHaveLength(1);
      expect(notes[0]).toContain("Texted.legacyNum is a String, and its column legacy_num is character(n)");
      expect(notes[0]).toContain("trim the values into a varchar or text column first");
      // `'21'` reads as `'21      '`, which the strict conversion refuses; a value that fills the column converts.
      expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_failed: 1, failures_by_code: { RENDERING_REFUSED: 1 } });
    } finally {
      await admin.$executeRawUnsafe(`DELETE FROM "texted_rows"`);
      await admin.$executeRawUnsafe(`ALTER TABLE "texted_rows" ALTER COLUMN "legacy_num" TYPE text USING NULL`);
    }
  });

  it("BF-68 (#456): a domain is not in the table, whatever its base type, so a String over a domain over text is refused", async () => {
    await admin.$executeRawUnsafe(`DROP DOMAIN IF EXISTS fieldseal_test_text_456 CASCADE`);
    await admin.$executeRawUnsafe(`CREATE DOMAIN fieldseal_test_text_456 AS text`);
    try {
      await retype("legacy_name", "fieldseal_test_text_456");
      await plant([{ legacy_name: "'a'" }]);
      const { code, o } = await backfill(["encrypt", "Mistyped", "--source", "name=legacyName", ...RUN]);
      expect(code).toBe(0);
      expect(o.out.filter((l) => l.startsWith("warning:"))[0]).toContain("is a domain (text underneath)");
      expect(reportOf(o.out)).toMatchObject({ values_written: 0, values_failed: 1 });
    } finally {
      await admin.$executeRawUnsafe(`DELETE FROM "mistyped_rows"`);
      await retype("legacy_name", "text");
      await admin.$executeRawUnsafe(`DROP DOMAIN IF EXISTS fieldseal_test_text_456`);
    }
  });
});
