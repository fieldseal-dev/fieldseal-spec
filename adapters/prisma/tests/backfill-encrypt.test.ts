/**
 * The backfill frontend's machinery and its `encrypt` job (docs/13 §10,
 * tools/backfill/PROCEDURE.md): `init`, the state tables, `encrypt` in both
 * shapes, `resume`, `abandon`, the startup checks, the sizing and the cutoff.
 *
 * Each test cites the scenario id it covers (PROCEDURE §10), where there is one.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { runBackfill } from "../src/backfill/index.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  columnHex,
  databaseError,
  definition,
  dropStateTables,
  emptyLedger,
  FakeTime,
  Kill,
  plantLedger,
  rawLedger,
  reportOf,
  runIdOf,
  sameStored,
  resetFixture,
  typedLeaks,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap } from "./fixture/generated/fieldseal-map.ts";
import { BACKEND, loose, makeClient, ph } from "./helpers.ts";

const { base, prisma } = makeClient({ readMode: "permissive" });
const app = loose(prisma);
const admin = baseClient();

afterAll(async () => {
  await resetFixture(admin);
  await base.$disconnect();
  await admin.$disconnect();
});

beforeEach(async () => {
  await emptyLedger(admin);
  await dropStateTables(admin);
});

/** Tenant of row `i`: two organisations, and the legacy values to match. */
function seed(n: number) {
  return Array.from({ length: n }, (_, i) => ({
    seq: BigInt(i + 1),
    orgId: 100 + (i % 2),
    legacyMemo: `memo-${String(i + 1)}@example.com`,
    legacyTag: `tag-${String(i + 1)}`,
  }));
}

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ACK = ["--acknowledge-preexisting-backups"];

async function init(): Promise<void> {
  const o = capture();
  expect(await runBackfill(["init"], { definition: definition(), ...o })).toBe(0);
}

async function read(seq: bigint, orgId: number): Promise<Record<string, unknown> | null> {
  let row: Record<string, unknown> | null = null;
  await tenantScope(String(orgId), async () => {
    row = await app["ledger"]!["findUnique"]!({ where: { seq } });
  });
  return row;
}

async function stateRun(runId: string): Promise<Record<string, unknown>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT * FROM fieldseal_backfill_runs WHERE run_id = ${ph(1)}`,
    runId,
  );
  return rows[0]!;
}

describe("init", () => {
  it("creates the three state tables, and creates only what is missing the second time", async () => {
    const o = capture();
    expect(await runBackfill(["init"], { definition: definition(), ...o })).toBe(0);
    expect(o.out).toEqual(["Created fieldseal_backfill_runs, fieldseal_backfill_failures, fieldseal_backfill_columns."]);
    const again = capture();
    expect(await runBackfill(["init"], { definition: definition(), ...again })).toBe(0);
    expect(again.out).toEqual(["All three state tables already exist."]);

    await admin.$executeRawUnsafe(`DROP TABLE fieldseal_backfill_columns`);
    const partial = capture();
    expect(await runBackfill(["init"], { definition: definition(), ...partial })).toBe(0);
    expect(partial.out).toEqual(["Created fieldseal_backfill_columns."]);
  });

  it("is what every other subcommand tells you to run when a table is missing", async () => {
    await plantLedger(admin, seed(1));
    const o = capture();
    const code = await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag", ...ACK], {
      definition: definition(),
      ...o,
    });
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/fieldseal_backfill_\w+ .*do(es)? not exist.*init/s);
  });
});

describe("encrypt, two columns", () => {
  it("BF-01 two columns: converts every row once, writes the index, and reads back through the extension (BF-04 and BF-08 as well)", async () => {
    await init();
    await plantLedger(admin, [...seed(25), { seq: 26n, orgId: 100, legacyMemo: null, legacyTag: null }]);
    const o = capture();
    const code = await runBackfill(
      [
        "encrypt", "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId",
        "--batch-size", "8", ...FAST, ...ACK,
      ],
      { definition: definition(), ...o },
    );
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({
      job: "encrypt",
      status: "complete",
      rows_scanned: 26,
      values_written: 50,
      values_null: 2,
      values_current: 0,
      values_failed: 0,
      values_anomalous: 0,
      fully_converted: true,
      stopped_by_max_failures: false,
    });
    expect(report.process.batch_rows_min).toBe(1);
    expect(report.process.batch_rows_max).toBeLessThanOrEqual(8);
    const columns = Object.values(report.columns) as Record<string, number>[];
    expect(columns.map((c) => c["values_written"])).toEqual([25, 25]);
    // The start lines carry the config, the limits and both overrides (§9 item 3, docs/13 §10.2).
    const text = o.out.join("\n");
    expect(text).toMatch(/limits: batch_size=8 rows_per_second=1e\+06 max_failures=100 batch_seconds=1/);
    expect(text).toContain("strictRaw: false");
    expect(text).toContain("tenant callback");

    // Every value reads back under its row's tenant, and the index finds the row (BF-01, BF-23's good half).
    for (const r of seed(25)) {
      const row = await read(r.seq, r.orgId);
      expect(row).toMatchObject({ memo: r.legacyMemo, tag: r.legacyTag });
    }
    expect(await read(26n, 100)).toMatchObject({ memo: null, tag: null });
    await tenantScope("101", async () => {
      const found = await app["ledger"]!["findMany"]!({ where: { memo: "memo-2@example.com" } });
      expect(found).toHaveLength(1);
    });
    await tenantScope("100", async () => {
      const found = await app["ledger"]!["findMany"]!({ where: { memo: "memo-2@example.com" } });
      expect(found).toHaveLength(0);
    });

    // BF-04: a new run converts nothing and rewrites no byte.
    const before = await rawLedger(admin);
    const again = capture();
    expect(
      await runBackfill(
        ["encrypt", "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId", ...FAST, ...ACK],
        { definition: definition(), ...again },
      ),
    ).toBe(0);
    expect(reportOf(again.out)).toMatchObject({ values_written: 0, values_current: 50, values_null: 2, rows_scanned: 26 });
    const after = await rawLedger(admin);
    for (const [k, v] of before) expect(sameStored(v, after.get(k))).toBe(true);
  });
});

describe("encrypt, in place", () => {
  it("BF-01 in place: converts the values the column holds, once each, under each row's tenant", async () => {
    await init();
    await plantLedger(
      admin,
      Array.from({ length: 12 }, (_, i) => ({
        seq: BigInt(i + 1),
        orgId: 100 + (i % 3),
        memo: `plain-${String(i + 1)}@example.com`,
        tag: `plain-tag-${String(i + 1)}`,
      })),
    );
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--in-place", "memo,tag", "--tenant", "orgId", "--batch-size", "5", ...FAST, ...ACK],
      { definition: definition(), ...o },
    );
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 12, values_written: 24, values_failed: 0 });
    for (let i = 0; i < 12; i += 1) {
      expect(await read(BigInt(i + 1), 100 + (i % 3))).toMatchObject({
        memo: `plain-${String(i + 1)}@example.com`,
        tag: `plain-tag-${String(i + 1)}`,
      });
    }
    // The stored bytes are envelopes now, and the index sibling holds a value.
    const raw = await rawLedger(admin);
    for (const v of raw.values()) {
      expect(Buffer.from(v["memo"] as Uint8Array).length).toBeGreaterThan(40);
      expect(v["memoBidx"]).not.toBeNull();
    }
  });

  it("refuses `strict`, which cannot read the legacy value, and `readonly`, which cannot write (PROCEDURE §2 item 4)", async () => {
    await init();
    await plantLedger(admin, seed(1));
    for (const [mode, text] of [["strict", /NOT_CIPHERTEXT/], ["readonly", /readonly/]] as const) {
      const o = capture();
      expect(
        await runBackfill(["encrypt", "Ledger", "--in-place", "tag", ...ACK], {
          definition: definition({ readMode: mode }),
          ...o,
        }),
      ).toBe(1);
      expect(o.err.join("\n")).toMatch(text);
    }
  });
});

describe("the client the frontend builds (docs/13 §10.2)", () => {
  it("removes the user's tenant callback and overrides strictRaw, and prints both", async () => {
    await init();
    await plantLedger(
      admin,
      Array.from({ length: 4 }, (_, i) => ({ seq: BigInt(i + 1), orgId: 100 + i, memo: `m${String(i)}@example.com` })),
    );
    const o = capture();
    // A callback that returns one tenant for every write would store each row under it, with nothing raised.
    const code = await runBackfill(
      ["encrypt", "Ledger", "--in-place", "memo", "--tenant", "orgId", ...FAST, ...ACK],
      { definition: definition({ tenant: () => "constant-tenant", strictRaw: true }), ...o },
    );
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const text = o.out.join("\n");
    expect(text).toContain("tenant callback: REMOVED");
    expect(text).toContain("strictRaw: false (OVERRIDDEN from true");
    expect(reportOf(o.out)).toMatchObject({ values_written: 4, values_failed: 0 });
    for (let i = 0; i < 4; i += 1) expect(await read(BigInt(i + 1), 100 + i)).toMatchObject({ memo: `m${String(i)}@example.com` });
  });
});

describe("values the run cannot convert are failures, and are left as they were", () => {
  it("BF-09 a reserved-version value in place fails with UNKNOWN_FORMAT_VERSION, bytes unchanged; BF-23 a value of another tenant does not decrypt under this one", async () => {
    await init();
    const reserved = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(120, 7)]);
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, memo: reserved },
      { seq: 2n, orgId: 100, memo: "ok@example.com" },
      { seq: 3n, orgId: 101, memo: "other@example.com" },
    ]);
    const o = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--in-place", "memo", "--tenant", "orgId", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ values_written: 2, values_failed: 1, fully_converted: false });
    expect(report.failures_by_code).toEqual({ UNKNOWN_FORMAT_VERSION: 1 });
    const raw = await rawLedger(admin);
    expect(Buffer.from(raw.get("1")!["memo"] as Uint8Array).equals(reserved)).toBe(true);
    // Each written value decrypts under its own row's tenant, and does not under the other's (BF-23).
    expect(await read(2n, 100)).toMatchObject({ memo: "ok@example.com" });
    await expect(read(2n, 101)).rejects.toMatchObject({ code: expect.stringMatching(/COMMITMENT_INVALID|AAD_MISMATCH|TAG_INVALID/) });
    expect(await read(3n, 101)).toMatchObject({ memo: "other@example.com" });
    // The index finds the row under its tenant, and not under the other.
    await tenantScope("101", async () => {
      expect(await app["ledger"]!["findMany"]!({ where: { memo: "other@example.com" } })).toHaveLength(1);
      expect(await app["ledger"]!["findMany"]!({ where: { memo: "ok@example.com" } })).toHaveLength(0);
    });
  });

  it("§7.4: a value the serving index refuses (docs/09 §7.2) fails with INVALID_ARGUMENT, not RENDERING_REFUSED, bytes unchanged, and the run goes on", async () => {
    await init();
    // U+0378 is unassigned, and `exact`'s nfc-casefold-v1 refuses it (on_unindexable defaults to refuse).
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, memo: "bad\u0378@example.com" },
      { seq: 2n, orgId: 100, memo: "ok@example.com" },
    ]);
    const before = await rawLedger(admin);
    const o = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--in-place", "memo", "--tenant", "orgId", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ values_written: 1, values_failed: 1, fully_converted: false });
    expect(report.failures_by_code).toEqual({ INVALID_ARGUMENT: 1 });
    const after = await rawLedger(admin);
    expect(sameStored(after.get("1"), before.get("1"))).toBe(true);
    expect(after.get("1")!["memoBidx"]).toBeNull();
    expect(await read(2n, 100)).toMatchObject({ memo: "ok@example.com" });
  });
});

describe.skipIf(BACKEND !== "sqlite")("#420: a legacy value the client cannot read, in the two-column shape", () => {
  // SQLite keeps whatever storage class a value was written in, so a legacy column can hold a value its Prisma type
  // cannot be read as. Prisma refuses it on the client, for the whole `findMany` the batch reads legacy values with:
  // text in a `BigInt` column is `BigInt()`'s `SyntaxError`, a BLOB in a `BigInt` or `DateTime` one is `P2023`, and
  // both messages quote the stored value. Postgres enforces its types and cannot hold one.
  const SECRET_COUNT = "unreadable-count-7f3a";
  const SECRET_DAY = "unreadable-day-9c1e";
  const day = (d: string) => new Date(`${d}T00:00:00.000Z`);
  const COUNT = columnHex(fieldsealFieldMap, "Verified", "count");
  const DAY = columnHex(fieldsealFieldMap, "Verified", "day");
  const RUN = ["encrypt", "Verified", "--source", "count=legacyCount", "--source", "day=legacyDay", ...FAST, ...ACK];

  async function plant(): Promise<void> {
    await admin.$executeRawUnsafe(`DELETE FROM "verified_rows"`);
    for (const id of [1, 2, 3, 4, 5]) {
      await loose(admin)["verified"]!["create"]!({ data: { id, legacyCount: BigInt(id * 1000), legacyDay: day(`2001-01-0${String(id)}`) } });
    }
    // Row 2: text in the BigInt column. Row 3: a BLOB in the DateTime column. Row 4: a BLOB in both.
    await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_count" = ? WHERE "id" = 2`, SECRET_COUNT);
    await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_day" = CAST(? AS BLOB) WHERE "id" = 3`, SECRET_DAY);
    await admin.$executeRawUnsafe(
      `UPDATE "verified_rows" SET "legacy_count" = CAST(? AS BLOB), "legacy_day" = CAST(? AS BLOB) WHERE "id" = 4`,
      SECRET_COUNT,
      SECRET_DAY,
    );
  }

  async function stored(): Promise<Map<number, { count: string; day: string }>> {
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id", typeof("count") AS ct, hex("count") AS ch, typeof("day") AS dt, hex("day") AS dh FROM "verified_rows" ORDER BY "id"`,
    );
    return new Map(rows.map((r) => [Number(r["id"]), { count: `${String(r["ct"])}:${String(r["ch"])}`, day: `${String(r["dt"])}:${String(r["dh"])}` }]));
  }

  afterAll(async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "verified_rows"`);
    await admin.$executeRawUnsafe(`DELETE FROM "priced_rows"`);
  });

  it("fails that one value with RENDERING_REFUSED, leaves it, converts every other value and completes", async () => {
    await init();
    await plant();
    const o = capture();
    // Before #420 this rejected with the client's error, and the run stayed `running` with nothing recorded.
    expect(await runBackfill(RUN, { definition: definition(), ...o })).toBe(0);
    expect(o.err).toEqual([]);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 5, values_written: 6, values_failed: 4, fully_converted: false });
    expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 4 });
    const failures = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT row_key, column_uuid, error_code FROM fieldseal_backfill_failures ORDER BY row_key, column_uuid`,
    );
    const pinned = failures.map((f) => `${String((JSON.parse(String(f["row_key"])) as unknown[])[0])} ${f["column_uuid"] === COUNT ? "count" : f["column_uuid"] === DAY ? "day" : "?"} ${String(f["error_code"])}`);
    expect(pinned.sort()).toEqual(["2 count RENDERING_REFUSED", "3 day RENDERING_REFUSED", "4 count RENDERING_REFUSED", "4 day RENDERING_REFUSED"]);

    // The refused values' targets are untouched (NULL); every readable value in the same rows was written.
    const after = await stored();
    expect(after.get(2)!.count).toBe("null:");
    expect(after.get(3)!.day).toBe("null:");
    expect(after.get(4)).toEqual({ count: "null:", day: "null:" });
    for (const [id, col] of [[1, "count"], [1, "day"], [2, "day"], [3, "count"], [5, "count"], [5, "day"]] as const) {
      expect(after.get(id)![col]).toMatch(/^blob:/);
    }
    const legacy = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id", typeof("legacy_count") AS ct, typeof("legacy_day") AS dt FROM "verified_rows" WHERE "id" IN (2, 3, 4) ORDER BY "id"`,
    );
    expect(legacy.map((r) => `${String(r["ct"])}/${String(r["dt"])}`)).toEqual(["text/text", "integer/blob", "blob/blob"]);

    // BF-16: no output names a refused value, though the client's own errors quote it.
    const text = o.all();
    for (const v of [SECRET_COUNT, SECRET_DAY, Buffer.from(SECRET_COUNT).toString("hex"), Buffer.from(SECRET_DAY).toString("hex")]) {
      expect(text).not.toContain(v);
      expect(text.toLowerCase()).not.toContain(v.toLowerCase());
    }
  });

  it("finds nothing more to do on a second run: the failed values stay failures, the converted ones current", async () => {
    await init();
    await plant();
    expect(await runBackfill(RUN, { definition: definition(), ...capture() })).toBe(0);
    const o = capture();
    expect(await runBackfill(RUN, { definition: definition(), ...o })).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 0, values_failed: 4 });
    expect(reportOf(o.out).failures_by_code).toEqual({ RENDERING_REFUSED: 4 });
  });

  it("text in a Decimal legacy column is RENDERING_REFUSED too: decimal.js's own error is the value's, not the tool's", async () => {
    // Prisma converts a `Decimal` with decimal.js, which refuses text with a plain `Error` ("[DecimalError] Invalid
    // argument: …", quoting the value), not `P2023` or a `SyntaxError`. Before the #431 review it was `INTERNAL`.
    const SECRET = "n/a-unreadable-amount-5b2d";
    await init();
    await admin.$executeRawUnsafe(`DELETE FROM "priced_rows"`);
    for (const [id, amount] of [[1, "12.50"], [2, "7"], [3, "0.001"]] as const) {
      await admin.$executeRawUnsafe(`INSERT INTO "priced_rows" ("id", "legacy_amount") VALUES (?, ?)`, id, Number(amount));
    }
    await admin.$executeRawUnsafe(`UPDATE "priced_rows" SET "legacy_amount" = ? WHERE "id" = 2`, SECRET);
    const o = capture();
    const run = ["encrypt", "Priced", "--source", "amount=legacyAmount", ...FAST, ...ACK];
    expect(await runBackfill(run, { definition: definition(), ...o })).toBe(0);
    expect(o.err).toEqual([]);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 3, values_written: 2, values_failed: 1 });
    expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 1 });
    const failures = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT row_key, error_code FROM fieldseal_backfill_failures`);
    expect(failures.map((f) => `${String((JSON.parse(String(f["row_key"])) as unknown[])[0])} ${String(f["error_code"])}`)).toEqual(["2 RENDERING_REFUSED"]);
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id", typeof("amount") AS t, typeof("legacy_amount") AS lt FROM "priced_rows" ORDER BY "id"`,
    );
    expect(rows.map((r) => `${String(r["t"])}/${String(r["lt"])}`)).toEqual(["blob/real", "null/text", "blob/real"]);
    const text = o.all();
    for (const v of [SECRET, Buffer.from(SECRET).toString("hex")]) expect(text.toLowerCase()).not.toContain(v.toLowerCase());
  });
});

describe.skipIf(BACKEND !== "sqlite")("#435, BF-68: a legacy value the client reads as another value, in the two-column shape", () => {
  // SQLite keeps whatever storage class a value was written in, and for some Prisma reads a value of the wrong one as a
  // different value with no error: a REAL in an `Int` column as its integer part, an integer other than 0 or 1 in a
  // `Boolean` one as `false`, microseconds, a day the month lacks or text that is not a date in a `DateTime` column.
  // Sealed, it would decrypt cleanly to the wrong value. The batch's select finds them by storage class (#447), and
  // each is RENDERING_REFUSED in its own row and column (PROCEDURE §6.3 step 1, BF-68).
  // `backfill-storage-class.test.ts` pins the cases one by one.
  const RUN = [
    "encrypt", "Typed",
    "--source", "num=legacyNum", "--source", "big=legacyBig", "--source", "flag=legacyFlag",
    "--source", "ratio=legacyRatio", "--source", "at=legacyAt",
    ...FAST, ...ACK,
  ];
  const COLUMNS = ["num", "big", "flag", "ratio", "at"] as const;
  const AT = "'2020-01-02T03:04:05.678+00:00'";
  const NOT_A_DATE = "not-a-date-legacy-7c41";

  async function plant(): Promise<void> {
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
    // [id, legacy_num, legacy_big, legacy_flag, legacy_ratio, legacy_at], as SQL literals.
    const rows: readonly (readonly [number, string, string, string, string, string])[] = [
      [1, "12", "1152921504606846976", "1", "1.5", AT], // every value of its type's own class
      [2, "12.5", "12.5", "2", "''", "12.5"], // every value one the read takes as another
      [3, "''", "'0x10'", "0.5", "2", "1577934245678"], // three wrong, then a whole REAL and milliseconds, both exact
      [4, "-1", "0", "'true'", "-0.25", AT], // every value exact, the Boolean as text
      [5, "NULL", "NULL", "x'616263'", "NULL", "'2020-01-02T03:04:05.678123Z'"], // microseconds: read as .678
      [6, "NULL", "NULL", "'FALSE'", "NULL", "'2020-02-30T00:00:00Z'"], // read as March 1
      [7, "NULL", "NULL", "-1", "NULL", "'2020-01-02 03:04:05.6'"], // exact, as Prisma reads naive text: UTC
      [8, "7", "NULL", "NULL", "NULL", `'${NOT_A_DATE}'`], // text that is not a date, read as an invalid Date; the Int is exact
    ];
    for (const r of rows) {
      await admin.$executeRawUnsafe(
        `INSERT INTO "typed_rows" ("id", "legacy_num", "legacy_big", "legacy_flag", "legacy_ratio", "legacy_at") VALUES (${r.join(", ")})`,
      );
    }
  }

  const REFUSED = ["2 at", "2 big", "2 flag", "2 num", "2 ratio", "3 big", "3 flag", "3 num", "5 at", "5 flag", "6 at", "7 flag", "8 at"];

  async function pinned(): Promise<string[]> {
    const failures = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT row_key, column_uuid, error_code FROM fieldseal_backfill_failures`,
    );
    const name = new Map(COLUMNS.map((c) => [columnHex(fieldsealFieldMap, "Typed", c), c]));
    return failures
      .map((f) => `${String((JSON.parse(String(f["row_key"])) as unknown[])[0])} ${name.get(String(f["column_uuid"])) ?? "?"} ${String(f["error_code"])}`)
      .sort();
  }

  afterAll(async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
  });

  it("BF-68 (#435, #447): fails each such value with RENDERING_REFUSED, leaves it, converts every other value of its row and batch, and no value appears in any output or state table", async () => {
    await init();
    await plant();
    const o = capture();
    expect(await runBackfill(RUN, { definition: definition(), ...o })).toBe(0);
    expect(o.err).toEqual([]);
    const report = reportOf(o.out);
    // 8 rows by 5 columns: 15 written, 13 refused, 12 NULL.
    expect(report).toMatchObject({ status: "complete", rows_scanned: 8, values_written: 15, values_failed: 13, values_null: 12, fully_converted: false });
    expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 13 });
    expect(await pinned()).toEqual(REFUSED.map((r) => `${r} RENDERING_REFUSED`));

    // A refused value's target is left NULL and its legacy value as it was; every other value was written.
    const stored = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "id", ${COLUMNS.map((c) => `typeof("${c}") AS "${c}", typeof("legacy_${c}") AS "l_${c}"`).join(", ")} FROM "typed_rows" ORDER BY "id"`,
    );
    for (const r of stored) {
      for (const c of COLUMNS) {
        const id = Number(r["id"]);
        const want = REFUSED.includes(`${String(id)} ${c}`) ? "null" : r[`l_${c}`] === "null" ? "null" : "blob";
        expect(`${String(id)} ${c} ${String(r[c])}`).toBe(`${String(id)} ${c} ${want}`);
      }
    }
    expect(stored.find((r) => Number(r["id"]) === 2)).toMatchObject({ l_num: "real", l_big: "real", l_flag: "integer", l_ratio: "text", l_at: "real" });
    expect(stored.find((r) => Number(r["id"]) === 8)).toMatchObject({ l_num: "integer", l_at: "text" });

    // The values written decrypt to what the legacy column holds.
    const read = async (id: number) => (await app["typed"]!["findUnique"]!({ where: { id } }))!;
    expect(await read(1)).toMatchObject({ num: 12, big: 1152921504606846976n, flag: true, ratio: 1.5, at: new Date("2020-01-02T03:04:05.678Z") });
    expect(await read(3)).toMatchObject({ num: null, big: null, flag: null, ratio: 2, at: new Date("2020-01-02T03:04:05.678Z") });
    expect(await read(4)).toMatchObject({ num: -1, big: 0, flag: true, ratio: -0.25 });
    expect(await read(6)).toMatchObject({ flag: false, at: null });
    expect(await read(7)).toMatchObject({ flag: null, at: new Date("2020-01-02T03:04:05.600Z") });
    expect(await read(8)).toMatchObject({ num: 7, at: null });

    // BF-16: no value, refused or written, and no envelope appears in stdout, stderr or a state table.
    const plain = [NOT_A_DATE, "0x10", "616263", "2020-02-30", "678123", "2020-01-02", "1152921504606846976", "1577934245678"];
    expect(await typedLeaks(admin, o.all(), plain)).toEqual([]);
    // The check's own control: it does see a value where one is.
    expect(await typedLeaks(admin, `failed on ${NOT_A_DATE}`, plain)).toEqual([NOT_A_DATE]);
  });

  it("finds nothing more to do on a second run: the refused values stay failures", async () => {
    await init();
    await plant();
    expect(await runBackfill(RUN, { definition: definition(), ...capture() })).toBe(0);
    const o = capture();
    expect(await runBackfill(RUN, { definition: definition(), ...o })).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 0, values_failed: 13 });
    expect(reportOf(o.out).failures_by_code).toEqual({ RENDERING_REFUSED: 13 });
  });
});

describe.skipIf(BACKEND !== "postgres")("BF-68 on Postgres: a legacy column of the attribute's own type (one of another type: backfill-legacy-types.test.ts, #456)", () => {
  afterAll(async () => {
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
  });

  it("BF-68 over the fixture's Postgres tables: each legacy column's type is its attribute's own and the database enforces it, so every stored value is of that type and the read changes none", async () => {
    // PROCEDURE §6.3 step 1 and BF-68: where every stored legacy value is of the attribute's type and the database
    // enforces it, the read changes none. Here each legacy column of Typed is of its Prisma type's own Postgres type,
    // so the start check of #456 finds no mismatch and prints nothing. A Prisma attribute mapped over a column of
    // another type, which the fixture declares nowhere, is refused, value by value: backfill-legacy-types.test.ts.
    const columns = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'typed_rows' AND column_name LIKE 'legacy_%' ORDER BY column_name`,
    );
    expect(columns.map((c) => `${String(c["column_name"])} ${String(c["data_type"])}`)).toEqual([
      "legacy_at timestamp without time zone",
      "legacy_big bigint",
      "legacy_flag boolean",
      "legacy_num integer",
      "legacy_ratio double precision",
    ]);

    // The database refuses a value of another type, each of which SQLite keeps and Prisma's read there changes.
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);
    for (const [column, literal] of [["legacy_num", "''"], ["legacy_big", "'abc'"], ["legacy_flag", "2"], ["legacy_ratio", "''"], ["legacy_at", "'not-a-date-legacy-7c41'"]] as const) {
      await expect(admin.$executeRawUnsafe(`INSERT INTO "typed_rows" ("id", "${column}") VALUES (99, ${literal})`), column).rejects.toThrow();
    }
    // A number with a fraction, and (from Postgres 16) hex text, are converted by the database as they are written, so
    // what is stored is an integer, which Prisma reads exactly.
    await admin.$executeRawUnsafe(`INSERT INTO "typed_rows" ("id", "legacy_num", "legacy_big") VALUES (99, 12.5, '0x0d')`);
    const [cast] = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      `SELECT "legacy_num"::text AS n, "legacy_big"::text AS b FROM "typed_rows" WHERE "id" = 99`,
    );
    expect(cast).toEqual({ n: "13", b: "13" });
    const legacy = await loose(admin)["typed"]!["findUnique"]!({ where: { id: 99 }, select: { legacyNum: true, legacyBig: true } });
    expect(legacy).toEqual({ legacyNum: 13, legacyBig: 13n });
    await admin.$executeRawUnsafe(`DELETE FROM "typed_rows"`);

    // So there is nothing for a check to find: every value is converted, and each decrypts to what the column holds.
    const AT = "'2020-01-02T03:04:05.678'";
    for (const r of [
      [1, "12", "1152921504606846976", "true", "1.5", AT],
      [2, "-1", "0", "false", "-0.25", "'2020-02-29T00:00:00'"],
      [3, "NULL", "NULL", "NULL", "NULL", "NULL"],
    ]) {
      await admin.$executeRawUnsafe(
        `INSERT INTO "typed_rows" ("id", "legacy_num", "legacy_big", "legacy_flag", "legacy_ratio", "legacy_at") VALUES (${r.join(", ")})`,
      );
    }
    await init();
    const o = capture();
    const run = [
      "encrypt", "Typed",
      "--source", "num=legacyNum", "--source", "big=legacyBig", "--source", "flag=legacyFlag",
      "--source", "ratio=legacyRatio", "--source", "at=legacyAt",
      ...FAST, ...ACK,
    ];
    expect(await runBackfill(run, { definition: definition(), ...o })).toBe(0);
    expect(o.err).toEqual([]);
    expect(o.out.filter((l) => l.startsWith("warning:") || l.startsWith("note:"))).toEqual([]);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 3, values_written: 10, values_failed: 0, values_null: 5 });
    const read = async (id: number) => (await app["typed"]!["findUnique"]!({ where: { id } }))!;
    expect(await read(1)).toMatchObject({ num: 12, big: 1152921504606846976n, flag: true, ratio: 1.5, at: new Date("2020-01-02T03:04:05.678Z") });
    expect(await read(2)).toMatchObject({ num: -1, big: 0, flag: false, ratio: -0.25, at: new Date("2020-02-29T00:00:00.000Z") });
  });
});

describe("start refusals", () => {
  it("BF-10: a populated table without the acknowledgement prints the text and writes nothing", async () => {
    await init();
    await plantLedger(admin, seed(2));
    const o = capture();
    const code = await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag"], { definition: definition(), ...o });
    expect(code).toBe(1);
    expect(o.out.join("\n")).toContain("This table already holds data. Encrypting it now does not encrypt the copies");
    expect(o.err.join("\n")).toMatch(/--acknowledge-preexisting-backups was not given/);
    const runs = await admin.$queryRawUnsafe<unknown[]>(`SELECT 1 FROM fieldseal_backfill_runs`);
    expect(runs).toHaveLength(0);
  });

  it("BF-26: a tenant-bound column with no tenant column, and a tenant column that is not needed", async () => {
    await init();
    await plantLedger(admin, seed(1));
    let o = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--columns", "memo", ...ACK], { definition: definition(), ...o })).toBe(1);
    expect(o.err.join("\n")).toMatch(/memo of Ledger is tenant-bound.*--tenant FIELD/s);
    o = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--columns", "tag", "--tenant", "orgId", ...ACK], { definition: definition(), ...o }),
    ).toBe(1);
    expect(o.err.join("\n")).toMatch(/no column of this run is tenant-bound/);
    // A tenant column the adapter encrypts.
    o = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--columns", "memo", "--tenant", "tag", ...ACK], { definition: definition(), ...o }),
    ).toBe(1);
    expect(o.err.join("\n")).toMatch(/encrypts/);
    const runs = await admin.$queryRawUnsafe<unknown[]>(`SELECT 1 FROM fieldseal_backfill_runs`);
    expect(runs).toHaveLength(0);
  });

  it("takes no --source on the jobs that read no legacy column", async () => {
    for (const job of ["rotate", "clear"]) {
      const o = capture();
      expect(
        await runBackfill([job, "Ledger", "--columns", "tag", "--source", "tag=tagLegacy", "--all-rows"], {
          definition: definition(),
          ...o,
        }),
      ).toBe(2);
    }
  });
});

describe("the catalog check (docs/13 §10.3 item 1)", () => {
  const withLedger = (patch: Record<string, unknown>) => ({
    ...fieldsealFieldMap,
    models: fieldsealFieldMap.models.map((m) => (m.model === "Ledger" ? { ...m, ...patch } : m)),
  }) as typeof fieldsealFieldMap;

  it("refuses a map whose primary key is not the database's, naming both", async () => {
    await init();
    await plantLedger(admin, seed(2));
    const o = capture();
    const code = await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag", ...ACK], {
      definition: definition({}, withLedger({ primaryKey: ["orgId"] })),
      ...o,
    });
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/field map says the primary key is \(org_id\).*has \(seq\)/s);
  });

  it("refuses a map with no physical names, and a table with no primary key in the map", async () => {
    await init();
    const stripped = fieldsealFieldMap.models.map((m) => {
      if (m.model !== "Ledger") return m;
      const { table: _t, columns: _c, primaryKey: _p, ...rest } = m as unknown as Record<string, unknown>;
      return rest;
    });
    let o = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag", ...ACK], {
        definition: definition({}, { ...fieldsealFieldMap, models: stripped } as never),
        ...o,
      }),
    ).toBe(1);
    expect(o.err.join("\n")).toMatch(/no physical names for Ledger/);
    o = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag", ...ACK], {
        definition: definition({}, withLedger({ primaryKey: null })),
        ...o,
      }),
    ).toBe(1);
    expect(o.err.join("\n")).toMatch(/no primary key/);
  });

  it("refuses a table the database does not have a key for", async () => {
    await init();
    await admin.$executeRawUnsafe(`CREATE TABLE "nokey_rows" ("a" TEXT, "b" TEXT)`);
    try {
      const map = withLedger({ table: { name: "nokey_rows", schema: null } });
      const o = capture();
      expect(
        await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag", ...ACK], { definition: definition({}, map), ...o }),
      ).toBe(1);
      expect(o.err.join("\n")).toMatch(/has no primary key|does not have/);
    } finally {
      await admin.$executeRawUnsafe(`DROP TABLE "nokey_rows"`);
    }
  });
});

describe("resume, kill and abandon", () => {
  const ARGS = [
    "encrypt", "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId",
    "--batch-size", "4", ...FAST, ...ACK,
  ];

  it("BF-02: killed between two batches, then resumed, ends where an uninterrupted run does", async () => {
    await init();
    await plantLedger(admin, seed(20));
    const o = capture();
    await expect(
      runBackfill(ARGS, {
        definition: definition(),
        hooks: { betweenBatches: (seq) => { if (seq === 3) throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const stopped = await stateRun(runId);
    expect(stopped["status"]).toBe("running");
    expect(Number(stopped["batch_seq"])).toBe(3);
    const done = Number(stopped["rows_scanned"]);
    expect(done).toBeGreaterThan(0);
    expect(done).toBeLessThan(20);
    const mid = await rawLedger(admin);

    const resumed = capture();
    expect(await runBackfill(["resume", runId, ...FAST], { definition: definition(), ...resumed })).toBe(0);
    expect(resumed.out[0]).toContain(`run ${runId}: job encrypt, resumed`);
    expect(reportOf(resumed.out)).toMatchObject({ status: "complete", rows_scanned: 20, values_written: 40, values_failed: 0 });
    // The rows converted before the kill have the bytes they had.
    const end = await rawLedger(admin);
    const firstKeys = [...mid.keys()].filter((k) => mid.get(k)!["tag"] !== null).slice(0, done);
    expect(firstKeys.length).toBeGreaterThan(0);
    for (let i = 1; i <= done; i += 1) expect(sameStored(mid.get(String(i)), end.get(String(i)))).toBe(true);
    for (const r of seed(20)) expect(await read(r.seq, r.orgId)).toMatchObject({ memo: r.legacyMemo, tag: r.legacyTag });
  });

  it("BF-03: killed inside a batch, after its writes and before the commit, nothing moved", async () => {
    await init();
    await plantLedger(admin, seed(6));
    const o = capture();
    await expect(
      runBackfill(ARGS, {
        definition: definition(),
        hooks: { beforeCommit: (seq) => { if (seq === 2) throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const run = await stateRun(runIdOf(o.out));
    // Batch 1 committed (one row); batch 2 wrote rows and the cursor, and took them all back.
    expect(Number(run["batch_seq"])).toBe(1);
    expect(Number(run["rows_scanned"])).toBe(1);
    expect(run["status"]).toBe("running");
    const raw = await rawLedger(admin);
    expect([...raw.values()].filter((v) => v["tag"] !== null && (v["memo"] as Uint8Array | null) !== null)).toHaveLength(1);
  });

  it("BF-19 a start while a run is running is refused by the unique constraint, naming it; abandon releases the table and a new run starts", async () => {
    await init();
    await plantLedger(admin, seed(10));
    const o = capture();
    await expect(
      runBackfill(ARGS, { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);

    // While it is running, a new run on the table is refused by the unique constraint, naming it.
    const held = capture();
    expect(await runBackfill(ARGS, { definition: definition(), ...held })).toBe(1);
    expect(held.err.join("\n")).toContain(`run ${runId} is already running on this table`);
    const rows = await admin.$queryRawUnsafe<unknown[]>(`SELECT 1 FROM fieldseal_backfill_runs`);
    expect(rows).toHaveLength(1);

    const a = capture();
    expect(await runBackfill(["abandon", runId], { definition: definition(), ...a })).toBe(0);
    expect(a.out.join("\n")).toContain(`run ${runId} is abandoned`);
    const run = await stateRun(runId);
    expect(run["status"]).toBe("abandoned");
    expect(run["running_table_uuid"]).toBeNull();
    const none = capture();
    expect(await runBackfill(["abandon", runId], { definition: definition(), ...none })).toBe(1);
    // Resuming an ended run is refused; a new run starts and finishes the table.
    const gone = capture();
    expect(await runBackfill(["resume", runId], { definition: definition(), ...gone })).toBe(1);
    expect(gone.err.join("\n")).toMatch(/is `abandoned`, not `running`/);
    const fresh = capture();
    expect(await runBackfill(ARGS, { definition: definition(), ...fresh })).toBe(0);
    expect(reportOf(fresh.out)).toMatchObject({ status: "complete", rows_scanned: 10 });
  });

  it("BF-18: a run row of another procedure version is refused on resume", async () => {
    await init();
    await plantLedger(admin, seed(10));
    const o = capture();
    await expect(
      runBackfill(ARGS, { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    for (const version of [4, 6]) {
      await admin.$executeRawUnsafe(`UPDATE fieldseal_backfill_runs SET procedure_version = ${ph(1)} WHERE run_id = ${ph(2)}`, version, runId);
      const r = capture();
      expect(await runBackfill(["resume", runId], { definition: definition(), ...r })).toBe(1);
      expect(r.err.join("\n")).toContain(`written under procedure version ${String(version)}`);
    }
  });

  it("BF-05: a resume under a changed write suite or index parameter is refused, naming the member", async () => {
    await init();
    await plantLedger(admin, seed(10));
    const o = capture();
    await expect(
      runBackfill(ARGS, { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const before = await rawLedger(admin);
    // A different map: the index's truncate_bits changed.
    const changed = {
      ...fieldsealFieldMap,
      models: fieldsealFieldMap.models.map((m) =>
        m.model === "Ledger" ? { ...m, indexes: m.indexes.map((i) => ({ ...i, truncateBits: 14 })) } : m,
      ),
    } as typeof fieldsealFieldMap;
    const r = capture();
    expect(await runBackfill(["resume", runId], { definition: definition({}, changed), ...r })).toBe(1);
    expect(r.err.join("\n")).toMatch(/Differs: columns\[[0-9a-f]{32}\]\.indexes\[exact\]\.truncate_bits/);
    const after = await rawLedger(admin);
    for (const [k, v] of before) expect(sameStored(v, after.get(k))).toBe(true);
  });
});

describe("a failing value (§7.4)", () => {
  it("BF-23 a NULL tenant is CONTEXT_UNAVAILABLE and the value is left; BF-20 --max-failures stops after the batch and the run stays running", async () => {
    await init();
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, legacyMemo: "a@example.com", legacyTag: "t1" },
      { seq: 2n, orgId: null, legacyMemo: "b@example.com", legacyTag: "t2" },
      { seq: 3n, orgId: 101, legacyMemo: "c@example.com", legacyTag: "t3" },
    ]);
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId", ...FAST, ...ACK],
      { definition: definition(), ...o },
    );
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", values_written: 5, values_failed: 1, fully_converted: false });
    expect(report.failures_by_code).toEqual({ CONTEXT_UNAVAILABLE: 1 });
    expect(o.out[o.out.findIndex((l) => l.startsWith("The table is NOT fully converted"))]).toBeDefined();
    const raw = await rawLedger(admin);
    expect(raw.get("2")!["memo"]).toBeNull();
    expect(raw.get("2")!["tag"]).not.toBeNull();
    const failure = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT row_key, error_code FROM fieldseal_backfill_failures`);
    expect(failure).toEqual([{ row_key: '["2"]', error_code: "CONTEXT_UNAVAILABLE" }]);

    // --max-failures: stops after the batch that reached it, and a resume starts beyond the failed rows.
    await emptyLedger(admin);
    await dropStateTables(admin);
    await init();
    await plantLedger(
      admin,
      Array.from({ length: 10 }, (_, i) => ({ seq: BigInt(i + 1), orgId: null, legacyMemo: "x@example.com", legacyTag: null })),
    );
    const stop = capture();
    expect(
      await runBackfill(
        ["encrypt", "Ledger", "--source", "memo=legacyMemo", "--tenant", "orgId", "--max-failures", "2", "--batch-size", "4", ...FAST, ...ACK],
        { definition: definition(), ...stop },
      ),
    ).toBe(1);
    expect(stop.err.join("\n")).toMatch(/stopped at --max-failures and is still `running`/);
    const run = await stateRun(runIdOf(stop.out));
    expect(run["status"]).toBe("running");
    expect(Number(run["values_failed"])).toBeGreaterThanOrEqual(2);
    const cursor = JSON.parse(String(run["cursor_value"])) as string[];
    expect(Number(cursor[0])).toBe(Number(run["rows_scanned"]));
  });
});

describe("sizing, cutoff and retry (PROCEDURE §5.2 step 6, §5.3, §5.4)", () => {
  /** A run on a fake clock, whose rows cost `cost()` seconds each. */
  async function drive(
    rows: number,
    cost: (row: { key: string }) => number,
    extra: string[] = [],
    hooksIn: Record<string, unknown> = {},
    planted: Parameters<typeof plantLedger>[1] = seed(rows),
  ) {
    await init();
    await plantLedger(admin, planted);
    const t = new FakeTime();
    const selected: number[] = [];
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--source", "tag=legacyTag", "--rows-per-second", "1000000", "--sqlite-yield", "0.1", ...extra, ...ACK],
      {
        definition: definition(),
        clock: t.clock,
        sleep: t.recordingSleep,
        hooks: {
          afterSelect: (r: readonly unknown[]) => void selected.push(r.length),
          afterRow: (row: { key: string }) => void (t.now += cost(row)),
          ...hooksIn,
        },
        ...o,
      },
    );
    return { code, t, selected, report: reportOf(o.out), out: o.out };
  }

  it("BF-64 the first batch has one row, and none selects more than twice the one before", async () => {
    const { selected, report, code } = await drive(40, () => 2 ** -10, ["--batch-size", "50"]);
    expect(code).toBe(0);
    expect(selected.slice(0, 6)).toEqual([1, 2, 4, 8, 16, 9]);
    expect(report.values_written).toBe(40);
    expect(report.process.batch_rows_min).toBe(1);
    expect(report.process.batch_rows_max).toBe(16);
  });

  it("BF-64 sizing settles at batch_seconds over the cost of a processed row", async () => {
    const { selected, report } = await drive(100, () => 0.0625, ["--batch-size", "200", "--batch-seconds", "1"]);
    // c = 1/16 s, so floor(1 / c) = 16 once the doubling reaches it.
    expect(selected.slice(0, 6)).toEqual([1, 2, 4, 8, 16, 16]);
    expect(Math.max(...selected)).toBe(16);
    expect(report.values_written).toBe(100);
    expect(report.process.max_batch_seconds).toBeLessThanOrEqual(1.001);
  });

  it("BF-64 a batch is cut off at batch_seconds, records the last row processed, and the next batch selects the rest", async () => {
    let cost = 0.015625;
    const keys: string[][] = [];
    const seen: { seq: number; status: string; rowsScanned: number; cursor: string[] }[] = [];
    const { report, code } = await drive(70, () => cost, ["--batch-size", "200", "--batch-seconds", "1"], {
      afterSelect: (r: readonly { key: string }[]) => {
        keys.push(r.map((row) => row.key));
        // From the sixth select (which asks for 32), a row costs half a second.
        if (keys.length === 6) cost = 0.5;
      },
      betweenBatches: async (seq: number) => {
        const runs = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
          `SELECT status, cursor_value, rows_scanned FROM fieldseal_backfill_runs`,
        );
        seen.push({
          seq,
          status: String(runs[0]!["status"]),
          rowsScanned: Number(runs[0]!["rows_scanned"]),
          cursor: JSON.parse(String(runs[0]!["cursor_value"])) as string[],
        });
      },
    });
    expect(code).toBe(0);
    expect(keys.slice(0, 6).map((k) => k.length)).toEqual([1, 2, 4, 8, 16, 32]);
    // The sixth batch: 1+2+4+8+16 rows before it, then two of the 32 it selected, cut off after the second 0.5 s row.
    const cut = seen.find((s) => s.seq === 6)!;
    expect(cut).toBeDefined();
    // The cursor is the last row processed, not the last selected, and the count covers processed rows only.
    expect(cut.cursor).toEqual([keys[5]![1]]);
    expect(cut.cursor).toEqual(["33"]);
    expect(cut.rowsScanned).toBe(31 + 2);
    // A select that returned rows the batch did not reach does not make the run complete.
    expect(seen.every((s) => s.status === "running")).toBe(true);
    // The next batch selects again from the first row the cut-off batch did not reach.
    expect(keys[6]![0]).toBe(keys[5]![2]);
    expect(keys[6]![0]).toBe("34");
    // Every row was processed exactly once: each batch processed the first (its rows_scanned step) of the rows it
    // selected, and those runs of keys cover the table with no gap and no repeat.
    expect(keys.length).toBe(seen.length + 1);
    const scanned = [0, ...seen.map((s) => s.rowsScanned), 70];
    const processed = keys.flatMap((k, i) => k.slice(0, scanned[i + 1]! - scanned[i]!));
    expect(processed).toEqual(Array.from({ length: 70 }, (_, i) => String(i + 1)));
    expect(report).toMatchObject({ status: "complete", rows_scanned: 70, values_written: 70 });
    expect(report.process.batch_rows_min).toBe(1);
    expect(report.process.max_batch_seconds).toBeLessThanOrEqual(1.5);
  });

  it("BF-64 a batch cut off is not the end of the run, though its select returned fewer rows than it asked for", async () => {
    let cost = 0.001;
    const returned: number[] = [];
    const statuses: string[] = [];
    const { report, code } = await drive(5, () => cost, ["--batch-size", "200", "--batch-seconds", "1"], {
      afterSelect: (r: readonly unknown[]) => {
        returned.push(r.length);
        // Batches of 1 and 2 rows, then a select of the last 2 rows asked as 4: each row now takes 1.5 s, so the
        // batch stops after one, with the select short of n but a row left unprocessed.
        if (returned.length === 3) cost = 1.5;
      },
      betweenBatches: async () => {
        const runs = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT status FROM fieldseal_backfill_runs`);
        statuses.push(String(runs[0]!["status"]));
      },
    });
    expect(code).toBe(0);
    // The hook sees the rows a select returned, not the n it asked for. That the third select asked for 4, and so
    // ran short at 2, rests on the doubling from 1 that "the first batch has one row…" above pins: were the third
    // batch sized at 2, this sequence would be the same and the short-select case would go untested.
    expect(returned).toEqual([1, 2, 2, 1, 0]);
    // After the third batch, 4 of 5 rows are done and the run is still running; so it is after the fourth.
    expect(statuses).toEqual(["running", "running", "running", "running"]);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 5, values_written: 5 });
  });

  it("BF-64 a batch rolled back on a database error is retried with half the rows, after the back-off (PROCEDURE §5.4)", async () => {
    let failed = false;
    const { selected, report, t, code } = await drive(30, () => 0.001, ["--batch-size", "16"], {
      beforeCommit: (seq: number) => {
        // The batch of 4 rows (the third) fails once, with the transaction's timeout error.
        if (seq === 3 && !failed) {
          failed = true;
          throw databaseError("P2028");
        }
      },
    });
    expect(code).toBe(0);
    // 1, 2, 4 (rolled back), then 2 again, from the same cursor; the size then doubles from the halved one.
    expect(selected.slice(0, 5)).toEqual([1, 2, 4, 2, 4]);
    expect(t.sleeps).toContain(1);
    expect(report).toMatchObject({ status: "complete", values_written: 30, rows_scanned: 30 });
  });

  it("§5.4 gives up after eight consecutive database errors, leaving the run running", async () => {
    await init();
    await plantLedger(admin, seed(5));
    const t = new FakeTime();
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--source", "tag=legacyTag", "--rows-per-second", "1000000", ...ACK],
      { definition: definition(), clock: t.clock, sleep: t.recordingSleep, hooks: { beforeCommit: () => { throw databaseError("P2034"); } }, ...o },
    );
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/8 consecutive database errors/);
    expect(t.sleeps.slice(0, 7)).toEqual([1, 2, 4, 8, 16, 32, 60]);
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT status, batch_seq FROM fieldseal_backfill_runs`);
    expect(rows[0]!["status"]).toBe("running");
    expect(Number(rows[0]!["batch_seq"])).toBe(0);
  });


  /** `rows` rows of which only `pending` hold a legacy value to convert; the rest are NULL. */
  const sparse = (rows: number, pending: (i: number) => boolean) =>
    seed(rows).map((r, i) => (pending(i + 1) ? r : { ...r, legacyTag: null, legacyMemo: null }));

  it("BF-64 over a table mostly converted already, with a few pending rows, the batches grow toward the cap instead of staying small", async () => {
    // Every twentieth row is pending and costs a quarter of a second; the rest cost nothing to pass.
    const isPending = (i: number): boolean => i % 20 === 0;
    const { selected, report } = await drive(
      200,
      (row) => (isPending(Number(row.key)) ? 0.25 : 0),
      ["--batch-size", "100", "--batch-seconds", "1"],
      {},
      sparse(200, isPending),
    );
    expect(selected[0]).toBe(1);
    for (let i = 1; i < selected.length; i += 1) expect(selected[i]!).toBeLessThanOrEqual(2 * Math.max(1, selected[i - 1]!));
    expect(Math.max(...selected)).toBeGreaterThan(8);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 200, values_written: 10, values_null: 190 });
    expect(report.process.max_batch_seconds).toBeLessThanOrEqual(1 + 0.25);
  });

  it("BF-64 a stretch of pending rows after the converted ones: the cutoff ends the batch at batch_seconds and one row's cost, and the next batch processes the rest, every row once", async () => {
    // Forty rows that cost nothing, then forty at half a second each.
    const isPending = (i: number): boolean => i > 40;
    const { selected, report } = await drive(
      80,
      (row) => (isPending(Number(row.key)) ? 0.5 : 0),
      ["--batch-size", "100", "--batch-seconds", "1"],
      {},
      sparse(80, isPending),
    );
    expect(report).toMatchObject({ status: "complete", rows_scanned: 80, values_written: 40, values_null: 40, values_failed: 0 });
    // No hold is more than batch_seconds and one row's cost, the stretch of dear rows included.
    expect(report.process.max_batch_seconds).toBeLessThanOrEqual(1.5);
    // The batch that reached the stretch selected more rows than it processed, so the stretch took several batches.
    expect(selected.length).toBeGreaterThan(5);
    expect(selected.reduce((a, b) => a + b, 0)).toBeGreaterThan(80);
  });

  it("BF-14: with a rate that binds, the measured rate does not exceed it beyond one batch", async () => {
    const { report } = await drive(30, () => 0, ["--batch-size", "10", "--rows-per-second", "10"]);
    expect(report.rows_scanned).toBe(30);
    // The fake clock advances only by the limiter's sleeps: 30 rows at 10 per second, with a first batch of burst.
    expect(report.process.seconds).toBeGreaterThanOrEqual(2);
  });
});

describe("BF-65: a run leaves every value it does not write as it was (PROCEDURE §6.2, §6.3 step 2)", () => {
  const SOURCES = ["--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId"];

  /** The named stored columns of one row, as the database holds them. */
  async function stored(seq: bigint, columns: readonly string[]): Promise<Record<string, unknown>> {
    const row = (await rawLedger(admin)).get(String(seq))!;
    return Object.fromEntries(columns.map((c) => [c, row[c]]));
  }

  async function run(args: readonly string[]): Promise<Record<string, any>> {
    const o = capture();
    const code = await runBackfill(["encrypt", "Ledger", ...args, ...FAST, ...ACK], { definition: definition(), ...o });
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    return reportOf(o.out);
  }

  async function findsByMemo(orgId: number, memo: string): Promise<number> {
    let n = 0;
    await tenantScope(String(orgId), async () => {
      n = ((await app["ledger"]!["findMany"]!({ where: { memo } })) as unknown[]).length;
    });
    return n;
  }

  it("BF-65 two columns: a column outside the run keeps its envelope and its index", async () => {
    await init();
    await plantLedger(admin, [{ seq: 1n, orgId: 100, legacyMemo: "a@bf65.example", legacyTag: "tag-a" }]);
    expect(await run(["--source", "memo=legacyMemo", "--tenant", "orgId"])).toMatchObject({ values_written: 1 });
    const memoBefore = await stored(1n, ["memo", "memoBidx"]);

    expect(await run(["--source", "tag=legacyTag"])).toMatchObject({ values_written: 1 });
    expect(sameStored(memoBefore, await stored(1n, ["memo", "memoBidx"]))).toBe(true);
    expect(await read(1n, 100)).toMatchObject({ memo: "a@bf65.example", tag: "tag-a" });
    expect(await findsByMemo(100, "a@bf65.example")).toBe(1);
  });

  it("BF-65 two columns: a `current` column in the run keeps its envelope, and the pending one is written with its index", async () => {
    await init();
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, legacyMemo: "one@bf65.example" },
      { seq: 2n, orgId: 101, legacyTag: "tag-two" },
    ]);
    // Row one's memo and row two's tag become `current`; then each row gains the other legacy value.
    await run(["--source", "memo=legacyMemo", "--tenant", "orgId"]);
    await run(["--source", "tag=legacyTag"]);
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "legacy_tag" = ${ph(1)} WHERE "seq" = ${ph(2)}`, "tag-one", 1n);
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "legacy_memo" = ${ph(1)} WHERE "seq" = ${ph(2)}`, "two@bf65.example", 2n);
    const oneBefore = await stored(1n, ["memo", "memoBidx"]);
    const twoBefore = await stored(2n, ["tag"]);

    expect(await run(SOURCES)).toMatchObject({ values_written: 2, values_current: 2, values_failed: 0 });
    expect(sameStored(oneBefore, await stored(1n, ["memo", "memoBidx"]))).toBe(true);
    expect(sameStored(twoBefore, await stored(2n, ["tag"]))).toBe(true);
    expect(await read(1n, 100)).toMatchObject({ memo: "one@bf65.example", tag: "tag-one" });
    expect(await read(2n, 101)).toMatchObject({ memo: "two@bf65.example", tag: "tag-two" });
    expect(await findsByMemo(101, "two@bf65.example")).toBe(1);
  });

  it("BF-65 in place: a column outside the run keeps its envelope and its index", async () => {
    await init();
    await plantLedger(admin, [{ seq: 1n, orgId: 100, memo: "a@bf65.example", tag: "tag-a" }]);
    expect(await run(["--in-place", "memo", "--tenant", "orgId"])).toMatchObject({ values_written: 1 });
    const memoBefore = await stored(1n, ["memo", "memoBidx"]);

    expect(await run(["--in-place", "tag"])).toMatchObject({ values_written: 1 });
    expect(sameStored(memoBefore, await stored(1n, ["memo", "memoBidx"]))).toBe(true);
    expect(await read(1n, 100)).toMatchObject({ memo: "a@bf65.example", tag: "tag-a" });
    expect(await findsByMemo(100, "a@bf65.example")).toBe(1);
  });

  it("BF-65 in place: a `current` column in the run keeps its envelope, and the pending one is written with its index", async () => {
    await init();
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, memo: "one@bf65.example" },
      { seq: 2n, orgId: 101, tag: "tag-two" },
    ]);
    await run(["--in-place", "memo,tag", "--tenant", "orgId"]);
    // Each row gains a plaintext value in the column it lacked.
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "tag" = ${ph(1)} WHERE "seq" = ${ph(2)}`, "tag-one", 1n);
    await admin.$executeRawUnsafe(
      `UPDATE "ledger_rows" SET "memo" = ${ph(1)} WHERE "seq" = ${ph(2)}`,
      Buffer.from("two@bf65.example", "utf8"),
      2n,
    );
    const oneBefore = await stored(1n, ["memo", "memoBidx"]);
    const twoBefore = await stored(2n, ["tag"]);

    expect(await run(["--in-place", "memo,tag", "--tenant", "orgId"])).toMatchObject({
      values_written: 2,
      values_current: 2,
      values_failed: 0,
    });
    expect(sameStored(oneBefore, await stored(1n, ["memo", "memoBidx"]))).toBe(true);
    expect(sameStored(twoBefore, await stored(2n, ["tag"]))).toBe(true);
    expect(await read(1n, 100)).toMatchObject({ memo: "one@bf65.example", tag: "tag-one" });
    expect(await read(2n, 101)).toMatchObject({ memo: "two@bf65.example", tag: "tag-two" });
    expect(await findsByMemo(101, "two@bf65.example")).toBe(1);
  });
});
