/**
 * `encrypt`'s scenarios of PROCEDURE §10 that the machinery's own tests
 * (backfill-encrypt.test.ts) do not name: NULLs, two processes, the refusals of
 * a resume and of a start, tenants of every type, per-column counts, primary
 * keys of every type, and nothing sensitive in the output. Each test's name
 * starts with its id, as Django's do.
 *
 * Both legs. Where a scenario needs a second writer at the same moment, SQLite
 * needs a second process (better-sqlite3 waits for a lock synchronously, which
 * would stop this process's event loop and the batch with it) and Postgres
 * takes a second connection in this one.
 */

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { runBackfill } from "../src/backfill/index.ts";
import * as state from "../src/backfill/state.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  columnHex,
  databaseError,
  dbOf,
  definition,
  dropStateTables,
  emptyLedger,
  FakeTime,
  Kill,
  patchMap,
  plantLedger,
  rawLedger,
  reportOf,
  rewriteConfig,
  runIdOf,
  withoutUuids,
  sameStored,
  stateCounts,
  resetFixture,
} from "./backfill-helpers.ts";
import { appWrite, realSleep, spawnBin, writeBinConfig } from "./backfill-peer.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { BACKEND, loose, makeClient, ph } from "./helpers.ts";

const { base, prisma } = makeClient({ readMode: "permissive" });
const app = loose(prisma);
const admin = baseClient();
const db = dbOf(admin);

afterAll(async () => {
  await resetFixture(admin);
  await base.$disconnect();
  await admin.$disconnect();
});

const TABLES = ["text_keyed", "bin_tenant", "uuid_keyed", "pair_rows"];

beforeEach(async () => {
  await emptyLedger(admin);
  for (const t of TABLES) await admin.$executeRawUnsafe(`DELETE FROM "${t}"`);
  await dropStateTables(admin);
});

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ACK = ["--acknowledge-preexisting-backups"];

async function init(): Promise<void> {
  expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
}

function ledger(n: number) {
  return Array.from({ length: n }, (_, i) => ({
    seq: BigInt(i + 1),
    orgId: 100 + (i % 2),
    legacyMemo: `memo-${String(i + 1)}@example.com`,
    legacyTag: `tag-${String(i + 1)}`,
  }));
}

const LEDGER_ARGS = [
  "encrypt", "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId", "--batch-size", "4", ...FAST, ...ACK,
];

async function killedLedgerRun(rows = 10, killAfter = 2): Promise<string> {
  await init();
  await plantLedger(admin, ledger(rows));
  const o = capture();
  await expect(
    runBackfill(LEDGER_ARGS, {
      definition: definition(),
      hooks: { betweenBatches: (seq) => { if (seq === killAfter) throw new Kill(); } },
      ...o,
    }),
  ).rejects.toBeInstanceOf(Kill);
  return runIdOf(o.out);
}

async function stateRun(runId: string): Promise<Record<string, unknown>> {
  return (await db.query(`SELECT * FROM fieldseal_backfill_runs WHERE run_id = ?`, [runId]))[0]!;
}

// -- TextKeyed: a text key, two text tenant columns, a column that is tenant-bound and one that is not ---------------

interface TextRow {
  readonly id: string;
  readonly region?: string | null;
  readonly site?: string | null;
  readonly note?: string | null;
  readonly body?: string | Uint8Array | null;
  readonly legacyBody?: string | null;
}

const bytes = (v: string | Uint8Array | null | undefined): Buffer | null =>
  v === undefined || v === null ? null : typeof v === "string" ? Buffer.from(v, "utf8") : Buffer.from(v);

async function plantText(rows: readonly TextRow[]): Promise<void> {
  for (const r of rows) {
    await admin.$executeRawUnsafe(
      `INSERT INTO "text_keyed" ("id", "region", "site", "note", "body", "legacy_body") VALUES (${[1, 2, 3, 4, 5, 6].map(ph).join(", ")})`,
      r.id, r.region ?? null, r.site ?? null, r.note ?? null, bytes(r.body), r.legacyBody ?? null,
    );
  }
}

async function rawText(): Promise<Map<string, Record<string, unknown>>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT "id", "note", "body", "bodyBidx" FROM "text_keyed" ORDER BY "id"`,
  );
  return new Map(rows.map((r) => [String(r["id"]), r]));
}

async function readText(id: string, region: string | null): Promise<Record<string, unknown> | null> {
  let row: Record<string, unknown> | null = null;
  const go = async (): Promise<void> => {
    row = await app["textKeyed"]!["findUnique"]!({ where: { id } });
  };
  await (region === null ? go() : tenantScope(region, go));
  return row;
}

const key = (i: number): string => `row-${String(i).padStart(3, "0")}`;

/** `n` rows with plaintext `note` and `body`, in place, `site` NULL on every row and `region` alternating. */
function mixed(n: number, options: { site?: string | null } = {}): TextRow[] {
  return Array.from({ length: n }, (_, i) => ({
    id: key(i),
    region: i % 2 === 0 ? "r1" : "r2",
    site: options.site === undefined ? null : options.site,
    note: `a-value-${String(i).padStart(3, "0")}`,
    body: `b-value-${String(i).padStart(3, "0")}`,
  }));
}

const MIXED = (tenant: string, batch = 50) => [
  "encrypt", "TextKeyed", "--in-place", "note,body", "--tenant", tenant, "--batch-size", String(batch), ...FAST, ...ACK,
];

const B = columnHex(MAP, "TextKeyed", "body");
const A = columnHex(MAP, "TextKeyed", "note");

/** Kill after the third batch (1 + 2 + 4 = 7 rows), as Django's `RAMP_KILL`. */
const RAMP_KILLED = 7;

async function killedMixed(tenant: string, n = 25, rows: TextRow[] = mixed(n)): Promise<string> {
  await init();
  await plantText(rows);
  const o = capture();
  await expect(
    runBackfill(MIXED(tenant), {
      definition: definition(),
      hooks: { betweenBatches: (seq) => { if (seq === 3) throw new Kill(); } },
      ...o,
    }),
  ).rejects.toBeInstanceOf(Kill);
  return runIdOf(o.out);
}

async function written(runId: string): Promise<Record<string, number>> {
  return Object.fromEntries(Object.entries(await state.loadColumnCounts(db, runId)).map(([k, v]) => [k, v.values_written]));
}

async function abandon(runId: string): Promise<void> {
  expect(await runBackfill(["abandon", runId], { definition: definition(), ...capture() })).toBe(0);
}

/** A run over `note` and `body` killed after one batch and abandoned, `site` NULL on every row: `note` written, `body` failed. */
async function abandonedUnwrittenB(n = 25): Promise<string> {
  const id = await killedMixed("site", n);
  await abandon(id);
  return id;
}

const sums = async (runId: string): Promise<void> => {
  const run = await stateRun(runId);
  const columns = await state.loadColumnCounts(db, runId);
  expect(Object.keys(columns).length).toBeGreaterThan(0);
  for (const name of state.VALUE_COUNTS) {
    expect(Object.values(columns).reduce((a, c) => a + c[name], 0)).toBe(Number(run[name]));
  }
};

// =====================================================================================================================

describe("values the run counts and leaves alone", () => {
  it("BF-04 a new run over a table a run completed writes nothing, and no envelope's bytes change, in either shape", async () => {
    await init();
    await plantLedger(admin, ledger(9));
    const first = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition(), ...first })).toBe(0);
    const before = await rawLedger(admin);
    const again = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition(), ...again })).toBe(0);
    expect(reportOf(again.out)).toMatchObject({ status: "complete", values_written: 0, values_current: 18, rows_scanned: 9 });
    for (const [k, v] of before) expect(sameStored(v, (await rawLedger(admin)).get(k))).toBe(true);

    // In place: the same, over a table of plaintext.
    await emptyLedger(admin);
    await plantLedger(admin, ledger(6).map((r) => ({ seq: r.seq, orgId: r.orgId, memo: r.legacyMemo, tag: r.legacyTag })));
    const inPlace = ["encrypt", "Ledger", "--in-place", "memo,tag", "--tenant", "orgId", ...FAST, ...ACK];
    expect(await runBackfill(inPlace, { definition: definition(), ...capture() })).toBe(0);
    const converted = await rawLedger(admin);
    const second = capture();
    expect(await runBackfill(inPlace, { definition: definition(), ...second })).toBe(0);
    expect(reportOf(second.out)).toMatchObject({ values_written: 0, values_current: 12 });
    for (const [k, v] of converted) expect(sameStored(v, (await rawLedger(admin)).get(k))).toBe(true);
  });

  it("BF-08 NULL values, in both shapes, are counted null, left NULL, and their index left NULL", async () => {
    await init();
    // Two columns: a NULL legacy value. In place: a NULL stored value.
    await plantLedger(admin, [
      { seq: 1n, orgId: 100, legacyMemo: null, legacyTag: null },
      { seq: 2n, orgId: 100, legacyMemo: "x@example.com", legacyTag: "t" },
    ]);
    const o = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition(), ...o })).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_null: 2, values_written: 2 });
    const raw = await rawLedger(admin);
    expect(raw.get("1")).toMatchObject({ memo: null, memoBidx: null, tag: null });
    expect(raw.get("2")!["memoBidx"]).not.toBeNull();

    await emptyLedger(admin);
    await dropStateTables(admin);
    await init();
    await plantLedger(admin, [{ seq: 1n, orgId: 100, memo: null, tag: null }, { seq: 2n, orgId: 100, memo: "y@example.com", tag: "u" }]);
    const inPlace = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--in-place", "memo,tag", "--tenant", "orgId", ...FAST, ...ACK], { definition: definition(), ...inPlace }),
    ).toBe(0);
    expect(reportOf(inPlace.out)).toMatchObject({ values_null: 2, values_written: 2 });
    expect((await rawLedger(admin)).get("1")).toMatchObject({ memo: null, memoBidx: null, tag: null });
  });

  it("BF-09 a reserved-version value in an in-place column fails with UNKNOWN_FORMAT_VERSION, its bytes unchanged, and the report says the table is not fully converted", async () => {
    await init();
    const reserved = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(120, 9)]);
    await plantText([
      { id: "a", region: "r1", note: "ok", body: "fine" },
      { id: "b", region: "r1", note: "ok", body: reserved },
    ]);
    const o = capture();
    expect(await runBackfill(MIXED("region"), { definition: definition(), ...o })).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ values_failed: 1, values_written: 3, fully_converted: false });
    expect(report.failures_by_code).toEqual({ UNKNOWN_FORMAT_VERSION: 1 });
    expect(o.out.join("\n")).toContain("The table is NOT fully converted");
    expect(Buffer.from((await rawText()).get("b")!["body"] as Uint8Array).equals(reserved)).toBe(true);
  });

  it.skipIf(BACKEND !== "sqlite")(
    "BF-09 a TEXT, an INTEGER and a REAL value in a BLOB column (and a BLOB in a TEXT one), in place, fail with RENDERING_REFUSED, untouched, and the run completes",
    async () => {
      await init();
      // SQLite keeps a value's storage class when a column's type changes (#251). Prisma cannot read such a value
      // (`P2023`); the run records it as the value's failure and goes on, as Django does for one its field cannot read.
      await plantText([
        { id: "k0", region: "r1", note: "n0", body: "plain-0" },
        { id: "k4", region: "r1", note: "n4", body: "plain-4" },
      ]);
      await admin.$executeRawUnsafe(
        `INSERT INTO "text_keyed" ("id", "region", "note", "body") VALUES ` +
          `('k1', 'r1', 'n1', CAST('legacy text value' AS TEXT)), ` +
          `('k2', 'r1', 'n2', 42), ` +
          `('k3', 'r1', 'n3', 3.5), ` +
          `('k5', 'r1', x'0102', CAST('plain-5' AS BLOB))`,
      );
      const stored = async (): Promise<Map<string, string>> => {
        const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
          `SELECT "id", typeof("body") AS bt, hex("body") AS bh, typeof("note") AS nt, hex("note") AS nh FROM "text_keyed" ORDER BY "id"`,
        );
        return new Map(rows.map((r) => [String(r["id"]), `${String(r["bt"])}:${String(r["bh"])}|${String(r["nt"])}:${String(r["nh"])}`]));
      };
      const before = await stored();
      const o = capture();
      expect(await runBackfill(MIXED("region"), { definition: definition(), ...o })).toBe(0);
      const report = reportOf(o.out);
      expect(report).toMatchObject({ status: "complete", rows_scanned: 6, values_failed: 4, values_written: 8, fully_converted: false });
      expect(report.failures_by_code).toEqual({ RENDERING_REFUSED: 4 });
      const failures = await db.query(`SELECT row_key, error_code FROM fieldseal_backfill_failures ORDER BY row_key`);
      expect(failures.map((f) => [f["row_key"], f["error_code"]])).toEqual([
        ['["k1"]', "RENDERING_REFUSED"],
        ['["k2"]', "RENDERING_REFUSED"],
        ['["k3"]', "RENDERING_REFUSED"],
        ['["k5"]', "RENDERING_REFUSED"],
      ]);
      // The failed values are as they were. k1..k3 body is the failed one (their note converts); k5 note is.
      const after = await stored();
      const nodes = (v: string): [string, string] => [v.split("|")[0]!, v.split("|")[1]!];
      for (const id of ["k1", "k2", "k3"]) expect(nodes(after.get(id)!)[0]).toBe(nodes(before.get(id)!)[0]);
      expect(nodes(after.get("k5")!)[1]).toBe(nodes(before.get("k5")!)[1]);
      // Every other value converted.
      for (const id of ["k0", "k4"]) {
        expect(nodes(after.get(id)!)[0]).not.toBe(nodes(before.get(id)!)[0]);
        expect(nodes(after.get(id)!)[1]).not.toBe(nodes(before.get(id)!)[1]);
      }
      for (const id of ["k1", "k2", "k3"]) expect(nodes(after.get(id)!)[1]).not.toBe(nodes(before.get(id)!)[1]);
      expect(nodes(after.get("k5")!)[0]).not.toBe(nodes(before.get("k5")!)[0]);
      expect(String((await readText("k0", "r1"))!["body"])).toBe("plain-0");
    },
  );
});

describe("the acknowledgement (BF-10, BF-27)", () => {
  it("BF-10 an empty table needs no acknowledgement, and a resume does not ask again", async () => {
    await init();
    const empty = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--source", "tag=legacyTag"], { definition: definition(), ...empty })).toBe(0);
    expect(reportOf(empty.out)).toMatchObject({ status: "complete", rows_scanned: 0 });

    await dropStateTables(admin);
    const id = await killedLedgerRun(12, 1);
    const resumed = capture();
    expect(await runBackfill(["resume", id, ...FAST], { definition: definition(), ...resumed })).toBe(0);
    expect(resumed.out.join("\n")).not.toContain("This table already holds data");
    expect(reportOf(resumed.out)).toMatchObject({ status: "complete" });
  });

  it("BF-27 is not applicable: docs/13 names no column whose conversion can rewrite a value, so an in-place run asks only for BF-10's flag", async () => {
    await init();
    await plantLedger(admin, [{ seq: 1n, orgId: 1, memo: "plain@example.com", tag: "plain" }]);
    const o = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--in-place", "memo,tag", "--tenant", "orgId", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    expect(o.out.join("\n")).not.toContain("encrypts the columns listed below in place");
    expect(reportOf(o.out)).toMatchObject({ values_written: 2 });
  });
});

describe("two processes (BF-06, BF-07, BF-19, BF-32)", () => {
  it("BF-06 a second process resuming a run the first has moved on exits at the claim (step 3), and the first goes on", async () => {
    const id = await killedLedgerRun(14, 1);
    // The first process holds the run row's `batch_seq` from before: it resumes, and between its batches a second
    // process resumes the same run and finishes it, so the first's next claim changes no row.
    let second: number | undefined;
    const secondOut = capture();
    const first = capture();
    const code = await runBackfill(["resume", id, "--batch-size", "4", ...FAST], {
      definition: definition(),
      hooks: {
        betweenBatches: async (seq) => {
          if (second !== undefined) return;
          void seq;
          second = await runBackfill(["resume", id, "--batch-size", "100", ...FAST], { definition: definition(), ...secondOut });
        },
      },
      ...first,
    });
    expect(second).toBe(0);
    expect(reportOf(secondOut.out)).toMatchObject({ status: "complete", rows_scanned: 14 });
    expect(code).toBe(1);
    expect(first.err.join("\n")).toMatch(/owned by another process, or has ended \(PROCEDURE §5\.2 step 3\)/);
    expect((await stateRun(id))["status"]).toBe("complete");
  });

  it.skipIf(BACKEND !== "postgres")("BF-06 on Postgres, while the first is mid-batch: the second waits on the run row, then exits at the claim", async () => {
    await init();
    await plantLedger(admin, ledger(10));
    // A killed run, so that there is a run row both processes have read at batch_seq 1.
    const o = capture();
    await expect(
      runBackfill(LEDGER_ARGS, { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const id = runIdOf(o.out);
    let secondDone: Promise<number> | undefined;
    const secondOut = capture();
    let waiting = false;
    const first = capture();
    const code = await runBackfill(["resume", id, "--batch-size", "4", ...FAST], {
      definition: definition(),
      hooks: {
        afterSelect: async () => {
          if (secondDone !== undefined) return;
          // Inside the first's batch, which holds the run row: the second process reads the same run row.
          secondDone = runBackfill(["resume", id, ...FAST], { definition: definition(), ...secondOut });
          await realSleep(750);
          waiting = secondOut.out.length === 0 || !secondOut.out.some((l) => l.startsWith("{"));
        },
      },
      ...first,
    });
    expect(code).toBe(0);
    expect(await secondDone).toBe(1);
    expect(waiting).toBe(true);
    expect(secondOut.err.join("\n")).toMatch(/owned by another process, or has ended/);
    expect(reportOf(first.out)).toMatchObject({ status: "complete", rows_scanned: 10 });
  });

  it("BF-07 an application update to a row the current batch has selected is not lost: it waits for the batch, then the row holds its value, encrypted", async () => {
    await init();
    await plantLedger(admin, ledger(12));
    const target = 5; // batches of 1, 2, 4: the third selects rows 4 to 7
    const fresh = "fresh@backfill.example";
    let writer: ReturnType<typeof appWrite> | undefined;
    let inProcess: Promise<unknown> | undefined;
    let blocked: boolean | undefined;
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--batch-size", "4", "--batch-seconds", "30", ...FAST, ...ACK],
      {
        definition: definition(),
        hooks: {
          afterSelect: async (rows) => {
            if (!rows.some((r) => r.key === String(target))) return;
            if (BACKEND === "sqlite") {
              // Another process: this one's better-sqlite3 would wait synchronously for the lock this batch holds.
              writer = appWrite(target, fresh);
              await writer.line("start");
              await realSleep(800);
              blocked = !writer.lines.some((l) => l.startsWith("done"));
            } else {
              let settled = false;
              inProcess = app["ledger"]!["update"]!({ where: { seq: BigInt(target) }, data: { tag: fresh } }).then(() => void (settled = true));
              await realSleep(750);
              blocked = !settled;
            }
          },
        },
        ...o,
      },
    );
    expect(code).toBe(0);
    if (writer !== undefined) expect(await writer.line("done")).toMatch(/^done \d+$/);
    else await inProcess;
    expect(blocked).toBe(true); // the batch's lock held the application's write
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 12 });
    const row = (await app["ledger"]!["findUnique"]!({ where: { seq: BigInt(target) } }))!;
    expect(row["tag"]).toBe(fresh);
    // Encrypted, and the index finds it: the stored bytes are not the plaintext.
    const raw = (await rawLedger(admin)).get(String(target))!;
    expect(String(raw["tag"])).not.toBe(fresh);
    expect(String(raw["tag"]).length).toBeGreaterThan(40);
    // The neighbours converted as the run meant: the legacy value of the row after it.
    expect((await app["ledger"]!["findUnique"]!({ where: { seq: 6n } }))!["tag"]).toBe("tag-6");
  });
});

describe("--max-failures (BF-20)", () => {
  it("BF-20 a run stopped by max_failures mid-way through failing rows leaves the failing batch committed, past every failed row, and the resume completes", async () => {
    await init();
    // Rows 1 to 3 have no tenant; the rest do.
    await plantLedger(
      admin,
      Array.from({ length: 12 }, (_, i) => ({
        seq: BigInt(i + 1),
        orgId: i < 3 ? null : 100,
        legacyMemo: `m${String(i + 1)}@example.com`,
        legacyTag: null,
      })),
    );
    const args = ["encrypt", "Ledger", "--source", "memo=legacyMemo", "--tenant", "orgId", "--max-failures", "2", ...FAST, ...ACK];
    const stopped = capture();
    expect(await runBackfill(args, { definition: definition(), ...stopped })).toBe(1);
    expect(stopped.err.join("\n")).toMatch(/stopped at --max-failures and is still `running`/);
    const id = runIdOf(stopped.out);
    const run = await stateRun(id);
    expect(run["status"]).toBe("running");
    // Batches of 1 and 2 rows: three failures, the second batch committed whole.
    expect(Number(run["values_failed"])).toBe(3);
    expect(JSON.parse(String(run["cursor_value"]))).toEqual(["3"]);
    const failures = await db.query(`SELECT row_key, error_code FROM fieldseal_backfill_failures ORDER BY row_key`);
    expect(failures.map((f) => [f["row_key"], f["error_code"]])).toEqual([
      ['["1"]', "CONTEXT_UNAVAILABLE"], ['["2"]', "CONTEXT_UNAVAILABLE"], ['["3"]', "CONTEXT_UNAVAILABLE"],
    ]);
    // The same setting, resumed: it starts beyond them, and completes when the failures do not continue.
    const resumed = capture();
    expect(await runBackfill(["resume", id, "--max-failures", "2", ...FAST], { definition: definition(), ...resumed })).toBe(0);
    expect(reportOf(resumed.out)).toMatchObject({ status: "complete", rows_scanned: 12, values_written: 9, values_failed: 3 });
    expect(reportOf(resumed.out).stopped_by_max_failures).toBe(false);
  });
});

describe("a resume and a new start under changed declarations (BF-05, BF-21, BF-22)", () => {
  const withSuite = (suiteId: number) =>
    patchMap(MAP, "Ledger", (m) => ({ ...m, indexes: m.indexes.map((i) => ({ ...i, suiteId })) }));
  const LEDGER_EXACT = columnHex(MAP, "Ledger", "memo");

  it("BF-05 a resume under a changed write suite is refused, naming write_suite, and writes nothing", async () => {
    // 0xFF02 is registered and not implemented by this core, so no client can have it as its write suite: the run
    // is the one recorded under it, and the live client's write suite (0xFF01) is the member that differs.
    const id = await killedLedgerRun();
    await rewriteConfig(admin, id, (doc) => void (doc["write_suite"] = 0xff02));
    const before = await rawLedger(admin);
    const r = capture();
    expect(await runBackfill(["resume", id], { definition: definition(), ...r })).toBe(1);
    expect(r.err.join("\n")).toMatch(/Differs: write_suite/);
    for (const [k, v] of before) expect(sameStored(v, (await rawLedger(admin)).get(k))).toBe(true);
  });

  it("BF-21 a resume with one index's declared suite_id changed, and write_suite unchanged, is refused, naming that index's suite_id", async () => {
    const id = await killedLedgerRun();
    const before = await rawLedger(admin);
    const r = capture();
    expect(await runBackfill(["resume", id], { definition: definition({}, withSuite(0xff02)), ...r })).toBe(1);
    expect(r.err.join("\n")).toContain(`columns[${LEDGER_EXACT}].indexes[exact].suite_id`);
    for (const [k, v] of before) expect(sameStored(v, (await rawLedger(admin)).get(k))).toBe(true);
    expect((await stateRun(id))["status"]).toBe("running");
  });

  it("BF-22 a new run after an abandoned run that wrote values, with one index's suite_id changed, is refused, naming the run and the member, and leaves no run row; after one that wrote nothing it starts", async () => {
    const id = await killedLedgerRun();
    await abandon(id);
    const rows = await rawLedger(admin);
    const counts = await stateCounts(admin);
    const refused = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition({}, withSuite(0xff02)), ...refused })).toBe(1);
    const message = refused.err.join("\n");
    expect(message).toContain(id);
    expect(message).toContain("(abandoned)");
    expect(message).toContain(`columns[${LEDGER_EXACT}].indexes[exact].suite_id`);
    // Its transaction rolled back: no run row, no column rows, and nothing written.
    expect(await stateCounts(admin)).toEqual(counts);
    for (const [k, v] of rows) expect(sameStored(v, (await rawLedger(admin)).get(k))).toBe(true);

    // An abandoned run that wrote nothing does not count.
    await dropStateTables(admin);
    await emptyLedger(admin);
    await init();
    await plantLedger(admin, ledger(6));
    const none = capture();
    await expect(
      runBackfill(LEDGER_ARGS, { definition: definition(), hooks: { beforeCommit: () => { throw new Kill(); } }, ...none }),
    ).rejects.toBeInstanceOf(Kill);
    const emptyRun = runIdOf(none.out);
    expect(Number((await stateRun(emptyRun))["values_written"])).toBe(0);
    await abandon(emptyRun);
    const second = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition({}, withSuite(0xff02)), ...second })).toBe(0);
    expect(reportOf(second.out)).toMatchObject({ status: "complete", values_written: 12 });
  });
});

describe("nothing sensitive in output or state (BF-16)", () => {
  /** Every secret of `rows`: plaintext, and each stored value as text, hex and base64. */
  function secrets(values: readonly unknown[]): string[] {
    const out: string[] = [];
    for (const v of values) {
      if (v === null || v === undefined) continue;
      if (typeof v === "string") out.push(v);
      else {
        const b = Buffer.from(v as Uint8Array);
        out.push(b.toString("hex"), b.toString("base64"), b.toString("base64url"));
      }
    }
    return out;
  }
  const leaks = (haystack: string, needles: readonly string[]): string[] => {
    const text = withoutUuids(haystack);
    return needles.filter((n) => n.length > 6 && text.includes(n));
  };

  it("BF-16 no value, envelope or index value appears in any output or in any state table, including after a database error", async () => {
    await init();
    await plantLedger(admin, [...ledger(9), { seq: 10n, orgId: null, legacyMemo: "no-tenant-secret@example.com", legacyTag: "no-tenant-tag" }]);
    const o = capture();
    expect(await runBackfill(LEDGER_ARGS, { definition: definition(), ...o })).toBe(0);
    const stored = [...(await rawLedger(admin)).values()].flatMap((r) => [r["memo"], r["memoBidx"], r["tag"]]);
    const plain = ledger(9).flatMap((r) => [r.legacyMemo, r.legacyTag]).concat(["no-tenant-secret@example.com", "no-tenant-tag"]);
    const needles = [...secrets(stored), ...plain];
    const dump = JSON.stringify(
      await Promise.all(["fieldseal_backfill_runs", "fieldseal_backfill_failures", "fieldseal_backfill_columns"].map((t) => db.query(`SELECT * FROM ${t}`))),
      (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v),
    );
    expect(leaks([...o.out, ...o.err].join("\n"), needles)).toEqual([]);
    expect(leaks(dump, needles)).toEqual([]);
    // The check's own control: it does see a secret where one is.
    expect(leaks(`error for ${plain[0]!}`, needles)).toEqual([plain[0]]);

    // A database error whose message carries a value is reported by type only.
    await emptyLedger(admin);
    await dropStateTables(admin);
    await init();
    await plantLedger(admin, ledger(3));
    const t = new FakeTime();
    const failed = capture();
    const poisoned = Object.assign(databaseError("P2028"), { message: "failed for memo-1@example.com" });
    expect(
      await runBackfill(LEDGER_ARGS, {
        definition: definition(), clock: t.clock, sleep: t.sleep, hooks: { beforeCommit: () => { throw poisoned; } }, ...failed,
      }),
    ).toBe(1);
    expect(failed.err.join("\n")).toMatch(/consecutive database errors, the last a PrismaClientKnownRequestError/);
    expect(leaks([...failed.out, ...failed.err].join("\n"), plain)).toEqual([]);
  });
});

describe("tenants (BF-23 to BF-26)", () => {
  it("BF-23 over a text tenant column: each value decrypts under its own row's tenant and not the other's, a lookup finds it under its tenant only, and a NULL and an empty tenant are CONTEXT_UNAVAILABLE with the bytes unchanged", async () => {
    await init();
    await plantText([
      { id: "a1", region: "A", body: "alpha@example.com" },
      { id: "b1", region: "B", body: "beta@example.com" },
      { id: "n1", region: null, body: "null-tenant@example.com" },
      { id: "e1", region: "", body: "empty-tenant@example.com" },
    ]);
    const o = capture();
    expect(await runBackfill(["encrypt", "TextKeyed", "--in-place", "body", "--tenant", "region", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ values_written: 2, values_failed: 2, fully_converted: false });
    expect(report.failures_by_code).toEqual({ CONTEXT_UNAVAILABLE: 2 });
    expect(await readText("a1", "A")).toMatchObject({ body: "alpha@example.com" });
    expect(await readText("b1", "B")).toMatchObject({ body: "beta@example.com" });
    await expect(readText("a1", "B")).rejects.toMatchObject({ code: expect.stringMatching(/COMMITMENT_INVALID|AAD_MISMATCH|TAG_INVALID/) });
    await tenantScope("A", async () => {
      expect(await app["textKeyed"]!["findMany"]!({ where: { body: "alpha@example.com" } })).toHaveLength(1);
    });
    await tenantScope("B", async () => {
      expect(await app["textKeyed"]!["findMany"]!({ where: { body: "alpha@example.com" } })).toHaveLength(0);
    });
    const raw = await rawText();
    expect(Buffer.from(raw.get("n1")!["body"] as Uint8Array).toString()).toBe("null-tenant@example.com");
    expect(Buffer.from(raw.get("e1")!["body"] as Uint8Array).toString()).toBe("empty-tenant@example.com");
    expect(raw.get("n1")!["bodyBidx"]).toBeNull();
    expect(raw.get("e1")!["bodyBidx"]).toBeNull();
  });

  it("BF-23 over a binary tenant column: a value is written under the tenant bytes as stored, and an empty one is CONTEXT_UNAVAILABLE", async () => {
    await init();
    const t1 = Buffer.from([1, 2, 3, 0, 255]);
    const t2 = Buffer.from([9, 9]);
    for (const [id, tenant, body] of [[1, t1, "one@example.com"], [2, t2, "two@example.com"], [3, Buffer.alloc(0), "three@example.com"], [4, null, "four@example.com"]] as const) {
      await admin.$executeRawUnsafe(
        `INSERT INTO "bin_tenant" ("id", "tenant", "body") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)})`,
        id, tenant, Buffer.from(body),
      );
    }
    const o = capture();
    expect(await runBackfill(["encrypt", "BinTenant", "--in-place", "body", "--tenant", "tenant", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 2, values_failed: 2 });
    expect(reportOf(o.out).failures_by_code).toEqual({ CONTEXT_UNAVAILABLE: 2 });
    expect(JSON.parse(o.out.find((l) => l.startsWith("config: "))!.slice(8)).columns[0].tenant).toEqual({ column: "tenant", type: "binary" });
    await tenantScope(t1, async () => {
      expect(await app["binTenant"]!["findUnique"]!({ where: { id: 1 } })).toMatchObject({ body: "one@example.com" });
      expect(await app["binTenant"]!["findMany"]!({ where: { body: "one@example.com" } })).toHaveLength(1);
    });
    await tenantScope(t2, async () => {
      expect(await app["binTenant"]!["findUnique"]!({ where: { id: 2 } })).toMatchObject({ body: "two@example.com" });
      expect(await app["binTenant"]!["findMany"]!({ where: { body: "one@example.com" } })).toHaveLength(0);
    });
    // The awaited form: Prisma's promise is lazy, and would run outside the scope (docs/13 §10.2).
    await expect(tenantScope(t2, async () => await app["binTenant"]!["findUnique"]!({ where: { id: 1 } }))).rejects.toMatchObject({
      code: expect.stringMatching(/COMMITMENT_INVALID|AAD_MISMATCH|TAG_INVALID/),
    });
  });

  it("BF-23 over a uuid tenant column (a uuid key too, on Postgres): a tenant is written under its hyphenated lowercase form", async () => {
    await init();
    const [k1, k2] = ["0aa5e2b0-4d5f-4a3e-9a58-0d2f3a1b7c01", "0aa5e2b0-4d5f-4a3e-9a58-0d2f3a1b7c02"];
    const [u1, u2] = ["c0ffee00-0000-4000-8000-000000000001", "c0ffee00-0000-4000-8000-000000000002"];
    for (const [id, tenant, body] of [[k1, u1, "uuid-one@example.com"], [k2, u2, "uuid-two@example.com"]] as const) {
      await admin.$executeRawUnsafe(
        `INSERT INTO "uuid_keyed" ("id", "tenant", "body") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)})`,
        id, tenant, Buffer.from(body),
      );
    }
    const o = capture();
    expect(await runBackfill(["encrypt", "UuidKeyed", "--in-place", "body", "--tenant", "tenant", "--batch-size", "1", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    expect(o.err).toEqual([]);
    expect(reportOf(o.out)).toMatchObject({ values_written: 2, values_failed: 0, rows_scanned: 2 });
    const config = JSON.parse(o.out.find((l) => l.startsWith("config: "))!.slice(8)) as { cursor: unknown; columns: { tenant: unknown }[] };
    // On Postgres the catalog says uuid for both columns; SQLite has only text.
    const type = BACKEND === "postgres" ? "uuid" : "text";
    expect(config.cursor).toEqual([{ name: "id", type }]);
    expect(config.columns[0]!.tenant).toEqual({ column: "tenant", type });
    await tenantScope(u1, async () => {
      expect(await app["uuidKeyed"]!["findUnique"]!({ where: { id: k1 } })).toMatchObject({ body: "uuid-one@example.com" });
    });
    await tenantScope(u2, async () => {
      expect(await app["uuidKeyed"]!["findUnique"]!({ where: { id: k2 } })).toMatchObject({ body: "uuid-two@example.com" });
      expect(await app["uuidKeyed"]!["findMany"]!({ where: { body: "uuid-one@example.com" } })).toHaveLength(0);
    });
  });

  it("BF-24 a resume with the tenant column's type changed, and again with the column no longer tenant-bound, is refused, naming that column's tenant, and writes nothing", async () => {
    const id = await killedMixed("region");
    const before = await rawText();
    await rewriteConfig(admin, id, (doc) => {
      for (const c of doc["columns"]) if (c["tenant"] !== null) c["tenant"]["type"] = "int";
    });
    const r = capture();
    expect(await runBackfill(["resume", id], { definition: definition(), ...r })).toBe(1);
    expect(r.err.join("\n")).toContain(`columns[${B}].tenant`);

    // The stored run as it was, and the live column no longer tenant-bound.
    await rewriteConfig(admin, id, (doc) => {
      for (const c of doc["columns"]) if (c["tenant"] !== null) c["tenant"]["type"] = "text";
    });
    const unbound = patchMap(MAP, "TextKeyed", (m) => ({ ...m, encrypted: m.encrypted.map((e) => (e.field === "body" ? { ...e, tenantBound: false } : e)) }));
    const again = capture();
    expect(await runBackfill(["resume", id], { definition: definition({}, unbound), ...again })).toBe(1);
    expect(again.err.join("\n")).toContain(`columns[${B}].tenant`);
    const after = await rawText();
    for (const [k, v] of before) expect(sameStored(v, after.get(k))).toBe(true);
  });

  it("BF-25 a new run whose tenant column differs from an abandoned run's that wrote values is refused, naming the run and the tenant, leaving no run row", async () => {
    const id = await killedMixed("region");
    await abandon(id);
    const counts = await stateCounts(admin);
    const before = await rawText();
    const r = capture();
    expect(await runBackfill(MIXED("site"), { definition: definition(), ...r })).toBe(1);
    const message = r.err.join("\n");
    expect(message).toContain(id);
    expect(message).toContain(`columns[${B}].tenant`);
    expect(await stateCounts(admin)).toEqual(counts);
    const after = await rawText();
    for (const [k, v] of before) expect(sameStored(v, after.get(k))).toBe(true);

    // The same tenant column starts.
    const same = capture();
    expect(await runBackfill(MIXED("region"), { definition: definition(), ...same })).toBe(0);
    expect(reportOf(same.out)).toMatchObject({ status: "complete" });
  });

  it("BF-26 a tenant column that does not exist, or one the adapter encrypts, is refused at start, with the others, and no run row is created", async () => {
    await init();
    await plantText(mixed(2));
    for (const [args, text] of [
      [["--in-place", "body"], /tenant-bound, and this run names no tenant column/],
      [["--in-place", "note", "--tenant", "region"], /no column of this run is tenant-bound/],
      [["--in-place", "body", "--tenant", "nosuch"], /nosuch is not a column of TextKeyed/],
      [["--in-place", "body", "--tenant", "note"], /encrypts/],
    ] as const) {
      const o = capture();
      expect(await runBackfill(["encrypt", "TextKeyed", ...args, ...ACK], { definition: definition(), ...o })).toBe(1);
      expect(o.err.join("\n")).toMatch(text);
    }
    expect((await stateCounts(admin)).runs).toBe(0);
  });
});

describe("per-column counts and what a covered column fixes (BF-28 to BF-31)", () => {
  it("BF-28 a column a run covered and never wrote is not held: a new run covering both, or the second alone, under another tenant column starts and completes", async () => {
    const first = await abandonedUnwrittenB();
    const run = await stateRun(first);
    // `note` was written; `body`'s tenant column is NULL on every row, so every value failed.
    expect(Number(run["values_written"])).toBe(RAMP_KILLED);
    expect(Number(run["values_failed"])).toBe(RAMP_KILLED);
    expect(await written(first)).toEqual({ [A]: RAMP_KILLED, [B]: 0 });
    expect(await state.failuresByCode(db, first)).toEqual({ CONTEXT_UNAVAILABLE: RAMP_KILLED });

    const second = capture();
    expect(await runBackfill(MIXED("region"), { definition: definition(), ...second })).toBe(0);
    expect(reportOf(second.out)).toMatchObject({ status: "complete", values_written: 18 + 25, values_current: RAMP_KILLED });
    await sums(reportOf(second.out).run_id);
    for (let i = 0; i < 25; i += 1) expect(await readText(key(i), i % 2 === 0 ? "r1" : "r2")).toMatchObject({ body: `b-value-${String(i).padStart(3, "0")}` });

    // The second alone, from the same state.
    await dropStateTables(admin);
    await admin.$executeRawUnsafe(`DELETE FROM "text_keyed"`);
    const again = await abandonedUnwrittenB();
    const b = capture();
    expect(await runBackfill(["encrypt", "TextKeyed", "--in-place", "body", "--tenant", "region", ...FAST, ...ACK], { definition: definition(), ...b })).toBe(0);
    expect(reportOf(b.out)).toMatchObject({ status: "complete", values_written: 25 });
    expect((await stateRun(again))["status"]).toBe("abandoned");
  });

  /** The run's state as a frontend of `version` recorded it: version 5 is as written; 3 and 4 differ in the number only. */
  async function asVersion(runId: string, version: number): Promise<void> {
    if (version === 5) return;
    await rewriteConfig(admin, runId, (doc) => void (doc["procedure_version"] = version));
    await db.execute(`UPDATE fieldseal_backfill_runs SET procedure_version = ? WHERE run_id = ?`, [version, runId]);
  }
  const bSuite = (suiteId: number) =>
    patchMap(MAP, "TextKeyed", (m) => ({ ...m, indexes: m.indexes.map((i) => ({ ...i, suiteId })) }));

  for (const version of [3, 4, 5]) {
    it(`BF-29 a written column's tenant, and its index declaration, are still refused; a covered column that wrote nothing is not [procedure version ${String(version)}]`, async () => {
      const id = await killedMixed("region");
      expect(await written(id)).toEqual({ [A]: RAMP_KILLED, [B]: RAMP_KILLED });
      await abandon(id);
      await asVersion(id, version);
      const counts = await stateCounts(admin);
      const rows = await rawText();

      const tenant = capture();
      expect(await runBackfill(MIXED("site"), { definition: definition(), ...tenant }), tenant.err.join("\n")).toBe(1);
      expect(tenant.err.join("\n")).toContain(id);
      expect(tenant.err.join("\n")).toContain(`columns[${B}].tenant`);
      expect(await stateCounts(admin)).toEqual(counts);

      const suite = capture();
      expect(await runBackfill(MIXED("region"), { definition: definition({}, bSuite(0xff02)), ...suite })).toBe(1);
      expect(suite.err.join("\n")).toContain(`columns[${B}].indexes[exact].suite_id`);
      expect(await stateCounts(admin)).toEqual(counts);
      for (const [k, v] of rows) expect(sameStored(v, (await rawText()).get(k))).toBe(true);

      // A column that run covered and wrote nothing in: its declaration may change.
      await dropStateTables(admin);
      await admin.$executeRawUnsafe(`DELETE FROM "text_keyed"`);
      const unwritten = await abandonedUnwrittenB();
      await asVersion(unwritten, version);
      const started = capture();
      await expect(
        runBackfill(MIXED("region"), { definition: definition({}, bSuite(0xff02)), hooks: { betweenBatches: () => { throw new Kill(); } }, ...started }),
      ).rejects.toBeInstanceOf(Kill);
      expect((await stateCounts(admin)).runs).toBe(2);
    });
  }

  it("BF-30 the per-column counts sum to the run's, for each of the five counts, inside every batch's transaction before the commit and after every commit, in a run killed and resumed and in a second over the finished table; and a killed batch moves none", async () => {
    await init();
    // Written, null and failed values: `site` is NULL on every third row.
    await plantText(
      Array.from({ length: 30 }, (_, i) => ({
        id: key(i), region: i % 3 === 2 ? null : "r1", note: i % 5 === 0 ? null : `a-${String(i)}`, body: i % 7 === 0 ? null : `b-value-${String(i)}`,
      })),
    );
    const inside: number[] = [];
    const after: number[] = [];
    let earlier = "";
    const checkInside = async (batchSeq: number, d: typeof db): Promise<void> => {
      // The run this batch belongs to: the last batch of a run has set it `complete`, so not by status.
      const run = (await d.query(`SELECT * FROM fieldseal_backfill_runs WHERE run_id <> ?`, [earlier]))[0]!;
      const cols = await d.query(`SELECT * FROM fieldseal_backfill_columns WHERE run_id = ?`, [String(run["run_id"])]);
      for (const name of state.VALUE_COUNTS) expect(cols.reduce((a, c) => a + Number(c[name]), 0)).toBe(Number(run[name]));
      inside.push(batchSeq);
    };
    const checkAfter = async (batchSeq: number): Promise<void> => {
      const run = (await db.query(`SELECT run_id FROM fieldseal_backfill_runs WHERE run_id <> ?`, [earlier]))[0]!;
      await sums(String(run["run_id"]));
      after.push(batchSeq);
    };

    // The column rows exist from the run row's insertion with zero counts, and a batch killed before its commit moves none.
    const killed = capture();
    await expect(
      runBackfill(MIXED("region", 4), {
        definition: definition(),
        hooks: { beforeCommit: (seq) => { if (seq === 1) throw new Kill(); } },
        ...killed,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const id = runIdOf(killed.out);
    expect(await state.loadColumnCounts(db, id)).toEqual({
      [A]: { values_written: 0, values_current: 0, values_null: 0, values_anomalous: 0, values_failed: 0 },
      [B]: { values_written: 0, values_current: 0, values_null: 0, values_anomalous: 0, values_failed: 0 },
    });
    expect(Number((await stateRun(id))["batch_seq"])).toBe(0);

    // Resumed over several batches, killed between two of them, resumed again.
    const hooks = { beforeCommit: checkInside, betweenBatches: checkAfter };
    const mid = capture();
    await expect(
      runBackfill(["resume", id, "--batch-size", "4", ...FAST], {
        definition: definition(),
        hooks: { ...hooks, betweenBatches: async (seq) => { await checkAfter(seq); if (seq === 3) throw new Kill(); } },
        ...mid,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const done = capture();
    expect(await runBackfill(["resume", id, "--batch-size", "4", ...FAST], { definition: definition(), hooks, ...done })).toBe(0);
    expect(reportOf(done.out)).toMatchObject({ status: "complete", rows_scanned: 30 });
    expect(reportOf(done.out).values_failed).toBeGreaterThan(0);
    expect(reportOf(done.out).values_null).toBeGreaterThan(0);
    await sums(id);
    expect(inside.length).toBeGreaterThanOrEqual(5);
    expect(after.length).toBeGreaterThanOrEqual(4);

    // A second run over the finished table: every converted value is `current`.
    earlier = id;
    const second = capture();
    expect(await runBackfill(MIXED("region", 4), { definition: definition(), hooks, ...second })).toBe(0);
    expect(reportOf(second.out).values_current).toBeGreaterThan(0);
    await sums(reportOf(second.out).run_id);
  });

  it("BF-31 an earlier version-2 run's state is compared per run: a changed tenant column or index declaration is refused, naming the run and the member, whichever column it wrote in; the same declarations start", async () => {
    const plant = async (runId: string): Promise<void> => {
      await rewriteConfig(admin, runId, (doc) => void (doc["procedure_version"] = 2));
      await db.execute(`UPDATE fieldseal_backfill_runs SET procedure_version = 2 WHERE run_id = ?`, [runId]);
      await db.execute(`DELETE FROM fieldseal_backfill_columns WHERE run_id = ?`, [runId]);
    };
    const id = await abandonedUnwrittenB();
    await plant(id);
    expect(await state.loadColumnCounts(db, id)).toEqual({});
    const counts = await stateCounts(admin);
    const rows = await rawText();

    const tenant = capture();
    expect(await runBackfill(MIXED("region"), { definition: definition(), ...tenant })).toBe(1);
    expect(tenant.err.join("\n")).toContain(id);
    expect(tenant.err.join("\n")).toContain("(abandoned)");
    expect(tenant.err.join("\n")).toContain(`columns[${B}].tenant`);

    const suite = capture();
    expect(await runBackfill(MIXED("site"), {
      definition: definition({}, patchMap(MAP, "TextKeyed", (m) => ({ ...m, indexes: m.indexes.map((i) => ({ ...i, suiteId: 0xff02 })) }))), ...suite,
    })).toBe(1);
    expect(suite.err.join("\n")).toContain(`columns[${B}].indexes[exact].suite_id`);
    expect(await stateCounts(admin)).toEqual(counts);
    for (const [k, v] of rows) expect(sameStored(v, (await rawText()).get(k))).toBe(true);

    const same = capture();
    await expect(
      runBackfill(MIXED("site"), { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...same }),
    ).rejects.toBeInstanceOf(Kill);
    expect((await stateCounts(admin)).runs).toBe(2);
  });
});

describe("a start while another start is in its transaction (BF-19, BF-32)", () => {
  let dir = "";
  let config = "";
  let readyFile = "";
  beforeAll(() => {
    // Inside the package, so that the module's bare imports resolve from its node_modules; `.tmp-gen-*` is gitignored.
    dir = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), "..", ".tmp-gen-scen-"));
    readyFile = join(dir, "x-ready");
    config = writeBinConfig(dir, { readyFile });
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  /**
   * Run R's start, and while R holds the table (its run row inserted, its comparison not yet made) start X over the
   * same table. On SQLite X is the bin, a process of its own, which waits in its busy handler for R's write lock; on
   * Postgres X is a second start in this process, which waits on the unique index.
   */
  async function twoStarts(): Promise<{ r: ReturnType<typeof capture>; rCode: number; x: { code: number | null; out: string; err: string } }> {
    await init();
    await plantLedger(admin, ledger(6));
    let x: Promise<{ code: number | null; out: string; err: string }> | undefined;
    const r = capture();
    const rCode = await runBackfill(LEDGER_ARGS, {
      definition: definition(),
      hooks: {
        afterRunInsert: async () => {
          if (BACKEND === "sqlite") {
            rmSync(readyFile, { force: true });
            x = spawnBin(["--config", config, ...LEDGER_ARGS], dir);
            // X says it is about to run its insert, which then waits for R's write lock in its busy handler (5 s):
            // wait for that, not for a fixed time. The grace is for the call into the driver after the signal.
            for (let waited = 0; !existsSync(readyFile); waited += 50) {
              if (waited > 60_000) throw new Error("the second start never reached its insert");
              await realSleep(50);
            }
            await realSleep(300);
          } else {
            const xo = capture();
            x = runBackfill(LEDGER_ARGS, { definition: definition(), ...xo }).then((code) => ({ code, out: xo.out.join("\n"), err: xo.err.join("\n") }));
            await realSleep(500);
          }
        },
      },
      ...r,
    });
    return { r, rCode, x: await x! };
  }

  it("BF-19 two processes starting a new run on one table at once leave exactly one run row, and the other start names the run that holds the table", async () => {
    const { r, rCode, x } = await twoStarts();
    expect(rCode).toBe(0);
    const id = runIdOf(r.out);
    expect(x.code).toBe(1);
    expect(x.err).toContain(`run ${id} is already running on this table`);
    expect((await stateCounts(admin)).runs).toBe(1);
    expect(reportOf(r.out)).toMatchObject({ status: "complete", values_written: 12 });
  }, 60_000);

  it("BF-32 a start that begins while another is comparing against earlier runs is refused by the unique constraint, naming it, inserts no row and writes nothing", async () => {
    const { r, rCode, x } = await twoStarts();
    const id = runIdOf(r.out);
    expect(rCode).toBe(0);
    expect(x.code).toBe(1);
    expect(x.err).toContain(id);
    expect(x.out + x.err).not.toMatch(/"values_written"/);
    // X left no run row and no column rows: R's two column rows only; and R wrote exactly its own values.
    expect(await stateCounts(admin)).toEqual({ runs: 1, columns: 2 });
    expect(Number((await stateRun(id))["values_written"])).toBe(12);
  }, 60_000);
});

describe("primary keys of each type (PROCEDURE §5.1)", () => {
  it("a text key, an int key and a BigInt key are each walked in the database's order and recorded as the cursor", async () => {
    await init();
    await plantText(["b", "a", "c"].map((id) => ({ id, region: "r1", body: `${id}@example.com` })));
    const text = capture();
    expect(await runBackfill(["encrypt", "TextKeyed", "--in-place", "body", "--tenant", "region", "--batch-size", "1", ...FAST, ...ACK], { definition: definition(), ...text })).toBe(0);
    const t = await stateRun(runIdOf(text.out));
    expect(JSON.parse(String(t["cursor_value"]))).toEqual(["c"]);
    expect(JSON.parse(String(t["config"]))["cursor"]).toEqual([{ name: "id", type: "text" }]);
    expect(await readText("a", "r1")).toMatchObject({ body: "a@example.com" });

    for (const id of [2, 10, 1]) {
      await admin.$executeRawUnsafe(`INSERT INTO "bin_tenant" ("id", "tenant", "body") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)})`, id, Buffer.from("t"), Buffer.from(`n${String(id)}`));
    }
    const int = capture();
    expect(await runBackfill(["encrypt", "BinTenant", "--in-place", "body", "--tenant", "tenant", "--batch-size", "1", ...FAST, ...ACK], { definition: definition(), ...int })).toBe(0);
    // Integer order, not text order: 10 is last.
    expect(JSON.parse(String((await stateRun(runIdOf(int.out)))["cursor_value"]))).toEqual(["10"]);
    expect(reportOf(int.out)).toMatchObject({ values_written: 3, rows_scanned: 3 });

    // The BigInt key past 2^53 is exercised by backfill-config.test.ts; here, that it converts.
    await plantLedger(admin, [{ seq: 9007199254740993n, orgId: 1, legacyMemo: "big@example.com" }, { seq: 9007199254740995n, orgId: 1, legacyMemo: "big2@example.com" }]);
    const big = capture();
    expect(await runBackfill(["encrypt", "Ledger", "--source", "memo=legacyMemo", "--tenant", "orgId", "--batch-size", "1", ...FAST, ...ACK], { definition: definition(), ...big })).toBe(0);
    expect(reportOf(big.out)).toMatchObject({ values_written: 2, rows_scanned: 2 });
    expect(JSON.parse(String((await stateRun(runIdOf(big.out)))["cursor_value"]))).toEqual(["9007199254740995"]);
  });

  it.skipIf(BACKEND !== "postgres")("a uuid key is walked in the database's order, recorded lowercase and hyphenated, and the cursor is cast to uuid", async () => {
    await init();
    const ids = ["ffffffff-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "7a7a7a7a-0000-4000-8000-000000000003"];
    for (const id of ids) {
      await admin.$executeRawUnsafe(`INSERT INTO "uuid_keyed" ("id", "tenant", "body") VALUES ($1::uuid, $2::uuid, $3)`, id, ids[1], Buffer.from(`${id}@x`));
    }
    const o = capture();
    expect(await runBackfill(["encrypt", "UuidKeyed", "--in-place", "body", "--tenant", "tenant", "--batch-size", "1", ...FAST, ...ACK], { definition: definition(), ...o })).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 3, rows_scanned: 3 });
    expect(JSON.parse(String((await stateRun(runIdOf(o.out)))["cursor_value"]))).toEqual(["ffffffff-0000-4000-8000-000000000001"]);
  });

  it("BF-67 is not applicable: a composite primary key is refused at start with its message, as Django's single-column cursor refuses it, and nothing is written", async () => {
    await init();
    await admin.$executeRawUnsafe(`INSERT INTO "pair_rows" ("region", "num", "body") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)})`, "eu", 1, Buffer.from("x"));
    const o = capture();
    expect(await runBackfill(["encrypt", "Pair", "--in-place", "body", ...ACK], { definition: definition(), ...o })).toBe(1);
    expect(o.err.join("\n")).toContain("Pair has a composite primary key (region, num). PROCEDURE §5.1 allows one");
    expect((await stateCounts(admin)).runs).toBe(0);
    const row = await admin.$queryRawUnsafe<{ body: Uint8Array }[]>(`SELECT "body" FROM "pair_rows"`);
    expect(Buffer.from(row[0]!.body).toString()).toBe("x");
  });
});

describe.skipIf(BACKEND !== "postgres")("SELECT ... FOR UPDATE (PROCEDURE §5.2 step 4; Postgres)", () => {
  it("a second connection's UPDATE of a row the batch selected waits until the batch commits", async () => {
    await init();
    await plantLedger(admin, ledger(6));
    let update: Promise<unknown> | undefined;
    let settledInBatch: boolean | undefined;
    let settled = false;
    let committedAt = 0;
    let updatedAt = 0;
    const o = capture();
    expect(
      await runBackfill(["encrypt", "Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--batch-size", "4", "--batch-seconds", "30", ...FAST, ...ACK], {
        definition: definition(),
        hooks: {
          afterSelect: async (rows) => {
            if (update !== undefined || !rows.some((r) => r.key === "3")) return;
            update = admin
              .$executeRawUnsafe(`UPDATE "ledger_rows" SET "legacy_memo" = 'second-connection' WHERE "seq" = 3`)
              .then(() => void ((settled = true), (updatedAt = performance.now())));
            await realSleep(700);
            settledInBatch = settled;
          },
          // The batch that held the row: the first to commit after the second connection's UPDATE was sent.
          beforeCommit: () => void (update !== undefined && committedAt === 0 && (committedAt = performance.now())),
        },
        ...o,
      }),
    ).toBe(0);
    await update;
    expect(settledInBatch).toBe(false);
    // It went through after the batch that held the row committed.
    expect(updatedAt).toBeGreaterThan(committedAt);
    const rows = await admin.$queryRawUnsafe<{ legacy_memo: string }[]>(`SELECT "legacy_memo" FROM "ledger_rows" WHERE "seq" = 3`);
    expect(rows[0]!.legacy_memo).toBe("second-connection");
  });
});
