/**
 * The backfill frontend's `reindex` job and its sample check (PROCEDURE §13,
 * docs/13 §10.6 step 4). Each test cites the scenario id it covers (PROCEDURE
 * §10).
 *
 * Two models carry it. `Rebuild.email` has a serving index A (`exact`,
 * nfc-casefold-v1) and a building one B (`exact-v2`, identity) beside it;
 * `switchedMap()` is the declaration after the switch, where B serves.
 * `Reindexed` has a tenant-bound Bytes column with a serving A and a building B
 * under another normalization, and a base64 String column whose only index is
 * building. Rows are written through an application client whose map leaves B
 * out, so the extension writes envelopes and A and never B: the deployment
 * §13 starts from.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import type { Doc } from "../src/backfill/config.ts";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { defineBackfill, runBackfill } from "../src/backfill/index.ts";
import { NOT_INDEXED, REINDEX_END } from "../src/backfill/report.ts";
import { Reservoir, sampleLines, sampleVerdict } from "../src/backfill/sample.ts";
import * as state from "../src/backfill/state.ts";
import type { Db } from "../src/backfill/db.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  extensionOptions,
  columnHex,
  databaseError,
  definition,
  dropStateTables,
  Kill,
  liveConfig,
  patchMap,
  plantRun,
  reportOf,
  resetFixture,
  rewriteConfig,
  runIdOf,
  withoutUuids,
  stateCounts,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { appWriteRebuild, realSleep } from "./backfill-peer.ts";
import { BACKEND, loose, makeClient, ph, switchedMap } from "./helpers.ts";
import type { FieldMap } from "../src/fieldmap.ts";

const admin = baseClient();

const withoutIndex = (map: FieldMap, model: string, ...fields: string[]): FieldMap =>
  patchMap(map, model, (m) => ({ ...m, indexes: m.indexes.filter((i) => !fields.includes(i.field)) }));

/** The deployment before B: what wrote every row the runs below fill. */
const BEFORE_B = withoutIndex(withoutIndex(MAP, "Rebuild", "emailBidxV2", "handleBidx"), "Reindexed", "secretNext", "labelNext");
/** After the switch: B serves on both models, and A is gone. */
const AFTER_SWITCH = patchMap(
  patchMap(switchedMap(), "Reindexed", (m) => ({
    ...m,
    indexes: m.indexes.filter((i) => i.field !== "secretBidx").map(({ building: _b, ...rest }) => rest),
  })),
  "Rebuild",
  (m) => m,
);
/** B of `Rebuild.email` with one member changed. */
const CHANGED_B = patchMap(MAP, "Rebuild", (m) => ({
  ...m,
  indexes: m.indexes.map((i) => (i.field === "emailBidxV2" ? { ...i, truncateBits: 13 } : i)),
}));

const writer = makeClient({ readMode: "permissive", fieldMap: BEFORE_B });
const reader = makeClient({ readMode: "permissive", fieldMap: AFTER_SWITCH });
const live = makeClient({ readMode: "permissive" });
const w = loose(writer.prisma);
const r = loose(reader.prisma);

afterAll(async () => {
  await resetFixture(admin);
  for (const c of [writer, reader, live]) await c.base.$disconnect();
  await admin.$disconnect();
});

beforeEach(async () => {
  await admin.$executeRawUnsafe(`DELETE FROM "Rebuild"`);
  await admin.$executeRawUnsafe(`DELETE FROM "reindex_rows"`);
  await dropStateTables(admin);
  expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
});

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const EMAIL = columnHex(MAP, "Rebuild", "email");
const SECRET = columnHex(MAP, "Reindexed", "secret");
const LABEL = columnHex(MAP, "Reindexed", "label");
const REBUILD = ["reindex", "Rebuild", "--target", "email=exact-v2", ...FAST];
const PAIR = ["reindex", "Reindexed", "--target", "secret=exact-v2", "--target", "label=exact", "--tenant", "orgId", ...FAST];

/** §9 item 7, as the frontend prints it: the procedure's text, verbatim (checked below against PROCEDURE.md). */
const ITEM_7 = REINDEX_END;

const emailOf = (i: number): string => `Person.${String(i).padStart(3, "0")}@Example.com`;

/** `n` Rebuild rows written by the application before B existed: envelopes and A, B NULL. */
async function rebuildRows(n: number, from = 0): Promise<string[]> {
  const ids: string[] = [];
  for (let i = from; i < from + n; i += 1) {
    const row = await w["rebuild"]!["create"]!({ data: { email: emailOf(i) } });
    ids.push(String(row["id"]));
  }
  return ids;
}

/** Reindexed rows of two tenants, written before B. */
async function pairRows(n: number): Promise<void> {
  for (let i = 0; i < n; i += 1) {
    await tenantScope(String(100 + (i % 2)), async () => {
      await w["reindexed"]!["create"]!({ data: { id: i + 1, orgId: 100 + (i % 2), secret: `Secret-${String(i + 1)}`, label: `Label ${String(i + 1)}` } });
    });
  }
}

async function run(args: readonly string[], map?: FieldMap, extra: Record<string, unknown> = {}) {
  const o = capture();
  const code = await runBackfill(args, { definition: definition({}, map), ...o, ...extra });
  return { code, o };
}

/** Every stored column of a table, as hex, by key. */
async function table(name: string, key = "id"): Promise<Map<string, Record<string, string | null>>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT * FROM "${name}" ORDER BY "${key}"`);
  return new Map(
    rows.map((row) => [
      String(row[key]),
      Object.fromEntries(
        Object.entries(row).map(([k, v]) => [k, v === null ? null : v instanceof Uint8Array ? Buffer.from(v).toString("hex") : String(v)]),
      ),
    ]),
  );
}

async function stateRun(runId: string): Promise<Record<string, unknown>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT * FROM fieldseal_backfill_runs WHERE run_id = ${ph(1)}`,
    runId,
  );
  return rows[0]!;
}

async function failures(runId: string): Promise<Record<string, unknown>[]> {
  return await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT * FROM fieldseal_backfill_failures WHERE run_id = ${ph(1)} ORDER BY "row_key"`,
    runId,
  );
}

async function setRaw(tableName: string, column: string, value: unknown, id: string | number): Promise<void> {
  await admin.$executeRawUnsafe(`UPDATE "${tableName}" SET "${column}" = ${ph(1)} WHERE "id" = ${ph(2)}`, value, id);
}

describe("reindex", () => {
  it("BF-33: fills B over every envelope, prints §9 item 7, and after the switch a lookup through B finds each row; envelopes and A are unchanged", async () => {
    const ids = await rebuildRows(9);
    const before = await table("Rebuild");
    const { code, o } = await run([...REBUILD, "--batch-size", "4"]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({
      job: "reindex",
      status: "complete",
      rows_scanned: 9,
      values_written: 9,
      values_current: 0,
      values_null: 0,
      values_failed: 0,
      index_complete: true,
    });
    expect(report).not.toHaveProperty("fully_converted");
    // §9 item 7 verbatim, as the line just before the JSON report.
    const json = o.out.findIndex((l) => l.startsWith("{"));
    expect(o.out[json - 1]).toBe(ITEM_7);
    const procedure = readFileSync(join(import.meta.dirname, "..", "..", "..", "tools", "backfill", "PROCEDURE.md"), "utf8");
    expect(procedure.replace(/\s+/g, " ")).toContain(ITEM_7.replace(/\s+/g, " "));

    const after = await table("Rebuild");
    for (const id of ids) {
      const [b, a] = [before.get(id)!, after.get(id)!];
      expect(b["emailBidxV2"]).toBeNull();
      expect(a["emailBidxV2"]).not.toBeNull();
      expect(a["email"]).toBe(b["email"]);
      expect(a["emailBidx"]).toBe(b["emailBidx"]);
      expect(a["handle"]).toBe(b["handle"]);
      expect(a["handleBidx"]).toBe(b["handleBidx"]);
    }
    // B is the live write path's derivation: a row the application writes now carries the same bytes.
    const fresh = await loose(live.prisma)["rebuild"]!["create"]!({ data: { email: emailOf(0) } });
    expect((await table("Rebuild")).get(String(fresh["id"]))!["emailBidxV2"]).toBe(after.get(ids[0]!)!["emailBidxV2"]);
    await admin.$executeRawUnsafe(`DELETE FROM "Rebuild" WHERE "id" = ${ph(1)}`, fresh["id"]);

    // After the switch, B finds each row by its value (identity: case matters).
    for (let i = 0; i < 9; i += 1) {
      const found = await r["rebuild"]!["findMany"]!({ where: { email: emailOf(i) } });
      expect((found as unknown as unknown[]).map((x) => (x as Record<string, unknown>)["id"])).toEqual([ids[i]]);
    }
  });

  it("BF-33: a building-only index (Rebuild.handle) and a base64 column (Reindexed.label) are filled", async () => {
    const id = String((await w["rebuild"]!["create"]!({ data: { email: emailOf(1), handle: "Ada" } }))["id"]);
    const handle = await run(["reindex", "Rebuild", "--target", "handle=exact", ...FAST]);
    expect(handle.o.err).toEqual([]);
    expect(reportOf(handle.o.out)).toMatchObject({ values_written: 1, index_complete: true });
    expect((await table("Rebuild")).get(id)!["handleBidx"]).not.toBeNull();

    await pairRows(4);
    const label = await run(["reindex", "Reindexed", "--target", "label=exact", ...FAST]);
    expect(label.o.err).toEqual([]);
    expect(reportOf(label.o.out)).toMatchObject({ values_written: 4, index_complete: true });
    for (let i = 1; i <= 4; i += 1) {
      await tenantScope(String(100 + ((i - 1) % 2)), async () => {
        const found = await r["reindexed"]!["findMany"]!({ where: { label: `LABEL ${String(i)}` }, select: { id: true, label: true } });
        expect((found as unknown as Record<string, unknown>[]).map((x) => x["id"])).toEqual([i]);
      });
    }
  });

  it("BF-34: killed between batches and resumed, ends where an uninterrupted run does; a new run writes nothing", async () => {
    await rebuildRows(10);
    const o = capture();
    await expect(
      runBackfill([...REBUILD, "--batch-size", "3"], {
        definition: definition(),
        hooks: { betweenBatches: (seq) => { if (seq === 2) throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const mid = await table("Rebuild");
    const reached = [...mid.values()].filter((row) => row["emailBidxV2"] !== null);
    expect(reached.length).toBeGreaterThan(0);
    expect(reached.length).toBeLessThan(10);

    const resumed = await run(["resume", runId, ...FAST]);
    expect(resumed.o.err).toEqual([]);
    expect(resumed.o.out[0]).toContain(`run ${runId}: job reindex, resumed`);
    expect(reportOf(resumed.o.out)).toMatchObject({ status: "complete", rows_scanned: 10, values_written: 10, index_complete: true });
    expect(resumed.o.out).toContain(ITEM_7);
    const done = await table("Rebuild");
    for (const row of reached) expect(done.get(row["id"]!)).toEqual(row);
    expect([...done.values()].every((row) => row["emailBidxV2"] !== null)).toBe(true);

    const again = await run(REBUILD);
    expect(reportOf(again.o.out)).toMatchObject({ values_written: 0, values_current: 10, index_complete: true });
    expect(await table("Rebuild")).toEqual(done);
  });

  it("BF-35: a resume with one of B's members changed is refused, naming it; nothing is written", async () => {
    await rebuildRows(6);
    const o = capture();
    await expect(
      runBackfill([...REBUILD, "--batch-size", "2"], { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const before = [await table("Rebuild"), await stateRun(runId)];
    const { code, o: r2 } = await run(["resume", runId, ...FAST], CHANGED_B);
    expect(code).toBe(1);
    expect(r2.err.join("\n")).toContain("truncate_bits");
    expect([await table("Rebuild"), await stateRun(runId)]).toEqual(before);
  });

  it("BF-35: a new run under a changed declaration after an abandoned run that wrote values is refused, naming the member and the run", async () => {
    await rebuildRows(6);
    const o = capture();
    await expect(
      runBackfill([...REBUILD, "--batch-size", "2"], { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    expect((await run(["abandon", runId])).code).toBe(0);
    const before = [await table("Rebuild"), await stateCounts(admin)];
    const { code, o: r2 } = await run(REBUILD, CHANGED_B);
    expect(code).toBe(1);
    expect(r2.err.join("\n")).toContain(runId);
    expect(r2.err.join("\n")).toContain("truncate_bits");
    expect([await table("Rebuild"), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-36: a NULL value, a non-envelope and a NULL value with a B are null, anomalous and STALE_INDEX; nothing changes", async () => {
    const [nul, anomalous, stale] = await rebuildRows(3);
    await setRaw("Rebuild", "email", null, nul!);
    await setRaw("Rebuild", "emailBidx", null, nul!);
    await setRaw("Rebuild", "email", Buffer.from("plain@example.com"), anomalous!);
    await setRaw("Rebuild", "email", null, stale!);
    await setRaw("Rebuild", "emailBidxV2", Buffer.from("0102", "hex"), stale!);
    const before = await table("Rebuild");
    const { code, o } = await run(REBUILD, undefined);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({
      status: "complete",
      rows_scanned: 3,
      values_written: 0,
      values_null: 1,
      values_anomalous: 1,
      values_failed: 1,
      index_complete: false,
    });
    expect(report.failures_by_code).toEqual({ STALE_INDEX: 1 });
    expect(o.out.join("\n")).toContain(NOT_INDEXED);
    expect(await table("Rebuild")).toEqual(before);
    const f = await failures(runIdOf(o.out));
    expect(f.map((x) => x["error_code"])).toEqual(["STALE_INDEX"]);
  });

  it("BF-36: anomalies alone leave the index complete", async () => {
    const [id] = await rebuildRows(2);
    await setRaw("Rebuild", "email", Buffer.from("plain@example.com"), id!);
    const { code, o } = await run(REBUILD);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_anomalous: 1, values_failed: 0, index_complete: true });
  });

  it("BF-37: a tenant-bound column is indexed under each row's own tenant; a NULL tenant is CONTEXT_UNAVAILABLE", async () => {
    await pairRows(4);
    await tenantScope("100", async () => {
      await w["reindexed"]!["create"]!({ data: { id: 5, orgId: 100, secret: "Orphan" } });
    });
    await setRaw("reindex_rows", "org_id", null, 5);
    const { code, o } = await run(["reindex", "Reindexed", "--target", "secret=exact-v2", "--tenant", "orgId", ...FAST]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ values_written: 4, values_failed: 1, index_complete: false });
    const f = await failures(runIdOf(o.out));
    expect(f.map((x) => [x["row_key"], x["error_code"]])).toEqual([['["5"]', "CONTEXT_UNAVAILABLE"]]);
    expect((await table("reindex_rows")).get("5")!["secret_next"]).toBeNull();

    // After the switch: found under its own tenant (case-folded by B), not under the other.
    for (let i = 1; i <= 4; i += 1) {
      const own = String(100 + ((i - 1) % 2));
      const other = String(100 + (i % 2));
      await tenantScope(own, async () => {
        const found = await r["reindexed"]!["findMany"]!({ where: { secret: `SECRET-${String(i)}` } });
        expect((found as unknown as Record<string, unknown>[]).map((x) => x["id"])).toEqual([i]);
      });
      await tenantScope(other, async () => {
        expect(await r["reindexed"]!["findMany"]!({ where: { secret: `secret-${String(i)}` } })).toHaveLength(0);
      });
    }
  });

  it("BF-38: an application update to a row the batch selected waits for the batch and is not lost; A and B are both its value's", async () => {
    const [id] = await rebuildRows(1);
    const fresh = "Changed@Example.com";
    let writer: ReturnType<typeof appWriteRebuild> | undefined;
    let inProcess: Promise<unknown> | undefined;
    let blocked: boolean | undefined;
    const { code } = await run([...REBUILD, "--batch-seconds", "30"], undefined, {
      hooks: {
        afterSelect: async (rows: readonly { key: string }[]) => {
          if (blocked !== undefined || !rows.some((row) => row.key === id)) return;
          // A writer of the deployment after B is added: it derives A and B in the same statement.
          if (BACKEND === "sqlite") {
            // Another process: this one's better-sqlite3 would wait synchronously for the lock this batch holds.
            writer = appWriteRebuild(id!, fresh);
            await writer.line("start");
            await realSleep(800);
            blocked = !writer.lines.some((l) => l.startsWith("done"));
          } else {
            let settled = false;
            inProcess = loose(live.prisma)["rebuild"]!["update"]!({ where: { id }, data: { email: fresh } }).then(
              () => void (settled = true),
            );
            await realSleep(750);
            blocked = !settled;
          }
        },
      },
    });
    expect(code).toBe(0);
    if (writer !== undefined) expect(await writer.line("done")).toMatch(/^done \d+$/);
    else await inProcess;
    expect(blocked).toBe(true); // the batch's lock held the application's write
    const row = await loose(live.prisma)["rebuild"]!["findUnique"]!({ where: { id } });
    expect(row["email"]).toBe(fresh);
    // A (nfc-casefold-v1) and B (identity) are both the application's value's, and neither is the old one's.
    expect(await loose(live.prisma)["rebuild"]!["findMany"]!({ where: { email: "changed@example.com" } })).toHaveLength(1);
    expect(await r["rebuild"]!["findMany"]!({ where: { email: fresh } })).toHaveLength(1);
    expect(await r["rebuild"]!["findMany"]!({ where: { email: emailOf(0) } })).toHaveLength(0);
  });

  it("BF-39: a serving target, an undeclared one and two targets on one column are refused, with no run row", async () => {
    await rebuildRows(2);
    const cases: [string[], RegExp][] = [
      [["--target", "email=exact"], /serves .*lookups/],
      [["--target", "email=nope"], /declares no index 'nope'/],
      [["--target", "email=exact-v2", "--target", "email=exact"], /two targets on one column/],
      [[], /needs a target/],
    ];
    for (const [targets, message] of cases) {
      const { code, o } = await run(["reindex", "Rebuild", ...targets, ...FAST]);
      expect(code).toBe(1);
      expect(o.err.join("\n")).toMatch(message);
      expect(await stateCounts(admin)).toEqual({ runs: 0, columns: 0 });
    }
  });

  it("BF-39: a resume of a run whose target serves lookups now is refused, and writes nothing", async () => {
    await rebuildRows(6);
    const o = capture();
    await expect(
      runBackfill([...REBUILD, "--batch-size", "2"], { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const before = [await table("Rebuild"), await stateRun(runId)];
    const { code, o: r2 } = await run(["resume", runId, ...FAST], switchedMap());
    expect(code).toBe(1);
    expect(r2.err.join("\n")).toMatch(/serves lookups now/);
    expect([await table("Rebuild"), await stateRun(runId)]).toEqual(before);
  });

  it("BF-41: a value B cannot index under `refuse` is INVALID_ARGUMENT, B stays NULL and the run goes on", async () => {
    // A is identity, so the application writes the unassigned code point; B's nfc-casefold-v1 refuses it.
    await tenantScope("100", async () => {
      await w["reindexed"]!["create"]!({ data: { id: 1, orgId: 100, secret: "bad͸" } });
      await w["reindexed"]!["create"]!({ data: { id: 2, orgId: 100, secret: "good" } });
    });
    const { code, o } = await run(["reindex", "Reindexed", "--target", "secret=exact-v2", "--tenant", "orgId", ...FAST]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_failed: 1, index_complete: false });
    expect((await failures(runIdOf(o.out))).map((x) => x["error_code"])).toEqual(["INVALID_ARGUMENT"]);
    const t = await table("reindex_rows");
    expect(t.get("1")!["secret_next"]).toBeNull();
    expect(t.get("2")!["secret_next"]).not.toBeNull();
  });

  it("BF-42: after a completed run, a row inserted without B is written and a value set to NULL is STALE_INDEX", async () => {
    const ids = await rebuildRows(3);
    expect((await run(REBUILD)).code).toBe(0);
    const [added] = await rebuildRows(1, 10);
    await setRaw("Rebuild", "email", null, ids[0]!);
    const { code, o } = await run(REBUILD);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_current: 2, values_failed: 1, index_complete: false });
    expect((await failures(runIdOf(o.out))).map((x) => [x["row_key"], x["error_code"]])).toEqual([[JSON.stringify([ids[0]]), "STALE_INDEX"]]);
    expect((await table("Rebuild")).get(added!)!["emailBidxV2"]).not.toBeNull();
    expect(o.out.join("\n")).toContain(NOT_INDEXED);
  });

  it("BF-44: two columns with written, current, null and failed values, killed between batches and before a commit, then resumed: the sums agree inside every batch's transaction and after every commit", async () => {
    await pairRows(9);
    // Rows 10 and 11 written by the live deployment: both B columns already hold their value (`current`).
    const l = loose(live.prisma);
    for (const id of [10, 11]) {
      await tenantScope(String(100 + (id % 2)), async () => {
        await l["reindexed"]!["create"]!({ data: { id, orgId: 100 + (id % 2), secret: `Secret-${String(id)}`, label: `Label ${String(id)}` } });
      });
    }
    await setRaw("reindex_rows", "secret", null, 2);
    await setRaw("reindex_rows", "secret_bidx", null, 2);
    await setRaw("reindex_rows", "label", null, 3);
    await setRaw("reindex_rows", "label_next", Buffer.from("01", "hex"), 3);
    await setRaw("reindex_rows", "org_id", null, 7);

    const sums = async (runId: string) => {
      const runRow = await stateRun(runId);
      const cols = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
        `SELECT * FROM fieldseal_backfill_columns WHERE run_id = ${ph(1)}`,
        runId,
      );
      for (const k of state.VALUE_COUNTS) {
        expect(cols.reduce((a, c) => a + Number(c[k]), 0)).toBe(Number(runRow[k]));
      }
      return runRow;
    };
    /** The same sums, read through the batch's own transaction before its commit (BF-30's check). */
    const inside: number[] = [];
    const checkInside = async (seq: number, d: Db): Promise<void> => {
      const runRow = (await d.query(`SELECT * FROM fieldseal_backfill_runs`, []))[0]!;
      const cols = await d.query(`SELECT * FROM fieldseal_backfill_columns WHERE run_id = ?`, [String(runRow["run_id"])]);
      expect(cols).toHaveLength(2);
      for (const k of state.VALUE_COUNTS) expect(cols.reduce((a, c) => a + Number(c[k]), 0)).toBe(Number(runRow[k]));
      inside.push(seq);
    };

    const o = capture();
    let runId = "";
    await expect(
      runBackfill([...PAIR, "--batch-size", "2"], {
        definition: definition(),
        hooks: {
          beforeCommit: checkInside,
          betweenBatches: async (seq) => {
            runId = runIdOf(o.out);
            await sums(runId);
            if (seq === 2) throw new Kill();
          },
        },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const atKill = await sums(runId);
    expect(inside).toEqual([1, 2]);

    const k = capture();
    await expect(
      runBackfill(["resume", runId, ...FAST], {
        definition: definition(),
        hooks: { beforeCommit: async (seq, d) => { await checkInside(seq, d); throw new Kill(); } },
        ...k,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const afterKilledBatch = await sums(runId);
    expect(afterKilledBatch).toEqual(atKill);

    inside.length = 0;
    const done = capture();
    expect(
      await runBackfill(["resume", runId, "--batch-size", "2", ...FAST], {
        definition: definition(),
        hooks: { beforeCommit: checkInside, betweenBatches: async () => { await sums(runId); } },
        ...done,
      }),
    ).toBe(0);
    expect(inside.length).toBeGreaterThanOrEqual(4);
    const final = await sums(runId);
    expect(reportOf(done.out)).toMatchObject({
      status: "complete",
      rows_scanned: 11,
      values_current: 4, // rows 10 and 11, both columns
      values_null: 1,
      values_failed: 2, // label's STALE_INDEX on row 3, secret's CONTEXT_UNAVAILABLE on row 7
      index_complete: false,
    });
    expect(Number(final["values_written"])).toBe(15); // 8 secrets + 8 labels of rows 1-9, less row 7's secret and row 3's label
    const report = reportOf(done.out);
    expect(report.columns[SECRET]).toMatchObject({ values_written: 7, values_current: 2, values_null: 1, values_failed: 1 });
    expect(report.columns[LABEL]).toMatchObject({ values_written: 8, values_current: 2, values_failed: 1 });
  });

  it("a resume builds the client for the run's own job: the configuration's export is called with { job: \"reindex\" }", async () => {
    await rebuildRows(3);
    const o = capture();
    let runId = "";
    await expect(
      runBackfill([...REBUILD, "--batch-size", "1"], {
        definition: definition(),
        hooks: { betweenBatches: () => { runId = runIdOf(o.out); throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const jobs: string[] = [];
    const recording = defineBackfill((context) => {
      jobs.push(context.job);
      return { prisma: baseClient(), extension: extensionOptions() };
    });
    const done = capture();
    expect(await runBackfill(["resume", runId, ...FAST], { definition: recording, ...done })).toBe(0);
    expect(jobs.at(-1)).toBe("reindex");
    expect(reportOf(done.out)).toMatchObject({ status: "complete", index_complete: true });
  });

  it("BF-16: no plaintext, envelope or index value appears in the output or the state tables", async () => {
    const ids = await rebuildRows(3);
    await setRaw("Rebuild", "email", null, ids[0]!);
    await setRaw("Rebuild", "emailBidxV2", Buffer.from("0a0b", "hex"), ids[0]!);
    const { o } = await run(REBUILD);
    const runId = runIdOf(o.out);
    const values = [...(await table("Rebuild")).values()].flatMap((row) =>
      [row["email"], row["emailBidx"], row["emailBidxV2"]].filter((v): v is string => v !== null),
    );
    const stateText = JSON.stringify([await stateRun(runId), await failures(runId)], (_k, v) =>
      typeof v === "bigint" ? String(v) : v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v,
    );
    // Run ids and row keys are random UUIDs, and a two-byte index value can turn up inside one by chance (#534).
    const text = withoutUuids(o.all() + stateText);
    // The check's own control: a UUID is taken out, and a value beside it is not.
    expect(withoutUuids("0a0b 00000000-0000-4000-8000-00000a0b0000")).toBe("0a0b <uuid>");
    for (let i = 0; i < 3; i += 1) expect(text).not.toContain(emailOf(i));
    for (const v of values) {
      expect(text).not.toContain(v);
      expect(text).not.toContain(Buffer.from(v, "hex").toString("base64"));
    }
  });
});

describe("the reindex config and the runs before it", () => {
  /** The live encrypt config of Rebuild.email under `map`: an earlier run's. */
  const encryptConfig = async (map: FieldMap): Promise<Doc> =>
    await liveConfig(definition({}, map), { model: "Rebuild", columns: ["email"], inPlace: ["email"] });

  it("records write_suite null and the target index alone (§4)", async () => {
    const doc = await liveConfig(definition(), { model: "Rebuild", job: "reindex", targets: [["email", "exact-v2"]] });
    expect(doc["job"]).toBe("reindex");
    expect(doc["write_suite"]).toBeNull();
    expect(doc["columns"]).toHaveLength(1);
    expect(doc["columns"][0]["indexes"].map((i: Doc) => i["index_id"])).toEqual(["exact-v2"]);
  });

  it("BF-43: a reindex after an encrypt run that wrote B under other members is refused, naming the run and the member", async () => {
    const earlier = await plantRun(admin, await encryptConfig(CHANGED_B), { [EMAIL]: 3 });
    await rebuildRows(2);
    const before = [await table("Rebuild"), await stateCounts(admin)];
    const { code, o } = await run(REBUILD);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toContain("truncate_bits");
    expect([await table("Rebuild"), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-43: an encrypt after a reindex run that wrote B under other members is refused", async () => {
    const reindexDoc = await liveConfig(definition({}, CHANGED_B), { model: "Rebuild", job: "reindex", targets: [["email", "exact-v2"]] });
    const earlier = await plantRun(admin, reindexDoc, { [EMAIL]: 3 }, { job: "reindex" });
    await admin.$executeRawUnsafe(
      `INSERT INTO "Rebuild" ("id", "email") VALUES (${ph(1)}, ${ph(2)})`,
      "legacy-0",
      Buffer.from("legacy@x.example"),
    );
    const before = [await table("Rebuild"), await stateCounts(admin)];
    const { code, o } = await run([
      "encrypt", "Rebuild", "--columns", "email", "--in-place", "email", ...FAST, "--acknowledge-preexisting-backups",
    ]);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toContain("truncate_bits");
    expect([await table("Rebuild"), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-43: a reindex naming another tenant column than the encrypt run that wrote the column is refused", async () => {
    const doc = await liveConfig(definition(), {
      model: "Reindexed",
      columns: ["secret"],
      inPlace: ["secret"],
      tenant: "orgId",
    });
    for (const c of doc["columns"]) c["tenant"] = { ...c["tenant"], column: "other_org" };
    const earlier = await plantRun(admin, doc, { [SECRET]: 2 });
    await pairRows(2);
    const before = [await table("reindex_rows"), await stateCounts(admin)];
    const { code, o } = await run(["reindex", "Reindexed", "--target", "secret=exact-v2", "--tenant", "orgId", ...FAST]);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toMatch(/tenant/);
    expect([await table("reindex_rows"), await stateCounts(admin)]).toEqual(before);
  });

  /**
   * BF-40's deployment: an encrypt run wrote email under A alone; B is then
   * declared, and the switch makes B the only serving index of email.
   */
  const switchedEncrypt = async () => {
    const legacy = async () =>
      await admin.$executeRawUnsafe(
        `INSERT INTO "Rebuild" ("id", "email") VALUES (${ph(1)}, ${ph(2)})`,
        "legacy-0",
        Buffer.from("legacy@x.example"),
      );
    const encrypt = async () =>
      await run(
        ["encrypt", "Rebuild", "--columns", "email", "--in-place", "email", ...FAST, "--acknowledge-preexisting-backups"],
        switchedMap(),
      );
    return { legacy, encrypt };
  };

  it("BF-40: an encrypt run that adds a serving index with no reindex run of it is refused, naming the index", async () => {
    const earlier = await plantRun(admin, await encryptConfig(withoutIndex(MAP, "Rebuild", "emailBidxV2")), { [EMAIL]: 2 }, { at: "2026-01-01T00:00:00Z" });
    await rebuildRows(2);
    const { legacy, encrypt } = await switchedEncrypt();
    await legacy();
    const before = [await table("Rebuild"), await stateCounts(admin)];
    const { code, o } = await encrypt();
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toContain("indexes[exact-v2] (added since the recorded run, and it serves lookups)");
    expect([await table("Rebuild"), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-40: the same encrypt run starts after a complete reindex run of that index", async () => {
    // The earlier encrypt run wrote email without exact-v2; a reindex run fills it; then the switch, and exact-v2 alone serves.
    await plantRun(admin, await encryptConfig(withoutIndex(MAP, "Rebuild", "emailBidxV2")), { [EMAIL]: 2 }, { at: "2026-01-01T00:00:00Z" });
    await rebuildRows(2);
    expect((await run(REBUILD)).code).toBe(0);
    const { legacy, encrypt } = await switchedEncrypt();
    await legacy();
    const { code, o } = await encrypt();
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 1, values_current: 2 });
  });

  it("BF-53: a reindex after a clear run under other index declarations is not refused", async () => {
    const doc = await encryptConfig(CHANGED_B);
    doc["job"] = "clear";
    doc["write_suite"] = null;
    await plantRun(admin, doc, { [EMAIL]: 3 }, { job: "clear" });
    await rebuildRows(2);
    const { code, o } = await run(REBUILD);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 2 });
  });

  it("BF-57: a reindex after a run that recorded another index_key_version for B is refused, naming it", async () => {
    await rebuildRows(4);
    const first = await run([...REBUILD, "--batch-size", "2"], undefined, {
      hooks: { betweenBatches: () => { throw new Kill(); } },
    }).catch((e: unknown) => e);
    expect(first).toBeInstanceOf(Kill);
    const runs = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT run_id FROM fieldseal_backfill_runs`);
    const runId = String(runs[0]!["run_id"]);
    await rewriteConfig(admin, runId, (doc) => {
      for (const c of doc["columns"]) for (const i of c["indexes"]) i["index_key_version"] = 2;
    });
    const before = await table("Rebuild");
    const resumed = await run(["resume", runId, ...FAST]);
    expect(resumed.code).toBe(1);
    expect(resumed.o.err.join("\n")).toContain("index_key_version");
    expect(await run(["abandon", runId])).toMatchObject({ code: 0 });
    const fresh = await run(REBUILD);
    expect(fresh.code).toBe(1);
    expect(fresh.o.err.join("\n")).toContain(`columns[${EMAIL}].indexes[exact-v2].index_key_version`);
    expect(await table("Rebuild")).toEqual(before);
  });
});

describe("the sample check (§13.5)", () => {
  const CHECK = ["reindex", "Rebuild", "--target", "email=exact-v2", "--check", ...FAST];

  it("BF-45: every row sampled and one B planted with another value's index: one mismatch, the rest matched, nothing written", async () => {
    const ids = await rebuildRows(6);
    expect((await run(REBUILD)).code).toBe(0);
    const t = await table("Rebuild");
    await setRaw("Rebuild", "emailBidxV2", Buffer.from(t.get(ids[1]!)!["emailBidxV2"]!, "hex"), ids[0]!);
    await dropStateTables(admin);
    const before = await table("Rebuild");
    const { code, o } = await run([...CHECK, "--sample", "100"], undefined, { rng: () => 0.5 });
    expect(code).toBe(1);
    const json = reportOf(o.out);
    expect(json.targets).toHaveLength(1);
    expect(json.targets[0]).toMatchObject({ envelopes: 6, eligible: 6, sampled: 6, matched: 5, mismatched: 1, gone: 0 });
    expect(o.err.join("\n")).toMatch(/1 mismatch\(es\) and 0 failure\(s\); do not switch/);
    expect(await table("Rebuild")).toEqual(before);
    // No run row: the state tables were dropped, and the check did not need them.
    const tables = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
      process.env["FIELDSEAL_TEST_DB"] === "postgres"
        ? `SELECT tablename AS name FROM pg_tables WHERE tablename LIKE 'fieldseal_backfill_%'`
        : `SELECT name FROM sqlite_master WHERE name LIKE 'fieldseal_backfill_%'`,
    );
    expect(tables).toEqual([]);
    const text = withoutUuids(o.all());
    for (let i = 0; i < 6; i += 1) expect(text).not.toContain(emailOf(i));
    for (const row of before.values()) for (const v of [row["email"], row["emailBidxV2"]]) if (v !== null) expect(text).not.toContain(v);
  });

  it("BF-45: a column with no envelope exits 0; envelopes with no index value exit non-zero; a clean check exits 0 (#411)", async () => {
    const none = await run(CHECK);
    expect(none.code).toBe(0);
    expect(none.o.out.join("\n")).toContain("the column holds no envelope");
    expect(reportOf(none.o.out).targets[0]).toMatchObject({ envelopes: 0, eligible: 0, sampled: 0 });
    await rebuildRows(5);
    const unindexed = await run(CHECK);
    expect(unindexed.code).toBe(1);
    expect(unindexed.o.err.join("\n")).toMatch(/envelopes with no value in the target index.*run reindex first/);
    expect(unindexed.o.out.join("\n")).toContain("none has a value in exact-v2, so nothing was sampled");
    expect(reportOf(unindexed.o.out).targets[0]).toMatchObject({ envelopes: 5, eligible: 0, sampled: 0, gone: 0 });
    expect((await run(REBUILD)).code).toBe(0);
    const { code, o } = await run([...CHECK, "--sample", "3"]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out).targets[0]).toMatchObject({ envelopes: 5, eligible: 5, sampled: 3, matched: 3, mismatched: 0 });
  });

  it("BF-66: a sampled row deleted, and one made no longer eligible, between the pass and its second read: gone 2, neither compared, no mismatch; every sampled row gone exits non-zero", async () => {
    const ids = await rebuildRows(4);
    expect((await run(REBUILD)).code).toBe(0);
    const before = await table("Rebuild");
    const changed = await run([...CHECK, "--sample", "100"], undefined, {
      afterSamplePass: async () => {
        await admin.$executeRawUnsafe(`DELETE FROM "Rebuild" WHERE "id" = ${ph(1)}`, ids[0]!);
        await setRaw("Rebuild", "emailBidxV2", null, ids[1]!);
      },
    });
    expect(changed.o.err).toEqual([]);
    expect(changed.code).toBe(0);
    expect(reportOf(changed.o.out).targets[0]).toMatchObject({
      envelopes: 4, eligible: 4, sampled: 2, matched: 2, mismatched: 0, failed_by_code: {}, gone: 2,
    });
    expect(changed.o.out.join("\n")).toContain("2 sampled row(s) changed or were deleted after the pass");
    // The check wrote nothing: the two rows it did not touch are as they were.
    const after = await table("Rebuild");
    for (const id of ids.slice(2)) expect(after.get(id)).toEqual(before.get(id));

    // Every sampled row gone: nothing compared, and that is not a pass.
    const gone = await run([...CHECK, "--sample", "100"], undefined, {
      afterSamplePass: async () => {
        for (const id of ids.slice(2)) await setRaw("Rebuild", "emailBidxV2", null, id);
      },
    });
    expect(gone.code).toBe(1);
    expect(gone.o.err.join("\n")).toMatch(/every sampled row being gone.*run the check again/);
    expect(reportOf(gone.o.out).targets[0]).toMatchObject({ envelopes: 3, eligible: 2, sampled: 0, gone: 2 });
    expect(gone.o.out.join("\n")).toContain("so nothing was compared: this proves nothing");
  });

  it("BF-45: the sample is uniform: Algorithm R keeps each item seen with probability n/seen", () => {
    // A seeded generator, so the counts are the same on every run.
    let seed = 1;
    const rng = () => {
      seed = (seed * 16807) % 2147483647;
      return (seed - 1) / 2147483646;
    };
    const counts = new Array<number>(10).fill(0);
    const trials = 20_000;
    for (let k = 0; k < trials; k += 1) {
      const r = new Reservoir<number>(3, rng);
      for (let i = 0; i < 10; i += 1) r.offer(i);
      expect(r.items).toHaveLength(3);
      expect(new Set(r.items).size).toBe(3);
      for (const i of r.items) counts[i]! += 1;
    }
    // Each of the ten is kept 3/10 of the time: 6000 of 20000, within 3%.
    for (const c of counts) expect(Math.abs(c - (trials * 3) / 10)).toBeLessThan(180);
    // Fewer items than n: all of them.
    const small = new Reservoir<number>(5, rng);
    [1, 2].forEach((i) => small.offer(i));
    expect(small.items).toEqual([1, 2]);
  });

  it("says a check proves nothing when every sampled row was gone, as when none was eligible", () => {
    const target = { column: "email", index_id: "exact-v2", sampled: 0, matched: 0, mismatched: 0, failed: {} };
    const lines = (envelopes: number, eligible: number, gone: number) =>
      sampleLines({ n: 3, method: "m", rows_scanned: 5, targets: [{ ...target, envelopes, eligible, gone }] }).join("\n");
    expect(lines(3, 3, 3)).toContain("every sampled row changed or was deleted after the pass, so nothing was compared");
    expect(lines(3, 0, 0)).toContain("so nothing was sampled: this proves nothing");
    expect(lines(3, 0, 0)).not.toContain("nothing was compared");
    expect(lines(0, 0, 0)).toContain("the column holds no envelope");
    expect(lines(0, 0, 0)).not.toContain("proves nothing");
    const compared = sampleLines({
      n: 3, method: "m", rows_scanned: 5, targets: [{ ...target, envelopes: 3, eligible: 3, sampled: 2, matched: 2, gone: 1 }],
    });
    expect(compared.join("\n")).not.toContain("proves nothing");
  });

  it("a check that compared nothing over envelopes exits non-zero; one over no envelope, or a clean one, exits zero (§13.5, #411)", () => {
    const target = { column: "email", index_id: "exact-v2", matched: 0, mismatched: 0, failed: {} as Record<string, number> };
    const verdict = (...targets: (typeof target & { envelopes: number; eligible: number; sampled: number; gone: number })[]) =>
      sampleVerdict({ n: 3, method: "m", rows_scanned: 5, targets });
    expect(verdict({ ...target, envelopes: 3, eligible: 3, sampled: 0, gone: 3 })).toMatch(/every sampled row being gone.*run the check again/);
    expect(verdict({ ...target, envelopes: 3, eligible: 0, sampled: 0, gone: 0 })).toMatch(/no value in the target index.*run reindex first/);
    expect(verdict({ ...target, envelopes: 0, eligible: 0, sampled: 0, gone: 0 })).toBeNull();
    expect(verdict({ ...target, envelopes: 3, eligible: 3, sampled: 2, matched: 2, gone: 1 })).toBeNull();
    // One target that compared nothing fails the check, beside one that passed.
    expect(
      verdict({ ...target, envelopes: 3, eligible: 3, sampled: 3, matched: 3, gone: 0 }, { ...target, envelopes: 2, eligible: 2, sampled: 0, gone: 2 }),
    ).not.toBeNull();
    expect(verdict({ ...target, envelopes: 3, eligible: 3, sampled: 3, matched: 2, mismatched: 1, gone: 0 })).toMatch(/1 mismatch\(es\) and 0 failure\(s\)/);
  });

  it("BF-45: the check draws from the whole pass: the first row and the last are both reachable", async () => {
    await rebuildRows(4);
    expect((await run(REBUILD)).code).toBe(0);
    const t = await table("Rebuild"); // in key order, the order the pass walks
    const keys = [...t.keys()];
    const [first, last] = [keys[0]!, keys[keys.length - 1]!];
    // Row `a` gets row `b`'s index: one mismatch, on `a`.
    const plant = async (a: string, b: string) =>
      await setRaw("Rebuild", "emailBidxV2", Buffer.from(t.get(b)!["emailBidxV2"]!, "hex"), a);
    // N = 1: a generator always near 1 keeps the first row offered, one always 0 keeps the last.
    const mismatched = async (v: number) =>
      reportOf((await run([...CHECK, "--sample", "1"], undefined, { rng: () => v })).o.out).targets[0].mismatched;
    await plant(first, keys[1]!);
    expect(await mismatched(0.99)).toBe(1);
    expect(await mismatched(0)).toBe(0);
    await plant(first, first);
    await plant(last, keys[1]!);
    expect(await mismatched(0)).toBe(1);
    expect(await mismatched(0.99)).toBe(0);
  });

  it("BF-45: a serving target may be checked, a tenant-bound one is derived under its row's tenant", async () => {
    await pairRows(4);
    // A serves: the check reads it (§13.1's exception).
    const serving = await run(["reindex", "Reindexed", "--target", "secret=exact", "--tenant", "orgId", "--check", ...FAST]);
    expect(serving.o.err).toEqual([]);
    expect(serving.code).toBe(0);
    expect(reportOf(serving.o.out).targets[0]).toMatchObject({ eligible: 4, sampled: 4, matched: 4 });

    // A row whose tenant column now names the other tenant: its envelope is bound to the first, so the check's read
    // under the row's (new) tenant fails, which a check taken under one tenant for every row would not show.
    await setRaw("reindex_rows", "org_id", 101, 1);
    const moved = await run(["reindex", "Reindexed", "--target", "secret=exact", "--tenant", "orgId", "--check", ...FAST]);
    expect(moved.code).toBe(1);
    const t0 = reportOf(moved.o.out).targets[0];
    expect(t0).toMatchObject({ sampled: 4, matched: 3, mismatched: 0 });
    expect(Object.values(t0.failed_by_code as Record<string, number>).reduce((a, b) => a + b, 0)).toBe(1);
  });

  it("refuses --sample without --check, a sample below 1, and one that is not decimal digits, writing nothing", async () => {
    await rebuildRows(2);
    const before = await table("Rebuild");
    const a = await run([...REBUILD, "--sample", "5"]);
    expect(a.code).toBe(1);
    expect(a.o.err.join("\n")).toContain("--sample is an option of the sample check");
    const b = await run([...CHECK, "--sample", "0"]);
    expect(b.code).toBe(1);
    expect(b.o.err.join("\n")).toContain("--sample must be");
    for (const bad of ["1e3", " 7", "0x10", "2.5"]) {
      const c = await run([...CHECK, "--sample", bad]);
      expect(c.code).toBe(1);
      expect(c.o.err.join("\n")).toContain("--sample must be a whole number of rows");
    }
    expect(await table("Rebuild")).toEqual(before);
    expect(await stateCounts(admin)).toEqual({ runs: 0, columns: 0 });
  });
});

describe("reindex under a database error", () => {
  it("retries a batch whose commit raised a database error, and ends complete", async () => {
    await rebuildRows(3);
    let thrown = false;
    const { code, o } = await run(REBUILD, undefined, {
      sleep: async () => {},
      hooks: {
        beforeCommit: () => {
          if (!thrown) {
            thrown = true;
            throw databaseError("P2034");
          }
        },
      },
    });
    expect(o.err.join("\n")).not.toMatch(/Error/);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 3, index_complete: true });
  });
});
