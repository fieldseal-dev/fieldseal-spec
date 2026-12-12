/**
 * The backfill frontend's `clear` job and its check (PROCEDURE §14, docs/13
 * §10.6 step 6). Each test cites the scenario id it covers (PROCEDURE §10).
 *
 * Rows are written through an application client, so each holds envelopes and
 * its index values, and then cleared by scope: `Ledger.memo` is tenant-bound
 * under the integer `orgId`, `Rebuild` has no tenant-bound column and is cleared
 * by `--all-rows`, `BinTenant` has a binary tenant named in hex and a serving
 * and a building index on its tenant-bound column, and `TextKeyed` has two text
 * tenant columns, for §14.6.
 *
 * BF-50 and BF-51 need a prefilter that lets another tenant through, or misses a
 * row of the scope. None of the fixture's tenant columns has a collation or type
 * that makes the equality do either, so those two tests replace the plan's
 * prefilter, as Django's do, and drive the run below the command line.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import type { Db } from "../src/backfill/db.ts";
import { buildClient } from "../src/backfill/define.ts";
import { runBackfill } from "../src/backfill/index.ts";
import { limits } from "../src/backfill/limits.ts";
import { buildPlan } from "../src/backfill/plan.ts";
import { CLEAR_END, CLEAR_START, NO_ROW_IN_SCOPE, NO_STATE_TABLE } from "../src/backfill/report.ts";
import { Runner } from "../src/backfill/runner.ts";
import { newRun } from "../src/backfill/start.ts";
import * as state from "../src/backfill/state.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  columnHex,
  definition,
  dbOf,
  dropStateTables,
  Kill,
  liveConfig,
  plantRun,
  reportOf,
  resetFixture,
  runIdOf,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { BACKEND, loose, makeClient, ph } from "./helpers.ts";

const admin = baseClient();
const { base, prisma } = makeClient({ readMode: "permissive" });
const app = loose(prisma);

afterAll(async () => {
  await resetFixture(admin);
  await base.$disconnect();
  await admin.$disconnect();
});

beforeEach(async () => {
  await resetFixture(admin);
  expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
});

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ACK = ["--acknowledge-lookups-end"];
const TENANT = ["clear", "Ledger", "--columns", "memo", "--tenant", "orgId", ...FAST];

function procedureBlock(marker: string): string {
  const procedure = readFileSync(join(import.meta.dirname, "..", "..", "..", "tools", "backfill", "PROCEDURE.md"), "utf8");
  const after = procedure.split(marker, 2)[1]!;
  return after.split("```", 3)[1]!.replace(/^[^\n]*\n/, "").replace(/\n$/, "");
}

/** Ledger rows 1..n, tenants 100 and 101 alternating, written by the application. */
async function ledger(n: number): Promise<void> {
  for (let i = 1; i <= n; i += 1) {
    const orgId = 100 + (i % 2);
    await tenantScope(String(orgId), async () => {
      await app["ledger"]!["create"]!({ data: { seq: BigInt(i), orgId, memo: `memo-${String(i)}@example.com`, tag: `t${String(i)}` } });
    });
  }
}

async function ledgerRows(): Promise<Map<number, { org: number | null; memo: string | null; bidx: string | null }>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT CAST("seq" AS TEXT) AS k, "org_id" AS o, "memo", "memoBidx" FROM "ledger_rows" ORDER BY "seq"`,
  );
  const hex = (v: unknown): string | null => (v === null ? null : Buffer.from(v as Uint8Array).toString("hex"));
  return new Map(rows.map((r) => [Number(r["k"]), { org: r["o"] === null ? null : Number(r["o"]), memo: hex(r["memo"]), bidx: hex(r["memoBidx"]) }]));
}

async function run(args: readonly string[], extra: Record<string, unknown> = {}) {
  const o = capture();
  const code = await runBackfill([...args], { definition: definition(), ...o, ...extra });
  return { o, code };
}

async function runCount(): Promise<number> {
  const rows = await admin.$queryRawUnsafe<unknown[]>(`SELECT 1 FROM fieldseal_backfill_runs`);
  return rows.length;
}

const INT = BACKEND === "sqlite" ? "INTEGER" : "BIGINT";

/**
 * A `clear Ledger --columns memo --tenant orgId --scope <scope>` run whose prefilter is `where` instead of the plan's,
 * driven to its end through the runner the command line drives.
 */
async function withPrefilter(scope: string, where: { sql: string; params: unknown[] }) {
  const client = await buildClient(await definition().build({ job: "clear" }));
  try {
    const plan = await buildPlan(client.internals, client.db, {
      model: "Ledger",
      columns: ["memo"],
      sources: {},
      inPlace: [],
      tenant: "orgId",
      job: "clear",
      scope,
      scopeHex: null,
      allRows: false,
    });
    expect(plan.spec.where).not.toBeNull();
    const replaced = { ...plan, spec: { ...plan.spec, where } };
    await state.requireTables(client.db);
    const started = await newRun(client, replaced, () => {});
    return await new Runner(client, replaced, started, limits({ rowsPerSecond: 1_000_000, sqliteYield: 0.1 })).run();
  } finally {
    await client.close();
  }
}

type BinRow = { id: number; tenant: string | null; body: string | null; a: string | null; b: string | null };

async function binRows(): Promise<Map<number, BinRow>> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT "id", "tenant", "body", "bodyBidx" AS a, "bodyBidxB" AS b FROM "bin_tenant" ORDER BY "id"`,
  );
  const hex = (v: unknown): string | null => (v === null ? null : Buffer.from(v as Uint8Array).toString("hex"));
  return new Map(
    rows.map((r) => [Number(r["id"]), { id: Number(r["id"]), tenant: hex(r["tenant"]), body: hex(r["body"]), a: hex(r["a"]), b: hex(r["b"]) }]),
  );
}

async function plantBin(id: number, tenant: Buffer | null, body: Buffer | null, a: Buffer | null, b: Buffer | null): Promise<void> {
  await admin.$executeRawUnsafe(
    `INSERT INTO "bin_tenant" ("id", "tenant", "body", "bodyBidx", "bodyBidxB") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)}, ${ph(4)}, ${ph(5)})`,
    id, tenant, body, a, b,
  );
}

/** The run row's five counts equal the sums over its column rows (BF-30's invariant), read through `d`. */
async function sumsHold(d: Pick<Db, "query">, runId?: string): Promise<Record<string, unknown>> {
  const runRow = (await d.query(
    runId === undefined ? `SELECT * FROM ${state.RUNS}` : `SELECT * FROM ${state.RUNS} WHERE run_id = ?`,
    runId === undefined ? [] : [runId],
  ))[0]!;
  const cols = await d.query(`SELECT * FROM ${state.COLUMNS} WHERE run_id = ?`, [String(runRow["run_id"])]);
  expect(cols).toHaveLength(2);
  for (const k of state.VALUE_COUNTS) expect(cols.reduce((a, c) => a + Number(c[k]), 0)).toBe(Number(runRow[k]));
  return runRow;
}

describe("clear", () => {
  it("prints §9 items 8 and 9 verbatim", () => {
    expect(CLEAR_START).toBe(procedureBlock("**8. Before a new `clear` run**"));
    expect(CLEAR_END).toBe(procedureBlock("**9. At the end of every `clear` run**"));
  });

  it("BF-46: prints §9 item 8 and refuses to start without --acknowledge-lookups-end", async () => {
    await ledger(4);
    const before = await ledgerRows();
    const { o, code } = await run([...TENANT, "--scope", "100"]);
    expect(code).toBe(1);
    expect(o.out.join("\n")).toContain(CLEAR_START);
    expect(o.err.join("\n")).toMatch(/--acknowledge-lookups-end was not given\. Nothing was written\./);
    expect(await ledgerRows()).toEqual(before);
    expect(await runCount()).toBe(0);
  });

  it("BF-46: clears one tenant's index values and nothing else, then a second run finds them current", async () => {
    await ledger(10);
    // A row of the scope with no value, and one whose index is already NULL.
    await admin.$executeRawUnsafe(`INSERT INTO "ledger_rows" ("seq", "org_id") VALUES (11, 100)`);
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "memoBidx" = NULL WHERE "seq" = 2`);
    const before = await ledgerRows();

    const { o, code } = await run([...TENANT, "--scope", "100", ...ACK]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({
      job: "clear",
      status: "complete",
      rows_scanned: 6,
      values_written: 4,
      values_current: 1,
      values_null: 1,
      values_anomalous: 0,
      values_failed: 0,
      scope_cleared: true,
    });
    expect(report).not.toHaveProperty("fully_converted");
    const json = o.out.findIndex((l) => l.startsWith("{"));
    expect(o.out[json - 1]).toBe(CLEAR_END);
    expect(o.out.join("\n")).toMatch(/prefilter/i);
    // The config records the scope as a digest, never the tenant (§14.2, §9 item 5).
    const config = JSON.parse(o.out.find((l) => l.startsWith("config: "))!.slice("config: ".length)) as Record<string, unknown>;
    expect(config["scope"]).toMatch(/^[0-9a-f]{64}$/);
    expect(config["write_suite"]).toBeNull();
    expect(o.out.join("\n")).not.toMatch(/\b100\b.*tenant|memo-/);

    const after = await ledgerRows();
    for (const [seq, b] of before) {
      const a = after.get(seq)!;
      expect(a.memo).toBe(b.memo);
      expect(a.bidx).toBe(b.org === 100 ? null : b.bidx);
    }
    // The envelopes still read back.
    let row: Record<string, unknown> | null = null;
    await tenantScope("100", async () => {
      row = await app["ledger"]!["findUnique"]!({ where: { seq: 4n } });
    });
    expect(row).toMatchObject({ memo: "memo-4@example.com" });

    const again = await run([...TENANT, "--scope", "100", ...ACK]);
    expect(again.code).toBe(0);
    expect(reportOf(again.o.out)).toMatchObject({ values_written: 0, values_current: 5, values_null: 1, scope_cleared: true });
  });

  it("BF-46: over a serving and a building index, two tenants, a NULL value and rows with no tenant, then the lookups", async () => {
    const SCOPE = Buffer.from("0a0b", "hex");
    const OTHER = Buffer.from("0c0d", "hex");
    for (const [id, tenant] of [[1, SCOPE], [2, OTHER], [3, SCOPE], [4, OTHER]] as const) {
      await tenantScope(tenant, async () => {
        await app["binTenant"]!["create"]!({ data: { id, tenant, body: `b${String(id)}@example.com` } });
      });
    }
    // A NULL value of the scope; rows whose tenant is NULL and empty, with index bytes of their own.
    await plantBin(5, SCOPE, null, null, null);
    await plantBin(6, null, Buffer.from("no tenant"), Buffer.from("aa", "hex"), Buffer.from("bb", "hex"));
    await plantBin(7, Buffer.alloc(0), Buffer.from("empty tenant"), Buffer.from("cc", "hex"), Buffer.from("dd", "hex"));
    const before = await binRows();
    // The application wrote both indexes, serving A and building B.
    for (const id of [1, 2, 3, 4]) expect([before.get(id)!.a, before.get(id)!.b]).not.toContain(null);

    const { o, code } = await run(["clear", "BinTenant", "--tenant", "tenant", "--scope-hex", "0a0b", ...ACK, ...FAST]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({
      status: "complete",
      rows_scanned: 3,
      values_written: 2,
      values_current: 0,
      values_null: 1,
      values_failed: 0,
      scope_cleared: true,
    });
    const after = await binRows();
    for (const [id, b] of before) {
      const a = after.get(id)!;
      expect(a.body, String(id)).toBe(b.body);
      expect(a.tenant, String(id)).toBe(b.tenant);
      if (b.tenant === "0a0b") expect([a.a, a.b], String(id)).toEqual([null, null]);
      else expect([a.a, a.b], String(id)).toEqual([b.a, b.b]);
    }
    // An equality lookup under the scope's tenant finds none of its rows; under the other tenant, each of its rows.
    await tenantScope(SCOPE, async () => {
      for (const id of [1, 3]) expect(await app["binTenant"]!["findMany"]!({ where: { body: `b${String(id)}@example.com` } })).toHaveLength(0);
    });
    await tenantScope(OTHER, async () => {
      for (const id of [2, 4]) {
        const found = (await app["binTenant"]!["findMany"]!({ where: { body: `b${String(id)}@example.com` } })) as { id: number }[];
        expect(found.map((r) => r.id)).toEqual([id]);
      }
    });
  });

  it("says when a run found no value of its scope", async () => {
    await ledger(4);
    const { o, code } = await run([...TENANT, "--scope", "999", ...ACK]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ rows_scanned: 0, values_written: 0 });
    expect(o.out.join("\n")).toContain("This run found no value of the scope");
  });

  it("BF-47: --all-rows clears every declared index of a table with no tenant-bound column", async () => {
    for (let i = 0; i < 5; i += 1) await app["rebuild"]!["create"]!({ data: { email: `p${String(i)}@example.com`, handle: `h${String(i)}` } });
    const envelopes = async () =>
      (await admin.$queryRawUnsafe<{ id: string; e: Uint8Array; h: Uint8Array }[]>(`SELECT "id", "email" AS e, "handle" AS h FROM "Rebuild" ORDER BY "id"`))
        .map((r) => [r.id, Buffer.from(r.e).toString("hex"), Buffer.from(r.h).toString("hex")]);
    const before = await envelopes();
    const { o, code } = await run(["clear", "Rebuild", "--all-rows", ...ACK, ...FAST]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 5, values_written: 10, scope_cleared: true });
    const left = await admin.$queryRawUnsafe<unknown[]>(
      `SELECT 1 FROM "Rebuild" WHERE "emailBidx" IS NOT NULL OR "emailBidxV2" IS NOT NULL OR "handleBidx" IS NOT NULL`,
    );
    expect(left).toHaveLength(0);
    // Every envelope has bytes unchanged.
    expect(await envelopes()).toEqual(before);
    const config = JSON.parse(o.out.find((l) => l.startsWith("config: "))!.slice("config: ".length)) as Record<string, unknown>;
    expect(config["scope"]).toBeNull();
    const email = (config["columns"] as { column_uuid: string; indexes: { index_id: string }[] }[]).find(
      (c) => c.column_uuid.replaceAll("-", "") === columnHex(MAP, "Rebuild", "email"),
    )!;
    expect(email.indexes.map((i) => i.index_id)).toEqual(["exact", "exact-v2"]);
  });

  it("BF-49: refuses a start that names its scope wrongly", async () => {
    await ledger(2);
    const cases: [string[], RegExp][] = [
      [["clear", "Ledger", "--tenant", "orgId", "--scope", "100"], /memo of Ledger is tenant-bound and tag is not/],
      [["clear", "Ledger", "--columns", "memo", "--tenant", "orgId", "--all-rows"], /--all-rows would clear every tenant's/],
      [["clear", "Ledger", "--columns", "memo", "--tenant", "orgId"], /names no tenant to clear/],
      [["clear", "Rebuild", "--scope", "x"], /a tenant names nothing/],
      [["clear", "Rebuild"], /Say so with --all-rows/],
      [["clear", "Ledger", "--columns", "memo", "--tenant", "orgId", "--scope", "0100"], /written in decimal/],
      [["clear", "Ledger", "--columns", "memo", "--tenant", "orgId", "--scope", "100", "--scope-hex", "00"], /name the same tenant two ways/],
      [["clear", "BinTenant", "--tenant", "tenant", "--scope", "ab"], /--scope-hex/],
      [["clear", "BinTenant", "--tenant", "tenant", "--scope-hex", "zz"], /--scope-hex is not hexadecimal/],
      [["clear", "Ledger", "--columns", "memo", "--tenant", "orgId", "--scope", "100", "--source", "memo=legacyMemo"], /Unknown option '--source'/],
    ];
    for (const [args, message] of cases) {
      const { o, code } = await run([...args, ...ACK, ...FAST]);
      expect(code, args.join(" ")).not.toBe(0);
      expect(o.err.join("\n"), args.join(" ")).toMatch(message);
    }
    expect(await runCount()).toBe(0);
  });

  it("BF-49: a readonly client is refused, and the check is not", async () => {
    await ledger(2);
    const o = capture();
    expect(
      await runBackfill([...TENANT, "--scope", "100", ...ACK], { definition: definition({ readMode: "readonly" }), ...o }),
    ).toBe(1);
    expect(o.err.join("\n")).toMatch(/readonly/);
    const c = capture();
    expect(
      await runBackfill([...TENANT, "--scope", "100", "--check"], { definition: definition({ readMode: "readonly" }), ...c }),
    ).toBe(1);
    expect(c.out.join("\n")).toContain("NOT at the gate");
  });

  it("refuses a run whose int scope no 64-bit column can hold, before any run row; the check says no row is in it", async () => {
    await ledger(2);
    const before = await ledgerRows();
    for (const scope of ["9223372036854775808", "-9223372036854775809", "99999999999999999999"]) {
      // `=`: a value that begins with - would otherwise be read as an option.
      const refused = await run([...TENANT, `--scope=${scope}`, ...ACK]);
      expect(refused.code, scope).toBe(1);
      expect(refused.o.err.join("\n"), scope).toMatch(/outside the 64-bit range, so no row can hold it/);
      // BF-56's tenant that is not in the table: the check takes no prefilter, so it reaches no CAST, and reports.
      const checked = await run([...TENANT, `--scope=${scope}`, "--check"]);
      expect(checked.code, scope).toBe(0);
      expect(checked.o.out.join("\n"), scope).toContain(NO_ROW_IN_SCOPE);
      expect(reportOf(checked.o.out), scope).toMatchObject({ rows_in_scope: 0, at_gate: true });
    }
    // The ends of the range are tenants like any other.
    for (const scope of ["9223372036854775807", "-9223372036854775808"]) {
      expect((await run([...TENANT, `--scope=${scope}`, ...ACK])).code, scope).toBe(0);
    }
    expect(await ledgerRows()).toEqual(before);
    expect(await runCount()).toBe(2);
  });

  it("BF-50: rows of another tenant that the prefilter lets through are compared byte for byte and skipped", async () => {
    await ledger(6);
    const before = await ledgerRows();
    // A prefilter that lets both tenants through, as a case-insensitive or clamping comparison would.
    const outcome = await withPrefilter("100", { sql: `"org_id" IN (CAST(? AS ${INT}), CAST(? AS ${INT}))`, params: ["100", "101"] });
    expect(outcome.run).toMatchObject({ status: "complete", rows_scanned: 6, values_written: 3, values_current: 0, values_null: 0, values_failed: 0 });
    // No count includes the other tenant's rows.
    const column = Object.values(outcome.columnCounts)[0]!;
    expect(column.values_written + column.values_current + column.values_null + column.values_failed).toBe(3);
    const after = await ledgerRows();
    for (const [seq, b] of before) {
      const a = after.get(seq)!;
      expect(a.memo).toBe(b.memo);
      expect(a.bidx).toBe(b.org === 100 ? null : b.bidx);
    }
  });

  it("BF-51: a row of the scope the prefilter misses keeps its index value, and the check finds it", async () => {
    await ledger(6);
    // Rows 2, 4 and 6 are tenant 100; the prefilter misses row 4.
    const outcome = await withPrefilter("100", { sql: `"org_id" = CAST(? AS ${INT}) AND "seq" <> 4`, params: ["100"] });
    expect(outcome.run).toMatchObject({ status: "complete", values_written: 2 });
    expect((await ledgerRows()).get(4)!.bidx).not.toBeNull();
    const check = await run([...TENANT, "--scope", "100", "--check"]);
    expect(check.code).toBe(1);
    const doc = reportOf(check.o.out);
    expect(doc).toMatchObject({ at_gate: false, rows_in_scope: 3 });
    expect(doc["columns"][0]).toMatchObject({ index_values: { exact: 1 }, not_envelopes: 0, at_gate: false });
  });

  it("clears a binary tenant named in hex", async () => {
    for (const [id, tenant] of [[1, "0a0b"], [2, "0c0d"], [3, "0a0b"]] as const) {
      await tenantScope(Buffer.from(tenant, "hex"), async () => {
        await app["binTenant"]!["create"]!({ data: { id, tenant: Buffer.from(tenant, "hex"), body: `b${String(id)}` } });
      });
    }
    const { o, code } = await run(["clear", "BinTenant", "--tenant", "tenant", "--scope-hex", "0A 0B", ...ACK, ...FAST]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 2, scope_cleared: true });
    const rows = await admin.$queryRawUnsafe<{ id: number; b: unknown }[]>(`SELECT "id", "bodyBidx" AS b FROM "bin_tenant" ORDER BY "id"`);
    expect(rows.map((r) => r.b === null)).toEqual([true, false, true]);
  });

  it("BF-48: killed and resumed with its tenant ends as a whole run; another tenant or none is refused", async () => {
    await ledger(12);
    const args = [...TENANT, "--scope", "101", "--batch-size", "2", ...ACK];
    const o = capture();
    await expect(
      runBackfill(args, { definition: definition(), hooks: { betweenBatches: (seq: number) => { if (seq === 2) throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);

    const none = await run(["resume", runId, ...FAST]);
    expect(none.code).toBe(1);
    expect(none.o.err.join("\n")).toMatch(/Name the tenant again with --scope/);
    const other = await run(["resume", runId, "--scope", "100", ...FAST]);
    expect(other.code).toBe(1);
    expect(other.o.err.join("\n")).toMatch(/Differs: scope\./);

    const resumed = await run(["resume", runId, "--scope", "101", ...FAST]);
    expect(resumed.o.err).toEqual([]);
    expect(resumed.code).toBe(0);
    expect(reportOf(resumed.o.out)).toMatchObject({ status: "complete", rows_scanned: 6, values_written: 6, scope_cleared: true });
    for (const r of (await ledgerRows()).values()) expect(r.bidx === null).toBe(r.org === 101);
  });

  it("BF-48: the resume of an all-rows run naming a tenant is refused", async () => {
    for (let i = 0; i < 6; i += 1) await app["rebuild"]!["create"]!({ data: { email: `p${String(i)}@example.com` } });
    const o = capture();
    await expect(
      runBackfill(["clear", "Rebuild", "--all-rows", "--batch-size", "2", ...ACK, ...FAST], {
        definition: definition(),
        hooks: { betweenBatches: () => { throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(o.out);
    const named = await run(["resume", runId, "--scope", "x", ...FAST]);
    expect(named.code).toBe(1);
    expect(named.o.err.join("\n")).toMatch(/--scope names nothing/);
    expect((await run(["resume", runId, ...FAST])).code).toBe(0);
  });

  it("BF-54: two columns with written, current and null values, killed between batches and before a commit, keep their per-column sums", async () => {
    for (let i = 0; i < 9; i += 1) await app["rebuild"]!["create"]!({ data: { email: `p${String(i)}@example.com`, handle: `h${String(i)}` } });
    const ids = (await admin.$queryRawUnsafe<{ id: string }[]>(`SELECT "id" FROM "Rebuild" ORDER BY "id"`)).map((r) => r.id);
    // Two NULL handles, and one email whose index values are already NULL (current).
    for (const id of [ids[1]!, ids[6]!]) {
      await admin.$executeRawUnsafe(`UPDATE "Rebuild" SET "handle" = NULL, "handleBidx" = NULL WHERE "id" = ${ph(1)}`, id);
    }
    await admin.$executeRawUnsafe(`UPDATE "Rebuild" SET "emailBidx" = NULL, "emailBidxV2" = NULL WHERE "id" = ${ph(1)}`, ids[3]!);
    const args = ["clear", "Rebuild", "--all-rows", "--batch-size", "2", ...ACK, ...FAST];
    const inside: number[] = [];
    const checkInside = async (seq: number, d: Db): Promise<void> => {
      await sumsHold(d);
      inside.push(seq);
    };

    const o = capture();
    let runId = "";
    await expect(
      runBackfill(args, {
        definition: definition(),
        hooks: {
          beforeCommit: checkInside,
          betweenBatches: async (seq: number) => {
            runId = runIdOf(o.out);
            await sumsHold(dbOf(admin), runId);
            if (seq === 2) throw new Kill();
          },
        },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    expect(inside).toEqual([1, 2]);
    const atKill = await sumsHold(dbOf(admin), runId);

    // A batch killed before its commit moves none of the counts.
    await expect(
      runBackfill(["resume", runId, ...FAST], {
        definition: definition(),
        hooks: { beforeCommit: async (seq: number, d: Db) => { await checkInside(seq, d); throw new Kill(); } },
        ...capture(),
      }),
    ).rejects.toBeInstanceOf(Kill);
    expect(await sumsHold(dbOf(admin), runId)).toEqual(atKill);

    const resumed = capture();
    expect(
      await runBackfill(["resume", runId, "--batch-size", "2", ...FAST], {
        definition: definition(),
        hooks: { beforeCommit: checkInside, betweenBatches: async () => { await sumsHold(dbOf(admin), runId); } },
        ...resumed,
      }),
    ).toBe(0);
    await sumsHold(dbOf(admin), runId);
    const report = reportOf(resumed.out);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 9, values_written: 15, values_current: 1, values_null: 2, scope_cleared: true });
    const columns = report["columns"] as Record<string, Record<string, number>>;
    expect(columns[columnHex(MAP, "Rebuild", "email")]).toMatchObject({ values_written: 8, values_current: 1, values_null: 0 });
    expect(columns[columnHex(MAP, "Rebuild", "handle")]).toMatchObject({ values_written: 7, values_current: 0, values_null: 2 });
  });

  it("BF-52: the check counts the scope's index values before a run, and is at its gate after", async () => {
    await ledger(6);
    const before = await run([...TENANT, "--scope", "100", "--check"]);
    expect(before.code).toBe(1);
    const doc = reportOf(before.o.out);
    expect(doc).toMatchObject({ all_rows: false, at_gate: false, rows_in_scope: 3, earlier_runs_compared: true });
    expect(doc["rows_scanned"]).toBe(6);
    expect(before.o.out.join("\n")).toContain("NOT at the gate");
    expect(await runCount()).toBe(0);

    expect((await run([...TENANT, "--scope", "100", ...ACK])).code).toBe(0);
    const after = await run([...TENANT, "--scope", "100", "--check"]);
    expect(after.o.err).toEqual([]);
    expect(after.code).toBe(0);
    expect(reportOf(after.o.out)).toMatchObject({ at_gate: true, rows_in_scope: 3 });
    expect(after.o.out.join("\n")).not.toContain(NO_ROW_IN_SCOPE);

    // An application write after the clear is found.
    await tenantScope("100", async () => {
      await app["ledger"]!["create"]!({ data: { seq: 99n, orgId: 100, memo: "late@example.com" } });
    });
    expect((await run([...TENANT, "--scope", "100", "--check"])).code).toBe(1);
  });

  it("BF-52: a value of the scope that is not an envelope keeps the scope from its gate", async () => {
    await ledger(6);
    expect((await run([...TENANT, "--scope", "100", ...ACK])).code).toBe(0);
    // Row 2 is tenant 100: plaintext with its index value NULL. Row 1 is tenant 101's, not this scope's.
    for (const seq of [2, 1]) {
      await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "memo" = ${ph(1)}, "memoBidx" = NULL WHERE "seq" = ${String(seq)}`, Buffer.from("plain@example.com"));
    }
    const check = await run([...TENANT, "--scope", "100", "--check"]);
    expect(check.code).toBe(1);
    expect(check.o.out.join("\n")).toContain("NOT at the gate");
    const doc = reportOf(check.o.out);
    expect(doc).toMatchObject({ at_gate: false, rows_in_scope: 3 });
    expect(doc["columns"][0]).toMatchObject({ values: 3, envelopes: 2, not_envelopes: 1, index_values: { exact: 0 }, at_gate: false });
    expect(check.o.out.join("\n")).not.toContain("plain@");
  });

  it("BF-55, BF-56: the check says when there are no state tables, and when no row is in the scope", async () => {
    await ledger(2);
    await dropStateTables(admin);
    const bare = await run([...TENANT, "--scope", "7", "--check"]);
    expect(bare.code).toBe(0);
    const text = bare.o.out.join("\n");
    expect(text).toContain(NO_STATE_TABLE);
    expect(text).toContain(NO_ROW_IN_SCOPE);
    expect(reportOf(bare.o.out)).toMatchObject({ earlier_runs_compared: false, rows_in_scope: 0, at_gate: true });
    // The scope is still counted, and no table is created.
    const counted = await run([...TENANT, "--scope", "100", "--check"]);
    expect(reportOf(counted.o.out)).toMatchObject({ earlier_runs_compared: false, rows_in_scope: 1 });
    expect(await state.hasNoTables(dbOf(admin))).toBe(true);
  });

  it("BF-55: with one state table missing, the run and the check are refused naming init", async () => {
    await ledger(2);
    await admin.$executeRawUnsafe(`DROP TABLE "${state.FAILURES}"`);
    for (const extra of [ACK, ["--check"]]) {
      const { o, code } = await run([...TENANT, "--scope", "100", ...extra]);
      expect(code).toBe(1);
      expect(o.err.join("\n")).toMatch(/fieldseal_backfill_failures does not exist .* `fieldseal-prisma-backfill init`/);
    }
    expect(await runCount()).toBe(0);
  });

  it.skipIf(BACKEND !== "postgres")("BF-55: state tables the check cannot see are as none: the scope counted, no table created", async () => {
    await ledger(2);
    await admin.$executeRawUnsafe(`DROP SCHEMA IF EXISTS "fs_hidden" CASCADE`);
    await admin.$executeRawUnsafe(`CREATE SCHEMA "fs_hidden"`);
    try {
      for (const t of [state.RUNS, state.FAILURES, state.COLUMNS]) await admin.$executeRawUnsafe(`ALTER TABLE "${t}" SET SCHEMA "fs_hidden"`);
      const { o, code } = await run([...TENANT, "--scope", "100", "--check"]);
      expect(code).toBe(1); // tenant 100's row still holds its index value
      expect(o.out.join("\n")).toContain(NO_STATE_TABLE);
      expect(reportOf(o.out)).toMatchObject({ earlier_runs_compared: false, rows_in_scope: 1 });
      expect(await state.hasNoTables(dbOf(admin))).toBe(true);
    } finally {
      await admin.$executeRawUnsafe(`DROP SCHEMA "fs_hidden" CASCADE`);
      expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
    }
  });

  it("BF-56: a text tenant given in another Unicode normalization than its rows hold is a scope no row is in", async () => {
    const nfc = "caf\u00e9";
    const nfd = "cafe\u0301";
    await admin.$executeRawUnsafe(`INSERT INTO "text_keyed" ("id", "region") VALUES ('a', ${ph(1)})`, nfc);
    const other = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "region", "--scope", nfd, "--check"]);
    expect(other.code).toBe(0);
    expect(other.o.out.join("\n")).toContain(NO_ROW_IN_SCOPE);
    expect(reportOf(other.o.out)).toMatchObject({ rows_in_scope: 0, at_gate: true });
    const same = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "region", "--scope", nfc, "--check"]);
    expect(reportOf(same.o.out)).toMatchObject({ rows_in_scope: 1 });
  });

  it("BF-55: refuses a tenant column other than the one an earlier run bound its values to", async () => {
    const body = columnHex(MAP, "TextKeyed", "body");
    await admin.$executeRawUnsafe(
      `INSERT INTO "text_keyed" ("id", "region", "site", "body", "bodyBidx") VALUES ('t', 'eu', 'eu', ${ph(1)}, ${ph(2)})`,
      Buffer.from("planted"), Buffer.from("beef", "hex"),
    );
    const doc = await liveConfig(definition(), { model: "TextKeyed", columns: ["body"], tenant: "region", sources: { body: "legacyBody" } });
    await plantRun(admin, doc, { [body]: 3 });
    const { o, code } = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "site", "--scope", "eu", ...ACK, ...FAST]);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/bound to a tenant column other than the one named here.*Differs: columns\[[0-9a-f]+\]\.tenant/s);
    // Nothing written, and no run row beside the planted one.
    expect(await runCount()).toBe(1);
    const left = await admin.$queryRawUnsafe<{ b: Uint8Array }[]>(`SELECT "bodyBidx" AS b FROM "text_keyed"`);
    expect(Buffer.from(left[0]!.b).toString("hex")).toBe("beef");
    // The check refuses it too.
    const check = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "site", "--scope", "eu", "--check"]);
    expect(check.code).toBe(1);
    expect(check.o.err.join("\n")).toMatch(/bound to a tenant column other than the one named here/);
    // The tenant column that run recorded is accepted.
    expect((await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "region", "--scope", "eu", ...ACK, ...FAST])).code).toBe(0);
  });

  it("BF-55: a version-1 run, and a run that covered the column and wrote none of it, are not compared", async () => {
    const body = columnHex(MAP, "TextKeyed", "body");
    const note = columnHex(MAP, "TextKeyed", "note");
    const doc = await liveConfig(definition(), {
      model: "TextKeyed",
      columns: ["note", "body"],
      tenant: "region",
      sources: { body: "legacyBody" },
      inPlace: ["note"],
    });
    const v1 = await plantRun(admin, doc, { [body]: 3 }, { version: 1 });
    const site = ["clear", "TextKeyed", "--columns", "body", "--tenant", "site", "--scope", "eu"];
    expect((await run([...site, "--check"])).code).toBe(0);
    expect((await run([...site, ...ACK, ...FAST])).code).toBe(0);
    await admin.$executeRawUnsafe(`DELETE FROM ${state.COLUMNS} WHERE run_id <> ${ph(1)}`, v1);
    await admin.$executeRawUnsafe(`DELETE FROM ${state.RUNS} WHERE run_id <> ${ph(1)}`, v1);
    // A version-5 run that covered body under region and wrote only note bound nothing of body.
    await plantRun(admin, doc, { [note]: 3, [body]: 0 });
    expect((await run([...site, "--check"])).code).toBe(0);
    expect((await run([...site, ...ACK, ...FAST])).code).toBe(0);
  });
});
