/**
 * The backfill frontend's `clear` job and its check (PROCEDURE §14, docs/13
 * §10.6 step 6). Each test cites the scenario id it covers (PROCEDURE §10).
 *
 * Rows are written through an application client, so each holds envelopes and
 * its index values, and then cleared by scope: `Ledger.memo` is tenant-bound
 * under the integer `orgId`, `Rebuild` has no tenant-bound column and is cleared
 * by `--all-rows`, `BinTenant` has a binary tenant named in hex, and `TextKeyed`
 * has two text tenant columns, for §14.6.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { runBackfill } from "../src/backfill/index.ts";
import { CLEAR_END, CLEAR_START, NO_ROW_IN_SCOPE, NO_STATE_TABLE } from "../src/backfill/report.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  columnHex,
  definition,
  dropStateTables,
  Kill,
  liveConfig,
  plantRun,
  reportOf,
  resetFixture,
  runIdOf,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { loose, makeClient } from "./helpers.ts";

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

  it("says when a run found no value of its scope", async () => {
    await ledger(4);
    const { o, code } = await run([...TENANT, "--scope", "999", ...ACK]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ rows_scanned: 0, values_written: 0 });
    expect(o.out.join("\n")).toContain("This run found no value of the scope");
  });

  it("BF-47: --all-rows clears every declared index of a table with no tenant-bound column", async () => {
    for (let i = 0; i < 5; i += 1) await app["rebuild"]!["create"]!({ data: { email: `p${String(i)}@example.com`, handle: `h${String(i)}` } });
    const { o, code } = await run(["clear", "Rebuild", "--all-rows", ...ACK, ...FAST]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 5, values_written: 10, scope_cleared: true });
    const left = await admin.$queryRawUnsafe<unknown[]>(
      `SELECT 1 FROM "Rebuild" WHERE "emailBidx" IS NOT NULL OR "emailBidxV2" IS NOT NULL OR "handleBidx" IS NOT NULL`,
    );
    expect(left).toHaveLength(0);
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

  it("BF-54: two columns, killed and resumed, keep their per-column sums", async () => {
    for (let i = 0; i < 9; i += 1) await app["rebuild"]!["create"]!({ data: { email: `p${String(i)}@example.com`, handle: `h${String(i)}` } });
    const o = capture();
    await expect(
      runBackfill(["clear", "Rebuild", "--all-rows", "--batch-size", "2", ...ACK, ...FAST], {
        definition: definition(),
        hooks: { betweenBatches: (seq: number) => { if (seq === 3) throw new Kill(); } },
        ...o,
      }),
    ).rejects.toBeInstanceOf(Kill);
    const resumed = await run(["resume", runIdOf(o.out), ...FAST]);
    expect(resumed.code).toBe(0);
    const report = reportOf(resumed.o.out);
    expect(report).toMatchObject({ status: "complete", rows_scanned: 9, values_written: 18, scope_cleared: true });
    const columns = report["columns"] as Record<string, { values_written: number }>;
    expect(columns[columnHex(MAP, "Rebuild", "email")]!.values_written).toBe(9);
    expect(columns[columnHex(MAP, "Rebuild", "handle")]!.values_written).toBe(9);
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

  it("BF-55, BF-56: the check says when there are no state tables, and when no row is in the scope", async () => {
    await ledger(2);
    await dropStateTables(admin);
    const bare = await run([...TENANT, "--scope", "7", "--check"]);
    expect(bare.code).toBe(0);
    const text = bare.o.out.join("\n");
    expect(text).toContain(NO_STATE_TABLE);
    expect(text).toContain(NO_ROW_IN_SCOPE);
    expect(reportOf(bare.o.out)).toMatchObject({ earlier_runs_compared: false, rows_in_scope: 0, at_gate: true });
  });

  it("BF-55: refuses a tenant column other than the one an earlier run bound its values to", async () => {
    const body = columnHex(MAP, "TextKeyed", "body");
    const doc = await liveConfig(definition(), { model: "TextKeyed", columns: ["body"], tenant: "region", sources: { body: "legacyBody" } });
    await plantRun(admin, doc, { [body]: 3 });
    const { o, code } = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "site", "--scope", "eu", ...ACK, ...FAST]);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/bound to a tenant column other than the one named here/);
    // The check refuses it too.
    const check = await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "site", "--scope", "eu", "--check"]);
    expect(check.code).toBe(1);
    expect(check.o.err.join("\n")).toMatch(/bound to a tenant column other than the one named here/);
    // The tenant column that run recorded is accepted.
    expect((await run(["clear", "TextKeyed", "--columns", "body", "--tenant", "region", "--scope", "eu", ...ACK, ...FAST])).code).toBe(0);
  });
});
