/**
 * How long an application write waits for a backfill run (PROCEDURE §1, §5.2
 * step 9, §5.3; #370): BF-58 and BF-64, with the probe writer in another
 * process on SQLite, as `bench/backfill-rate` measured it (2026-12-02).
 *
 * The run is slowed the way an Argon2id-indexed column slows it: each row costs
 * real time inside the batch's transaction (the `afterRow` hook), so the batch
 * holds its locks for as long as the derivations would. On Postgres the probe
 * runs in this process, where the row lock queues it; on SQLite the lock is
 * the whole database and the probe is a second process with better-sqlite3's
 * default busy timeout (5 s), which blocks on the lock synchronously.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { runBackfill } from "../src/backfill/index.ts";
import { baseClient, capture, definition, dropStateTables, emptyLedger, plantLedger, reportOf, resetFixture } from "./backfill-helpers.ts";
import { Peer, realSleep } from "./backfill-peer.ts";
import { BACKEND, DB_URL } from "./helpers.ts";

const admin = baseClient();
afterAll(async () => {
  await resetFixture(admin);
  await admin.$disconnect();
});
beforeEach(async () => {
  await emptyLedger(admin);
  await dropStateTables(admin);
});

interface Probe {
  stop(): Promise<{ waits: number[]; errors: string[] }>;
}

const SQL_SQLITE = (seq: number) => `UPDATE ledger_rows SET legacy_memo = 'probe' WHERE seq = ${String(seq)}`;

/** `bench/backfill-rate`'s probe: its own connection, a write every 20 ms to a plaintext column of one row. */
async function startProbe(seq: number): Promise<Probe> {
  if (BACKEND === "sqlite") {
    const db = DB_URL.replace(/^file:/, "");
    const absolute = db.startsWith("/") ? db : `${process.cwd()}/${db.replace(/^\.\//, "")}`;
    const p = new Peer({ mode: "probe", db: absolute, timeout: 5000, sql: SQL_SQLITE(seq), everyMs: 20 });
    await p.line("start");
    return { stop: async () => await p.stop() };
  }
  let stop = false;
  const waits: number[] = [];
  const errors: string[] = [];
  const loop = (async () => {
    while (!stop) {
      const t0 = performance.now();
      try {
        await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "legacy_memo" = 'probe' WHERE "seq" = $1`, BigInt(seq));
        waits.push(performance.now() - t0);
      } catch (e) {
        errors.push(String((e as { code?: unknown }).code ?? e));
      }
      await realSleep(20);
    }
  })();
  return {
    stop: async () => {
      stop = true;
      await loop;
      return { waits, errors };
    },
  };
}

async function seed(n: number): Promise<void> {
  await expect(runBackfill(["init"], { definition: definition(), ...capture() })).resolves.toBe(0);
  await plantLedger(
    admin,
    Array.from({ length: n }, (_, i) => ({ seq: BigInt(i + 1), orgId: 1, legacyMemo: `m${String(i)}`, legacyTag: `tag-${String(i)}` })),
  );
}

const ARGS = ["encrypt", "Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--rows-per-second", "1000000", "--acknowledge-preexisting-backups"];

describe("an application write waits about one batch, not the run (PROCEDURE §1, §5.2 step 9, §5.3)", () => {
  it("BF-58 a write every 20 ms from another connection completes within about the longest hold, and writes get in between batches", async () => {
    const ROWS = 60;
    await seed(ROWS);
    const probe = await startProbe(30);
    const o = capture();
    const started = performance.now();
    let code: number;
    try {
      // `batch_seconds` is far above any hold, so sizing only ramps (1, 2, 4, 8, then the cap of 10): the point is
      // what a hold costs a writer. 20 ms a row stands for a column whose value costs that to derive.
      code = await runBackfill([...ARGS, "--batch-size", "10", "--batch-seconds", "1000"], {
        definition: definition(),
        hooks: { afterRow: async () => await realSleep(20) },
        ...o,
      });
    } finally {
      var result = await probe.stop();
    }
    const elapsed = (performance.now() - started) / 1000;
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", values_written: ROWS });
    // No write failed (the 5 s busy timeout is not reached).
    expect(result.errors).toEqual([]);
    const longest = report.process.max_batch_seconds as number;
    const worst = Math.max(...result.waits) / 1000;
    // About one batch: the longest hold, the busy handler's longest sleep (100 ms) and room for a shared machine.
    // A write that waited out the run would wait about the whole of it.
    expect(worst).toBeLessThanOrEqual(longest + 0.8);
    expect(worst).toBeLessThan(elapsed / 2);
    // It got in between batches, not only before and after the run: more writes than batches.
    expect(result.waits.length).toBeGreaterThan(ROWS / 10);
  });

  it("BF-64 a batch holds its locks about batch_seconds, at the default batch_size, with a writer waiting in another connection", async () => {
    const ROWS = 40;
    await seed(ROWS);
    const probe = await startProbe(20);
    const o = capture();
    const asked: number[] = [];
    const target = 0.2;
    const perRow = 0.04;
    let code: number;
    // For each batch, how long after its begin each row it took ended, on the runner's own clock. The begin is the
    // reading the cutoff measures from: the first one after `beforeBatch`.
    const ended: number[][] = [];
    let begun: number | null = null;
    const clock = (): number => {
      const now = performance.now() / 1000;
      begun ??= now;
      return now;
    };
    try {
      code = await runBackfill([...ARGS, "--batch-seconds", String(target)], {
        definition: definition(),
        clock,
        hooks: {
          beforeBatch: () => {
            begun = null;
            ended.push([]);
          },
          afterSelect: (rows) => void asked.push(rows.length),
          afterRow: async () => {
            await realSleep(perRow * 1000);
            ended.at(-1)!.push(clock() - begun!);
          },
        },
        ...o,
      });
    } finally {
      var result = await probe.stop();
    }
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", values_written: ROWS, rows_scanned: ROWS, values_failed: 0 });
    // The first batch has one row, and none selects more than twice the one before it.
    expect(asked[0]).toBe(1);
    for (let i = 1; i < asked.length; i += 1) expect(asked[i]!).toBeLessThanOrEqual(2 * Math.max(1, asked[i - 1]!));
    // The cutoff (§5.2 step 6): a batch takes another row only while fewer than `batch_seconds` have passed since it
    // began, so every row but its last ended within them. With the sizing and the cutoff gone a batch would run to the
    // cap of 200 rows, or to the whole table (40 rows, 1.6 s here).
    //
    // This is stated per row, and not as a bound on the hold, because a shared machine can stall for a good part of a
    // second in the claim, the select, the record or the commit, which the cutoff does not bound (#440). A stall can
    // only end a batch sooner, so it cannot fail this. The fake-clock tests in `backfill-encrypt.test.ts` pin the hold.
    expect(ended.flat().length).toBeGreaterThanOrEqual(ROWS);
    expect(ended.flatMap((batch) => batch.slice(0, -1)).filter((since) => since >= target)).toEqual([]);
    // What the hold must never reach is the writer's busy timeout, 5 s: that was #370's failure.
    expect(report.process.max_batch_seconds).toBeLessThan(5);
    expect(report.process.batch_rows_max).toBeGreaterThan(1);
    expect(report.process.batch_rows_max).toBeLessThanOrEqual(Math.ceil((2 * target) / perRow));
    // The writer in the other connection never failed, and waited about one batch.
    expect(result.errors).toEqual([]);
    expect(Math.max(...result.waits) / 1000).toBeLessThanOrEqual((report.process.max_batch_seconds as number) + 0.8);
  });
});
