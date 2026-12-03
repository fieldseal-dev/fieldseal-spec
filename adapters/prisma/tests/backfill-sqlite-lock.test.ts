/**
 * The SQLite write lock, in both directions and both journal modes (docs/13
 * §10.4, §10.5), with a second *process* holding or wanting it.
 *
 * The better-sqlite3 adapter begins every transaction deferred, and the frontend
 * makes each begin with a write, which is what `BEGIN IMMEDIATE` would give
 * (PROCEDURE §5.2 step 2). Each case gets a database file of its own, and the
 * other process is `tests/peers/sqlite-peer.mjs`: better-sqlite3 waits in its
 * busy handler synchronously, so a second connection in this process would
 * stop the event loop the first needs.
 *
 * SQLite only.
 */

import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";

import { defineBackfill, runBackfill } from "../src/backfill/index.ts";
import { isDatabaseError } from "../src/backfill/encrypt.ts";
import { capture, extensionOptions, plantLedger, reportOf } from "./backfill-helpers.ts";
import { freshDatabase, Peer, realSleep } from "./backfill-peer.ts";
import { PrismaClient } from "./fixture/generated/prisma/client.ts";
import { BACKEND } from "./helpers.ts";

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ARGS = ["encrypt", "Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--acknowledge-preexisting-backups"];

function client(url: string, timeout: number): PrismaClient {
  return new PrismaClient({ adapter: new PrismaBetterSqlite3({ url, timeout }) } as never) as unknown as PrismaClient;
}

function definition(url: string, timeout: number) {
  return defineBackfill(() => ({ prisma: client(url, timeout), extension: extensionOptions() }));
}

const cleanup: (() => void | Promise<void>)[] = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) await fn();
});

/** A fresh database in `journal` mode, with the state tables and `rows` rows to convert. */
async function setup(journal: "delete" | "wal", rows: number, timeout = 5000) {
  const db = freshDatabase(journal);
  cleanup.push(db.remove);
  const admin = client(db.url, 5000);
  cleanup.push(() => admin.$disconnect());
  expect(await runBackfill(["init"], { definition: definition(db.url, 5000), ...capture() })).toBe(0);
  await plantLedger(
    admin,
    Array.from({ length: rows }, (_, i) => ({ seq: BigInt(i + 1), orgId: 1, legacyMemo: `m${String(i)}`, legacyTag: `t${String(i)}` })),
  );
  return { db, admin, definition: definition(db.url, timeout) };
}

function peer(options: Record<string, unknown>): Peer {
  const p = new Peer(options);
  cleanup.push(() => p.kill());
  return p;
}

const HOLD_MS = 1200;
const TOUCH = "UPDATE ledger_rows SET legacy_memo = legacy_memo WHERE seq = 1";

describe.skipIf(BACKEND !== "sqlite")("the SQLite write lock across processes (docs/13 §10.4, §10.5)", () => {
  for (const journal of ["delete", "wal"] as const) {
    describe(`journal_mode=${journal}`, () => {
      it(`(a) another process holds the write lock: a batch started meanwhile waits, then commits [${journal}]`, async () => {
        const { db, definition: def } = await setup(journal, 6);
        let holder: Peer | undefined;
        const o = capture();
        const code = await runBackfill([...ARGS, "--batch-size", "2", ...FAST], {
          definition: def,
          hooks: {
            // Between the second and third batch, no transaction open here: the other process takes the lock.
            betweenBatches: async (seq) => {
              if (seq !== 2) return;
              holder = peer({ mode: "hold", db: db.path, journal, holdMs: HOLD_MS, sql: TOUCH });
              await holder.line("locked");
            },
          },
          ...o,
        });
        expect(o.err).toEqual([]);
        expect(code).toBe(0);
        const report = reportOf(o.out);
        expect(report).toMatchObject({ status: "complete", rows_scanned: 6, values_written: 6, values_failed: 0 });
        // The batch that began under the other process's lock waited for it: its hold is the wait, and it processed rows.
        // Measured against the configured hold, not a fixed figure: a quarter of it is far above any batch of two rows
        // that did not wait, and leaves room for the time a loaded machine takes between the hold's start and the batch.
        expect(report.process.max_batch_seconds).toBeGreaterThan(HOLD_MS / 4000);
        expect(report.process.max_batch_seconds).toBeLessThan(5);
        expect(await holder!.line("committed")).toBe("committed");
      });

      it(`(b) a batch holds the lock: a write from another process waits, then succeeds [${journal}]`, async () => {
        const { db, admin, definition: def } = await setup(journal, 6);
        let writer: Peer | undefined;
        const o = capture();
        const code = await runBackfill([...ARGS, "--batch-size", "2", ...FAST], {
          definition: def,
          hooks: {
            afterSelect: async () => {
              if (writer !== undefined) return;
              // Inside the second batch's transaction, which holds the lock: the other process writes now.
              writer = peer({
                mode: "write",
                db: db.path,
                journal,
                timeout: 10_000,
                sql: "UPDATE ledger_rows SET legacy_memo = 'peer' WHERE seq = 1",
              });
              await writer.line("start");
              await realSleep(600);
            },
          },
          ...o,
        });
        expect(code).toBe(0);
        expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 6 });
        const done = await writer!.line("done");
        // It waited for the batch's lock, in its busy handler, and then wrote.
        expect(Number(done.split(" ")[1])).toBeGreaterThan(300);
        const rows = await admin.$queryRawUnsafe<{ legacy_memo: string }[]>(`SELECT legacy_memo FROM ledger_rows WHERE seq = 1`);
        expect(rows[0]!.legacy_memo).toBe("peer");
      });

      it(`(c) the other process holds the lock past the busy timeout: SQLITE_BUSY, the §5.4 retry runs for real, n halves, the run completes [${journal}]`, async () => {
        const { db, definition: def } = await setup(journal, 14, 300);
        let holder: Peer | undefined;
        const selected: number[] = [];
        const asked: number[] = [];
        // The index in `asked` of the attempt made under the other process's lock.
        let failedAt = -1;
        const sleeps: number[] = [];
        const o = capture();
        const code = await runBackfill([...ARGS, "--batch-size", "50", ...FAST], {
          definition: def,
          // §5.4's back-off, shortened to the moment the other process lets go; the yield is real.
          sleep: async (s) => {
            sleeps.push(s);
            if (s >= 1) await holder!.line("committed");
            else await realSleep(s * 1000);
          },
          hooks: {
            beforeBatch: (n) => void asked.push(n),
            afterSelect: (rows) => void selected.push(rows.length),
            betweenBatches: async (seq) => {
              if (seq !== 2) return;
              failedAt = asked.length;
              // The next batch is the third, of four rows; the other process holds past the 300 ms busy timeout.
              holder = peer({ mode: "hold", db: db.path, journal, holdMs: 2500, sql: TOUCH });
              await holder.line("locked");
            },
          },
          ...o,
        });
        expect(o.err).toEqual([]);
        expect(code).toBe(0);
        // The property, not the sizes: the attempt begun under the other process's lock failed at its claim (nothing
        // selected), and the attempt after it asked for half of what it did (§5.4); the run then completed.
        expect(failedAt).toBeGreaterThanOrEqual(0);
        expect(asked.length).toBeGreaterThan(failedAt + 1);
        expect(asked[failedAt + 1]).toBe(Math.max(1, Math.floor(asked[failedAt]! / 2)));
        expect(asked.length).toBeGreaterThan(selected.length);
        expect(sleeps).toContain(1);
        expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 14, values_written: 14, values_failed: 0 });
      });

      it(`(c) the error the busy timeout raises is recognized by its driver code, for a raw statement and a model operation [${journal}]`, async () => {
        const { db, admin } = await setup(journal, 2, 300);
        const short = client(db.url, 300);
        cleanup.push(() => short.$disconnect());
        const holder = peer({ mode: "hold", db: db.path, journal, holdMs: 3000, sql: TOUCH });
        await holder.line("locked");
        const seen: Record<string, any> = {};
        // Each as the first statement of an interactive transaction, which is where the frontend meets the lock.
        await short
          .$transaction(async (tx) => {
            await tx.$executeRawUnsafe(`UPDATE ledger_rows SET org_id = 2 WHERE seq = 1`);
          })
          .catch((e: unknown) => void (seen["raw"] = e));
        await short
          .$transaction(async (tx) => {
            await (tx as unknown as PrismaClient).ledger.update({ where: { seq: 1n }, data: { orgId: 3 } });
          })
          .catch((e: unknown) => void (seen["model"] = e));
        expect(seen["raw"]).toMatchObject({ code: "P2010" });
        expect(seen["model"]).toMatchObject({ code: "P1008" });
        for (const e of [seen["raw"], seen["model"]]) {
          // Prisma's own code differs by statement; the driver's is what the frontend reads.
          expect(String(e.meta?.driverAdapterError?.cause?.originalCode)).toMatch(/^SQLITE_BUSY/);
          expect(isDatabaseError(e)).toBe(true);
        }
        // Nothing was written, and the client works once the lock is let go.
        await holder.line("committed");
        const rows = await admin.$queryRawUnsafe<{ org_id: number }[]>(`SELECT org_id FROM ledger_rows WHERE seq = 1`);
        expect(Number(rows[0]!.org_id)).toBe(1);
        await short.$executeRawUnsafe(`UPDATE ledger_rows SET org_id = 4 WHERE seq = 1`);
      });
    });
  }
});
