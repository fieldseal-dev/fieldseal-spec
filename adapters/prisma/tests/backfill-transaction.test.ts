/**
 * How a batch is sent to the database (docs/13 §10.4): every transaction begins
 * with a write, and on Postgres at READ COMMITTED; and the transaction's
 * timeout.
 *
 * Prisma's query log does not show `BEGIN` or `SET TRANSACTION`, so the
 * statements are recorded where the driver sends them: on Postgres, `pg`'s
 * `Client.query`; on SQLite, better-sqlite3's `Database.prepare` and `exec`.
 * A transaction's first statement is the one after its `BEGIN`.
 */

import { createRequire } from "node:module";

import { PrismaPg } from "@prisma/adapter-pg";
import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { defineBackfill, runBackfill } from "../src/backfill/index.ts";
import { transactionTimeoutMs } from "../src/backfill/runner.ts";
import { PrismaClient } from "./fixture/generated/prisma/client.ts";
import {
  baseClient,
  capture,
  dropStateTables,
  emptyLedger,
  extensionOptions,
  plantLedger,
  reportOf,
  resetFixture,
} from "./backfill-helpers.ts";
import { BACKEND, DB_URL, driverAdapter } from "./helpers.ts";

const admin = baseClient();
afterAll(async () => {
  await resetFixture(admin);
  await admin.$disconnect();
});
beforeEach(async () => {
  await emptyLedger(admin);
  await dropStateTables(admin);
});

const sink: { current: string[] | null } = { current: null };

/** A base client that records every statement it sends. */
function recording(sent: string[], pgOptions: Record<string, unknown> = {}) {
  return defineBackfill(() => {
    if (BACKEND === "postgres") {
      const pg = createRequire(import.meta.url)("pg") as { Client: { prototype: { query: (...q: unknown[]) => unknown } } };
      const proto = pg.Client.prototype;
      if (!(proto as { __rec?: boolean }).__rec) {
        (proto as { __rec?: boolean }).__rec = true;
        const query = proto.query;
        proto.query = function (this: unknown, ...q: unknown[]) {
          const first = q[0];
          sink.current?.push(typeof first === "string" ? first : String((first as { text?: unknown }).text));
          return query.apply(this, q);
        };
      }
      sink.current = sent;
      const pool = DB_URL;
      return { prisma: new PrismaClient({ adapter: new PrismaPg({ connectionString: pool, ...pgOptions }) } as never), extension: extensionOptions() };
    }
    // Prisma's query log has no `BEGIN`, so the statements are recorded where the driver is called, on better-sqlite3's
    // `Database.prototype`: `exec` and `prepare` (a statement is prepared as it is run).
    const Database = createRequire(import.meta.url)("better-sqlite3") as { prototype: Record<string, unknown> };
    const proto = Database.prototype as { __rec?: boolean; exec: (sql: string) => unknown; prepare: (sql: string) => unknown };
    if (!proto.__rec) {
      proto.__rec = true;
      const { exec, prepare } = proto;
      proto.exec = function (this: unknown, sql: string) {
        sink.current?.push(sql);
        return exec.call(this, sql);
      };
      proto.prepare = function (this: unknown, sql: string) {
        sink.current?.push(sql);
        return prepare.call(this, sql);
      };
    }
    sink.current = sent;
    const prisma = new PrismaClient({ adapter: driverAdapter() } as never);
    return { prisma, extension: extensionOptions() };
  });
}

describe("the transaction a batch runs in", () => {
  it("BF-32 every transaction begins with a write (the run row's insert, the claim), and on Postgres at READ COMMITTED, whatever the connection's default (here REPEATABLE READ)", async () => {
    const sent: string[] = [];
    // On Postgres the connection's default is REPEATABLE READ: the transaction still asks for READ COMMITTED, so the
    // comparison of a start reads each earlier run as committed before its statement began (PROCEDURE §4, #308).
    const logged = recording(sent, BACKEND === "postgres" ? { options: "-c default_transaction_isolation=repeatable\\ read" } : {});
    expect(await runBackfill(["init"], { definition: logged, ...capture() })).toBe(0);
    await plantLedger(
      admin,
      Array.from({ length: 5 }, (_, i) => ({ seq: BigInt(i + 1), orgId: 1, legacyTag: `t${String(i)}` })),
    );
    sent.length = 0;
    const o = capture();
    expect(
      await runBackfill(
        ["encrypt", "Ledger", "--source", "tag=legacyTag", "--batch-size", "2", "--rows-per-second", "100000", "--sqlite-yield", "0.1", "--acknowledge-preexisting-backups"],
        { definition: logged, ...o },
      ),
    ).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 5 });

    const CLAIM = /^UPDATE fieldseal_backfill_runs SET batch_seq = batch_seq \+ /;
    const INSERT = /^INSERT INTO fieldseal_backfill_runs/;
    // The first statement of each transaction.
    const firsts: string[] = [];
    if (BACKEND === "postgres") {
      sent.forEach((q, i) => {
        if (q !== "BEGIN") return;
        // The adapter sends the isolation level right after BEGIN, and it is the one asked for.
        expect(sent[i + 1]).toBe("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
        firsts.push(sent[i + 2] ?? "");
      });
    } else {
      // Each `BEGIN` the driver ran, and the statement after it: a transaction's first. A batch that began with a read
      // would show here as a SELECT.
      sent.forEach((q, i) => {
        if (/^BEGIN\b/i.test(q)) firsts.push(sent[i + 1] ?? "");
      });
    }
    expect(firsts.length).toBeGreaterThanOrEqual(1 + 3);
    expect(firsts[0]).toMatch(INSERT);
    for (const first of firsts.slice(1)) expect(first).toMatch(CLAIM);
    // Every one is a write, never a read. (The statements are Prisma's own, not the frontend's text, so a write is
    // the INSERT of the run row or the UPDATE of the claim.)
    for (const first of firsts) expect(first).toMatch(/^(INSERT|UPDATE|DELETE)\b/);
  });

  it("has a timeout of the larger of 30 s and ten times batch_seconds", () => {
    expect(transactionTimeoutMs(1)).toBe(30_000);
    expect(transactionTimeoutMs(2.9)).toBe(30_000);
    expect(transactionTimeoutMs(5)).toBe(50_000);
  });
});
