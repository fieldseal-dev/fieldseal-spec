/**
 * The backfill frontend's `verify` job (PROCEDURE §8, docs/13 §10.6 step 5).
 * Each test cites the scenario id it covers (PROCEDURE §10).
 *
 * `verify` reads and never writes, under a `readonly` client (PROCEDURE §2
 * item 4): a census of every row from its stored bytes, and a decrypt of `N`
 * sampled rows, compared with the legacy column in the two-column shape. The
 * rows are converted by `encrypt` under a writing client first, then verified
 * under a configuration that returns `readMode: "readonly"`, as a deployment
 * runs `verify` in a process of its own.
 *
 * **Two suites.** This build performs one suite: `0xFF02` has no backend, so
 * no envelope under it can be written here. BF-15k's second-suite envelope is
 * an `0xFF01` envelope whose header names `0xFF02`, as Django's test builds
 * it. The census reads the header only, unauthenticated, so it counts that
 * value under `0xFF02` exactly as it would a real one; the sample's decrypt is
 * what tells the two apart, and it fails.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import type { EnvelopeHeader, KeyProvider, ResolvedContext } from "@fieldseal/core";
import { readHeader } from "@fieldseal/core";

import { runBackfill } from "../src/backfill/index.ts";
import type { RunEnv } from "../src/backfill/cli.ts";
import { VERIFY_LIMITS, VERIFY_NO_STATE_TABLES, VERIFY_PLAINTEXT_READS } from "../src/backfill/verify.ts";
import {
  baseClient,
  capture,
  columnHex,
  definition,
  dropStateTables,
  liveConfig,
  plantLedger,
  plantRun,
  rawLedger,
  reportOf,
  resetFixture,
  stateCounts,
  typedLeaks,
  withoutUuids,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { BACKEND, DEK, keyProvider, KEY_ID, loose, makeClient, ph } from "./helpers.ts";

const admin = baseClient();
const { base: appBase, prisma: appPrisma } = makeClient({ readMode: "permissive" });
const app = loose(appPrisma);

afterAll(async () => {
  await resetFixture(admin);
  await admin.$disconnect();
  await appBase.$disconnect();
});

beforeEach(async () => {
  await resetFixture(admin);
  await init();
});

const FAST = ["--rows-per-second", "1000000"];
const RUN = [...FAST, "--sqlite-yield", "0.1", "--acknowledge-preexisting-backups"];
const TAG = columnHex(MAP, "Ledger", "tag");
const MEMO = columnHex(MAP, "Ledger", "memo");

/** The configuration a deployment gives `verify`: the same, read only. */
const readonly = (overrides: Parameters<typeof definition>[0] = {}) => definition({ readMode: "readonly", ...overrides });

async function run(
  args: readonly string[],
  def: ReturnType<typeof definition> = definition(),
  env: Partial<RunEnv> = {},
): Promise<{ code: number; o: ReturnType<typeof capture> }> {
  const o = capture();
  const code = await runBackfill(args, { definition: def, ...o, ...env });
  return { code, o };
}

async function init(): Promise<void> {
  expect((await run(["init"])).code).toBe(0);
}

async function encrypt(model: string, args: readonly string[], def = definition()): Promise<void> {
  const { code, o } = await run(["encrypt", model, ...args, ...RUN], def);
  expect(o.err).toEqual([]);
  expect(code).toBe(0);
}

async function verify(
  args: readonly string[],
  env: Partial<RunEnv> = {},
  def = readonly(),
): Promise<{ code: number; o: ReturnType<typeof capture>; json: Record<string, any> }> {
  const { code, o } = await run(["verify", ...args, ...FAST], def, env);
  return { code, o, json: o.out.some((l) => l.startsWith("{")) ? reportOf(o.out) : {} };
}

function column(json: Record<string, any>, name: string): Record<string, any> {
  const c = (json["columns"] as Record<string, any>[]).find((x) => x["column"] === name);
  if (c === undefined) throw new Error(`no column ${name} in ${JSON.stringify(json)}`);
  return c;
}

/** Ledger rows with a legacy value in each legacy column, targets NULL: the two-column shape before any run. */
function seed(n: number, from = 1) {
  return Array.from({ length: n }, (_, k) => {
    const i = from + k;
    return { seq: BigInt(i), orgId: 100 + (i % 2), legacyMemo: `memo-${String(i)}@verify.example`, legacyTag: `tag-${String(i)}-verify` };
  });
}

async function setRaw(table: string, col: string, value: unknown, keyCol: string, key: unknown): Promise<void> {
  await admin.$executeRawUnsafe(`UPDATE "${table}" SET "${col}" = ${ph(1)} WHERE "${keyCol}" = ${ph(2)}`, value, key);
}

/** BF-16: no plaintext, envelope or index value in `text`. */
async function assertNoLeak(output: string, plaintexts: readonly string[]): Promise<void> {
  // A two-byte index value can turn up inside a random UUID by chance (#534).
  const text = withoutUuids(output);
  for (const p of plaintexts) expect(text).not.toContain(p);
  for (const row of (await rawLedger(admin)).values()) {
    for (const v of [row["memo"], row["memoBidx"], row["tag"]]) {
      if (v === null || v === undefined) continue;
      if (v instanceof Uint8Array) {
        const b = Buffer.from(v);
        expect(text).not.toContain(b.toString("hex"));
        expect(text).not.toContain(b.toString("base64"));
      } else {
        expect(text).not.toContain(String(v));
      }
    }
  }
  expect(text).not.toContain(Buffer.from(DEK).toString("hex"));
}

/** Every state row, so that "verify wrote nothing" can be said of the state tables too. */
async function stateDump(): Promise<string> {
  const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT run_id, status, batch_seq, rows_scanned, values_written, updated_at FROM fieldseal_backfill_runs ORDER BY run_id`,
  );
  return JSON.stringify(rows, (_, v: unknown) => (typeof v === "bigint" ? v.toString() : v));
}

describe("verify: refusals (PROCEDURE §2 item 4, §5.5, §8)", () => {
  it("refuses a client that is not readonly, and every malformed request, writing nothing", async () => {
    await plantLedger(admin, seed(3));
    const before = await stateCounts(admin);
    const rows = await rawLedger(admin);

    const writing = await verify(["Ledger", "--columns", "tag"], {}, definition());
    expect(writing.code).toBe(1);
    expect(writing.o.err.join("\n")).toMatch(
      /the client is `permissive`, and verify runs under a `readonly` client, which cannot write \(PROCEDURE §2 item 4\)/,
    );

    const cases: [readonly string[], RegExp][] = [
      [["Ledger", "--columns", "memo"], /memo of Ledger is tenant-bound, and this verify names no tenant column for it/],
      [["Ledger", "--columns", "tag", "--tenant", "orgId"], /no column this verify covers is tenant-bound/],
      [["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--in-place", "tag"], /named both with --source and with --in-place/],
      [["Ledger", "--columns", "tag", "--source", "memo=legacyMemo"], /--source or --in-place names memo, which this verify does not cover/],
      [["Ledger", "--columns", "tag", "--source", "tag=memo"], /memo is not a plaintext column of Ledger/],
      [["Ledger", "--columns", "legacyTag"], /legacyTag: not an encrypted column of Ledger/],
      [["Ledger", "--columns", "tag,tag"], /tag: named more than once in --columns/],
      [["Ledger", "--columns", "tag", "--sample", "0"], /--sample must be at least 1 \(PROCEDURE §8\)/],
      [["Ledger", "--columns", "tag", "--sample", "1e3"], /--sample must be a whole number of rows/],
      [["Ledger", "--columns", "tag", "--gate", "lenient"], /--gate takes `strict`/],
    ];
    for (const [args, message] of cases) {
      const r = await verify(args);
      expect(r.o.err.join("\n")).toMatch(message);
      expect(r.code).toBe(1);
    }
    const usage = await verify([]);
    expect(usage.code).toBe(2);
    expect(usage.o.err.join("\n")).toContain("verify takes a MODEL");
    // No --batch-seconds: verify has no cut-off for it to set, only a transaction timeout, as Django's has none.
    const seconds = await verify(["Ledger", "--columns", "tag", "--batch-seconds", "2"]);
    expect(seconds.code).toBe(2);
    expect(seconds.o.err.join("\n")).toContain("--batch-seconds");

    expect(await stateCounts(admin)).toEqual(before);
    expect(await rawLedger(admin)).toEqual(rows);
  });
});

describe("verify: the census and the sample (PROCEDURE §8)", () => {
  it("BF-15, BF-16: one planted plaintext counts pending in place, and the census never sets the default exit", async () => {
    await admin.$executeRawUnsafe(
      `INSERT INTO "ledger_rows" ("seq", "org_id", "tag") VALUES (1, 100, 'tag-1-verify'), (2, 100, 'tag-2-verify'), ` +
        `(3, 100, 'tag-3-verify'), (4, 100, 'tag-4-verify'), (5, 100, 'tag-5-verify')`,
    );
    await encrypt("Ledger", ["--in-place", "tag"]);
    await setRaw("ledger_rows", "tag", "tag-planted-verify", "seq", 3);
    const dump = await stateDump();
    const rows = await rawLedger(admin);

    const { code, o, json } = await verify(["Ledger", "--columns", "tag", "--in-place", "tag", "--sample", "100"]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    const tag = column(json, "tag");
    expect(tag["census"]).toMatchObject({ current: 4, null: 0, pending: 1, anomalous: 0 });
    expect(tag["census"]["by_key"]).toEqual([{ suite_id: "ff01", key_id: Buffer.from(KEY_ID).toString("hex"), current: 4 }]);
    // The sample is taken over every row (N above the row count): the plaintext is sampled, not decrypted.
    expect(json["sample"]).toMatchObject({ n: 100, rows_sampled: 5, rows_gone: 0 });
    expect(tag["sample"]).toMatchObject({ sampled: 5, null: 0, not_current: 1, decrypted: 4, compared: 0, mismatched: 0, failed_by_code: {} });
    expect(tag["shape"]).toMatchObject({ verified: "in place", stated: true, determinable: true });
    expect(json).toMatchObject({ sample_clean: true, strict_gate: false, state_tables: true });
    const text = o.out.join("\n");
    expect(text).toContain("NOT ready to switch to strict");
    expect(text).toContain(VERIFY_PLAINTEXT_READS);
    expect(text).toContain(VERIFY_LIMITS);
    // Read only: no byte of the table, and no state row, changed.
    expect(await rawLedger(admin)).toEqual(rows);
    expect(await stateDump()).toEqual(dump);
    await assertNoLeak(o.all(), ["tag-1-verify", "tag-planted-verify"]);
  });

  it("BF-15, BF-16: one planted mismatch in the two-column shape, a tenant-bound column read under each row's tenant", async () => {
    await plantLedger(admin, seed(6));
    await encrypt("Ledger", ["--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId"]);
    await setRaw("ledger_rows", "legacy_tag", "tag-changed-verify", "seq", 2);
    // A row whose tenant column now names the other tenant: its envelope is bound to the first, so the decrypt
    // under the row's (new) tenant fails, which a decrypt under one tenant for every row would not show.
    await setRaw("ledger_rows", "org_id", 300, "seq", 5);
    const rows = await rawLedger(admin);

    const { code, o, json } = await verify([
      "Ledger", "--source", "memo=legacyMemo", "--source", "tag=legacyTag", "--tenant", "orgId", "--sample", "100",
    ]);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain("verify's sample found 1 mismatch(es) and 1 failure(s).");
    const tag = column(json, "tag");
    const memo = column(json, "memo");
    expect(tag["census"]).toMatchObject({ current: 6, pending: 0, anomalous: 0 });
    expect(tag["sample"]).toMatchObject({ legacy: "legacyTag", sampled: 6, decrypted: 6, compared: 6, mismatched: 1, failed_by_code: {} });
    expect(memo["census"]).toMatchObject({ current: 6, pending: 0, anomalous: 0 });
    expect(memo["sample"]).toMatchObject({ legacy: "legacyMemo", sampled: 6, decrypted: 5, compared: 5, mismatched: 0 });
    expect(Object.values(memo["sample"]["failed_by_code"] as Record<string, number>)).toEqual([1]);
    expect(o.out.join("\n")).toMatch(/A mismatch is a value that decrypts to something other than its row's legacy value/);
    expect(await rawLedger(admin)).toEqual(rows);
    await assertNoLeak(o.all(), [...seed(6).flatMap((s) => [s.legacyMemo, s.legacyTag]), "tag-changed-verify"]);
  });

  it("BF-15k: the census by suite and key, and a reserved-version value pending in place under no key", async () => {
    const OLD = Buffer.from(KEY_ID);
    const NEW = Buffer.alloc(16, 0x4e);
    const versions = new Versions(OLD, NEW);
    await plantLedger(admin, seed(4));
    await encrypt("Ledger", ["--columns", "memo", "--source", "memo=legacyMemo", "--tenant", "orgId"], definition({ keyProvider: versions }));
    versions.active = NEW;
    await plantLedger(admin, seed(5, 5));
    await encrypt("Ledger", ["--columns", "memo", "--source", "memo=legacyMemo", "--tenant", "orgId"], definition({ keyProvider: versions }));
    const stored = Buffer.from((await rawLedger(admin)).get("8")!["memo"] as Uint8Array);
    const patched = Buffer.concat([stored.subarray(0, 1), Buffer.from([0xff, 0x02]), stored.subarray(3)]);
    expect(readHeader(patched)?.suiteId).toBe(0xff02);
    await setRaw("ledger_rows", "memo", patched, "seq", 8);
    await setRaw("ledger_rows", "memo", Buffer.concat([Buffer.from([0x02]), Buffer.alloc(120, 9)]), "seq", 9);
    const rows = await rawLedger(admin);

    const { o, json } = await verify(
      ["Ledger", "--columns", "memo", "--in-place", "memo", "--tenant", "orgId", "--sample", "100"],
      {},
      readonly({ keyProvider: versions }),
    );
    const memo = column(json, "memo");
    expect(memo["census"]["by_key"]).toEqual(
      [
        { suite_id: "ff01", key_id: OLD.toString("hex"), current: 4 },
        { suite_id: "ff01", key_id: NEW.toString("hex"), current: 3 },
        { suite_id: "ff02", key_id: NEW.toString("hex"), current: 1 },
      ].sort((a, b) => (a.suite_id + a.key_id < b.suite_id + b.key_id ? -1 : 1)),
    );
    // In place, the reserved-version value is `pending` (§6.2), and under no key (§8).
    expect(memo["census"]).toMatchObject({ current: 8, null: 0, pending: 1, anomalous: 0 });
    // The patched header is a census entry only: its decrypt fails, as the decrypt of any value whose header was
    // altered does, here because the client does not allow suite 0xFF02.
    expect(memo["sample"]).toMatchObject({ sampled: 9, not_current: 1, decrypted: 7 });
    expect(memo["sample"]["failed_by_code"]).toEqual({ SUITE_NOT_ALLOWED: 1 });
    const text = o.out.join("\n");
    expect(text).toContain(`current under suite_id ff01 key_id ${OLD.toString("hex")}: 4`);
    expect(text).toContain(`current under suite_id ff01 key_id ${NEW.toString("hex")}: 3`);
    expect(text).toContain(`current under suite_id ff02 key_id ${NEW.toString("hex")}: 1`);
    expect(await rawLedger(admin)).toEqual(rows);
    await assertNoLeak(o.all(), seed(9).map((s) => s.legacyMemo));
  });

  it("BF-59: a two-column table no run has reached counts pending, not null, and meets no strict row; so does one unconverted row after a run", async () => {
    await plantLedger(admin, seed(5));
    const none = await verify(["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "100"]);
    expect(none.o.err).toEqual([]);
    expect(none.code).toBe(0);
    expect(column(none.json, "tag")["census"]).toMatchObject({ current: 0, null: 0, pending: 5, anomalous: 0 });
    // A NULL target is sampled as null: nothing to decrypt, and no mismatch.
    expect(column(none.json, "tag")["sample"]).toMatchObject({ sampled: 5, null: 5, decrypted: 0, compared: 0, mismatched: 0 });
    expect(none.json["strict_gate"]).toBe(false);
    expect(none.o.out.join("\n")).toContain("NOT ready to switch to strict");
    expect(none.o.out.join("\n")).not.toContain("The strict switch's requirements verify can see hold");
    const gated = await verify(["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--gate", "strict"]);
    expect(gated.code).toBe(1);
    expect(gated.o.err.join("\n")).toContain(
      "verify --gate strict: the strict switch's requirements that verify can see do not hold (PROCEDURE §8).",
    );

    await encrypt("Ledger", ["--columns", "tag", "--source", "tag=legacyTag"]);
    await plantLedger(admin, seed(1, 6));
    const after = await verify(["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "100"]);
    expect(after.code).toBe(0);
    expect(column(after.json, "tag")["census"]).toMatchObject({ current: 5, null: 0, pending: 1 });
    expect(column(after.json, "tag")["sample"]).toMatchObject({ sampled: 6, null: 1, decrypted: 5, compared: 5, mismatched: 0 });
    expect(after.json["strict_gate"]).toBe(false);
    expect(after.o.out.join("\n")).not.toContain("The strict switch's requirements verify can see hold");
  });

  it("BF-60, BF-16: legacy columns of another type compare by rendering; a value the conversion refuses is a failure with its code", async () => {
    const day = (d: string) => new Date(`${d}T00:00:00.000Z`);
    const seeds = [
      { id: 1, legacyCount: 734_812_993n, legacyDay: day("1987-03-14") },
      { id: 2, legacyCount: 9_007_199_254_740_993n, legacyDay: day("1990-11-02") },
      { id: 3, legacyCount: -42_000_017n, legacyDay: day("2001-06-30") },
      { id: 4, legacyCount: null, legacyDay: null },
    ];
    for (const s of seeds) await loose(admin)["verified"]!["create"]!({ data: s });
    await encrypt("Verified", ["--source", "count=legacyCount", "--source", "day=legacyDay"]);

    const clean = await verify(["Verified", "--source", "count=legacyCount", "--source", "day=legacyDay", "--sample", "100"]);
    expect(clean.o.err).toEqual([]);
    expect(clean.code).toBe(0);
    for (const name of ["count", "day"]) {
      expect(column(clean.json, name)["census"]).toMatchObject({ current: 3, null: 1, pending: 0, anomalous: 0 });
      expect(column(clean.json, name)["sample"]).toMatchObject({ sampled: 4, null: 1, decrypted: 3, compared: 3, mismatched: 0, failed_by_code: {} });
    }
    expect(clean.json["strict_gate"]).toBe(true);

    // A sampled row's legacy value set to one the write path refuses: a date that is not UTC midnight.
    await loose(admin)["verified"]!["update"]!({ where: { id: 2 }, data: { legacyDay: new Date("1990-11-02T05:06:07.000Z") } });
    const refused = await verify(["Verified", "--source", "count=legacyCount", "--source", "day=legacyDay", "--sample", "100"]);
    expect(refused.code).toBe(1);
    expect(refused.o.err.join("\n")).toContain("verify's sample found 0 mismatch(es) and 1 failure(s).");
    expect(column(refused.json, "day")["sample"]).toMatchObject({
      decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 },
    });
    expect(column(refused.json, "count")["sample"]).toMatchObject({ compared: 3, mismatched: 0, failed_by_code: {} });
    const text = refused.o.all();
    for (const v of ["734812993", "9007199254740993", "42000017", "1987-03-14", "1990-11-02", "2001-06-30", "05:06:07"]) {
      expect(text).not.toContain(v);
    }
  });

  it.skipIf(BACKEND !== "sqlite")(
    "#420: a sampled row whose legacy value the client cannot read is a failure in that column, and the sample goes on",
    async () => {
      const SECRET = "unreadable-legacy-5d2b";
      for (const id of [1, 2, 3]) {
        await loose(admin)["verified"]!["create"]!({ data: { id, legacyCount: BigInt(id * 1000), legacyDay: new Date(`2001-01-0${String(id)}T00:00:00.000Z`) } });
      }
      await encrypt("Verified", ["--source", "count=legacyCount", "--source", "day=legacyDay"]);
      // After the pass converted it, row 2's legacy count becomes text and row 3's legacy day a BLOB: Prisma's read of
      // either fails on the client (a `SyntaxError` and `P2023`), and both errors quote the stored value.
      await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_count" = ${ph(1)} WHERE "id" = 2`, SECRET);
      await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_day" = CAST(${ph(1)} AS BLOB) WHERE "id" = 3`, SECRET);
      const { code, o, json } = await verify(["Verified", "--source", "count=legacyCount", "--source", "day=legacyDay", "--sample", "100"]);
      expect(code).toBe(1);
      expect(o.err.join("\n")).toContain("verify's sample found 0 mismatch(es) and 2 failure(s).");
      expect(column(json, "count")["sample"]).toMatchObject({ sampled: 3, decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
      expect(column(json, "day")["sample"]).toMatchObject({ sampled: 3, decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
      const text = o.all();
      expect(text).not.toContain(SECRET);
      expect(text.toLowerCase()).not.toContain(Buffer.from(SECRET).toString("hex"));
    },
  );

  it.skipIf(BACKEND !== "sqlite")(
    "BF-68 (#435, #447): a sampled legacy value the client would read as another value is a failure, not a match against that read, and no value appears in any output or state table",
    async () => {
      const SOURCES = ["--source", "num=legacyNum", "--source", "flag=legacyFlag", "--source", "at=legacyAt"];
      for (const id of [1, 2, 3]) {
        await admin.$executeRawUnsafe(
          `INSERT INTO "typed_rows" ("id", "legacy_num", "legacy_flag", "legacy_at") VALUES (${String(id)}, 12, 0, '2020-01-02T03:04:05.678+00:00')`,
        );
      }
      await encrypt("Typed", SOURCES);
      // After the pass, row 2's legacy number becomes 12.5, which Prisma reads as 12, and row 3's flag becomes 2, which
      // it reads as `false`, and row 1's time gains microseconds, which it reads as the same millisecond: each equal to
      // what was sealed, so comparing that read would find no mismatch.
      await admin.$executeRawUnsafe(`UPDATE "typed_rows" SET "legacy_num" = 12.5 WHERE "id" = 2`);
      await admin.$executeRawUnsafe(`UPDATE "typed_rows" SET "legacy_flag" = 2 WHERE "id" = 3`);
      await admin.$executeRawUnsafe(`UPDATE "typed_rows" SET "legacy_at" = '2020-01-02T03:04:05.678123+00:00' WHERE "id" = 1`);
      const { code, o, json } = await verify(["Typed", "--columns", "num,flag,at", ...SOURCES, "--sample", "100"]);
      expect(code).toBe(1);
      expect(o.err.join("\n")).toContain("verify's sample found 0 mismatch(es) and 3 failure(s).");
      expect(column(json, "num")["sample"]).toMatchObject({ sampled: 3, decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
      expect(column(json, "flag")["sample"]).toMatchObject({ sampled: 3, decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
      expect(column(json, "at")["sample"]).toMatchObject({ sampled: 3, decrypted: 3, compared: 2, mismatched: 0, failed_by_code: { RENDERING_REFUSED: 1 } });
      // BF-16: neither the planted values nor the sealed ones, nor an envelope, appear in stdout, stderr or a state table.
      const plain = ["678123", "2020-01-02", "03:04:05"];
      expect(await typedLeaks(admin, o.all(), plain)).toEqual([]);
      expect(await typedLeaks(admin, `read 2020-01-02T03:04:05.678123+00:00`, plain)).toEqual(plain);
    },
  );

  it("BF-61: an application write to both columns of a sampled row after the pass is not a mismatch", async () => {
    await plantLedger(admin, seed(4));
    await encrypt("Ledger", ["--columns", "tag", "--source", "tag=legacyTag"]);
    const { code, o, json } = await verify(["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "100"], {
      afterVerifyPass: async () => {
        // The pass read row 2's old envelope; the application now writes a new value to both columns.
        await app["ledger"]!["update"]!({ where: { seq: 2n }, data: { tag: "tag-rewritten-verify", legacyTag: "tag-rewritten-verify" } });
      },
    });
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(column(json, "tag")["census"]).toMatchObject({ current: 4 });
    expect(column(json, "tag")["sample"]).toMatchObject({ sampled: 4, decrypted: 4, compared: 4, mismatched: 0 });
    await assertNoLeak(o.all(), ["tag-rewritten-verify", ...seed(4).map((s) => s.legacyTag)]);
  });

  it("counts a sampled row deleted after the pass as gone, and compares nothing for it", async () => {
    await plantLedger(admin, seed(3));
    await encrypt("Ledger", ["--columns", "tag", "--source", "tag=legacyTag"]);
    const { code, o, json } = await verify(["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "100"], {
      afterVerifyPass: async () => {
        await admin.$executeRawUnsafe(`DELETE FROM "ledger_rows" WHERE "seq" = 1`);
      },
    });
    expect(code).toBe(0);
    expect(json["sample"]).toMatchObject({ rows_sampled: 3, rows_gone: 1 });
    expect(column(json, "tag")["sample"]).toMatchObject({ sampled: 2, compared: 2, mismatched: 0 });
    expect(o.out.join("\n")).toContain("1 sampled row(s) were deleted before the sample read them again");
  });

  it("samples N rows uniformly, each read again in a transaction of its own, and says so", async () => {
    await plantLedger(admin, seed(12));
    await encrypt("Ledger", ["--columns", "tag", "--source", "tag=legacyTag"]);
    const { code, o, json } = await verify(
      ["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "5", "--batch-size", "2"],
      { rng: () => 0.999 },
    );
    expect(code).toBe(0);
    expect(json["sample"]).toMatchObject({ n: 5, rows_sampled: 5, rows_gone: 0 });
    expect(json["sample"]["method"]).toMatch(/reservoir sampling \(Algorithm R\).*uniform among every row the pass scanned/);
    expect(json["rows_scanned"]).toBe(12);
    expect(column(json, "tag")["sample"]).toMatchObject({ sampled: 5, compared: 5, mismatched: 0 });
    expect(o.out.join("\n")).toContain("sample: N=5, method: reservoir sampling");
  });
});

describe("verify: the exit status and the strict gate (PROCEDURE §8)", () => {
  it("BF-62: by default zero, then non-zero on a mismatch; under --gate strict zero only for a clean, stated table", async () => {
    await plantLedger(admin, seed(4));
    await encrypt("Ledger", ["--columns", "tag", "--source", "tag=legacyTag"]);
    const TWO = ["Ledger", "--columns", "tag", "--source", "tag=legacyTag", "--sample", "100"];

    const clean = await verify(TWO);
    expect(clean.code).toBe(0);
    const strict = await verify([...TWO, "--gate", "strict"]);
    expect(strict.o.err).toEqual([]);
    expect(strict.code).toBe(0);
    expect(strict.json).toMatchObject({ sample_clean: true, strict_gate: true });
    expect(strict.o.out.join("\n")).toContain(
      "The strict switch's requirements verify can see hold for Ledger (tag): no pending or anomalous value in the census",
    );

    // Not determinable: the shape is not stated.
    const unstated = await verify(["Ledger", "--columns", "tag", "--gate", "strict"]);
    expect(unstated.code).toBe(1);
    expect(unstated.o.out.join("\n")).toContain("the strict switch is NOT DETERMINABLE for tag");
    expect(unstated.o.out.join("\n")).toContain("or a shape not determinable (tag)");

    // A pending row: the census alone never sets the default status.
    await plantLedger(admin, seed(1, 5));
    expect((await verify(TWO)).code).toBe(0);
    expect((await verify([...TWO, "--gate", "strict"])).code).toBe(1);
    await admin.$executeRawUnsafe(`DELETE FROM "ledger_rows" WHERE "seq" = 5`);

    // A planted plaintext, in place.
    await setRaw("ledger_rows", "tag", "tag-planted-verify", "seq", 1);
    const plaintext = await verify(["Ledger", "--columns", "tag", "--in-place", "tag", "--gate", "strict"]);
    expect(plaintext.code).toBe(1);
    expect(column(plaintext.json, "tag")["census"]).toMatchObject({ current: 3, pending: 1 });

    // A planted mismatch: the default status is non-zero.
    await admin.$executeRawUnsafe(`DELETE FROM "ledger_rows" WHERE "seq" = 1`);
    await setRaw("ledger_rows", "legacy_tag", "tag-changed-verify", "seq", 2);
    const mismatch = await verify(TWO);
    expect(mismatch.code).toBe(1);
    expect(mismatch.o.err.join("\n")).toContain("verify's sample found 1 mismatch(es) and 0 failure(s).");
  });
});

describe("verify: the shape (PROCEDURE §8)", () => {
  const UNSTATED = ["Ledger", "--columns", "tag", "--sample", "100"];
  const tagRun = () => liveConfig(definition(), { model: "Ledger", columns: ["tag"], sources: { tag: "legacyTag" } });
  const tagInPlaceRun = () => liveConfig(definition(), { model: "Ledger", columns: ["tag"], inPlace: ["tag"] });
  const memoRun = () =>
    liveConfig(definition(), { model: "Ledger", columns: ["memo"], sources: { memo: "legacyMemo" }, tenant: "orgId" });

  function notDeterminable(r: Awaited<ReturnType<typeof verify>>): void {
    expect(column(r.json, "tag")["shape"]["determinable"]).toBe(false);
    expect(r.o.out.join("\n")).toContain("the strict switch is NOT DETERMINABLE for tag");
    expect(r.o.out.join("\n")).not.toContain("The strict switch's requirements verify can see hold");
  }

  it("BF-63: a column with rows no run has reached, its shape not stated, is not determinable with no state tables, with no run, and after a recorded run", async () => {
    await plantLedger(admin, seed(3));
    // None of the state tables: a line and a member say so, nothing is refused and no table is created.
    await dropStateTables(admin);
    const bare = await verify(UNSTATED);
    expect(bare.code).toBe(0);
    notDeterminable(bare);
    expect(bare.json["state_tables"]).toBe(false);
    expect(bare.o.out.join("\n")).toContain(VERIFY_NO_STATE_TABLES);
    expect((await verify([...UNSTATED, "--gate", "strict"])).code).toBe(1);
    await expectNoStateTables();

    // The state tables and no encrypt run.
    await init();
    const empty = await verify(UNSTATED);
    notDeterminable(empty);
    expect(empty.json["state_tables"]).toBe(true);
    expect(empty.o.out.join("\n")).not.toContain("WARNING");
    expect((await verify([...UNSTATED, "--gate", "strict"])).code).toBe(1);

    // An encrypt run that recorded tag's legacy column, then a more recent one covering only memo, which does not
    // hide it.
    await plantRun(admin, await tagRun(), { [TAG]: 0 }, { at: "2026-12-01T10:00:00Z" });
    await plantRun(admin, await memoRun(), { [MEMO]: 0 }, { at: "2026-12-01T11:00:00Z" });
    const recorded = await verify(UNSTATED);
    notDeterminable(recorded);
    expect(column(recorded.json, "tag")["shape"]["recorded_source"]).toBe("legacyTag");
    expect(recorded.o.out.join("\n")).toContain(
      "WARNING: column tag was verified in place, and the most recent encrypt run covering it on this table recorded " +
        "the legacy column legacyTag for it.",
    );
    expect((await verify([...UNSTATED, "--gate", "strict"])).code).toBe(1);

    // Declared in place: the same warning, and still not determinable.
    const declared = await verify([...UNSTATED, "--in-place", "tag"]);
    expect(column(declared.json, "tag")["shape"]).toMatchObject({ stated: true, recorded_source: "legacyTag", determinable: false });
    expect(declared.o.out.join("\n")).toContain("WARNING: column tag was verified in place");
    expect((await verify([...UNSTATED, "--in-place", "tag", "--gate", "strict"])).code).toBe(1);
  });

  it("BF-63: two encrypt runs covering the column at the same started_at, one recording a legacy column and one none, warn", async () => {
    await plantLedger(admin, seed(2));
    await plantRun(admin, await tagInPlaceRun(), { [TAG]: 0 }, { at: "2026-12-01T10:00:00Z" });
    await plantRun(admin, await tagRun(), { [TAG]: 0 }, { at: "2026-12-01T10:00:00Z" });
    const tie = await verify([...UNSTATED, "--in-place", "tag"]);
    expect(column(tie.json, "tag")["shape"]).toMatchObject({ recorded_source: "legacyTag", determinable: false });
    expect(tie.o.out.join("\n")).toContain("WARNING: column tag was verified in place");
    // A later in-place run is the most recent: it hides the earlier ones.
    await plantRun(admin, await tagInPlaceRun(), { [TAG]: 0 }, { at: "2026-12-01T12:00:00Z" });
    const later = await verify([...UNSTATED, "--in-place", "tag"]);
    expect(column(later.json, "tag")["shape"]).toMatchObject({ recorded_source: null });
  });

  it("BF-63: an in-place table declared in place meets the row with no state tables, and the report says there are none", async () => {
    await admin.$executeRawUnsafe(
      `INSERT INTO "ledger_rows" ("seq", "org_id", "tag") VALUES (1, 100, 'tag-1-verify'), (2, 100, 'tag-2-verify'), (3, 100, NULL)`,
    );
    await encrypt("Ledger", ["--in-place", "tag"]);
    await dropStateTables(admin);
    const { code, o, json } = await verify(["Ledger", "--columns", "tag", "--in-place", "tag", "--gate", "strict"]);
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(json).toMatchObject({ state_tables: false, strict_gate: true });
    expect(column(json, "tag")["census"]).toMatchObject({ current: 2, null: 1, pending: 0 });
    expect(o.out.join("\n")).toContain(VERIFY_NO_STATE_TABLES);
    expect(o.out.join("\n")).toContain("The strict switch's requirements verify can see hold for Ledger (tag)");
    await expectNoStateTables();
  });
});

async function expectNoStateTables(): Promise<void> {
  const tables = await admin.$queryRawUnsafe<Record<string, unknown>[]>(
    BACKEND === "postgres"
      ? `SELECT tablename AS name FROM pg_tables WHERE tablename LIKE 'fieldseal_backfill_%'`
      : `SELECT name FROM sqlite_master WHERE name LIKE 'fieldseal_backfill_%'`,
  );
  expect(tables).toEqual([]);
}

/**
 * A key provider with two key versions, one of them active: the old one is the suite's `StaticKeyProvider` key, as
 * in Django's test.
 */
class Versions implements KeyProvider {
  readonly #static = keyProvider();
  readonly #deks: Map<string, Uint8Array>;
  active: Uint8Array;

  constructor(old: Uint8Array, next: Uint8Array) {
    this.#deks = new Map([
      [Buffer.from(old).toString("hex"), Buffer.from(DEK)],
      [Buffer.from(next).toString("hex"), Buffer.alloc(32, 0x5a)],
    ]);
    this.active = old;
  }

  encryptionKey(_ctx: ResolvedContext): { key: Uint8Array; keyId: Uint8Array } {
    return { key: this.#deks.get(Buffer.from(this.active).toString("hex"))!, keyId: this.active };
  }

  decryptionKeys(header: EnvelopeHeader): Uint8Array[] {
    const dek = this.#deks.get(Buffer.from(header.keyId).toString("hex"));
    return dek === undefined ? [] : [dek];
  }

  indexKey(ctx: ResolvedContext, version: number): Uint8Array {
    return this.#static.indexKey(ctx, version);
  }
}
