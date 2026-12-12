/**
 * The backfill frontend's `rotate` job (PROCEDURE §7, docs/13 §10.6 step 6).
 * Each test cites the scenario id it covers (PROCEDURE §10).
 *
 * `Versions` is a key provider with three key versions, one of them active for
 * writes, as Django's rotate tests build theirs: every scope is served the same
 * keys, its index key is the suite's, so the blind indexes are the ones the rest
 * of the suite derives. `flapping` makes the write key id alternate from one call
 * to the next, a provider whose key id depends on something the context does not
 * carry (§7.2); `destroy` drops a version.
 *
 * The rows are `Ledger` rows written through an application client: `memo` is
 * tenant-bound and indexed, `tag` is a base64 column that is not.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeEach, describe, expect, it } from "vitest";
import {
  type EncryptionKey,
  type EnvelopeHeader,
  type FieldContext,
  type KeyProvider,
  KeyUnavailableError,
  readHeader,
  type ResolvedContext,
  StaticKeyProvider,
} from "@fieldseal/core";

import { runBackfill } from "../src/backfill/index.ts";
import { NOT_ROTATED, ROTATE_END } from "../src/backfill/report.ts";
import { tenantScope } from "../src/index.ts";
import {
  baseClient,
  capture,
  definition,
  dropStateTables,
  emptyLedger,
  Kill,
  rawLedger,
  reportOf,
  resetFixture,
  runIdOf,
  sameStored,
} from "./backfill-helpers.ts";
import { DEK, INDEX_KEY, KEY_ID, loose, makeClient, ph } from "./helpers.ts";

const OLD = KEY_ID;
const NEW = Buffer.from(Array.from({ length: 16 }, (_, i) => 16 + i));
const NEWER = Buffer.from(Array.from({ length: 16 }, (_, i) => 32 + i));
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

class Versions implements KeyProvider {
  readonly developmentOnly = true as const;
  readonly deks = new Map<string, Uint8Array>([
    [hex(OLD), DEK],
    [hex(NEW), Buffer.from(Array.from({ length: 32 }, (_, i) => 64 + i))],
    [hex(NEWER), Buffer.from(Array.from({ length: 32 }, (_, i) => 96 + i))],
  ]);
  active: Uint8Array = OLD;
  flapping: Uint8Array[] | null = null;
  /** A provider that serves keys only from a cache `warm` fills (spec §11.2): cold until warmed. */
  cold = false;
  warms = 0;
  #turn = 0;
  readonly #static = new StaticKeyProvider({ dek: DEK, indexKey: INDEX_KEY, keyId: OLD });

  encryptionKey(ctx: ResolvedContext): EncryptionKey {
    if (this.cold) throw new KeyUnavailableError(null, "not warmed");
    if (ctx.purpose !== "encrypt") return this.#static.encryptionKey(ctx);
    const keyId = this.flapping === null ? this.active : this.flapping[this.#turn++ % this.flapping.length]!;
    return { key: this.deks.get(hex(keyId))!, keyId };
  }

  decryptionKeys(header: EnvelopeHeader): Uint8Array[] {
    if (this.cold) throw new KeyUnavailableError(null, "not warmed");
    const dek = this.deks.get(hex(header.keyId));
    return dek === undefined ? [] : [dek];
  }

  indexKey(ctx: ResolvedContext, version: number): Uint8Array {
    return this.#static.indexKey(ctx, version);
  }

  async warm(_contexts: Iterable<FieldContext>): Promise<void> {
    this.warms += 1;
    this.cold = false;
  }

  destroy(keyId: Uint8Array): void {
    this.deks.delete(hex(keyId));
  }
}

const admin = baseClient();
let keys = new Versions();
let app = makeClient({ readMode: "permissive", keyProvider: keys });

afterAll(async () => {
  await resetFixture(admin);
  await app.base.$disconnect();
  await admin.$disconnect();
});

beforeEach(async () => {
  await app.base.$disconnect();
  keys = new Versions();
  app = makeClient({ readMode: "permissive", keyProvider: keys });
  await emptyLedger(admin);
  await dropStateTables(admin);
  expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
});

const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ROTATE = ["rotate", "Ledger", "--tenant", "orgId", ...FAST];

/** Ledger rows `from..from+n-1`, written by the application under `under`: both columns, envelopes and the index. */
async function seed(n: number, under: Uint8Array = OLD, from = 1): Promise<bigint[]> {
  keys.active = under;
  const seqs: bigint[] = [];
  for (let i = from; i < from + n; i += 1) {
    const orgId = 100 + (i % 2);
    await tenantScope(String(orgId), async () => {
      await loose(app.prisma)["ledger"]!["create"]!({
        data: { seq: BigInt(i), orgId, memo: `memo-${String(i)}@example.com`, tag: `tag-${String(i)}` },
      });
    });
    seqs.push(BigInt(i));
  }
  return seqs;
}

async function read(seq: bigint): Promise<Record<string, unknown>> {
  const org = await admin.$queryRawUnsafe<{ o: number }[]>(`SELECT "org_id" AS o FROM "ledger_rows" WHERE "seq" = ${ph(1)}`, seq);
  let row: Record<string, unknown> | null = null;
  await tenantScope(String(org[0]!.o), async () => {
    row = await loose(app.prisma)["ledger"]!["findUnique"]!({ where: { seq } });
  });
  return row!;
}

function bytesOf(stored: unknown): Uint8Array {
  return typeof stored === "string" ? Buffer.from(stored, "base64") : Buffer.from(stored as Uint8Array);
}

function keyIdOf(stored: unknown): string {
  const header = readHeader(bytesOf(stored));
  expect(header).not.toBeNull();
  return hex(header!.keyId);
}

/** The run with `keys` as the definition's key provider. */
function rotate(args: readonly string[] = ROTATE, extra: Record<string, unknown> = {}) {
  const o = capture();
  return { o, done: runBackfill([...args], { definition: definition({ keyProvider: keys }), ...o, ...extra }) };
}

async function plantRaw(seq: bigint, orgId: number | null, memo: Uint8Array | null, tag: string | null): Promise<void> {
  await admin.$executeRawUnsafe(
    `INSERT INTO "ledger_rows" ("seq", "org_id", "memo", "tag") VALUES (${ph(1)}, ${ph(2)}, ${ph(3)}, ${ph(4)})`,
    seq,
    orgId,
    memo === null ? null : Buffer.from(memo),
    tag,
  );
}

describe("rotate", () => {
  it("prints §9 item 2's text verbatim", () => {
    const procedure = readFileSync(join(import.meta.dirname, "..", "..", "..", "tools", "backfill", "PROCEDURE.md"), "utf8");
    const after = procedure.split("**2. At the end of every `rotate` run**", 2)[1]!;
    expect(ROTATE_END).toBe(after.split("```", 3)[1]!.replace(/^[^\n]*\n/, "").replace(/\n$/, ""));
  });

  it("BF-11: rotates every stale envelope, leaves the current, NULL and anomalous values, and never touches the index", async () => {
    const stale = await seed(12, OLD);
    const current = await seed(3, NEW, 13);
    await plantRaw(16n, 100, null, null);
    await plantRaw(17n, 101, Buffer.from("plaintext@legacy.example"), "cGxhaW4=");
    const before = await rawLedger(admin);
    keys.active = NEW;

    const { o, done } = rotate();
    expect(await done).toBe(0);
    expect(o.err).toEqual([]);
    const report = reportOf(o.out);
    expect(report).toMatchObject({
      job: "rotate",
      status: "complete",
      rows_scanned: 17,
      values_written: 24,
      values_current: 6,
      values_null: 2,
      values_anomalous: 2,
      values_failed: 0,
      fully_converted: false,
    });
    // §9 item 2, the line before the JSON report; §9 item 4's first line, for the anomalies.
    const json = o.out.findIndex((l) => l.startsWith("{"));
    expect(o.out[json - 1]).toBe(ROTATE_END);
    expect(o.out).toContain(NOT_ROTATED);
    expect(o.out.join("\n")).not.toMatch(/memo-|tag-\d|plaintext@/);

    const after = await rawLedger(admin);
    for (const seq of stale) {
      const [b, a] = [before.get(String(seq))!, after.get(String(seq))!];
      expect(keyIdOf(a["memo"])).toBe(hex(NEW));
      expect(keyIdOf(a["tag"])).toBe(hex(NEW));
      expect(hex(bytesOf(a["memo"]))).not.toBe(hex(bytesOf(b["memo"])));
      expect(typeof a["tag"]).toBe("string");
      expect(hex(a["memoBidx"] as Uint8Array)).toBe(hex(b["memoBidx"] as Uint8Array));
      expect(await read(seq)).toMatchObject({ memo: `memo-${String(seq)}@example.com`, tag: `tag-${String(seq)}` });
    }
    for (const seq of [...current, 16n, 17n]) expect(sameStored(before.get(String(seq)), after.get(String(seq)))).toBe(true);
    // The index still finds a rotated row.
    let found: Record<string, unknown>[] = [];
    await tenantScope("101", async () => {
      found = (await loose(app.prisma)["ledger"]!["findMany"]!({ where: { memo: "memo-1@example.com" } })) as never;
    });
    expect(found.map((r) => r["seq"])).toEqual([1n]);

    // A second run finds every envelope current.
    const again = rotate();
    expect(await again.done).toBe(0);
    expect(reportOf(again.o.out)).toMatchObject({ values_written: 0, values_current: 30, values_anomalous: 2 });
  });

  it("BF-11: a stale-suite envelope under the write key is not current and is attempted, and a reserved-version value is anomalous", async () => {
    // One suite can be written here (0xFF02 is registered and unbuilt), so the stale-suite envelope is a write-key
    // envelope whose header names 0xFF02, as verify's BF-15k builds it. Its key id is the probe's, so only the suite
    // tells it from a current one; rotating it fails at the decrypt, as any value whose header was altered does.
    await seed(2, NEW);
    const rows = await rawLedger(admin);
    const stored = Buffer.from(bytesOf(rows.get("1")!["memo"]));
    const staleSuite = Buffer.concat([stored.subarray(0, 1), Buffer.from([0xff, 0x02]), stored.subarray(3)]);
    expect(readHeader(staleSuite)).toMatchObject({ suiteId: 0xff02 });
    expect(hex(readHeader(staleSuite)!.keyId)).toBe(hex(NEW));
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "memo" = ${ph(1)} WHERE "seq" = 1`, staleSuite);
    // §6.2's reserved version: fmt_ver 0x02, 111 bytes or more, is not an envelope this version reads.
    const reserved = Buffer.concat([Buffer.from([0x02]), Buffer.alloc(120, 9)]);
    await plantRaw(3n, 101, reserved, Buffer.concat([Buffer.from([0x02]), Buffer.alloc(115, 7)]).toString("base64"));
    const before = await rawLedger(admin);
    keys.active = NEW;

    const { o, done } = rotate();
    expect(await done).toBe(0);
    expect(reportOf(o.out)).toMatchObject({
      status: "complete",
      rows_scanned: 3,
      values_written: 0,
      values_current: 3,
      values_null: 0,
      values_anomalous: 2,
      values_failed: 1,
    });
    const after = await rawLedger(admin);
    for (const [k, row] of before) expect(sameStored(row, after.get(k))).toBe(true);
    const failed = await admin.$queryRawUnsafe<{ k: string }[]>(`SELECT "row_key" AS k FROM fieldseal_backfill_failures`);
    expect(failed.map((f) => f.k)).toEqual(['["1"]']);
  });

  it("BF-11: the rotated envelope decrypts to the same plaintext bytes", async () => {
    await seed(4, OLD);
    keys.active = NEWER;
    const { done } = rotate();
    expect(await done).toBe(0);
    for (let i = 1; i <= 4; i += 1) {
      expect(await read(BigInt(i))).toMatchObject({ memo: `memo-${String(i)}@example.com`, tag: `tag-${String(i)}` });
    }
    keys.destroy(OLD);
    for (let i = 1; i <= 4; i += 1) expect((await read(BigInt(i)))["tag"]).toBe(`tag-${String(i)}`);
  });

  it("records the write suite and no index in its config, and compares with no earlier run", async () => {
    await seed(2, OLD);
    keys.active = NEW;
    const { o, done } = rotate();
    expect(await done).toBe(0);
    const config = JSON.parse(o.out.find((l) => l.startsWith("config: "))!.slice("config: ".length)) as Record<string, unknown>;
    expect(config["job"]).toBe("rotate");
    expect(config["write_suite"]).toBe(0xff01);
    const columns = config["columns"] as { indexes: unknown[] }[];
    expect(columns).toHaveLength(2);
    for (const c of columns) expect(c.indexes).toEqual([]);
    // An earlier run under another tenant column would refuse an encrypt or reindex run (§4.2); rotate compares none.
    const second = rotate(["rotate", "Ledger", "--columns", "tag", ...FAST]);
    expect(await second.done).toBe(0);
  });

  it("takes the write key id once per batch, so a version activated during the run is picked up at the next batch", async () => {
    await seed(12, OLD);
    keys.active = NEW;
    const { o, done } = rotate(["rotate", "Ledger", "--tenant", "orgId", "--batch-size", "4", ...FAST], {
      hooks: { betweenBatches: (seq: number) => { if (seq === 1) keys.active = NEWER; } },
    });
    expect(await done).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", values_written: 24 });
    const after = await rawLedger(admin);
    const ids = [...after.values()].map((r) => keyIdOf(r["tag"]));
    expect(ids.filter((k) => k === hex(NEW)).length).toBeGreaterThan(0);
    expect(ids.filter((k) => k === hex(NEWER)).length).toBeGreaterThan(0);
  });

  it("stops the process when a rotated envelope's key id is not the probe's, with the batch rolled back", async () => {
    await seed(6, OLD);
    const before = await rawLedger(admin);
    keys.flapping = [NEW, NEWER];
    const { o, done } = rotate();
    expect(await done).toBe(1);
    expect(o.err.join("\n")).toMatch(/carries a key id other than the one this batch's encryption/);
    const after = await rawLedger(admin);
    for (const [k, row] of before) expect(sameStored(row, after.get(k))).toBe(true);
    const run = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT status, values_written FROM fieldseal_backfill_runs`);
    expect(run[0]).toMatchObject({ status: "running" });
    expect(Number(run[0]!["values_written"])).toBe(0);
  });

  it("BF-12: killed between batches, resumed, then a new run finds every value current", async () => {
    await seed(10, OLD);
    keys.active = NEW;
    const args = ["rotate", "Ledger", "--tenant", "orgId", "--batch-size", "3", ...FAST];
    const first = rotate(args, { hooks: { betweenBatches: (seq: number) => { if (seq === 2) throw new Kill(); } } });
    await expect(first.done).rejects.toBeInstanceOf(Kill);
    const runId = runIdOf(first.o.out);
    const mid = await rawLedger(admin);

    const resumed = rotate(["resume", runId, ...FAST]);
    expect(await resumed.done).toBe(0);
    expect(resumed.o.out[0]).toContain(`run ${runId}: job rotate, resumed`);
    expect(reportOf(resumed.o.out)).toMatchObject({ status: "complete", rows_scanned: 10, values_written: 20, values_current: 0 });
    const end = await rawLedger(admin);
    // The rows rotated before the kill keep their bytes.
    for (const [k, row] of mid) if (keyIdOf(row["tag"]) === hex(NEW)) expect(sameStored(row, end.get(k))).toBe(true);
    for (const row of end.values()) expect(keyIdOf(row["memo"])).toBe(hex(NEW));

    // BF-04's half: the new run writes nothing, and every envelope keeps its bytes.
    const again = rotate();
    expect(await again.done).toBe(0);
    expect(reportOf(again.o.out)).toMatchObject({ values_written: 0, values_current: 20 });
    const last = await rawLedger(admin);
    for (const [k, row] of end) expect(sameStored(row, last.get(k))).toBe(true);
  });

  it("BF-13: an envelope that cannot be decrypted, and one under a destroyed key, fail alone", async () => {
    await seed(5, OLD);
    await seed(1, NEWER, 6);
    // Row 2's memo: one byte of its ciphertext changed.
    const rows = await rawLedger(admin);
    const broken = Buffer.from(bytesOf(rows.get("2")!["memo"]));
    broken[broken.length - 1] = broken[broken.length - 1]! ^ 1;
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "memo" = ${ph(1)} WHERE "seq" = 2`, broken);
    keys.destroy(NEWER);
    keys.active = NEW;

    const { o, done } = rotate();
    expect(await done).toBe(0);
    const report = reportOf(o.out);
    expect(report).toMatchObject({ status: "complete", values_failed: 3, values_written: 9, fully_converted: false });
    // Each failure under the spec §9 code its cause has: the changed byte fails authentication, which this suite
    // reports as one of the two codes below depending on which check meets it first; the destroyed key is
    // KEY_UNAVAILABLE for both of row 6's values.
    const codes = report["failures_by_code"] as Record<string, number>;
    expect(codes["KEY_UNAVAILABLE"]).toBe(2);
    const tampered = Object.entries(codes).filter(([c]) => c !== "KEY_UNAVAILABLE");
    expect(tampered).toHaveLength(1);
    expect(tampered[0]![0]).toMatch(/^(TAG_INVALID|COMMITMENT_INVALID)$/);
    expect(tampered[0]![1]).toBe(1);
    const failures = await admin.$queryRawUnsafe<{ k: string; c: string }[]>(
      `SELECT "row_key" AS k, "error_code" AS c FROM fieldseal_backfill_failures ORDER BY "row_key", "error_code"`,
    );
    expect(failures.map((f) => [f.k, f.c])).toEqual([
      ['["2"]', tampered[0]![0]],
      ['["6"]', "KEY_UNAVAILABLE"],
      ['["6"]', "KEY_UNAVAILABLE"],
    ]);
    // §9 item 4: the report's first line says the table is not fully converted.
    const status = o.out.findIndex((l) => /^run \S+: status complete/.test(l));
    expect(o.out[status - 1]).toBe(NOT_ROTATED);
    const after = await rawLedger(admin);
    expect(hex(bytesOf(after.get("2")!["memo"]))).toBe(hex(broken));
    expect(o.out.join("\n")).not.toContain(hex(broken));
  });

  it("warms the provider and tries once more when a key is not in its cache", async () => {
    await seed(3, OLD);
    keys.active = NEW;
    keys.cold = true;
    const { o, done } = rotate();
    expect(await done).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 6, values_failed: 0 });
    expect(keys.warms).toBeGreaterThan(0);
  });

  it("fails a tenant-bound value whose row has no tenant, and needs a tenant column for one", async () => {
    await seed(2, OLD);
    await admin.$executeRawUnsafe(`UPDATE "ledger_rows" SET "org_id" = NULL WHERE "seq" = 1`);
    keys.active = NEW;
    const { o, done } = rotate();
    expect(await done).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ values_written: 3, values_failed: 1, failures_by_code: { CONTEXT_UNAVAILABLE: 1 } });

    const bare = rotate(["rotate", "Ledger", ...FAST]);
    expect(await bare.done).toBe(1);
    expect(bare.o.err.join("\n")).toMatch(/tenant-bound/);
  });

  it("is refused under a readonly client", async () => {
    await seed(1, OLD);
    const o = capture();
    expect(await runBackfill([...ROTATE], { definition: definition({ keyProvider: keys, readMode: "readonly" }), ...o })).toBe(1);
    expect(o.err.join("\n")).toMatch(/readonly/);
    const runs = await admin.$queryRawUnsafe<unknown[]>(`SELECT 1 FROM fieldseal_backfill_runs`);
    expect(runs).toHaveLength(0);
  });
});
