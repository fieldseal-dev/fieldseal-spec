/**
 * What a new `encrypt` run reads of the runs before it (PROCEDURE §4, *On a new
 * `encrypt` or `reindex` run*, §12), and what it says: BF-40, BF-43, BF-53 and
 * BF-57, for whatever of them an `encrypt` run meets. `reindex` and `clear` are
 * later steps (docs/13 §10.6), so the earlier runs of those jobs are planted
 * directly, as Django's tests plant theirs.
 *
 * `Rebuild.email` has a serving index, `exact`, and a building one beside it,
 * `exact-v2`, which the maps below can switch to serving or take away.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import type { Doc } from "../src/backfill/config.ts";
import { runBackfill } from "../src/backfill/index.ts";
import {
  baseClient,
  capture,
  columnHex,
  definition,
  dropStateTables,
  Kill,
  liveConfig,
  patchMap,
  plantRun,
  reportOf,
  rewriteConfig,
  runIdOf,
  stateCounts,
  resetFixture,
} from "./backfill-helpers.ts";
import { fieldsealFieldMap as MAP } from "./fixture/generated/fieldseal-map.ts";
import { ph } from "./helpers.ts";

const admin = baseClient();
afterAll(async () => {
  await resetFixture(admin);
  await admin.$disconnect();
});
beforeEach(async () => {
  await admin.$executeRawUnsafe(`DELETE FROM "Rebuild"`);
  await dropStateTables(admin);
  expect(await runBackfill(["init"], { definition: definition(), ...capture() })).toBe(0);
});

const COL = columnHex(MAP, "Rebuild", "email");
const FAST = ["--rows-per-second", "1000000", "--sqlite-yield", "0.1"];
const ARGS = ["encrypt", "Rebuild", "--columns", "email", "--in-place", "email", ...FAST, "--acknowledge-preexisting-backups"];

const withoutBuilding = <T extends { building?: true }>(i: T): Omit<T, "building"> => {
  const { building: _building, ...rest } = i;
  return rest;
};

/** The declarations the tests switch between. */
const switched = patchMap(MAP, "Rebuild", (m) => ({
  ...m,
  indexes: m.indexes.map((i) =>
    i.field === "emailBidx" ? { ...i, building: true as const } : i.field === "emailBidxV2" ? withoutBuilding(i) : i,
  ),
}));
const changedB = patchMap(MAP, "Rebuild", (m) => ({
  ...m,
  indexes: m.indexes.map((i) => (i.field === "emailBidxV2" ? { ...i, truncateBits: 13 } : i)),
}));
const withoutB = patchMap(MAP, "Rebuild", (m) => ({ ...m, indexes: m.indexes.filter((i) => i.field !== "emailBidxV2") }));

async function legacyRows(n: number, tag = "legacy"): Promise<void> {
  for (let i = 0; i < n; i += 1) {
    await admin.$executeRawUnsafe(
      `INSERT INTO "Rebuild" ("id", "email") VALUES (${ph(1)}, ${ph(2)})`,
      `${tag}-${String(i)}`,
      Buffer.from(`${tag}-${String(i).padStart(3, "0")}@x.example`),
    );
  }
}

/** The live `encrypt` config of the column, with the indexes `without` names left out: the config of an earlier run. */
async function encryptConfig(without: string[] = [], map = MAP): Promise<Doc> {
  const doc = await liveConfig(definition({}, map), { model: "Rebuild", columns: ["email"], inPlace: ["email"] });
  for (const c of doc["columns"]) c["indexes"] = c["indexes"].filter((i: Doc) => !without.includes(i["index_id"]));
  return doc;
}

async function go(map = MAP, extra: string[] = []) {
  const o = capture();
  const code = await runBackfill([...ARGS, ...extra], { definition: definition({}, map), ...o });
  return { code, o };
}

const table = async (): Promise<string> =>
  JSON.stringify(
    (await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT * FROM "Rebuild" ORDER BY "id"`)).map((r) =>
      Object.values(r).map((v) => (v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v)),
    ),
  );

const T = (n: number): string => `2026-01-0${String(n)}T00:00:00Z`;

describe("BF-57 the index-key version", () => {
  const withKeyVersion = (doc: Doc, version: number | null): Doc => {
    for (const c of doc["columns"]) for (const i of c["indexes"]) {
      delete i["index_key_version"];
      if (version !== null) i["index_key_version"] = version;
    }
    return doc;
  };

  it("BF-57 a new run after a run that wrote the column under another index_key_version is refused, naming that index's index_key_version, and writes nothing", async () => {
    const earlier = await plantRun(admin, withKeyVersion(await encryptConfig(), 2), { [COL]: 5 }, { version: 5 });
    await legacyRows(2);
    const before = [await table(), await stateCounts(admin)];
    const { code, o } = await go();
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toContain(`columns[${COL}].indexes[exact].index_key_version`);
    expect([await table(), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-57 a version-4 run recorded no index_key_version and reads as 1: not refused", async () => {
    await plantRun(admin, withKeyVersion(await encryptConfig(), null), { [COL]: 5 }, { version: 4 });
    await legacyRows(2);
    const { code, o } = await go();
    expect(code).toBe(0);
    expect(reportOf(o.out).values_written).toBe(2);
  });

  it("BF-57 a version-5 run whose index element has no index_key_version differs from the live one", async () => {
    await plantRun(admin, withKeyVersion(await encryptConfig(), null), { [COL]: 5 }, { version: 5 });
    await legacyRows(2);
    const { code, o } = await go();
    expect(code).toBe(1);
    expect(o.err.join("\n")).toMatch(/index_key_version/);
  });

  it("BF-57 a resume across a changed index_key_version is refused, naming it", async () => {
    await legacyRows(12);
    const o = capture();
    await expect(
      runBackfill([...ARGS, "--batch-size", "4"], { definition: definition(), hooks: { betweenBatches: () => { throw new Kill(); } }, ...o }),
    ).rejects.toBeInstanceOf(Kill);
    const id = runIdOf(o.out);
    await rewriteConfig(admin, id, (doc) => {
      for (const c of doc["columns"]) for (const i of c["indexes"]) i["index_key_version"] = 2;
    });
    const before = [await table(), await stateCounts(admin)];
    const r = capture();
    expect(await runBackfill(["resume", id], { definition: definition(), ...r })).toBe(1);
    expect(r.err.join("\n")).toContain(`columns[${COL}].indexes[exact-v2].index_key_version`);
    expect([await table(), await stateCounts(admin)]).toEqual(before);
  });
});

describe("BF-40 a new encrypt run after an earlier run converted values in the column", () => {
  it("BF-40 with an index added that does not serve lookups: starts, prints the note naming the column, the index and the earlier run, and writes both indexes", async () => {
    const earlier = await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 });
    await legacyRows(3);
    const { code, o } = await go();
    expect(code).toBe(0);
    expect(reportOf(o.out).values_written).toBe(3);
    const notes = o.out.filter((l) => l.startsWith("note:"));
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain("'exact-v2'");
    expect(notes[0]).toContain("email");
    expect(notes[0]).toContain(earlier);
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT "emailBidx", "emailBidxV2" FROM "Rebuild"`);
    for (const r of rows) {
      expect(r["emailBidx"]).not.toBeNull();
      expect(r["emailBidxV2"]).not.toBeNull();
    }
  });

  it("BF-40 with an added index that serves lookups: refused, naming the index, and writes nothing", async () => {
    const earlier = await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 });
    await legacyRows(3);
    const before = [await table(), await stateCounts(admin)];
    const { code, o } = await go(switched);
    expect(code).toBe(1);
    const message = o.err.join("\n");
    expect(message).toContain(earlier);
    expect(message).toContain(`columns[${COL}].indexes[exact-v2] (added since the recorded run, and it serves lookups)`);
    expect(message).toContain("reindex");
    expect([await table(), await stateCounts(admin)]).toEqual(before);
  });

  /** A `reindex` run of B alone, planted. */
  const reindexOf = async (at: string, options: { failed?: number; version?: number } = {}): Promise<string> => {
    const doc = await encryptConfig(["exact"]);
    doc["job"] = "reindex";
    return await plantRun(admin, doc, { [COL]: 5 }, { job: "reindex", at, ...options });
  };

  it("BF-40 with an added serving index filled by a reindex run started after the earlier run ended and completed with no failure: starts", async () => {
    await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 }, { at: T(1) });
    await reindexOf(T(2));
    await legacyRows(2);
    const { code, o } = await go(switched);
    expect(code, o.err.join("\n")).toBe(0);
    expect(reportOf(o.out).values_written).toBe(2);
  });

  it("BF-40 a version-4 reindex run lifts the refusal too", async () => {
    await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 }, { at: T(1) });
    await reindexOf(T(2), { version: 4 });
    await legacyRows(2);
    expect((await go(switched)).code).toBe(0);
  });

  it("BF-40 a reindex run with a failure in the column does not lift the refusal", async () => {
    const earlier = await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 }, { at: T(1) });
    await reindexOf(T(2), { failed: 1 });
    await legacyRows(2);
    const { code, o } = await go(switched);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
  });

  it("BF-40 a reindex run that started before the earlier run ended filled none of its rows, and does not lift it", async () => {
    await reindexOf(T(1));
    const earlier = await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 }, { at: T(2) });
    await legacyRows(2);
    const { code, o } = await go(switched);
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
  });

  it("BF-40 with an index's declaration changed under the same index_id: refused, naming the member, and pointing at a new index_id", async () => {
    const earlier = await plantRun(admin, await encryptConfig(), { [COL]: 5 });
    await legacyRows(2);
    const before = [await table(), await stateCounts(admin)];
    const { code, o } = await go(changedB);
    expect(code).toBe(1);
    const message = o.err.join("\n");
    expect(message).toContain(earlier);
    expect(message).toContain(`columns[${COL}].indexes[exact-v2].truncate_bits`);
    expect(message).toContain("new index_id");
    expect([await table(), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-40 with an index removed by one run and present again in the next: starts, and prints the warning naming both runs", async () => {
    const first = await plantRun(admin, await encryptConfig(), { [COL]: 5 }, { at: T(1) });
    const gap = await plantRun(admin, await encryptConfig(["exact-v2"]), { [COL]: 5 }, { at: T(2) });
    await legacyRows(2);
    const { code, o } = await go();
    expect(code).toBe(0);
    const warnings = o.out.filter((l) => l.startsWith("warning:"));
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(first);
    expect(warnings[0]).toContain(gap);
    expect(warnings[0]).toContain("'exact-v2'");
    expect(warnings[0]).toContain("email");
  });

  it("BF-40 an index the live declarations no longer have is not a difference", async () => {
    await plantRun(admin, await encryptConfig(), { [COL]: 5 });
    await legacyRows(2);
    const { code, o } = await go(withoutB);
    expect(code, o.err.join("\n")).toBe(0);
    expect(reportOf(o.out).values_written).toBe(2);
  });
});

describe("BF-43, BF-53 earlier runs of the other jobs", () => {
  it("BF-43 an encrypt run after a reindex run that wrote B under other members is refused, naming that run and the member", async () => {
    const doc = await encryptConfig(["exact"], changedB);
    doc["job"] = "reindex";
    const earlier = await plantRun(admin, doc, { [COL]: 5 }, { job: "reindex" });
    await legacyRows(2);
    const before = [await table(), await stateCounts(admin)];
    const { code, o } = await go();
    expect(code).toBe(1);
    const message = o.err.join("\n");
    expect(message).toContain(earlier);
    expect(message).toContain("a reindex run");
    expect(message).toContain(`columns[${COL}].indexes[exact-v2].truncate_bits`);
    expect([await table(), await stateCounts(admin)]).toEqual(before);
  });

  it("BF-43 an encrypt run after an encrypt run that wrote B under other members is refused the same way", async () => {
    const earlier = await plantRun(admin, await encryptConfig([], changedB), { [COL]: 5 });
    await legacyRows(2);
    const { code, o } = await go();
    expect(code).toBe(1);
    expect(o.err.join("\n")).toContain(earlier);
    expect(o.err.join("\n")).toContain(`columns[${COL}].indexes[exact-v2].truncate_bits`);
  });

  it("BF-53 a new encrypt run after a clear run that wrote values, under declarations that differ from that run's, is not refused: a clear run's declarations are not compared", async () => {
    const doc = await encryptConfig([], changedB);
    doc["job"] = "clear";
    await plantRun(admin, doc, { [COL]: 5 }, { job: "clear" });
    await legacyRows(2);
    const { code, o } = await go();
    expect(code, o.err.join("\n")).toBe(0);
    expect(reportOf(o.out).values_written).toBe(2);
  });
});
