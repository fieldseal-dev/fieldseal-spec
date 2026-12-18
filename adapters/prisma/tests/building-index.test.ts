/**
 * #330: a building blind index beside the serving one (spec §7.5, §7.8, §10.2;
 * `tools/backfill/PROCEDURE.md` §13).
 *
 * A building index is a declaration under its own `index_id`, in its own
 * sibling column, that every write derives and no lookup reads. It is how an
 * index is rebuilt: the old index keeps serving while the reindex job fills
 * the new column, and the switch -- dropping `building: true` and removing the
 * old index -- changes no declaration.
 *
 * The fixture's `Rebuild` model holds both cases spec §7.8 names: `email` has
 * a serving index (`exact`, `nfc-casefold-v1`) and a building one beside it
 * (`exact-v2`, `identity`, 14 bits); `handle` has only a building index, the
 * first index on a column that already holds envelopes.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { parseAnnotations } from "../src/annotations.ts";
import { buildIndexRegistry, type ClientOptions } from "../src/client.ts";
import { type FieldInput, type ModelInput, resolveModel } from "../src/declarations.ts";
import { FieldsealConfigurationError, FieldsealNotSupported } from "../src/errors.ts";
import { type FieldMap, FIELD_MAP_VERSION, resolveMap } from "../src/fieldmap.ts";
import { buildFieldMap } from "../src/generator/emit.ts";
import { buildLock, reconcileLock } from "../src/generator/lock.ts";
import { fieldsealFieldMap } from "./fixture/generated/fieldseal-map.ts";
import {
  clearDb,
  keyProvider,
  loose,
  makeClient,
  rawColumn,
  setColumn,
  SUITE,
  switchedMap,
} from "./helpers.ts";

// ---------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------

const TABLE = "018f3c2e-0000-7000-8000-0000000000aa";
const COL = "018f3c2e-0000-7000-8000-000000000001";

const field = (over: Partial<FieldInput> & { name: string }): FieldInput => ({
  type: "Bytes",
  kind: "scalar",
  isList: false,
  isRequired: false,
  ...over,
});

const enc = (name = "email") =>
  field({ name, documentation: `@fieldseal(encrypted, column_uuid: "${COL}")` });

const idx = (name: string, indexId: string, extra = "", source = "email") =>
  field({
    name,
    documentation:
      `@fieldseal(index: "${source}", index_id: "${indexId}", suite_id: "0xFF01", ` +
      `idf: "hmac-sha512", normalize: "nfc-casefold-v1", truncate_bits: 15, ` +
      `projected_population: 100000${extra})`,
  });

const model = (fields: FieldInput[], name = "P"): ModelInput => ({
  name,
  documentation: `@fieldseal(table_uuid: "${TABLE}")`,
  fields: [field({ name: "id", type: "String", isId: true, isRequired: true }), ...fields],
});

const resolve = (m: ModelInput) => resolveModel(m, parseAnnotations);

describe("declarations", () => {
  it("reads `building: true` and the bare flag `building` the same, and marks only building indexes", () => {
    const m = resolve(
      model([
        enc(),
        idx("aBidx", "exact"),
        idx("bBidx", "exact-v2", ", building: true"),
        idx("cBidx", "exact-v3", ", building"),
      ]),
    );
    expect(m.indexes.map((i) => [i.field, i.building])).toEqual([
      ["aBidx", undefined],
      ["bBidx", true],
      ["cBidx", true],
    ]);
    // A serving index carries no key at all, so a map with no building index
    // is the map it was before #330.
    expect("building" in m.indexes[0]!).toBe(false);
  });

  it("treats `building: false` as serving", () => {
    const m = resolve(model([enc(), idx("aBidx", "exact", ", building: false")]));
    expect(m.indexes[0]!.building).toBeUndefined();
  });

  it("refuses a `building` value that is not true or false", () => {
    expect(() => resolve(model([enc(), idx("aBidx", "exact", ', building: "yes"')]))).toThrow(
      /building must be true or false/,
    );
  });

  it("refuses `building` given both as a flag and a value", () => {
    expect(() =>
      resolve(model([enc(), idx("aBidx", "exact", ", building, building: true")])),
    ).toThrow(/both as a flag and as/);
  });

  it.each([", bulding", ", Building", ", buildng: true", ", building_index: true"])(
    "refuses a misspelled building key (%s) rather than declare the index serving",
    (extra) => {
      expect(() => resolve(model([enc(), idx("aBidx", "exact", extra)]))).toThrow(
        /a key it does not know: [\s\S]*bare flag building/,
      );
    },
  );

  it("refuses any key an index annotation does not take, naming each", () => {
    expect(() =>
      resolve(model([enc(), idx("aBidx", "exact", ", skewd: true, tenant_bound")])),
    ).toThrow(/keys it does not know: skewd:, tenant_bound\./);
  });

  it("refuses two serving indexes over one column, and names the building route (spec §7.5)", () => {
    expect(() =>
      resolve(model([enc(), idx("aBidx", "exact"), idx("bBidx", "exact-v2")])),
    ).toThrow(/already has a serving index sibling[\s\S]*exactly one equality[\s\S]*building: true/);
  });

  it("allows one serving index with several building ones beside it", () => {
    const m = resolve(
      model([
        enc(),
        idx("aBidx", "exact"),
        idx("bBidx", "v2", ", building: true"),
        idx("cBidx", "v3", ", building: true"),
      ]),
    );
    expect(m.indexes).toHaveLength(3);
  });

  it("allows a column whose only index is building: a first index on a populated column", () => {
    const m = resolve(model([enc(), idx("aBidx", "exact", ", building: true")]));
    expect(m.indexes).toHaveLength(1);
    expect(m.indexes[0]!.building).toBe(true);
  });

  it("refuses two indexes of one column under one index_id, building or not (spec §7.2)", () => {
    expect(() =>
      resolve(model([enc(), idx("aBidx", "exact"), idx("bBidx", "exact", ", building: true")])),
    ).toThrow(/already has an index sibling under index_id "exact"[\s\S]*§7\.2/);
  });

  it("allows one index_id on two different columns", () => {
    const m = resolve(
      model([enc("email"), enc("phone"), idx("aBidx", "exact"), idx("bBidx", "exact", "", "phone")]),
    );
    expect(m.indexes).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// The field map
// ---------------------------------------------------------------------------

describe("field map", () => {
  const datamodel = {
    models: [
      model([
        enc("email"),
        enc("handle"),
        idx("emailBidxV2", "exact-v2", ", building: true"),
        idx("emailBidx", "exact"),
        idx("handleBidx", "exact", ", building: true", "handle"),
      ]),
    ],
  };

  it("emits version 3", () => {
    expect(FIELD_MAP_VERSION).toBe(3);
    expect(buildFieldMap(datamodel, "t").version).toBe(3);
  });

  it("serves lookups through the serving index only, and writes every index, serving first", () => {
    const m = resolveMap(buildFieldMap(datamodel, "t")).byModel.get("P")!;
    expect(m.indexBySource.get("email")!.field).toBe("emailBidx");
    expect(m.indexBySource.has("handle")).toBe(false);
    expect(m.indexesBySource.get("email")!.map((i) => i.field)).toEqual(["emailBidx", "emailBidxV2"]);
    expect(m.indexesBySource.get("handle")!.map((i) => i.field)).toEqual(["handleBidx"]);
    // A sibling named directly is still caught, building or not.
    expect(m.indexByField.has("emailBidxV2")).toBe(true);
  });

  it("still reads a version-2 map, which holds no building index", async () => {
    const v2 = {
      ...fieldsealFieldMap,
      version: 2,
      models: fieldsealFieldMap.models.filter((m) => m.model !== "Rebuild"),
    } as unknown as FieldMap;
    const { base: b2 } = makeClient({ fieldMap: v2 });
    await b2.$disconnect();
  });

  it("still reads a map generated before the physical names, which has none", async () => {
    const before = {
      ...fieldsealFieldMap,
      models: fieldsealFieldMap.models.map(
        ({ table: _t, columns: _c, primaryKey: _p, ...rest }) => rest,
      ),
    } as unknown as FieldMap;
    const { base } = makeClient({ fieldMap: before });
    await base.$disconnect();
  });

  it("refuses a map version it does not know", () => {
    const v4 = { ...fieldsealFieldMap, version: 4 } as unknown as FieldMap;
    expect(() => makeClient({ fieldMap: v4 })).toThrow(
      /version 4 and this release reads versions 2 and 3/,
    );
  });
});

// ---------------------------------------------------------------------------
// Overrides: an approval is for one declaration
// ---------------------------------------------------------------------------

describe("overrides", () => {
  const map = resolveMap(fieldsealFieldMap as FieldMap);
  const base: ClientOptions = {
    keyProvider: keyProvider(),
    allowedSuites: [SUITE],
    writeSuite: SUITE,
  };
  const approval = { reason: "test", approvedBy: "tests", date: "2026-11-29" };

  it("refuses an override with no indexId on a field that has two indexes", () => {
    expect(() =>
      buildIndexRegistry(map, {
        ...base,
        cardinalityOverride: [{ model: "Rebuild", field: "email", ...approval }],
      }),
    ).toThrow(/no indexId, and that field has 2 blind indexes \("exact"; "exact-v2", building\)/);
  });

  it("applies an override scoped by indexId to that index only", () => {
    const registry = buildIndexRegistry(map, {
      ...base,
      cardinalityOverride: [{ model: "Rebuild", field: "email", indexId: "exact-v2", ...approval }],
    });
    const byId = registry.filter((d) => d.indexId === "exact" || d.indexId === "exact-v2");
    const v2 = registry.find((d) => d.indexId === "exact-v2")!;
    expect(v2.cardinalityOverride).toEqual(approval);
    expect(byId.filter((d) => d.cardinalityOverride !== undefined)).toHaveLength(1);
  });

  it("refuses an indexId the field does not declare", () => {
    expect(() =>
      buildIndexRegistry(map, {
        ...base,
        cardinalityOverride: [{ model: "Rebuild", field: "email", indexId: "nope", ...approval }],
      }),
    ).toThrow(/declares no index with that index_id/);
  });

  it("accepts an override with no indexId on a field whose one index is building", () => {
    const registry = buildIndexRegistry(map, {
      ...base,
      cardinalityOverride: [{ model: "Rebuild", field: "handle", ...approval }],
    });
    expect(registry.filter((d) => d.cardinalityOverride !== undefined)).toHaveLength(1);
  });

  it("registers every index with the core, building ones included", () => {
    const registry = buildIndexRegistry(map, base);
    expect(registry.map((d) => d.indexId)).toEqual(expect.arrayContaining(["exact", "exact-v2"]));
    expect(registry).toHaveLength(map.source.models.reduce((n, m) => n + m.indexes.length, 0));
  });
});

// ---------------------------------------------------------------------------
// The lockfile (#317): the switch is not a declaration change
// ---------------------------------------------------------------------------

describe("lockfile", () => {
  const lockOf = (fields: FieldInput[]) => {
    const dm = { models: [model(fields)] };
    return buildLock(dm, buildFieldMap(dm, "t"), "schema.prisma");
  };
  const before = lockOf([
    enc(),
    idx("emailBidx", "exact"),
    idx("emailBidxV2", "exact-v2", ", building: true"),
  ]);
  const existing = `${JSON.stringify(before.lock, null, 2)}\n`;

  it("records no serving/building mark", () => {
    expect(existing).not.toMatch(/building/);
  });

  it("lets the switch through: the building index serves and the old one is removed", () => {
    const after = lockOf([enc(), idx("emailBidxV2", "exact-v2")]);
    const r = reconcileLock(existing, after.lock, after.origins, "fieldseal.lock.json");
    expect(r.outcome).toBe("updated");
  });

  it("lets the switch through with the old index kept, now building", () => {
    const after = lockOf([
      enc(),
      idx("emailBidx", "exact", ", building: true"),
      idx("emailBidxV2", "exact-v2"),
    ]);
    const r = reconcileLock(existing, after.lock, after.origins, "fieldseal.lock.json");
    expect(r.outcome).toBe("unchanged");
  });

  it("lets a building index be added beside the serving one", () => {
    const start = lockOf([enc(), idx("emailBidx", "exact")]);
    const after = lockOf([
      enc(),
      idx("emailBidx", "exact"),
      idx("emailBidxV2", "exact-v2", ", building: true"),
    ]);
    const r = reconcileLock(
      `${JSON.stringify(start.lock, null, 2)}\n`,
      after.lock,
      after.origins,
      "fieldseal.lock.json",
    );
    expect(r.outcome).toBe("updated");
  });

  it("refuses a building index whose declaration changed under its column", () => {
    const after = lockOf([
      enc(),
      idx("emailBidx", "exact"),
      field({
        name: "emailBidxV2",
        documentation:
          `@fieldseal(index: "email", index_id: "exact-v2", suite_id: "0xFF01", ` +
          `idf: "hmac-sha512", normalize: "identity", truncate_bits: 15, ` +
          `projected_population: 100000, building: true)`,
      }),
    ]);
    expect(() => reconcileLock(existing, after.lock, after.origins, "fieldseal.lock.json")).toThrow(
      /emailBidxV2[\s\S]*normalize changed nfc-casefold-v1 → identity/,
    );
  });
});

// ---------------------------------------------------------------------------
// Through a real client and database
// ---------------------------------------------------------------------------

const { base, prisma } = makeClient();
const lp = loose(prisma);

beforeEach(async () => {
  await clearDb(base);
});
afterAll(async () => {
  await base.$disconnect();
});

const raw = (id: string, column: string) => rawColumn(base, "Rebuild", column, id);

describe("writes derive every index", () => {
  it("fills the serving and the building index on create, each under its own declaration", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "Ada@Example.com", handle: "ada" } });
    const serving = (await raw(row.id, "emailBidx")) as Uint8Array;
    const building = (await raw(row.id, "emailBidxV2")) as Uint8Array;
    expect(serving).not.toBeNull();
    expect(building).not.toBeNull();
    // 15 bits and 14 bits are both two bytes; the declarations differ
    // in index_id and normalizer, so the values do too.
    expect(Buffer.from(building).equals(Buffer.from(serving))).toBe(false);
    expect(await raw(row.id, "handleBidx")).not.toBeNull();
  });

  it("re-derives every index on update", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "a@example.com" } });
    const s0 = Buffer.from((await raw(row.id, "emailBidx")) as Uint8Array);
    const b0 = Buffer.from((await raw(row.id, "emailBidxV2")) as Uint8Array);
    await lp["rebuild"]!["update"]!({ where: { id: row.id }, data: { email: "b@example.com" } });
    const s1 = Buffer.from((await raw(row.id, "emailBidx")) as Uint8Array);
    const b1 = Buffer.from((await raw(row.id, "emailBidxV2")) as Uint8Array);
    // HMAC under the fixture's fixed key is deterministic, so whether these two
    // values collide at 15 or 14 bits is a property of this file, and they
    // do not: each index must change on its own.
    expect(s1.equals(s0)).toBe(false);
    expect(b1.equals(b0)).toBe(false);
    const found = await loose(makeClient({ fieldMap: switchedMap() }).prisma)["rebuild"]!["findMany"]!({
      where: { email: "b@example.com" },
    });
    expect((found as unknown as unknown[]).length).toBe(1);
  });

  it("sets every index NULL when the source is set NULL (spec §10.2)", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "a@example.com", handle: "h" } });
    await lp["rebuild"]!["update"]!({ where: { id: row.id }, data: { email: null, handle: null } });
    expect(await raw(row.id, "emailBidx")).toBeNull();
    expect(await raw(row.id, "emailBidxV2")).toBeNull();
    expect(await raw(row.id, "handleBidx")).toBeNull();
  });

  it("leaves every index alone when the source is not written", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "a@example.com" } });
    const b0 = await raw(row.id, "emailBidxV2");
    await lp["rebuild"]!["update"]!({ where: { id: row.id }, data: { handle: "h" } });
    expect(Buffer.from((await raw(row.id, "emailBidxV2")) as Uint8Array)).toEqual(
      Buffer.from(b0 as Uint8Array),
    );
  });

  it("refuses a building sibling written by hand", async () => {
    await expect(
      lp["rebuild"]!["create"]!({ data: { email: "a@example.com", emailBidxV2: Buffer.alloc(2) } }),
    ).rejects.toThrow(/emailBidxV2 is a blind-index sibling and is derived, not written/);
  });

  it("strips the building columns from a read", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "a@example.com", handle: "h" } });
    const read = await lp["rebuild"]!["findUnique"]!({ where: { id: row.id } });
    expect(read).toMatchObject({ email: "a@example.com", handle: "h" });
    expect(read).not.toHaveProperty("emailBidxV2");
    expect(read).not.toHaveProperty("handleBidx");
  });
});

describe("lookups use the serving index only", () => {
  it("answers through the serving index while the building one is unfilled", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "Ada@Example.com" } });
    // A row written before the building index was declared: its value is
    // NULL there, the one exception spec §10.2 allows.
    await setColumn(base, "Rebuild", "emailBidxV2", row.id, null);
    const found = await lp["rebuild"]!["findMany"]!({ where: { email: "ada@example.com" } });
    expect((found as unknown as Array<{ id: string }>).map((r) => r.id)).toEqual([row.id]);
  });

  it("measures why a building index must not serve: after an early switch, the unfilled row is missed", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "Ada@Example.com" } });
    await setColumn(base, "Rebuild", "emailBidxV2", row.id, null);
    const early = loose(makeClient({ fieldMap: switchedMap() }).prisma);
    const found = await early["rebuild"]!["findMany"]!({ where: { email: "Ada@Example.com" } });
    // No error, no row: the silent wrong result spec §10.2 forbids, and the
    // reason the switch waits for the reindex job (PROCEDURE.md §13.4).
    expect(found).toEqual([]);
  });

  it("finds the row through the new index after the switch, under the new index's equality", async () => {
    const row = await lp["rebuild"]!["create"]!({ data: { email: "Ada@Example.com" } });
    const after = loose(makeClient({ fieldMap: switchedMap() }).prisma);
    const exact = await after["rebuild"]!["findMany"]!({ where: { email: "Ada@Example.com" } });
    expect((exact as unknown as Array<{ id: string }>).map((r) => r.id)).toEqual([row.id]);
    // The new index declares `identity`, the old one `nfc-casefold-v1`: the
    // switch changes the column's equality (spec §7.5, PROCEDURE.md §13.4).
    const folded = await after["rebuild"]!["findMany"]!({ where: { email: "ada@example.com" } });
    expect(folded).toEqual([]);
    const before = await lp["rebuild"]!["findMany"]!({ where: { email: "ada@example.com" } });
    expect((before as unknown as unknown[]).length).toBe(1);
  });

  it("refuses equality on a column whose only index is building, and says so", async () => {
    await expect(lp["rebuild"]!["findMany"]!({ where: { handle: "h" } })).rejects.toThrow(
      FieldsealNotSupported,
    );
    await expect(lp["rebuild"]!["findMany"]!({ where: { handle: "h" } })).rejects.toThrow(
      /no serving blind index yet[\s\S]*Rebuild\.handleBidx \("exact"\) is declared building[\s\S]*§7\.8/,
    );
    await expect(lp["rebuild"]!["findMany"]!({ where: { handle: { in: ["a", "b"] } } })).rejects.toThrow(
      /no serving blind index yet/,
    );
  });

  it("refuses groupBy by a building index, and serves it by the serving one (#485)", async () => {
    // Rows written before the index was declared hold NULL in its column until
    // the reindex job runs. Two of the four rows below stand for them.
    const rows = [];
    for (const handle of ["ada", "ada", "grace", null]) {
      rows.push(await lp["rebuild"]!["create"]!({ data: { email: "a@example.com", handle } }));
    }
    await setColumn(base, "Rebuild", "handleBidx", rows[0]!.id, null);
    await setColumn(base, "Rebuild", "handleBidx", rows[2]!.id, null);

    // Why: served, the groups read as three rows with no handle where one has
    // none.
    const measured = (await base.rebuild.groupBy({
      by: ["handleBidx"],
      _count: { _all: true },
    } as never)) as unknown as Array<{ handleBidx: Uint8Array | null; _count: { _all: number } }>;
    expect(measured.find((g) => g.handleBidx === null)?._count._all).toBe(3);

    for (const by of [["handleBidx"], "handleBidx", ["emailBidxV2"]]) {
      await expect(
        lp["rebuild"]!["groupBy"]!({ by, _count: { _all: true } } as never),
      ).rejects.toThrow(FieldsealNotSupported);
    }
    await expect(
      lp["rebuild"]!["groupBy"]!({ by: ["handleBidx"], _count: { _all: true } } as never),
    ).rejects.toThrow(/declared building[\s\S]*§7\.8[\s\S]*reindex job/);
    // exposeIndexColumns does not lift it: the key was served there before.
    const { base: b2, prisma: exposed } = makeClient({ exposeIndexColumns: true });
    await expect(
      loose(exposed)["rebuild"]!["groupBy"]!({ by: ["handleBidx"], _count: { _all: true } } as never),
    ).rejects.toThrow(/declared building/);
    await b2.$disconnect();

    const serving = (await lp["rebuild"]!["groupBy"]!({
      by: ["emailBidx"],
      _count: { _all: true },
    } as never)) as unknown as Array<{ emailBidx?: Uint8Array; _count: { _all: number } }>;
    expect(serving).toHaveLength(1);
    expect(serving[0]).toHaveProperty("emailBidx");
    expect(serving[0]!._count._all).toBe(4);
  });

  it("does not claim a bucket on a building-only column under NOT", async () => {
    await expect(
      lp["rebuild"]!["findMany"]!({ where: { NOT: { handle: "h" } } }),
    ).rejects.toThrow(/no serving blind index[\s\S]*still building/);
  });

  it("refuses a filter that names a building sibling directly", async () => {
    await expect(
      lp["rebuild"]!["findMany"]!({ where: { emailBidxV2: Buffer.alloc(2) } }),
    ).rejects.toThrow(/emailBidxV2 is a blind-index sibling column and cannot be filtered on directly/);
  });

  it("keeps IS NULL exact on the source", async () => {
    const a = await lp["rebuild"]!["create"]!({ data: { handle: "h" } });
    await lp["rebuild"]!["create"]!({ data: { email: "x@example.com" } });
    const nulls = await lp["rebuild"]!["findMany"]!({ where: { email: null } });
    expect((nulls as unknown as Array<{ id: string }>).map((r) => r.id)).toEqual([a.id]);
  });
});

describe("configuration error type", () => {
  it("is a FieldsealConfigurationError", () => {
    expect(() =>
      resolve(model([enc(), idx("aBidx", "exact"), idx("bBidx", "exact-v2")])),
    ).toThrow(FieldsealConfigurationError);
  });
});
