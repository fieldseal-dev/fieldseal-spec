/**
 * The declaration lockfile's pure logic (#317): build, parse, compare, render.
 * The end-to-end behaviour through a real `prisma generate` is in
 * `generator.test.ts`.
 */

import { describe, expect, it } from "vitest";

import type { FieldInput, ModelInput } from "../src/declarations.ts";
import { buildFieldMap } from "../src/generator/emit.ts";
import {
  buildLock,
  compareLocks,
  type IndexLockEntry,
  type Lock,
  parseLock,
  reconcileLock,
  renderLock,
  renderRefusals,
  suiteText,
} from "../src/generator/lock.ts";

const TABLE = "018f3c2e-0000-7000-8000-0000000000aa";
const COL = "018f3c2e-0000-7000-8000-000000000001";
const COL2 = "018f3c2e-0000-7000-8000-000000000002";
const SCHEMA = "schema.prisma";

interface Opts {
  tableUuid?: string;
  columnUuid?: string;
  as?: string;
  storage?: "binary" | "base64";
  tenantBound?: boolean;
  indexId?: string;
  idf?: string;
  normalize?: string;
  truncateBits?: number;
  suiteId?: string;
  argon?: [number, number];
  projectedPopulation?: number;
  onUnindexable?: string;
  /** Prisma names and physical mappings */
  modelName?: string;
  tableMap?: string | null;
  emailName?: string;
  emailMap?: string | null;
  bidxName?: string;
  bidxMap?: string | null;
  noIndex?: boolean;
}

function model(o: Opts = {}): ModelInput {
  const storage = o.storage ?? "binary";
  const emailName = o.emailName ?? "email";
  const bidxName = o.bidxName ?? "emailBidx";
  const enc =
    `@fieldseal(encrypted, column_uuid: "${o.columnUuid ?? COL}"` +
    `${storage === "base64" ? ', storage: "base64"' : ""}` +
    `${o.as !== undefined ? `, as: "${o.as}"` : ""}` +
    `${o.tenantBound === true ? ", tenant_bound" : ""})`;
  const idf = o.idf ?? "hmac-sha512";
  const idx =
    `@fieldseal(index: "${emailName}", index_id: "${o.indexId ?? "exact"}", ` +
    `suite_id: "${o.suiteId ?? "0xFF01"}", idf: "${idf}", ` +
    `normalize: "${o.normalize ?? "nfc-casefold-v1"}", truncate_bits: ${String(o.truncateBits ?? 15)}, ` +
    `projected_population: ${String(o.projectedPopulation ?? 100000)}` +
    `${o.onUnindexable !== undefined ? `, on_unindexable: "${o.onUnindexable}"` : ""}` +
    `${o.argon !== undefined ? `, argon2_time_cost: ${String(o.argon[0])}, argon2_memory_kib: ${String(o.argon[1])}` : ""})`;
  const f = (name: string, type: string, extra: Partial<FieldInput>): FieldInput => ({
    name, type, kind: "scalar", isList: false, isRequired: true, ...extra,
  });
  return {
    name: o.modelName ?? "Patient",
    dbName: o.tableMap ?? null,
    documentation: `@fieldseal(table_uuid: "${o.tableUuid ?? TABLE}")`,
    fields: [
      f("id", "String", { isId: true }),
      f(emailName, storage === "base64" ? "String" : "Bytes", {
        documentation: enc,
        dbName: o.emailMap ?? null,
      }),
      ...(o.noIndex === true
        ? []
        : [f(bidxName, "Bytes", { isRequired: false, documentation: idx, dbName: o.bidxMap ?? null })]),
    ],
  };
}

function lockOf(o: Opts = {}) {
  const m = model(o);
  return buildLock({ models: [m] }, buildFieldMap({ models: [m] }, "test"), SCHEMA);
}

/**
 * Patient's lock with an encrypted `phone` column beside email, and with the
 * email index's entry changed by `bidx` (a repoint, for #342).
 */
function withPhone(
  base: Lock,
  phone: { columnUuid: string; tenantBound?: boolean },
  bidx: Partial<IndexLockEntry> = {},
): Lock {
  const col = base.tables["Patient"]!.columns;
  const index = col["emailBidx"]! as IndexLockEntry;
  return {
    ...base,
    tables: {
      Patient: {
        tableUuid: TABLE,
        columns: {
          ...col,
          emailBidx: { ...index, ...bidx },
          phone: {
            kind: "encrypted", columnUuid: phone.columnUuid, valueType: "string",
            storage: "binary", tenantBound: phone.tenantBound ?? false,
          },
        },
      },
    },
  };
}

/** `lock` with a second encrypted column in `table`. */
function withPhoneIn(lock: Lock, table: string): Lock {
  const t = lock.tables[table]!;
  return {
    ...lock,
    tables: {
      [table]: {
        ...t,
        columns: {
          ...t.columns,
          phone: {
            kind: "encrypted", columnUuid: COL2, valueType: "string",
            storage: "binary", tenantBound: false,
          },
        },
      },
    },
  };
}

/** Refusal attributes of old -> new. */
function refused(a: Opts, b: Opts): string[] {
  const { lock: old } = lockOf(a);
  const next = lockOf(b);
  return compareLocks(old, next.lock, next.origins).map((r) => r.attribute);
}

describe("buildLock", () => {
  it("keys by physical names and stores the compared attributes only", () => {
    const { lock } = lockOf({ tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx" });
    expect(lock).toEqual({
      version: 1,
      schema: SCHEMA,
      tables: {
        patients: {
          tableUuid: TABLE,
          columns: {
            email_bidx: {
              kind: "index", source: "email_enc", sourceColumnUuid: COL, sourceTenantBound: false,
              indexId: "exact", suiteId: 0xff01,
              idf: "hmac-sha512", normalize: "nfc-casefold-v1", truncateBits: 15,
            },
            email_enc: {
              kind: "encrypted", columnUuid: COL, valueType: "string",
              storage: "binary", tenantBound: false,
            },
          },
        },
      },
    });
  });

  it("falls back to the Prisma names when nothing is mapped", () => {
    expect(Object.keys(lockOf().lock.tables)).toEqual(["Patient"]);
    expect(Object.keys(lockOf().lock.tables["Patient"]!.columns)).toEqual(["email", "emailBidx"]);
  });

  it("omits models that declare nothing", () => {
    const bare: ModelInput = {
      name: "Plain",
      fields: [{ name: "id", type: "String", kind: "scalar", isList: false, isRequired: true, isId: true }],
    };
    const lock = buildLock({ models: [bare] }, buildFieldMap({ models: [bare] }, "t"), SCHEMA).lock;
    expect(lock.tables).toEqual({});
  });

  it("records the spec §7.3 minima when an argon2id index states no cost, and no cost under hmac", () => {
    expect(lockOf({ idf: "argon2id" }).lock.tables["Patient"]!.columns["emailBidx"]).toMatchObject({
      argon2: { timeCost: 3, memoryKib: 32768 },
    });
    expect(lockOf().lock.tables["Patient"]!.columns["emailBidx"]).not.toHaveProperty("argon2");
  });

  it("keys a table by its database schema too under multiSchema", () => {
    const a = { ...model({ tableMap: "users" }), schema: "auth" };
    const b = { ...model({ modelName: "Billing", tableMap: "users" }), schema: "billing" };
    const { lock } = buildLock({ models: [a, b] }, buildFieldMap({ models: [a, b] }, "t"), SCHEMA);
    expect(Object.keys(lock.tables)).toEqual(["auth.users", "billing.users"]);
  });

  it("refuses two models on one physical table rather than letting one overwrite the other", () => {
    const a = model({ tableMap: "users" });
    const b = model({ modelName: "Other", tableMap: "users" });
    expect(() => buildLock({ models: [a, b] }, buildFieldMap({ models: [a, b] }, "t"), SCHEMA)).toThrow(
      /both map to the table users/,
    );
  });

  it("records the Argon2 cost as declared", () => {
    const { lock } = lockOf({ idf: "argon2id", argon: [3, 65536] });
    expect(lock.tables["Patient"]!.columns["emailBidx"]).toMatchObject({
      argon2: { timeCost: 3, memoryKib: 65536 },
    });
  });
});

describe("renderLock", () => {
  it("is stable, ends with a newline, and round-trips through parseLock", () => {
    const { lock } = lockOf({ idf: "argon2id", argon: [3, 65536] });
    const text = renderLock(lock);
    expect(text.endsWith("}\n")).toBe(true);
    expect(renderLock(lockOf({ idf: "argon2id", argon: [3, 65536] }).lock)).toBe(text);
    expect(renderLock(parseLock(text, "x"))).toBe(text);
  });

  it("sorts tables and columns", () => {
    const a = model({ modelName: "Zed" });
    const b = model({ modelName: "Alpha", emailName: "zmail", bidxName: "abidx" });
    const map = buildFieldMap({ models: [a, b] }, "t");
    const { lock } = buildLock({ models: [a, b] }, map, SCHEMA);
    expect(Object.keys(lock.tables)).toEqual(["Alpha", "Zed"]);
    expect(Object.keys(lock.tables["Alpha"]!.columns)).toEqual(["abidx", "zmail"]);
  });

  it("does not change when only unlisted attributes do", () => {
    const base = renderLock(lockOf().lock);
    expect(renderLock(lockOf({ projectedPopulation: 500000 }).lock)).toBe(base);
    expect(renderLock(lockOf({ onUnindexable: "bucket" }).lock)).toBe(base);
  });
});

describe("compareLocks: refused", () => {
  it.each<[string, Opts, string]>([
    ["column_uuid", { columnUuid: "018f3c2e-0000-7000-8000-000000000002" }, "column_uuid"],
    ["value type", { as: "int" }, "as"],
    ["storage", { storage: "base64" }, "storage"],
    ["tenant_bound", { tenantBound: true }, "tenant_bound"],
    ["table_uuid", { tableUuid: "018f3c2e-0000-7000-8000-0000000000bb" }, "table_uuid"],
    ["index_id", { indexId: "other" }, "index_id"],
    ["idf", { idf: "argon2id" }, "idf"],
    ["normalize", { normalize: "identity" }, "normalize"],
    ["truncate_bits", { truncateBits: 12 }, "truncate_bits"],
    ["suite_id", { suiteId: "0xFF02" }, "suite_id"],
  ])("%s", (_n, change, attribute) => {
    expect(refused({}, change)).toContain(attribute);
  });

  it("refuses the Argon2 cost only when both sides are argon2id", () => {
    const base: Opts = { idf: "argon2id", argon: [3, 65536] };
    expect(refused(base, { ...base, argon: [4, 65536] })).toEqual(["argon2_time_cost"]);
    expect(refused(base, { ...base, argon: [3, 131072] })).toEqual(["argon2_memory_kib"]);
    // unstated is the spec §7.3 minima: stating them is no change, raising one is
    expect(refused({ idf: "argon2id" }, { idf: "argon2id", argon: [3, 32768] })).toEqual([]);
    expect(refused({ idf: "argon2id" }, base)).toEqual(["argon2_memory_kib"]);
    // a changed idf is reported alone, not with a cost it no longer has
    expect(refused({ idf: "hmac-sha512" }, base)).toEqual(["idf"]);
    expect(refused(base, { idf: "hmac-sha512" })).toEqual(["idf"]);
  });

  it("refuses an index whose source changes identity, alongside the source", () => {
    expect(refused({}, { columnUuid: COL2 })).toEqual(["column_uuid", "index (the source's column_uuid)"]);
    expect(refused({}, { tenantBound: true })).toEqual([
      "tenant_bound", "index (the source's tenant_bound)",
    ]);
  });

  it("refuses an index repointed to another encrypted column", () => {
    const old = lockOf();
    const next = lockOf();
    const col = next.lock.tables["Patient"]!.columns;
    const bidx = col["emailBidx"]! as IndexLockEntry;
    const repointed: Lock = {
      version: 1, schema: SCHEMA,
      tables: {
        Patient: {
          tableUuid: TABLE,
          columns: { ...col, emailBidx: { ...bidx, source: "phone", sourceColumnUuid: COL2 } },
        },
      },
    };
    const r = compareLocks(old.lock, repointed, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["index (the source's column_uuid)"]);
    expect(r[0]).toMatchObject({ before: `${COL} (email)`, after: `${COL2} (phone)` });
  });

  it("refuses removing the encrypted declaration from a column that is still there", () => {
    const old = lockOf();
    const m = model();
    const plain: ModelInput = {
      ...m,
      fields: m.fields
        .map((f) => (f.name === "email" ? { ...f, documentation: null } : f))
        .filter((f) => f.name !== "emailBidx"),
    };
    const next = buildLock({ models: [plain] }, buildFieldMap({ models: [plain] }, "t"), SCHEMA);
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["encrypted"]);
    expect(r[0]).toMatchObject({ field: "email", before: "declared", after: "not declared" });
  });

  it("refuses a model whose declarations are all removed while its columns remain", () => {
    const old = lockOf();
    const m = model();
    const bare: ModelInput = {
      ...m,
      documentation: null,
      fields: m.fields.map((f) => ({ ...f, documentation: null })),
    };
    const next = buildLock({ models: [bare] }, buildFieldMap({ models: [bare] }, "t"), SCHEMA);
    expect(next.lock.tables).toEqual({});
    expect(compareLocks(old.lock, next.lock, next.origins).map((x) => x.attribute)).toEqual(["encrypted"]);
  });

  it("refuses a kind change on the same physical column", () => {
    const old = lockOf();
    const next = lockOf();
    const col = next.lock.tables["Patient"]!.columns;
    const swapped: Lock = {
      version: 1,
      schema: SCHEMA,
      tables: {
        Patient: { tableUuid: TABLE, columns: { ...col, emailBidx: col["email"]! } },
      },
    };
    const r = compareLocks(old.lock, swapped, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["kind"]);
    expect(r[0]!.before).toBe("index");
  });

  it("reports several refusals together, naming model, field and physical names", () => {
    const old = lockOf({ tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx" });
    const m = model({
      tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx",
      columnUuid: COL2, indexId: "other", suiteId: "0xFF02",
    });
    const next = buildLock({ models: [m] }, buildFieldMap({ models: [m] }, "t"), SCHEMA);
    let msg = "";
    try {
      reconcileLock(renderLock(old.lock), next.lock, next.origins, "fieldseal.lock.json");
    } catch (e) {
      msg = (e as Error).message;
    }
    expect(msg).toContain("4 declaration change(s) refused");
    expect(msg).toContain("index (the source's column_uuid) changed");
    expect(msg).toContain("Patient.email (patients.email_enc): column_uuid changed");
    expect(msg).toContain("Patient.emailBidx (patients.email_bidx): index_id changed exact → other");
    expect(msg).toContain("suite_id changed 0xff01 → 0xff02");
    expect(msg).toContain('delete tables["patients"].columns["email_bidx"] from fieldseal.lock.json');
    expect(msg).not.toContain("does not exist yet");
    // index_id and suite_id are in the §7.2 context; idf, normalize and the
    // truncation length are §7.8's own list
    expect(msg).toMatch(/index_id changed exact → other\n {2}Why: spec §7\.2/);
    expect(msg).toContain("§6.1");
  });
});

describe("renderRefusals: the route (#329)", () => {
  const indexRefusal = {
    model: "Patient", field: "emailBidx", table: "patients", column: "email_bidx",
    attribute: "normalize", before: "nfc-casefold-v1", after: "identity",
    why: "spec §7.8", index: true,
  };
  const identityRefusal = {
    model: "Patient", field: "email", table: "patients", column: "email_enc",
    attribute: "column_uuid", before: COL, after: COL2, why: "spec §7.2", index: false,
  };

  it("names the rebuild for a changed index, and what Prisma cannot do of it", () => {
    const msg = renderRefusals([indexRefusal], "fieldseal.lock.json");
    expect(msg).not.toContain("does not exist yet");
    expect(msg).toContain(
      "A declaration changed under the same index_id is never the route: the index_id " +
        "names one declaration (spec §7.8) and is part of the index key's derivation " +
        "context (§7.2).",
    );
    expect(msg).toContain(
      "The route is a new index sibling beside the old one, under a new index_id and " +
        "declared `building`, which every write derives while the old one keeps serving " +
        "lookups (tools/backfill/PROCEDURE.md §13; docs/13 §1.1, " +
        "https://github.com/fieldseal-dev/fieldseal-spec/issues/330).",
    );
    expect(msg).toContain(
      "Fill it for the rows written before with a reindex run: this package's " +
        "`fieldseal-prisma-backfill reindex MODEL --target FIELD=INDEX_ID`, or another " +
        "frontend's over the same database, such as the Django adapter's " +
        "`manage.py fieldseal_backfill reindex`.",
    );
    expect(msg).toContain(
      "Only once all four conditions of tools/backfill/PROCEDURE.md §13.4 hold, switch: " +
        "drop `building` from the new sibling, and delete the old one or mark it `building`.",
    );
    expect(msg).not.toContain("re-encrypted by other means, or the data moved");
    expect(msg).not.toContain("the reindex route does not repair them");
  });

  it("names no reindex route for an index whose source changed identity (#329 review)", () => {
    // compareLocks refuses both: the source's column_uuid, and the index's
    // record of it. The index half is not the sibling route's case.
    const old = lockOf();
    const next = buildLock({ models: [model({ columnUuid: COL2 })] },
      buildFieldMap({ models: [model({ columnUuid: COL2 })] }, "t"), SCHEMA);
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["column_uuid", "index (the source's column_uuid)"]);
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).not.toContain("never the route");
    expect(msg).not.toContain("§13.4");
    expect(msg).not.toContain("keeps serving lookups");
    const identity = msg.indexOf("re-encrypted by other means, or the data moved");
    const note = msg.indexOf(
      "An index whose source column's identity changed is derived under the source's " +
        "column_uuid and tenant (spec §7.2), so its stored values go stale with the " +
        "source's, and the reindex route does not repair them",
    );
    expect(identity).toBeGreaterThan(-1);
    expect(note).toBeGreaterThan(identity);
    expect(msg).toContain("reads each source value under the new identity (§13.3)");
  });

  it("names no route for an index whose source and own declaration both changed (#340 re-review)", () => {
    // column_uuid and index_id in one edit: the index_id refusal is the
    // index's own, but the index is still stale with its source.
    const old = lockOf();
    const next = lockOf({ columnUuid: COL2, indexId: "other" });
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => x.attribute)).toEqual([
      "column_uuid", "index (the source's column_uuid)", "index_id",
    ]);
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).not.toContain("never the route");
    expect(msg).not.toContain("§13.4");
    expect(msg).toContain("the reindex route does not repair them");
  });

  it("names the sibling route for another index beside a stale one (#340 re-review)", () => {
    // Patient's source changed identity; Doctor's index changed normalize.
    const other = (o: Opts) =>
      model({
        modelName: "Doctor", tableUuid: "018f3c2e-0000-7000-8000-0000000000bb",
        columnUuid: "018f3c2e-0000-7000-8000-000000000003", ...o,
      });
    const build = (ms: ModelInput[]) => buildLock({ models: ms }, buildFieldMap({ models: ms }, "t"), SCHEMA);
    const old = build([model(), other({})]);
    const next = build([model({ columnUuid: COL2 }), other({ normalize: "identity" })]);
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => `${x.model}:${x.attribute}`)).toEqual([
      "Doctor:normalize", "Patient:column_uuid", "Patient:index (the source's column_uuid)",
    ]);
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).toContain("never the route");
    expect(msg).toContain("§13.4");
    expect(msg).toContain("the reindex route does not repair them");
  });

  it("names no reindex route for an index whose source changed tenant_bound", () => {
    const old = lockOf();
    const next = lockOf({ tenantBound: true });
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["tenant_bound", "index (the source's tenant_bound)"]);
    expect(r[1]!.sourceIdentity).toBe(true);
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).not.toContain("never the route");
    expect(msg).toContain("the reindex route does not repair them");
  });

  it("still names the sibling route for an index repointed to another source", () => {
    // phone was in the old lock under the identity the index now records.
    const old = withPhone(lockOf().lock, { columnUuid: COL2 });
    const next = lockOf();
    const repointed = withPhone(next.lock, { columnUuid: COL2 }, { source: "phone", sourceColumnUuid: COL2 });
    const r = compareLocks(old, repointed, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["index (the source's column_uuid)"]);
    expect(r[0]).toMatchObject({ repoint: true });
    expect(r[0]!.sourceIdentity).toBeUndefined();
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).toContain("never the route");
    expect(msg).not.toContain("the reindex route does not repair them");
  });

  it("keeps a repointed index's old index on its old source (#342)", () => {
    // The old index is the old source's own, not a sibling to delete or mark
    // building: as Django says for a repointed EncryptedIndex (#340).
    const old = withPhone(lockOf().lock, { columnUuid: COL2 });
    const next = lockOf();
    const repointed = withPhone(next.lock, { columnUuid: COL2 }, { source: "phone", sourceColumnUuid: COL2 });
    const msg = renderRefusals(compareLocks(old, repointed, next.origins), "fieldseal.lock.json");
    expect(msg).toContain("§13.4 hold, switch: drop `building` from the new index.");
    expect(msg).not.toContain("delete the old one or mark it `building`");
    // Nothing need serve the new source's lookups meanwhile (#344 review).
    expect(msg).toContain(
      "The route is a new index, under a new index_id and declared `building`, which " +
        "every write derives (tools/backfill/PROCEDURE.md §13;",
    );
    expect(msg).not.toContain("sibling beside the old one");
    expect(msg).toContain(
      "For an index repointed at another source, the new index is declared over that " +
        "source, and the old index is not its sibling: it belongs to the old source, which " +
        "keeps it for as long as it needs equality, and its declaration and column go once " +
        "it does not.",
    );
  });

  it("names both retire steps for a repoint beside an ordinary index change (#342)", () => {
    const old = withPhone(lockOf().lock, { columnUuid: COL2 });
    const next = lockOf();
    const repointed = withPhone(next.lock, { columnUuid: COL2 }, { source: "phone", sourceColumnUuid: COL2 });
    const indexRefusal = {
      model: "Doctor", field: "emailBidx", table: "Doctor", column: "emailBidx",
      attribute: "normalize", before: "nfc-casefold-v1", after: "identity",
      why: "spec §7.8", index: true,
    };
    const r = [indexRefusal, ...compareLocks(old, repointed, next.origins)];
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).toContain(
      "switch: drop `building` from the new sibling, and delete the old one or mark it `building`.",
    );
    expect(msg).toContain("it belongs to the old source, which keeps it for as long as it needs equality");
  });

  it("reads a source renamed with a new column_uuid as stale, not as a repoint (#342)", () => {
    // @map changed and column_uuid changed in one edit: the lock sees the
    // email column removed and email_address added, so the index's refusal is
    // the only one, and reindex would read the old values under the new
    // identity (PROCEDURE §13.3).
    const old = lockOf();
    const next = lockOf({ emailMap: "email_address", columnUuid: COL2 });
    const r = compareLocks(old.lock, next.lock, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["index (the source's column_uuid)"]);
    expect(r[0]).toMatchObject({ sourceIdentity: true, movedSource: true });
    expect(r[0]!.repoint).toBeUndefined();
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).not.toContain("never the route");
    // The sibling route's switch step is not named; the moved-source sentence
    // names §13.4 only for a source whose identity did not change.
    expect(msg).not.toContain("§13.4 hold, switch");
    expect(msg).not.toContain("repointed at another source");
    expect(msg).toContain("the reindex route does not repair them");
    expect(msg).toContain(
      "An index moved to a source the lock did not record under that identity reads " +
        "the same way, since the lock is keyed by physical name and cannot tell a column " +
        "renamed or added in this edit from one whose identity changed (docs/13 §1)",
    );
  });

  it("names the route for a repoint at a source renamed with its identity kept (#344 review)", () => {
    // phone was phone_old under COL2; the index moves to phone, still COL2.
    // The lock cannot tell the rename from a new column, so it refuses with
    // the stale note, which must not tell the operator to re-encrypt.
    const old = lockOf();
    const base = old.lock.tables["Patient"]!.columns;
    const was: Lock = {
      ...old.lock,
      tables: {
        Patient: {
          tableUuid: TABLE,
          columns: {
            ...base,
            phone_old: {
              kind: "encrypted", columnUuid: COL2, valueType: "string",
              storage: "binary", tenantBound: false,
            },
          },
        },
      },
    };
    const next = lockOf();
    const repointed = withPhone(next.lock, { columnUuid: COL2 }, { source: "phone", sourceColumnUuid: COL2 });
    const r = compareLocks(was, repointed, next.origins);
    expect(r.map((x) => x.attribute)).toEqual(["index (the source's column_uuid)"]);
    expect(r[0]).toMatchObject({ sourceIdentity: true, movedSource: true });
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).toContain("or an index repointed at a column renamed or added in this edit");
    expect(msg).toContain(
      "If that column's identity did not change, its values are not stale and nothing " +
        "needs re-encrypting: the route is a new index over it, under a new index_id and " +
        "declared `building`, filled by a reindex run and switched once " +
        "tools/backfill/PROCEDURE.md §13.4 holds, and the old index stays the old " +
        "source's own. Taken that way, the edit leaves the index's recorded entry as it " +
        "was, so there is no entry to delete.",
    );
  });

  it("reads a source renamed with a new tenant_bound as stale (#342)", () => {
    const old = lockOf();
    const next = lockOf({ emailMap: "email_address", tenantBound: true });
    const r = compareLocks(old.lock, next.lock, next.origins);
    // The column_uuid says it is the same column, so its own change is refused
    // too, and the index's source has not moved (#578).
    expect(r.map((x) => x.attribute)).toEqual(["tenant_bound", "index (the source's tenant_bound)"]);
    expect(r[0]).toMatchObject({ column: "email", renamedTo: "Patient.email_address" });
    expect(r[1]).toMatchObject({ sourceIdentity: true });
    expect(r[1]!.movedSource).toBeUndefined();
    expect(renderRefusals(r, "fieldseal.lock.json")).not.toContain("never the route");
  });

  it.each<[string, { columnUuid: string; tenantBound?: boolean }]>([
    ["column_uuid changed in the same edit", { columnUuid: "018f3c2e-0000-7000-8000-000000000004" }],
    ["tenant_bound differs from the index's record", { columnUuid: COL2, tenantBound: true }],
  ])("reads a repoint as stale when the new source's old entry does not match: %s (#342)", (_n, was) => {
    const old = withPhone(lockOf().lock, was);
    const next = lockOf();
    const repointed = withPhone(next.lock, { columnUuid: COL2 }, { source: "phone", sourceColumnUuid: COL2 });
    const r = compareLocks(old, repointed, next.origins).filter((x) => x.column === "emailBidx");
    expect(r.length).toBeGreaterThan(0);
    for (const x of r) expect(x).toMatchObject({ sourceIdentity: true, movedSource: true });
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).not.toContain("never the route");
    expect(msg).toContain("the reindex route does not repair them");
  });

  it("names neither route where it does not apply", () => {
    const msg = renderRefusals([identityRefusal], "fieldseal.lock.json");
    expect(msg).toContain("re-encrypted by other means, or the data moved");
    expect(msg).not.toContain("§13.4");
    expect(msg).not.toContain("never the route");
  });
});

describe("compareLocks: a rename in the same edit (#578)", () => {
  // Before #578 a renamed table read as one removed and another added, and
  // every one of these passed.
  const from: Opts = { tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx" };
  const RENAMES: Record<string, Opts> = {
    "the table": { ...from, tableMap: "clients" },
    "the table, through the model's name": { ...from, tableMap: null, modelName: "Client" },
    "the table and its columns": { tableMap: "clients", emailMap: "mail", bidxMap: "mail_bidx" },
    "the index column": { ...from, bidxMap: "mail_bidx" },
  };
  const DERIVATION: [string, Opts][] = [
    ["truncate_bits", { truncateBits: 14 }],
    ["normalize", { normalize: "identity" }],
    ["suite_id", { suiteId: "0xFF02" }],
    ["idf", { idf: "argon2id" }],
  ];

  for (const [what, to] of Object.entries(RENAMES)) {
    it.each(DERIVATION)(`refuses %s with ${what} renamed`, (attribute, change) => {
      expect(refused(from, { ...to, ...change })).toEqual([attribute]);
    });

    it(`lets ${what} renamed alone through`, () => {
      expect(refused(from, to)).toEqual([]);
      const old = lockOf(from).lock;
      const next = lockOf(to);
      const r = reconcileLock(renderLock(old), next.lock, next.origins, "x");
      expect(r.text).toBe(renderLock(next.lock));
    });
  }

  it("refuses an index_id or an identity changed with the table renamed", () => {
    const to = RENAMES["the table"]!;
    expect(refused(from, { ...to, indexId: "x2" })).toEqual(["index_id"]);
    expect(refused(from, { ...to, as: "bytes" })).toEqual(["as"]);
    expect(refused(from, { ...to, tableUuid: "018f3c2e-0000-7000-8000-0000000000ab" })).toEqual(["table_uuid"]);
    expect(refused(from, { ...to, tenantBound: true }).sort()).toEqual([
      "index (the source's tenant_bound)", "tenant_bound",
    ]);
    expect(refused(from, { ...to, columnUuid: COL2 }).sort()).toEqual([
      "column_uuid", "index (the source's column_uuid)",
    ]);
  });

  it("refuses an identity changed with the encrypted column renamed, index or not", () => {
    const to: Opts = { ...from, emailMap: "mail" };
    expect(refused({ ...from, noIndex: true }, { ...to, noIndex: true, as: "bytes" })).toEqual(["as"]);
    expect(refused(from, { ...to, tenantBound: true })).toContain("tenant_bound");
  });

  it("refuses a declaration removed with the table renamed", () => {
    // The model needs another declared column, or it leaves the lock.
    const old = lockOf(from);
    const was = withPhoneIn(old.lock, "patients");
    const next = lockOf({ ...RENAMES["the table"], noIndex: true });
    const now = withPhoneIn(next.lock, "clients");
    delete (now.tables["clients"]!.columns as Record<string, unknown>)["email_enc"];
    expect(compareLocks(was, now, next.origins).map((r) => [r.attribute, r.renamedTo])).toEqual([
      ["encrypted", "clients.email_enc"],
    ]);
  });

  it("matches by column_uuid where a table_uuid is not declared on both sides", () => {
    const old = lockOf(from).lock;
    const none: Lock = {
      ...old,
      tables: { patients: { ...old.tables["patients"]!, tableUuid: null } },
    };
    const next = lockOf({ ...RENAMES["the table"], truncateBits: 14 });
    expect(compareLocks(none, next.lock, next.origins).map((r) => r.attribute)).toEqual(["truncate_bits"]);
  });

  it("names both places, and the entry to delete accepts it", () => {
    const old = lockOf(from).lock;
    const next = lockOf({ ...RENAMES["the table"], truncateBits: 14 });
    const r = compareLocks(old, next.lock, next.origins);
    const msg = renderRefusals(r, "fieldseal.lock.json");
    expect(msg).toContain(
      "Patient.emailBidx (patients.email_bidx, now clients.email_bidx): truncate_bits changed 15 → 14",
    );
    expect(msg).toContain('delete tables["patients"].columns["email_bidx"]');
    delete (old.tables["patients"]!.columns as Record<string, unknown>)["email_bidx"];
    expect(compareLocks(old, next.lock, next.origins)).toEqual([]);
  });

  it("does not take a new table for a renamed one", () => {
    // The old table is still in the schema.
    const a = model(from);
    const b = model({
      ...from, modelName: "Client", tableMap: "clients", columnUuid: COL2,
      tableUuid: "018f3c2e-0000-7000-8000-0000000000ab", truncateBits: 14,
    });
    const both = buildLock({ models: [a, b] }, buildFieldMap({ models: [a, b] }, "t"), SCHEMA);
    expect(compareLocks(lockOf(from).lock, both.lock, both.origins)).toEqual([]);
    // The old table is gone, and the new one shares no identity with it.
    const only = buildLock({ models: [b] }, buildFieldMap({ models: [b] }, "t"), SCHEMA);
    expect(compareLocks(lockOf(from).lock, only.lock, only.origins)).toEqual([]);
  });

  it("does not take a new index beside a removed one for a renamed one", () => {
    // PROCEDURE §13.4's switch: the old sibling and its column go, the new one,
    // under its own index_id, stays.
    expect(refused(from, { ...from, bidxMap: "email_bidx_v2", indexId: "exact-v2", truncateBits: 14 })).toEqual([]);
  });
});

describe("compareLocks: let through", () => {
  it.each<[string, Opts]>([
    ["projected_population", { projectedPopulation: 5 }],
    ["on_unindexable", { onUnindexable: "bucket" }],
    ["a Prisma field rename keeping @map", { emailName: "mail", bidxName: "mailBidx" }],
    ["a model rename keeping @@map", { modelName: "Person" }],
  ])("%s", (_n, change) => {
    const base: Opts = { tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx" };
    expect(refused(base, { ...base, ...change })).toEqual([]);
  });

  it("lets a renamed source field through when its @map is kept", () => {
    const base: Opts = { emailMap: "email_enc" };
    expect(refused(base, { ...base, emailName: "mail" })).toEqual([]);
  });

  it("lets a physical rename of the source through: the index's key does not depend on the name", () => {
    expect(refused({ emailMap: "email_enc" }, { emailMap: "email_address" })).toEqual([]);
    expect(refused({}, { emailName: "mail", bidxName: "mailBidx" })).toEqual([]);
  });

  it("lets an index declaration be removed while its column remains", () => {
    const old = lockOf();
    const m = model();
    const unindexed: ModelInput = {
      ...m,
      fields: m.fields.map((f) => (f.name === "emailBidx" ? { ...f, documentation: null } : f)),
    };
    const next = buildLock({ models: [unindexed] }, buildFieldMap({ models: [unindexed] }, "t"), SCHEMA);
    expect(compareLocks(old.lock, next.lock, next.origins)).toEqual([]);
  });

  it("finds no inherited Object.prototype member under a physical name", () => {
    const entry = lockOf().lock.tables["Patient"]!;
    const odd = JSON.parse(
      JSON.stringify({ version: 1, schema: SCHEMA, tables: { constructor: entry, toString: entry } }),
    ) as Lock;
    const empty: Lock = { version: 1, schema: SCHEMA, tables: {} };
    expect(compareLocks(odd, empty, {})).toEqual([]);
    expect(compareLocks(empty, odd, {})).toEqual([]);
    const parsed = parseLock(
      '{"version":1,"schema":"s","tables":{"__proto__":{"tableUuid":null,"columns":{}}}}',
      "x",
    );
    expect(Object.keys(parsed.tables)).toEqual(["__proto__"]);
  });

  it("lets a column be added or removed", () => {
    const withIndex = lockOf();
    const without = lockOf({ noIndex: true });
    expect(compareLocks(withIndex.lock, without.lock, without.origins)).toEqual([]);
    expect(compareLocks(without.lock, withIndex.lock, withIndex.origins)).toEqual([]);
    expect(compareLocks(withIndex.lock, { version: 1, schema: SCHEMA, tables: {} }, {})).toEqual([]);
  });

  it("lets table_uuid go null -> value and value -> null", () => {
    const { lock } = lockOf();
    const nul: Lock = {
      version: 1, schema: SCHEMA,
      tables: { Patient: { tableUuid: null, columns: lock.tables["Patient"]!.columns } },
    };
    expect(compareLocks(nul, lock, {})).toEqual([]);
    expect(compareLocks(lock, nul, {})).toEqual([]);
  });
});

describe("parseLock: fail closed", () => {
  const good = renderLock(lockOf().lock);
  const mutate = (f: (o: any) => void): string => {
    const o = JSON.parse(good);
    f(o);
    return JSON.stringify(o);
  };
  it.each<[string, string]>([
    ["unparseable JSON", "{not json"],
    ["empty file", ""],
    ["not an object", "[]"],
    ["wrong version", mutate((o) => (o.version = 2))],
    ["missing version", mutate((o) => delete o.version)],
    ["unknown top-level key", mutate((o) => (o.extra = 1))],
    ["tables not an object", mutate((o) => (o.tables = []))],
    ["table not an object", mutate((o) => (o.tables.Patient = 1))],
    ["table with unknown key", mutate((o) => (o.tables.Patient.x = 1))],
    ["bad tableUuid", mutate((o) => (o.tables.Patient.tableUuid = 5))],
    ["unknown kind", mutate((o) => (o.tables.Patient.columns.email.kind = "plain"))],
    ["missing attribute", mutate((o) => delete o.tables.Patient.columns.email.columnUuid)],
    ["wrong attribute type", mutate((o) => (o.tables.Patient.columns.email.tenantBound = "no"))],
    ["unknown entry key", mutate((o) => (o.tables.Patient.columns.email.x = 1))],
    ["non-integer suiteId", mutate((o) => (o.tables.Patient.columns.emailBidx.suiteId = "0xff01"))],
    ["bad argon2", mutate((o) => (o.tables.Patient.columns.emailBidx.argon2 = { timeCost: 1 }))],
    [
      "argon2 under hmac",
      mutate((o) => (o.tables.Patient.columns.emailBidx.argon2 = { timeCost: 3, memoryKib: 32768 })),
    ],
    ["missing schema", mutate((o) => delete o.schema)],
    ["missing sourceColumnUuid", mutate((o) => delete o.tables.Patient.columns.emailBidx.sourceColumnUuid)],
  ])("refuses %s", (_n, text) => {
    expect(() => parseLock(text, "fieldseal.lock.json")).toThrow(/malformed/);
  });

  it("is never treated as missing: reconcileLock throws rather than creating", () => {
    expect(() => reconcileLock("garbage", lockOf().lock, {}, "x")).toThrow(/malformed/);
  });
});

describe("reconcileLock", () => {
  it("creates when there is no lockfile, and reports unchanged/updated after", () => {
    const { lock, origins } = lockOf();
    const created = reconcileLock(null, lock, origins, "x");
    expect(created.outcome).toBe("created");
    expect(reconcileLock(created.text, lock, origins, "x")).toEqual({ text: null, outcome: "unchanged" });
    const without = lockOf({ noIndex: true });
    const updated = reconcileLock(created.text, without.lock, without.origins, "x");
    expect(updated.outcome).toBe("updated");
    // The index it lost is kept apart (#579), and nothing else is.
    const gone = lock.tables["Patient"]!.columns["emailBidx"];
    expect(parseLock(updated.text!, "x")).toEqual({
      ...without.lock,
      tables: { Patient: { ...without.lock.tables["Patient"]!, retired: { emailBidx: gone } } },
    });
    expect(updated.summary).toMatch(/^0 added, 1 removed, 0 rewritten; 1 removed index\(es\) recorded under "retired"/);
    expect(reconcileLock(updated.text, without.lock, without.origins, "x").outcome).toBe("unchanged");
  });

  it("treats a lock that differs only in formatting as unchanged, and does not rewrite it", () => {
    const { lock, origins } = lockOf();
    const crlf = renderLock(lock).split("\n").join("\r\n");
    expect(reconcileLock(crlf, lock, origins, "x")).toEqual({ text: null, outcome: "unchanged" });
    const compact = JSON.stringify(JSON.parse(renderLock(lock)));
    expect(reconcileLock(compact, lock, origins, "x")).toEqual({ text: null, outcome: "unchanged" });
  });

  it("refuses a lock that belongs to another schema", () => {
    const { lock, origins } = lockOf();
    const other = renderLock({ ...lock, schema: "other.prisma" });
    expect(() => reconcileLock(other, lock, origins, "x")).toThrow(/belongs to the schema other\.prisma/);
  });
});

describe("reconcileLock: an index removed and declared again (#579)", () => {
  // Before #579 the lock forgot a removed index, so declaring it again passed
  // and every row written in between was missed.
  type Built = ReturnType<typeof lockOf>;
  /** The lock after each of `edits` in turn, the first with no lockfile yet. */
  const after = (...edits: Built[]): string =>
    edits.reduce<string | null>(
      (text, e) => reconcileLock(text, e.lock, e.origins, "x").text ?? text, null)!;
  const refusal = (text: string, e: Built): string => {
    try {
      reconcileLock(text, e.lock, e.origins, "x");
    } catch (err) {
      return (err as Error).message;
    }
    throw new Error("accepted");
  };
  const retired = (text: string): Record<string, string[]> =>
    Object.fromEntries(Object.entries(parseLock(text, "x").tables).map(
      ([t, v]) => [t, Object.keys(v.retired ?? {})]));
  const mapped: Opts = { tableMap: "patients", emailMap: "email_enc", bidxMap: "email_bidx" };
  const removed: Opts = { ...mapped, noIndex: true };

  it.each<[string, Opts]>([
    ["exactly as it was", {}],
    ["under a new index_id, in the same column", { indexId: "exact-v2" }],
    ["with another option changed", { truncateBits: 14 }],
    ["under the same index_id, in another column", { bidxMap: "email_bidx_2" }],
    ["with the table renamed", { tableMap: "clients" }],
    ["with the source column renamed", { emailMap: "mail_enc" }],
  ])("refuses it back %s", (_what, change) => {
    const text = after(lockOf(mapped), lockOf(removed));
    const msg = refusal(text, lockOf({ ...mapped, ...change }));
    expect(msg).toContain("equality lookups would silently miss it");
    expect(msg).toContain('tables["patients"].retired["email_bidx"]');
    expect(msg).toContain("set it to NULL in every row");
    expect(msg).toContain("declare the index `building`");
  });

  it("refuses it back declared `building` too: a reindex never rewrites a present value", () => {
    const text = after(lockOf(mapped), lockOf(removed));
    const m = model(mapped);
    const building: ModelInput = {
      ...m,
      fields: m.fields.map((f) =>
        f.name === "emailBidx"
          ? { ...f, documentation: f.documentation!.replace(/\)$/, ", building)") }
          : f),
    };
    const next = buildLock({ models: [building] }, buildFieldMap({ models: [building] }, "t"), SCHEMA);
    expect(refusal(text, next)).toContain("declared again");
  });

  it("accepts it once its `retired` entry is deleted", () => {
    const text = after(lockOf(mapped), lockOf(removed));
    const doc = JSON.parse(text) as { tables: Record<string, { retired?: object }> };
    delete doc.tables["patients"]!.retired;
    const r = reconcileLock(JSON.stringify(doc), lockOf(mapped).lock, lockOf(mapped).origins, "x");
    expect(r.text).toBe(renderLock(lockOf(mapped).lock));
  });

  it("accepts a new index_id in a new column, and keeps the old one recorded", () => {
    const text = after(lockOf(mapped), lockOf(removed));
    const fresh = lockOf({ ...mapped, indexId: "exact-v2", bidxMap: "email_bidx_2" });
    expect(retired(after(lockOf(mapped), lockOf(removed), fresh))).toEqual({ patients: ["email_bidx"] });
    expect(reconcileLock(text, fresh.lock, fresh.origins, "x").outcome).toBe("updated");
  });

  it("keeps the record through a renamed table and through later edits", () => {
    const clients: Opts = { ...removed, tableMap: "clients" };
    const text = after(lockOf(mapped), lockOf(removed), lockOf(clients));
    expect(retired(text)).toEqual({ clients: ["email_bidx"] });
    expect(refusal(text, lockOf({ ...mapped, tableMap: "clients" }))).toContain(
      'tables["clients"].retired["email_bidx"]');
  });

  it("records an index removed in the same edit as a table rename", () => {
    const text = after(lockOf(mapped), lockOf({ ...removed, tableMap: "clients" }));
    expect(retired(text)).toEqual({ clients: ["email_bidx"] });
  });

  it("records nothing for an index column that was only renamed", () => {
    expect(retired(after(lockOf(mapped), lockOf({ ...mapped, bidxMap: "mail_bidx" })))).toEqual({ patients: [] });
  });

  it("forgets it once the source column goes, whose values a new column does not have", () => {
    const m = model(removed);
    const none: ModelInput = {
      ...m,
      fields: m.fields.filter((f) => f.name !== "email" && f.name !== "emailBidx"),
    };
    const next = buildLock({ models: [none] }, buildFieldMap({ models: [none] }, "t"), SCHEMA);
    const text = after(lockOf(mapped), lockOf(removed), next);
    expect(text).not.toContain("retired");
  });

  it("writes no `retired` for a lock that never lost an index", () => {
    expect(renderLock(lockOf(mapped).lock)).not.toContain("retired");
  });

  it.each<[string, unknown, RegExp]>([
    ["a list", [], /retired is not an object/],
    ["an entry that is not an index", { email_bidx: { kind: "encrypted", columnUuid: COL,
      valueType: "string", storage: "binary", tenantBound: false } }, /kind is not "index"/],
    ["an entry that is not an object", { email_bidx: 1 }, /is not an object/],
  ])("refuses a `retired` that is %s", (_what, value, message) => {
    const doc = JSON.parse(renderLock(lockOf(mapped).lock)) as { tables: Record<string, object> };
    doc.tables["patients"] = { ...doc.tables["patients"], retired: value };
    expect(() => parseLock(JSON.stringify(doc), "x")).toThrow(message);
  });
});

describe("suiteText", () => {
  it("prints hex, and tolerates a non-integer", () => {
    expect(suiteText(0xff01)).toBe("0xff01");
    expect(suiteText(1)).toBe("0x0001");
    expect(suiteText("0xFF01")).toBe('"0xFF01"');
  });
});
