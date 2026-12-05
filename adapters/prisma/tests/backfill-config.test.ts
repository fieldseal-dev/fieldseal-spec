/**
 * The configuration document and its hash (PROCEDURE §4), and what is read from
 * the database as stored (docs/13 §10.4).
 *
 * BF-17: the three worked examples of §4 are test vectors. The serializer and
 * the hash reproduce each byte for byte, and `build` produces each document
 * from the inputs the frontend has.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import type { ValidatedIndex } from "@fieldseal/core";

import { build, differences, digest, serialize } from "../src/backfill/config.ts";
import { encodeKey, storedBytes, storedFromPostgres, storedFromSqlite, tenantBytes } from "../src/backfill/cursor.ts";
import { Db, type RawClient } from "../src/backfill/db.ts";
import { isDatabaseError } from "../src/backfill/encrypt.ts";
import { resumeRefusal } from "../src/backfill/plan.ts";
import { isConstraintViolation } from "../src/backfill/state.ts";
import { runBackfill } from "../src/backfill/index.ts";
import { baseClient, capture, definition, dropStateTables, emptyLedger, plantLedger, reportOf, resetFixture } from "./backfill-helpers.ts";
import { BACKEND } from "./helpers.ts";

const FIRST =
  '{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":{"memory_kib":19456,"time_cost":2},"idf":"argon2id","index_id":"exact","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"refuse","storage":"binary","suite_id":65282,"truncate_bits":24}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}},{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e10","indexes":[],"logical_type":"date","source":"birth_date_legacy","storage":"base64","tenant":null}],"cursor":[{"name":"id","type":"int"}],"job":"encrypt","procedure_version":5,"scope":null,"table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":65281}';
const FIRST_HASH = "8c4b8b1de44c78f683b4dde0889c7527d5e44ed9b4e6196c061348f097e72ae1";
const SECOND =
  '{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":null,"idf":"hmac-sha512","index_id":"exact2","index_key_version":2,"normalize":"nfc-casefold-v1","on_unindexable":"bucket","storage":"binary","suite_id":65282,"truncate_bits":16}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}}],"cursor":[{"name":"id","type":"int"}],"job":"reindex","procedure_version":5,"scope":null,"table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":null}';
const SECOND_HASH = "0280141f8d4aebdd05af7a4376da081d6c47b51a504b900a6a999bc05f1c90ec";
const THIRD =
  '{"columns":[{"column_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f","indexes":[{"argon2":{"memory_kib":19456,"time_cost":2},"idf":"argon2id","index_id":"exact","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"refuse","storage":"binary","suite_id":65282,"truncate_bits":24},{"argon2":null,"idf":"hmac-sha512","index_id":"exact2","index_key_version":1,"normalize":"nfc-casefold-v1","on_unindexable":"bucket","storage":"binary","suite_id":65282,"truncate_bits":16}],"logical_type":"string","source":null,"storage":"binary","tenant":{"column":"tenant_id","type":"int"}}],"cursor":[{"name":"id","type":"int"}],"job":"clear","procedure_version":5,"scope":"ecdf40652aebdf50b736bd5f8e8c4c7b905583c9fae09404af66bf87da0237c4","table_uuid":"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00","write_suite":null}';
const THIRD_HASH = "e1db657cc66b6f8547dea57c808e66c1bf6323a4eb918c28bf2d015d2be317ad";

const TABLE = "018f3c2e7a1b7c3d8e4f5a6b7c8d9e00";
const COL_A = "018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f";
const COL_B = "018f3c2e7a1b7c3d8e4f5a6b7c8d9e10";

/** What the client's validated registry reports for an index (`ValidatedIndex`). */
function validated(over: Partial<ValidatedIndex> & { indexId: string }): ValidatedIndex {
  return {
    key: "",
    suiteId: 0xff02,
    indexKeyVersion: 1,
    idf: "hmac-sha512",
    argon2: undefined,
    normalize: "nfc-casefold-v1",
    truncateBits: 16,
    projectedPopulation: 1,
    overridden: false,
    onUnindexable: "bucket",
    ...over,
  };
}

const EXACT = validated({
  indexId: "exact",
  idf: "argon2id",
  argon2: { memoryKib: 19456, timeCost: 2 },
  truncateBits: 24,
  onUnindexable: "refuse",
});
const EXACT2 = validated({ indexId: "exact2" });
const INT_TENANT = { column: "tenant_id", type: "int" };
const CURSOR = [{ name: "id", type: "int" }];

describe("BF-17: the §4 worked examples", () => {
  it("BF-17 the serializer and the hash reproduce the first worked example, byte for byte", () => {
    expect(serialize(JSON.parse(FIRST))).toBe(FIRST);
    expect(digest(FIRST)).toBe(FIRST_HASH);
  });

  it("BF-17 and the second, whose null members and index-key version 2 are the point", () => {
    expect(serialize(JSON.parse(SECOND))).toBe(SECOND);
    expect(digest(SECOND)).toBe(SECOND_HASH);
  });

  it("BF-17 and the third, whose scope is the SHA-256 of the tenant's ASCII bytes", () => {
    expect(serialize(JSON.parse(THIRD))).toBe(THIRD);
    expect(digest(THIRD)).toBe(THIRD_HASH);
  });

  it("BF-17 build makes the first document from the frontend's inputs: the index's own suite, not the write suite", () => {
    const doc = build({
      job: "encrypt",
      tableUuid: TABLE,
      writeSuite: 0xff01,
      cursor: CURSOR,
      targets: [
        // Out of order: the document sorts columns by column_uuid.
        { columnUuid: COL_B, logicalType: "date", storage: "base64", source: "birth_date_legacy", tenant: null, indexes: [] },
        { columnUuid: COL_A, logicalType: "string", storage: "binary", source: null, tenant: INT_TENANT, indexes: [EXACT] },
      ],
    });
    expect(serialize(doc)).toBe(FIRST);
    expect(digest(serialize(doc))).toBe(FIRST_HASH);
  });

  it("BF-17 build makes the second and the third", () => {
    const second = build({
      job: "reindex",
      tableUuid: TABLE,
      writeSuite: null,
      cursor: CURSOR,
      targets: [
        {
          columnUuid: COL_A, logicalType: "string", storage: "binary", source: null, tenant: INT_TENANT,
          indexes: [validated({ indexId: "exact2", indexKeyVersion: 2 })],
        },
      ],
    });
    expect(digest(serialize(second))).toBe(SECOND_HASH);
    const third = build({
      job: "clear",
      tableUuid: TABLE,
      writeSuite: null,
      cursor: CURSOR,
      scope: "ecdf40652aebdf50b736bd5f8e8c4c7b905583c9fae09404af66bf87da0237c4",
      // Out of order: the document sorts indexes by index_id.
      targets: [{ columnUuid: COL_A, logicalType: "string", storage: "binary", source: null, tenant: INT_TENANT, indexes: [EXACT2, EXACT] }],
    });
    expect(serialize(third)).toBe(THIRD);
    expect(digest(serialize(third))).toBe(THIRD_HASH);
  });

  it("refuses a name that would need an escape, and a boolean", () => {
    expect(() => serialize({ a: 'x"y' })).toThrow(/cannot be recorded/);
    expect(() => serialize({ a: "x\\y" })).toThrow(/cannot be recorded/);
    expect(() => serialize({ a: "é" })).toThrow(/cannot be recorded/);
    expect(() => serialize({ a: true })).toThrow(/boolean/);
  });

  it("names each member that differs, and what is on one side only", () => {
    const stored = JSON.parse(FIRST) as Record<string, unknown>;
    const live = JSON.parse(FIRST) as { columns: { indexes: { truncate_bits: number; suite_id: number }[] }[] } & Record<string, unknown>;
    live.columns[0]!.indexes[0]!.truncate_bits = 16;
    live.columns[0]!.indexes[0]!.suite_id = 65281;
    expect(differences(stored, live).sort()).toEqual([
      `columns[${COL_A}].indexes[exact].suite_id`,
      `columns[${COL_A}].indexes[exact].truncate_bits`,
    ]);
    const without = JSON.parse(FIRST) as { columns: Record<string, unknown>[] } & Record<string, unknown>;
    delete (without.columns[0]!["indexes"] as { index_key_version?: number }[])[0]!.index_key_version;
    expect(differences(without, stored)).toEqual([`columns[${COL_A}].indexes[exact].index_key_version (not recorded)`]);
    expect(differences({ columns: [] }, JSON.parse(FIRST))).toEqual([
      `columns[${COL_A}] (added since the recorded run)`,
      `columns[${COL_B}] (added since the recorded run)`,
      "cursor (not recorded)",
      "job (not recorded)",
      "procedure_version (not recorded)",
      "scope (not recorded)",
      "table_uuid (not recorded)",
      "write_suite (not recorded)",
    ]);
  });
});

describe("reading a stored value (PROCEDURE §5.5, §6.2; docs/13 §10.4)", () => {
  it("takes an envelope only in the storage class of its column (#251)", () => {
    const blob = storedFromSqlite("blob", "0102");
    const text = storedFromSqlite("text", Buffer.from("AQI=").toString("hex"));
    expect(storedBytes(blob, "binary")).toEqual(Buffer.from([1, 2]));
    expect(storedBytes(text, "binary")).toBeNull();
    expect(storedBytes(blob, "base64")).toBeNull();
    expect(storedBytes(text, "base64")).toEqual(Buffer.from([1, 2]));
    expect(storedBytes(storedFromSqlite("integer", "35"), "binary")).toBeNull();
    expect(storedBytes(storedFromSqlite("null", ""), "binary")).toBeNull();
    // Plaintext in a base64 column is not an envelope, and does not decode.
    expect(storedBytes(storedFromSqlite("text", Buffer.from("Ada").toString("hex")), "base64")).toBeNull();
    expect(storedBytes(storedFromPostgres(Buffer.from([1])), "binary")).toEqual(Buffer.from([1]));
  });

  it("renders a tenant as §5.5 says, and takes a value of another type as no tenant", () => {
    expect(tenantBytes("text", storedFromSqlite("text", Buffer.from("héllo").toString("hex")))).toEqual(Buffer.from("héllo"));
    expect(tenantBytes("text", storedFromSqlite("text", ""))).toBeNull();
    expect(tenantBytes("text", storedFromSqlite("integer", "35"))).toBeNull();
    expect(tenantBytes("binary", storedFromSqlite("blob", "00ff"))).toEqual(Buffer.from([0, 255]));
    expect(tenantBytes("binary", storedFromSqlite("text", "3030"))).toBeNull();
    // `hex()` of an INTEGER is the hex of its text, so the decimal rendering is exact.
    expect(Buffer.from(tenantBytes("int", storedFromSqlite("integer", "2d3132"))!).toString("ascii")).toBe("-12");
    expect(tenantBytes("int", storedFromSqlite("real", "312e35"))).toBeNull();
    expect(Buffer.from(tenantBytes("int", storedFromPostgres(9007199254740993n))!).toString("ascii")).toBe("9007199254740993");
    expect(
      Buffer.from(tenantBytes("uuid", storedFromPostgres("0190F3C2-0000-7000-8000-00000000AAAA"))!).toString("ascii"),
    ).toBe("0190f3c2-0000-7000-8000-00000000aaaa");
    expect(tenantBytes("uuid", storedFromPostgres("urn:uuid:0190f3c2-0000-7000-8000-00000000aaaa"))).toBeNull();
    expect(tenantBytes("int", null)).toBeNull();
  });
});

describe("the traps of reading stored bytes (docs/13 §10.4)", () => {
  const admin = baseClient();
  afterAll(async () => {
    await resetFixture(admin);
    await admin.$disconnect();
  });
  beforeEach(async () => {
    await emptyLedger(admin);
    await dropStateTables(admin);
  });

  it("a key above 2^53 is the row it is, in the cursor and in the write", async () => {
    const big = 9007199254740993n; // 2^53 + 1: a JS number rounds it to 2^53
    await runBackfill(["init"], { definition: definition(), ...capture() });
    await plantLedger(admin, [
      { seq: big, orgId: 100, legacyTag: "first" },
      { seq: big + 1n, orgId: 100, legacyTag: "second" },
      { seq: big + 2n, orgId: 100, legacyTag: "third" },
    ]);
    const o = capture();
    const code = await runBackfill(
      ["encrypt", "Ledger", "--source", "tag=legacyTag", "--batch-size", "1", "--rows-per-second", "1000000", "--acknowledge-preexisting-backups"],
      { definition: definition(), ...o },
    );
    expect(o.err).toEqual([]);
    expect(code).toBe(0);
    expect(reportOf(o.out)).toMatchObject({ status: "complete", rows_scanned: 3, values_written: 3, values_failed: 0 });
    const run = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT cursor_value FROM fieldseal_backfill_runs`);
    expect(run[0]!["cursor_value"]).toBe(`["${String(big + 2n)}"]`);
    // Three distinct rows were written, one value each.
    const rows = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT CAST("seq" AS TEXT) AS k, "tag" FROM "ledger_rows" ORDER BY "seq"`);
    expect(rows.map((r) => r["k"])).toEqual([String(big), String(big + 1n), String(big + 2n)]);
    expect(new Set(rows.map((r) => r["tag"])).size).toBe(3);
  });

  it.skipIf(BACKEND !== "sqlite")("a TEXT value in a BLOB column is plaintext, not its base64 decoding, and a number there is not an envelope", async () => {
    await runBackfill(["init"], { definition: definition(), ...capture() });
    // memo is a BLOB column: SQLite keeps each value's storage class, whatever the column's declared type.
    await admin.$executeRawUnsafe(
      `INSERT INTO "ledger_rows" ("seq", "org_id", "memo", "legacy_memo") VALUES (1, 100, 'dGVzdA==', 'x'), (2, 100, 12345, 'y'), (3, 100, 1.5, 'z')`,
    );
    const again = capture();
    expect(
      await runBackfill(
        ["encrypt", "Ledger", "--source", "memo=legacyMemo", "--tenant", "orgId", "--columns", "memo", "--rows-per-second", "1000000", "--acknowledge-preexisting-backups"],
        { definition: definition(), ...again },
      ),
    ).toBe(0);
    // Two columns: a target that holds something this tool did not put there is anomalous, left as it is, and
    // counted as what it is; the driver did not turn the TEXT into other bytes, and the number did not fail the read.
    expect(reportOf(again.out)).toMatchObject({ rows_scanned: 3, values_anomalous: 3, values_written: 0, values_failed: 0 });
    const left = await admin.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT typeof("memo") AS t, hex("memo") AS h FROM "ledger_rows" ORDER BY "seq"`);
    expect(left).toEqual([
      { t: "text", h: Buffer.from("dGVzdA==").toString("hex").toUpperCase() },
      { t: "integer", h: Buffer.from("12345").toString("hex").toUpperCase() },
      { t: "real", h: Buffer.from("1.5").toString("hex").toUpperCase() },
    ]);
  });
});

describe("what a state table holds, byte for byte as Django writes it (docs/13 §10.8)", () => {
  it("a key is written as Python's json.dumps writes it: non-ASCII as \\uXXXX, an astral character as a surrogate pair", () => {
    // The literals are what `json.dumps([...])` prints in Python 3.
    expect(encodeKey("text", "café")).toBe('["caf\\u00e9"]');
    expect(encodeKey("text", "x\u{1F600}")).toBe('["x\\ud83d\\ude00"]');
    expect(encodeKey("text", 'a\u007f"\n\\')).toBe('["a\\u007f\\"\\n\\\\"]');
    expect(encodeKey("text", "plain-1")).toBe('["plain-1"]');
    expect(encodeKey("int", "42")).toBe('["42"]');
  });

  it("a `?` inside a quoted name or a string literal is not a placeholder on Postgres, and every other one is", async () => {
    const seen: string[] = [];
    const raw: RawClient = {
      $queryRawUnsafe: (q: string) => (seen.push(q), Promise.resolve([])),
      $executeRawUnsafe: (q: string) => (seen.push(q), Promise.resolve(0)),
    };
    const pg = new Db(raw, "postgres");
    await pg.query(`SELECT "what?" AS "a""?b", 'it''s ?' FROM "t?x" WHERE k = ? AND j = ?`, [1, 2]);
    await new Db(raw, "sqlite").query(`SELECT ? FROM "t?x"`, [1]);
    expect(seen).toEqual([`SELECT "what?" AS "a""?b", 'it''s ?' FROM "t?x" WHERE k = $1 AND j = $2`, `SELECT ? FROM "t?x"`]);
  });
});

describe("which errors abort a batch (§5.2 step 6, §5.4) and which one value (docs/13 §10.4)", () => {
  const prismaError = (name: string, code: string, original?: string): Error =>
    Object.assign(new Error("x"), {
      name,
      code,
      meta: original === undefined ? undefined : { driverAdapterError: { cause: { originalCode: original } } },
    });
  const known = "PrismaClientKnownRequestError";

  it("the database's, the transaction's and the connection's abort the batch", () => {
    for (const code of ["P2028", "P1001", "P1008", "P1017", "P2010", "P2034", "P2024", "P2002", "P2003"]) {
      expect(isDatabaseError(prismaError(known, code)), code).toBe(true);
    }
    // Anything carrying the driver's code is the database's, whatever Prisma's own code is.
    expect(isDatabaseError(prismaError(known, "P2023", "SQLITE_BUSY"))).toBe(true);
    expect(isDatabaseError(prismaError(known, "P2023", "23505"))).toBe(true);
    for (const name of ["PrismaClientInitializationError", "PrismaClientRustPanicError", "PrismaClientUnknownRequestError"]) {
      expect(isDatabaseError(Object.assign(new Error("x"), { name })), name).toBe(true);
    }
  });

  it("the client's about one value (P2023, a validation error, P2025, a plain error) does not", () => {
    for (const code of ["P2023", "P2005", "P2006", "P2025", "P2033"]) expect(isDatabaseError(prismaError(known, code)), code).toBe(false);
    expect(isDatabaseError(Object.assign(new Error("x"), { name: "PrismaClientValidationError" }))).toBe(false);
    expect(isDatabaseError(new Error("x"))).toBe(false);
    expect(isDatabaseError(null)).toBe(false);
  });

  it("a constraint violation is the database refusing a row; a timeout or a plain error is not", () => {
    expect(isConstraintViolation(prismaError(known, "P2010", "SQLITE_CONSTRAINT_UNIQUE"))).toBe(true);
    expect(isConstraintViolation(prismaError(known, "P2010", "23505"))).toBe(true);
    expect(isConstraintViolation(prismaError(known, "P2002"))).toBe(true);
    expect(isConstraintViolation(prismaError(known, "P2010", "SQLITE_BUSY"))).toBe(false);
    expect(isConstraintViolation(prismaError(known, "P2028"))).toBe(false);
    expect(isConstraintViolation(new Error("x"))).toBe(false);
  });

  it("a resume refusal adds Django's note for a member the run never recorded, and only then", () => {
    expect(resumeRefusal("r1", ["write_suite (not recorded)"])).toContain("A member marked 'not recorded'");
    expect(resumeRefusal("r1", ["write_suite"])).not.toContain("not recorded");
  });
});
