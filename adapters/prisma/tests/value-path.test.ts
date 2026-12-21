/**
 * L1: the value path. What the coverage matrix claims, asserted.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import {
  FieldsealConfigurationError,
  FieldsealNotSupported,
  FieldsealUnindexable,
  fieldsealExtension,
  getTenant,
  sharedEnvelopeScope,
  tenantScope,
} from "../src/index.ts";
import { fieldsealFieldMap } from "./fixture/generated/fieldseal-map.ts";
import { ContextLengthExceededError, InvalidArgumentError, normalize } from "@fieldseal/core";

import { unindexableError } from "../src/unindexable.ts";
import { clearDb, keyProvider, loose, makeClient, rawColumn, setColumn, SUITE } from "./helpers.ts";

const { base, prisma } = makeClient();
const lp = loose(prisma);

beforeEach(async () => {
  await clearDb(base);
});
afterAll(async () => {
  await base.$disconnect();
});

const patient = (over: Record<string, unknown> = {}) => ({
  email: "ada@example.com",
  note: "a note",
  age: 36,
  plainName: "Ada",
  ...over,
});

describe("write then read", () => {
  it("round-trips the plaintext through create and findUnique", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    expect(row.email).toBe("ada@example.com");

    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.email).toBe("ada@example.com");
    expect(back?.note).toBe("a note");
  });

  it("stores an envelope in the database, never the plaintext", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    const stored = await rawColumn(base, "Patient", "email", row.id);

    expect(stored).toBeInstanceOf(Uint8Array);
    const bytes = Buffer.from(stored as Uint8Array);
    expect(bytes.length).toBeGreaterThan("ada@example.com".length);
    expect(bytes.toString("utf8")).not.toContain("ada@example.com");
    expect(bytes.toString("latin1")).not.toContain("ada@example.com");
  });

  it("writes a different envelope every time for the same value (spec §4.4)", async () => {
    // Fresh nonce and msg_seed on every write, including UPDATEs. No test-mode
    // injection is armed, so this exercises the real CSPRNG path.
    const a = await lp["patient"]!["create"]!({ data: patient() });
    const b = await lp["patient"]!["create"]!({ data: patient() });

    const ea = Buffer.from((await rawColumn(base, "Patient", "email", a.id)) as Uint8Array);
    const eb = Buffer.from((await rawColumn(base, "Patient", "email", b.id)) as Uint8Array);
    expect(ea.equals(eb)).toBe(false);
  });

  it("re-encrypts on update, so an UPDATE also gets a fresh envelope", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    const first = Buffer.from((await rawColumn(base, "Patient", "email", row.id)) as Uint8Array);

    await lp["patient"]!["update"]!({
      where: { id: row.id },
      data: { email: "ada@example.com" },
    });
    const second = Buffer.from((await rawColumn(base, "Patient", "email", row.id)) as Uint8Array);

    expect(first.equals(second)).toBe(false);
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.email).toBe("ada@example.com");
  });

  it("accepts the { set: value } update form", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    await lp["patient"]!["update"]!({
      where: { id: row.id },
      data: { note: { set: "replaced" } },
    });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.note).toBe("replaced");
  });

  it("round-trips a non-ASCII value byte-for-byte", async () => {
    // The codec's UTF-8 choice is an adapter decision no core test can see; an
    // ASCII-only test would pass under a wrong encoding.
    const value = "日本語とEmoji 🔐";
    const row = await lp["patient"]!["create"]!({ data: patient({ note: value }) });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.note).toBe(value);
  });

  it("treats the empty string as a value, not an absence", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient({ note: "" }) });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.note).toBe("");
    expect(await rawColumn(base, "Patient", "note", row.id)).not.toBeNull();
  });

  it("encrypts through createMany and updateMany", async () => {
    await lp["patient"]!["createMany"]!({
      data: [patient({ plainName: "A" }), patient({ plainName: "B" })],
    });
    const rows = await prisma.patient.findMany({ orderBy: { plainName: "asc" } });
    expect(rows.map((r) => r.email)).toEqual(["ada@example.com", "ada@example.com"]);

    // #250: a multi-row payload is one envelope for every matched row, so the
    // statement is refused unless the caller says that is the intent.
    await sharedEnvelopeScope(() =>
      lp["patient"]!["updateMany"]!({ where: { plainName: "A" }, data: { note: "bulk" } }),
    );
    const a = await prisma.patient.findFirst({ where: { plainName: "A" } });
    expect(a?.note).toBe("bulk");
  });

  it("encrypts a nested relation write reached through the schema", async () => {
    const row = await lp["patient"]!["create"]!({
      data: { ...patient(), visits: { create: [{ reason: "checkup" }] } },
    });
    const withVisits = await prisma.patient.findUnique({
      where: { id: row.id },
      include: { visits: true },
    });
    expect(withVisits?.visits[0]?.reason).toBe("checkup");

    const raw = await rawColumn(base, "Visit", "reason", withVisits!.visits[0]!.id);
    expect(Buffer.from(raw as Uint8Array).toString("utf8")).not.toContain("checkup");
  });

  // A nested createMany's `data` is one row or an array of rows. Only the array
  // was unwrapped, so the single-row form was written as given: a string was
  // caught by Prisma's own type check on a Bytes column, but a Uint8Array went
  // straight into Visit.reason as the plaintext bytes.
  it.each([
    ["one row", (r: Record<string, unknown>) => r],
    ["an array of rows", (r: Record<string, unknown>) => [r]],
  ])("encrypts a nested createMany whose data is %s", async (_, shape) => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    await lp["patient"]!["update"]!({
      where: { id: row.id },
      data: { visits: { createMany: { data: shape({ id: "v1", reason: "checkup" }) } } },
    });

    const visit = await prisma.visit.findUnique({ where: { id: "v1" } });
    expect(visit?.reason).toBe("checkup");
    const raw = await rawColumn(base, "Visit", "reason", "v1");
    expect(Buffer.from(raw as Uint8Array).toString("utf8")).not.toContain("checkup");

    const secret = new TextEncoder().encode("secret");
    await expect(
      lp["patient"]!["update"]!({
        where: { id: row.id },
        data: { visits: { createMany: { data: shape({ id: "v2", reason: secret }) } } },
      }),
    ).rejects.toThrow(FieldsealNotSupported);
    expect(await rawColumn(base, "Visit", "reason", "v2")).toBeNull();
  });
});

describe("undefined in a payload", () => {
  it("touches nothing: not the value, and not the sibling", async () => {
    // Prisma's contract for `undefined` is "do not touch this field". Reading
    // it as NULL would null the sibling while the ciphertext stays -- a
    // desynced index whose every later lookup silently misses.
    const row = await lp["patient"]!["create"]!({ data: patient() });
    const sibBefore = Buffer.from(
      (await rawColumn(base, "Patient", "emailBidx", row.id)) as Uint8Array,
    );
    const envBefore = Buffer.from(
      (await rawColumn(base, "Patient", "email", row.id)) as Uint8Array,
    );

    await lp["patient"]!["update"]!({
      where: { id: row.id },
      data: { email: undefined, note: "still updates other fields" },
    });

    const sibAfter = Buffer.from(
      (await rawColumn(base, "Patient", "emailBidx", row.id)) as Uint8Array,
    );
    const envAfter = Buffer.from(
      (await rawColumn(base, "Patient", "email", row.id)) as Uint8Array,
    );
    expect(sibAfter.equals(sibBefore)).toBe(true);
    expect(envAfter.equals(envBefore)).toBe(true);
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.email).toBe("ada@example.com");
    expect(back?.note).toBe("still updates other fields");
  });
});

describe("every declared `as:` type round-trips as itself", () => {
  it("int comes back as a number", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient({ age: 36 }) });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.age).toBe(36);
  });

  it("datetime accepts a bare Date and returns a Date", async () => {
    // The natural write form -- not `{ set: … }`. A Date is a value, not an
    // atomic-operation wrapper, and the visitor must not confuse the two.
    const born = new Date("1990-12-02T10:20:30.000Z");
    const row = await lp["patient"]!["create"]!({ data: patient({ born }) });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.born).toBeInstanceOf(Date);
    expect((back?.born as unknown as Date).getTime()).toBe(born.getTime());
  });

  it("boolean and float come back as themselves", async () => {
    const row = await lp["patient"]!["create"]!({
      data: patient({ active: true, score: 1.5 }),
    });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.active).toBe(true);
    expect(back?.score).toBe(1.5);
  });

  it("bytes come back byte-for-byte", async () => {
    const blob = Buffer.from([0, 1, 2, 254, 255]);
    const row = await lp["patient"]!["create"]!({ data: patient({ blob }) });
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(Buffer.from(back?.blob as Uint8Array).equals(blob)).toBe(true);
  });

  it("a wrong-typed object gets the codec's refusal, naming the type it saw", async () => {
    // A Date written to an `as: "string"` column is a type mismatch, and the
    // error must say so -- not misread the Date as an arithmetic update.
    await expect(
      lp["patient"]!["create"]!({ data: patient({ note: new Date() }) }),
    ).rejects.toThrow(/declared `as: "string"`/);
  });
});

describe("reaching Patient through the undeclared Referral model", () => {
  it("a nested write is still encrypted", async () => {
    const ref = await lp["referral"]!["create"]!({
      data: { source: "web", patient: { create: patient() } },
    });
    const withPatient = await prisma.referral.findUnique({
      where: { id: ref.id },
      include: { patient: true },
    });
    const raw = await rawColumn(base, "Patient", "email", withPatient!.patient.id);
    expect(Buffer.from(raw as Uint8Array).toString("utf8")).not.toContain("ada@example.com");
  });

  it("an included read is still decrypted", async () => {
    const ref = await lp["referral"]!["create"]!({
      data: { source: "web", patient: { create: patient() } },
    });
    const back = await prisma.referral.findUnique({
      where: { id: ref.id },
      include: { patient: true },
    });
    expect(back?.patient.email).toBe("ada@example.com");
  });
});

describe("a stored value that is not an envelope (spec §10.3)", () => {
  const plantLegacyNickname = async (): Promise<string> => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    // A pre-migration row: the *plaintext* sits in the base64 column.
    await setColumn(base, "Patient", "nickname", row.id as string, "Ada");
    return row.id as string;
  };

  it("strict mode raises the core's NOT_CIPHERTEXT, never returns it", async () => {
    const id = await plantLegacyNickname();
    await expect(prisma.patient.findUnique({ where: { id } })).rejects.toThrow(
      /ciphertext|envelope/i,
    );
  });

  it("permissive mode returns the actual legacy value, not its base64 decode", async () => {
    // The migration scenario base64 storage exists for. Decoding the stored
    // string as base64 first would hand back mojibake while the hook reports a
    // clean plaintext read.
    const id = await plantLegacyNickname();
    const seen: string[] = [];
    const { base: b2, prisma: permissive } = makeClient({
      readMode: "permissive",
      onPlaintextRead: (model, field) => seen.push(`${model}.${field}`),
    });
    const back = await permissive.patient.findUnique({ where: { id } });
    expect(back?.nickname).toBe("Ada");
    expect(seen).toContain("Patient.nickname");
    await b2.$disconnect();
  });

  it("a stored type that contradicts the declaration is a configuration error", async () => {
    // Prisma's own row deserializer refuses a BLOB in a TEXT column (P2023)
    // before the read pass ever sees it, so on a real query this branch is
    // defence in depth. It is still asserted directly, because the read pass
    // must not depend on a Prisma implementation detail to avoid handing back
    // the stored representation as if it were the value.
    const ext = fieldsealExtension({
      fieldMap: fieldsealFieldMap,
      keyProvider: keyProvider(),
      allowedSuites: [SUITE],
      writeSuite: SUITE,
      armProvisionalSuites: true,
      unindexableOverride: [
        { model: "Person", field: "legalName", reason: "test", approvedBy: "test", date: "2026-08-27" },
      ],
      onWarning: () => {},
    });
    await expect(
      ext.query.$allOperations({
        model: "Patient",
        operation: "findUnique",
        args: { where: { id: "x" } },
        query: async () => ({ id: "x", nickname: Buffer.from([1, 2, 3]) }),
        // What Prisma passes beside the args for an ordinary call (#518).
        __internalParams: { dataPath: [] },
      }),
    ).rejects.toThrow(FieldsealConfigurationError);
  });
});

describe("unindexable values (docs/09 §7.2)", () => {
  /** The first code point `nfc-casefold-v1` refuses, and where it sits. */
  const refusalFor = async (email: string): Promise<FieldsealUnindexable | null> =>
    lp["patient"]!["create"]!({ data: patient({ email }) }).then(
      () => null,
      (e) => e as FieldsealUnindexable,
    );

  it("refuse mode raises FieldsealUnindexable carrying the code point and offset", async () => {
    // U+0378 is unassigned in every published Unicode version.
    const err = await refusalFor("a͸@example.com");
    expect(err).toBeInstanceOf(FieldsealUnindexable);
    expect(err?.detail.codePoint).toBe("U+0378");
    expect(err?.message).toMatch(/cannot index yet/);

    // **This assertion is the point of G22 (#88), and its absence is how the
    // defect shipped.** The test carried "and offset" in its name and never
    // checked it: the offset came from a regex over the core's error message
    // that only ever matched the `identity`/bytes path, so on this path --
    // `nfc-casefold-v1`, the only normalizer `on_unindexable` governs in
    // practice -- `detail.offset` was always `null`, and `docs/12` §10.2
    // requires the position as much as the character.
    expect(err?.detail.offset).toBe(1);
    expect(err?.message).toMatch(/at position 2/);
  });

  it("counts the position in characters, not UTF-16 units", async () => {
    // The distinction only shows up past the BMP, which is why it is easy to
    // get wrong and why the core's exported accessor fixes the unit rather
    // than leaving each adapter to count. An emoji is one character to the
    // person reading the message and two UTF-16 units to JavaScript; a message
    // that said "position 3" here would be counting the wrong thing.
    const err = await refusalFor("\u{1F510}͸@example.com");
    expect(err).toBeInstanceOf(FieldsealUnindexable);
    expect(err?.detail.offset).toBe(1);
    expect(err?.message).toMatch(/at position 2/);
  });

  // The three tests below drive `unindexableError` directly. They are unit
  // tests on purpose: two of the branches cannot be reached through the
  // fixture at all (no column declares `identity`, and no column is `as:
  // "bytes"` *and* indexed), and the first draft of the pass-through test
  // tried to reach one through a `create()` and ended up asserting nothing.
  it("passes the core's error through when the operand is not text", () => {
    // Undecodable bytes have no characters to count, so "the Nth character"
    // would be an invented number. `asText` returns null and the caller gets
    // the core's own message.
    const original = new InvalidArgumentError("nfc-casefold-v1 requires valid UTF-8 input");
    const notUtf8 = new Uint8Array([0xff, 0xfe, 0xff]);
    expect(unindexableError(original, "M.c", "name", notUtf8, "nfc-casefold-v1")).toBe(original);
  });

  it("passes the core's error through when the normalizer refuses no character", () => {
    // A refusal with some other cause -- a string-level rule, a bug -- is not
    // re-dressed as a data-quality problem the caller cannot act on. The
    // previous version of this test fed a *clean value through `create()`*,
    // which produced no error at all, so `expect(err).toBeNull()` passed
    // without ever entering this branch: the same "a test name is not an
    // assertion" trap this PR set out to fix (review round, #101).
    const original = new InvalidArgumentError("something else entirely");
    expect(unindexableError(original, "M.c", "name", "ada@example.com", "nfc-casefold-v1")).toBe(
      original,
    );
  });

  it("names the character the column's OWN normalizer refuses, not the unassigned one", () => {
    // `identity` refuses unpaired surrogates and indexes unassigned code
    // points perfectly well, so a normalizer-blind check misdiagnoses it.
    // Reproduced before the fix: for this operand the wrap named U+0378 at
    // position 1 -- a character that column indexes fine, at the wrong place
    // -- while the real fault is the surrogate at position 3, and the remedy
    // it offered was false twice over (review round, #101).
    const operand = "͸a\uD800";
    let core: unknown;
    try {
      normalize("identity", operand);
    } catch (e) {
      core = e;
    }
    const wrapped = unindexableError(core, "M.c", "name", operand, "identity");
    expect(wrapped).toBeInstanceOf(FieldsealUnindexable);
    const detail = (wrapped as FieldsealUnindexable).detail;
    expect(detail.codePoint).toBe("U+D800");
    expect(detail.offset).toBe(2);
    // And a surrogate is not "a character we have not added support for yet":
    // no Unicode version will ever assign one, so offering that remedy would
    // be a lie the caller cannot act on.
    expect((wrapped as Error).message).toMatch(/unpaired surrogate/);
    expect((wrapped as Error).message).not.toMatch(/cannot index yet/);
  });

  it("bucket mode stores the real value and derives the reserved marker", async () => {
    const row = await lp["person"]!["create"]!({ data: { legalName: "X͸Y" } });
    const back = await prisma.person.findUnique({ where: { id: row.id } });
    expect(back?.legalName).toBe("X͸Y"); // encrypt does not normalize
    const sibling = await rawColumn(base, "Person", "legalNameBidx", row.id);
    expect(sibling).not.toBeNull(); // the §7.2 marker's index, not the value's
  });
});

describe("the index sibling", () => {
  it("is derived on write and is ceil(b/8) bytes", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    const bidx = await rawColumn(base, "Patient", "emailBidx", row.id);
    // truncate_bits: 15 -> ceil(15/8) = 2 bytes.
    expect(Buffer.from(bidx as Uint8Array).length).toBe(2);
  });

  it("is deterministic for the same value, unlike the envelope", async () => {
    const a = await lp["patient"]!["create"]!({ data: patient() });
    const b = await lp["patient"]!["create"]!({ data: patient() });
    const ia = Buffer.from((await rawColumn(base, "Patient", "emailBidx", a.id)) as Uint8Array);
    const ib = Buffer.from((await rawColumn(base, "Patient", "emailBidx", b.id)) as Uint8Array);
    expect(ia.equals(ib)).toBe(true);
  });

  it("folds case, because the declared normalizer does (spec §7.5)", async () => {
    const lower = await lp["patient"]!["create"]!({ data: patient({ email: "ada@example.com" }) });
    const upper = await lp["patient"]!["create"]!({ data: patient({ email: "Ada@Example.COM" }) });
    const a = Buffer.from((await rawColumn(base, "Patient", "emailBidx", lower.id)) as Uint8Array);
    const b = Buffer.from((await rawColumn(base, "Patient", "emailBidx", upper.id)) as Uint8Array);
    expect(a.equals(b)).toBe(true);
  });

  it("is stripped from returned objects unless exposeIndexColumns is set", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    expect(row).not.toHaveProperty("emailBidx");

    const { base: b2, prisma: exposed } = makeClient({ exposeIndexColumns: true });
    const back = await exposed.patient.findUnique({ where: { id: row.id } });
    expect(back).toHaveProperty("emailBidx");
    await b2.$disconnect();
  });

  it("keeps the key of a groupBy by the index column, without exposeIndexColumns (#485)", async () => {
    // docs/13 §4 offers grouping by the index sibling as the alternative to
    // grouping by the encrypted column. Until #485 the read pass stripped the
    // sibling from every group too, so this returned `[{ _count: 2 }, {
    // _count: 1 }]` with no key: counts of nothing.
    await lp["patient"]!["create"]!({ data: patient({ plainName: "A" }) });
    await lp["patient"]!["create"]!({ data: patient({ plainName: "B" }) });
    await lp["patient"]!["create"]!({
      data: patient({ email: "grace@example.com", plainName: "C" }),
    });

    // The keys to expect, read through a client that exposes them.
    const { base: b2, prisma: exposed } = makeClient({ exposeIndexColumns: true });
    const rows = (await exposed.patient.findMany({ orderBy: { plainName: "asc" } })) as Array<{
      emailBidx: Uint8Array;
    }>;
    await b2.$disconnect();
    const ada = Buffer.from(rows[0]!.emailBidx);
    const grace = Buffer.from(rows[2]!.emailBidx);

    const groups = (await lp["patient"]!["groupBy"]!({
      by: ["emailBidx"],
      _count: { _all: true },
    } as never)) as unknown as Array<{ emailBidx?: Uint8Array; _count: { _all: number } }>;
    expect(groups).toHaveLength(2);
    for (const g of groups) expect(g).toHaveProperty("emailBidx");
    const byCount = new Map(groups.map((g) => [g._count._all, Buffer.from(g.emailBidx!)]));
    expect(byCount.get(2)!.equals(ada)).toBe(true);
    expect(byCount.get(1)!.equals(grace)).toBe(true);

    // `by` as a bare string, and beside a plaintext column.
    const bare = (await lp["patient"]!["groupBy"]!({
      by: "emailBidx",
      _count: { _all: true },
    } as never)) as unknown as Array<Record<string, unknown>>;
    for (const g of bare) expect(g).toHaveProperty("emailBidx");
    const mixed = (await lp["patient"]!["groupBy"]!({
      by: ["emailBidx", "plainName"],
      _count: { _all: true },
    } as never)) as unknown as Array<Record<string, unknown>>;
    expect(mixed).toHaveLength(3);
    for (const g of mixed) {
      expect(g).toHaveProperty("emailBidx");
      expect(g).toHaveProperty("plainName");
    }

    // Only the grouping key is kept: rows still come back stripped.
    const plain = await lp["patient"]!["findMany"]!({});
    for (const r of plain as Array<Record<string, unknown>>) {
      expect(r).not.toHaveProperty("emailBidx");
    }
  });

  it("refuses a hand-written index value", async () => {
    await expect(
      lp["patient"]!["create"]!({
        data: { ...patient(), emailBidx: Buffer.from([0, 0]) },
      }),
    ).rejects.toThrow(FieldsealNotSupported);
    await expect(
      lp["patient"]!["create"]!({
        data: { ...patient(), emailBidx: Buffer.from([0, 0]) },
      }),
    ).rejects.toThrow(/derived, not.*written/s);
  });
});

describe("NULL", () => {
  it("stays NULL rather than becoming an envelope", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient({ nickname: null }) });
    expect(await rawColumn(base, "Patient", "nickname", row.id)).toBeNull();
    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.nickname).toBeNull();
  });

  it("an absent column is left absent, not written as an envelope", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    expect(await rawColumn(base, "Patient", "nickname", row.id)).toBeNull();
  });
});

describe("base64 storage (spec §3.3)", () => {
  it("round-trips through a String column holding ASCII", async () => {
    // Written with createMany, which returns a count: `create` decrypts the row
    // it returns, so a column holding anything but an envelope would fail there
    // and the assertions on the stored text below would never run.
    const row = { id: "base64-row" };
    await lp["patient"]!["createMany"]!({
      data: [patient({ id: row.id, nickname: "Ada Lovelace" })],
    });
    const stored = await rawColumn(base, "Patient", "nickname", row.id);

    expect(typeof stored).toBe("string");
    // Base64 alphabet only -- if this were raw envelope bytes it would not be.
    expect(stored as string).toMatch(/^[A-Za-z0-9+/]+=*$/);
    // The plaintext is absent from the bytes the text decodes to. Asserting on
    // the text itself was a flake and not a check: base64 of a random envelope
    // spells a three-letter name by chance now and then, and base64 of the
    // plaintext ("QWRh...") never contains it. Twelve bytes, so that chance in
    // the decoded envelope is not worth naming.
    const decoded = Buffer.from(stored as string, "base64");
    expect(decoded.includes(Buffer.from("Ada Lovelace", "utf8"))).toBe(false);

    const back = await prisma.patient.findUnique({ where: { id: row.id } });
    expect(back?.nickname).toBe("Ada Lovelace");
  });

  it("costs about a third more than binary, as documented", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient({ nickname: "Ada" }) });
    const b64 = (await rawColumn(base, "Patient", "nickname", row.id)) as string;
    const bin = Buffer.from((await rawColumn(base, "Patient", "email", row.id)) as Uint8Array);
    // Both envelopes wrap short values, so their binary lengths are close;
    // the base64 one is ~4/3 of its own binary length by construction.
    expect(b64.length).toBeGreaterThan(bin.length);
    expect(b64.length).toBeLessThanOrEqual(Math.ceil((bin.length + 8) / 3) * 4);
  });
});

describe("tenant binding (spec §10, L3)", () => {
  it("refuses the write when no tenant is resolvable", async () => {
    await expect(lp["tenantDoc"]!["create"]!({ data: { body: "secret" } })).rejects.toThrow(
      /tenant_bound and no tenant is resolvable/,
    );
  });

  it("writes and reads inside a tenantScope", async () => {
    await tenantScope("tenant-0001", async () => {
      const row = await lp["tenantDoc"]!["create"]!({ data: { body: "secret" } });
      const back = await prisma.tenantDoc.findUnique({ where: { id: row.id } });
      expect(back?.body).toBe("secret");
    });
  });

  it("cannot be read under a different tenant -- the binding is cryptographic", async () => {
    const id = await tenantScope("tenant-0001", async () => {
      const row = await lp["tenantDoc"]!["create"]!({ data: { body: "secret" } });
      return row.id;
    });
    await tenantScope("tenant-0002", async () => {
      // Spec §6.3 binds the context into the derived key, so a wrong tenant is
      // indistinguishable from a wrong key and surfaces as COMMITMENT_INVALID
      // rather than AAD_MISMATCH, which never fires on the 0xFF01 path.
      await expect(prisma.tenantDoc.findUnique({ where: { id } })).rejects.toThrow(
        /COMMITMENT_INVALID|commitment/i,
      );
    });
  });

  // #470: a Prisma query is a lazy thenable, and `tenantScope` used to return
  // it unstarted, so the caller's `await` ran it after the scope had closed:
  // under the outer tenant when there was one, with nothing raised.
  describe("a query returned unawaited from the callback (#470)", () => {
    it("runs under the inner tenant of a nested scope, not the outer one", async () => {
      const id = await tenantScope("tenant-0001", async () => {
        const row = await tenantScope("tenant-0002", () =>
          lp["tenantDoc"]!["create"]!({ data: { body: "inner" } }),
        );
        return row["id"] as string;
      });
      await tenantScope("tenant-0002", async () => {
        expect((await prisma.tenantDoc.findUnique({ where: { id } }))?.body).toBe("inner");
      });
      await tenantScope("tenant-0001", async () => {
        await expect(prisma.tenantDoc.findUnique({ where: { id } })).rejects.toThrow(
          /COMMITMENT_INVALID|commitment/i,
        );
      });
    });

    it("runs under the scope's tenant with no outer scope, where it was refused", async () => {
      const row = await tenantScope("tenant-0002", () =>
        lp["tenantDoc"]!["create"]!({ data: { body: "alone" } }),
      );
      const back = await tenantScope("tenant-0002", () =>
        prisma.tenantDoc.findUnique({ where: { id: row["id"] as string } }),
      );
      expect(back?.body).toBe("alone");
    });

    it("returns a synchronous value as it is, with the tenant bound while fn runs", () => {
      const seen = tenantScope("tenant-0003", () => Buffer.from(getTenant()!).toString());
      expect(seen).toBe("tenant-0003");
      expect(tenantScope("tenant-0003", () => 42)).toBe(42);
      expect(getTenant()).toBeNull();
    });

    it("stays lazy: nothing runs until the result is awaited, and it runs once", async () => {
      const pending = tenantScope("tenant-0002", () =>
        lp["tenantDoc"]!["create"]!({ data: { id: "lazy-470", body: "lazy" } }),
      );
      await new Promise((r) => setTimeout(r, 20));
      expect(await base.tenantDoc.findUnique({ where: { id: "lazy-470" } })).toBeNull();
      const [a, b] = await Promise.all([pending, pending]);
      expect(a["id"]).toBe("lazy-470");
      expect(b["id"]).toBe("lazy-470");
      expect(await base.tenantDoc.count({ where: { id: "lazy-470" } })).toBe(1);
    });

    // The behaviour change: what comes back is not one of Prisma's own
    // promises, which `$transaction([…])` refuses. Before, the query in the
    // array ran in the transaction but outside the scope; now the transaction
    // fails before anything runs.
    it("cannot go into an array `$transaction`, which refuses it before anything runs", async () => {
      expect(() =>
        prisma.$transaction([
          tenantScope("tenant-0002", () =>
            lp["tenantDoc"]!["create"]!({ data: { id: "tx-470", body: "tx" } }),
          ) as never,
        ]),
      ).toThrow(/Prisma Client promises/);
      await new Promise((r) => setTimeout(r, 20));
      expect(await base.tenantDoc.findUnique({ where: { id: "tx-470" } })).toBeNull();
    });
  });

  // The index half of the binding (spec §5.2, §7.2). The tenant enters the
  // index context as it enters the envelope's; if it did not, the index would
  // link one value's rows across tenants and nothing would fail.
  it("stores a different index value for the same value in another tenant", async () => {
    const write = (tenant: string) =>
      tenantScope(tenant, async () => {
        const row = await lp["tenantDoc"]!["create"]!({ data: { body: "b", handle: "ada@example.com" } });
        return row.id as string;
      });
    const a = await write("tenant-0001");
    const b = await write("tenant-0002");
    const ia = Buffer.from((await rawColumn(base, "TenantDoc", "handleBidx", a)) as Uint8Array);
    const ib = Buffer.from((await rawColumn(base, "TenantDoc", "handleBidx", b)) as Uint8Array);
    expect(ia.equals(ib)).toBe(false);
  });

  it("finds a row by a tenant-bound index only under its own tenant", async () => {
    const id = await tenantScope("tenant-0001", async () => {
      const row = await lp["tenantDoc"]!["create"]!({ data: { body: "b", handle: "ada@example.com" } });
      return row.id as string;
    });
    await tenantScope("tenant-0002", async () => {
      await lp["tenantDoc"]!["create"]!({ data: { body: "b", handle: "bob@example.com" } });
      const found = await lp["tenantDoc"]!["findMany"]!({ where: { handle: "ada@example.com" } });
      expect(found).toHaveLength(0);
    });
    await tenantScope("tenant-0001", async () => {
      // nfc-casefold-v1 folds the operand as it folded the stored value.
      const found = await lp["tenantDoc"]!["findMany"]!({ where: { handle: "ADA@example.com" } });
      expect(found).toHaveLength(1);
      expect(found[0]!["id"]).toBe(id);
      expect(found[0]!["handle"]).toBe("ada@example.com");
    });
  });

  // Spec §6.1 (G14): a tenant_id over 4,096 bytes is the core's
  // CONTEXT_LENGTH_EXCEEDED, raised before any key is acquired. The adapter
  // adds no refusal of its own for it and re-dresses nothing: the core's error
  // reaches the caller as it does for every other §9 code. (rowId is always
  // null here, docs/13 §8, so only the tenant can be over the bound.)
  it("passes the core's CONTEXT_LENGTH_EXCEEDED through untouched for a tenant over the spec §6.1 bound, on write, read and lookup", async () => {
    const atBound = "t".repeat(4096);
    const over = "t".repeat(4097);
    const isOverBound = (e: unknown, field: string): boolean =>
      e instanceof ContextLengthExceededError && e.code === "CONTEXT_LENGTH_EXCEEDED" && e.message.includes(field);

    // 4,096 bytes is accepted on every path.
    const id = await tenantScope(atBound, async () => {
      const row = await lp["tenantDoc"]!["create"]!({ data: { body: "secret", handle: "ada@example.com" } });
      expect((await prisma.tenantDoc.findUnique({ where: { id: row.id } }))?.body).toBe("secret");
      expect(await lp["tenantDoc"]!["findMany"]!({ where: { handle: "ada@example.com" } })).toHaveLength(1);
      return row.id as string;
    });

    await tenantScope(over, async () => {
      // write (encrypt and the index sibling)
      const w = await lp["tenantDoc"]!["create"]!({ data: { body: "secret" } }).catch((e: unknown) => e);
      expect(isOverBound(w, "tenant_id"), String(w)).toBe(true);
      // read of a stored envelope (decrypt)
      const r = await prisma.tenantDoc.findUnique({ where: { id } }).catch((e: unknown) => e);
      expect(isOverBound(r, "tenant_id"), String(r)).toBe(true);
      // lookup by the tenant-bound index (blind_index)
      const q = await lp["tenantDoc"]!["findMany"]!({ where: { handle: "ada@example.com" } }).catch((e: unknown) => e);
      expect(isOverBound(q, "tenant_id"), String(q)).toBe(true);
    });
    // Nothing was written under the over-bound tenant.
    expect(await base.tenantDoc.count()).toBe(1);
  });

  // #484: "" is what a tenant lookup returns when it falls back, so binding it
  // would put every such request's rows under one shared key with nothing
  // raised. The message names the core as the way to read rows an earlier
  // version wrote under it.
  it.each([
    ["string", ""],
    ["bytes", new Uint8Array(0)],
  ] as const)("refuses an empty tenant in tenantScope (%s)", (_kind, empty) => {
    let ran = false;
    const e = (() => {
      try {
        tenantScope(empty, () => {
          ran = true;
        });
      } catch (err) {
        return err;
      }
      return undefined;
    })();
    expect(e).toBeInstanceOf(FieldsealConfigurationError);
    expect(String(e)).toMatch(/empty tenant/);
    expect(String(e)).toContain("tenantId is `new Uint8Array(0)`");
    expect(ran).toBe(false);
  });

  it.each([
    ["string", ""],
    ["bytes", new Uint8Array(0)],
  ] as const)("refuses an empty tenant from the tenant callback (%s), writing nothing", async (_kind, empty) => {
    const { base: b2, prisma: p2 } = makeClient({ tenant: () => empty });
    try {
      await expect(
        loose(p2)["tenantDoc"]!["create"]!({ data: { body: "secret" } }),
      ).rejects.toThrow(/empty tenant/);
      expect(await base.tenantDoc.count()).toBe(0);
    } finally {
      await b2.$disconnect();
    }
  });

  it("refuses a tenant-bound lookup when no tenant is resolvable", async () => {
    // A tenantless operand would derive an index no row carries and return
    // nothing, which reads as "no such row" rather than a misconfiguration.
    await expect(
      lp["tenantDoc"]!["findMany"]!({ where: { handle: "ada@example.com" } }),
    ).rejects.toThrow(/tenant_bound and no tenant is resolvable/);
  });
});

describe("tamper", () => {
  it("raises rather than returning garbage", async () => {
    const row = await lp["patient"]!["create"]!({ data: patient() });
    const stored = Buffer.from((await rawColumn(base, "Patient", "email", row.id)) as Uint8Array);
    stored[stored.length - 1] = (stored[stored.length - 1]! ^ 0xff) & 0xff;
    await setColumn(base, "Patient", "email", row.id as string, stored);
    await expect(prisma.patient.findUnique({ where: { id: row.id } })).rejects.toThrow();
  });
});
