/**
 * The LIMIT audit: everything the database answers before spec §7.5 can run.
 *
 * `docs/07` §7 records five classes of silent-wrong-answer path the Django L2
 * round found by asking one question -- *who applies a LIMIT before §7.5
 * runs?* -- and the plan for this adapter recorded that the question had never
 * been re-asked of Prisma. `docs/13` §2.0 is the measured answer; this file is
 * the audit as tests.
 *
 * Prisma's answer is narrower than Django's, because a Prisma extension cannot
 * turn one operation into another. Django could *serve* `count()`, `exists()`,
 * `get()` and `first()` by materializing the bucket itself. Here `query` is
 * bound to the operation it was called for, so an operation whose result is a
 * computed answer rather than rows cannot be verified at all -- it is refused,
 * and the message says what to run instead.
 *
 * Every refusal below is paired with a **measurement** wherever the wrong
 * answer can be produced, and it can be produced for almost all of them:
 * `candidateScope()` is precisely this rewrite with §7.5 switched off, so the
 * answer the refusal prevents is one line away and is asserted rather than
 * described.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { candidateScope, FieldsealNotSupported, sharedEnvelopeScope } from "../src/index.ts";
import { clearDb, loose, makeClient, rawColumn, setColumn } from "./helpers.ts";

const { base, prisma } = makeClient();
const lp = loose(prisma);

beforeEach(async () => {
  await clearDb(base);
});
afterAll(async () => {
  await base.$disconnect();
});

const ADA = "ada@example.com";

const patient = (email: string, plainName: string) => ({ email, note: "n", age: 1, plainName });

/**
 * Three rows, with `0-grace` forged into `1-ada`'s index bucket while holding a
 * different value -- exactly the state spec §7.4 says the bucket will reach on
 * its own at scale. `0-grace` sorts first, so any shape that lets the database
 * pick returns *her*.
 */
async function seedWithCollision() {
  const ada = await lp["patient"]!["create"]!({ data: patient(ADA, "1-ada") });
  const grace = await lp["patient"]!["create"]!({ data: patient("grace@example.com", "0-grace") });
  await lp["patient"]!["create"]!({ data: patient("alan@example.com", "2-alan") });
  const value = (await rawColumn(base, "Patient", "emailBidx", ada.id as string)) as Uint8Array;
  await setColumn(base, "Patient", "emailBidx", grace.id as string, Buffer.from(value));
  return { ada: ada.id as string, grace: grace.id as string };
}

// ------------------------------- operations whose answer is not a row set ----

describe("operations the database answers", () => {
  const shapes: Array<[string, () => Promise<unknown>]> = [
    ["findFirst", () => lp["patient"]!["findFirst"]!({ where: { email: ADA } })],
    ["findFirstOrThrow", () => lp["patient"]!["findFirstOrThrow"]!({ where: { email: ADA } })],
    ["count", () => lp["patient"]!["count"]!({ where: { email: ADA } })],
    [
      "aggregate",
      () => lp["patient"]!["aggregate"]!({ where: { email: ADA }, _count: { _all: true } }),
    ],
    [
      "groupBy",
      () =>
        lp["patient"]!["groupBy"]!({
          by: ["plainName"],
          where: { email: ADA },
          _count: { _all: true },
        }),
    ],
    [
      "updateMany",
      () => lp["patient"]!["updateMany"]!({ where: { email: ADA }, data: { plainName: "x" } }),
    ],
    ["deleteMany", () => lp["patient"]!["deleteMany"]!({ where: { email: ADA } })],
    [
      "update",
      () => lp["patient"]!["update"]!({ where: { id: "p", email: ADA }, data: { plainName: "x" } }),
    ],
    ["delete", () => lp["patient"]!["delete"]!({ where: { id: "p", email: ADA } })],
    [
      "upsert",
      () =>
        lp["patient"]!["upsert"]!({
          where: { id: "p", email: ADA },
          create: patient(ADA, "x"),
          update: { plainName: "x" },
        }),
    ],
  ];

  for (const [name, run] of shapes) {
    it(`refuses \`${name}\` filtered by an encrypted column`, async () => {
      await seedWithCollision();
      await expect(run()).rejects.toThrow(FieldsealNotSupported);
    });
  }

  it("names findFirst's invisible LIMIT, not a generic 'unsupported'", async () => {
    await expect(
      lp["patient"]!["findFirst"]!({ where: { email: ADA } }),
    ).rejects.toThrow(/LIMIT 1 below the extension[\s\S]*must be 1 or -1/);
  });

  it("measures why findFirst is refused: it returns the collision, not the match", async () => {
    await seedWithCollision();
    const wrong = (await candidateScope(() =>
      lp["patient"]!["findFirst"]!({ where: { email: ADA }, orderBy: { plainName: "asc" } }),
    )) as { plainName: string; email: string };
    // The database picked the first row of the §7.4 bucket. It decrypts
    // cleanly, it is a real row, and it is not the row asked for.
    expect(wrong.plainName).toBe("0-grace");
    expect(wrong.email).toBe("grace@example.com");
  });

  it("measures why count is refused: it counts the bucket", async () => {
    await seedWithCollision();
    const bucket = await candidateScope(() => lp["patient"]!["count"]!({ where: { email: ADA } }));
    const verified = await lp["patient"]!["findMany"]!({ where: { email: ADA } });
    expect(bucket).toBe(2);
    expect(verified).toHaveLength(1);
  });

  it("measures why deleteMany is refused: it deletes rows that do not match", async () => {
    // The statement `candidateScope` served before 0.5.0, run on the unextended
    // client: the only way left to produce it.
    const { ada } = await seedWithCollision();
    const bucket = (await rawColumn(base, "Patient", "emailBidx", ada)) as Uint8Array;
    const { count } = await base.patient.deleteMany({
      where: { emailBidx: Buffer.from(bucket) },
    });
    expect(count).toBe(2); // Grace held a different value. This is not recoverable.
  });

  it("points at findMany rather than leaving the caller at a dead end", async () => {
    await expect(lp["patient"]!["count"]!({ where: { email: ADA } })).rejects.toThrow(
      /findMany\(\{ where \}\)\)\.length/,
    );
  });
});

// ----------------------------- shapes applied to the candidate set in SQL ----

describe("take, skip, cursor and distinct beside a rewritten filter", () => {
  it("refuses `take`, naming spec §7.5's over-fetch pattern", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { email: ADA }, take: 10 }),
    ).rejects.toThrow(/over-fetch, decrypt, filter, then paginate/);
  });

  it("refuses `skip`", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { email: ADA }, skip: 1 }),
    ).rejects.toThrow(FieldsealNotSupported);
  });

  it("refuses `cursor` even on a plaintext column", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { email: ADA }, cursor: { id: "p" }, take: 1 }),
    ).rejects.toThrow(FieldsealNotSupported);
  });

  it("refuses `distinct` even on a plaintext column", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { email: ADA }, distinct: ["plainName"] }),
    ).rejects.toThrow(/dedup runs in the database/);
  });

  it("measures why `take` is refused: the page holds the collision and misses the match", async () => {
    await seedWithCollision();
    const page = (await candidateScope(() =>
      lp["patient"]!["findMany"]!({
        where: { email: ADA },
        orderBy: { plainName: "asc" },
        take: 1,
      }),
    )) as Array<{ plainName: string }>;
    expect(page.map((r) => r.plainName)).toEqual(["0-grace"]);
  });

  it("leaves take and skip alone when nothing was rewritten", async () => {
    await seedWithCollision();
    const rows = await lp["patient"]!["findMany"]!({
      where: { plainName: { startsWith: "0" } },
      take: 5,
    });
    expect(rows).toHaveLength(1);
  });

  it("refuses a `take` at the nested level that carries the obligation, naming it", async () => {
    await expect(
      lp["patient"]!["findMany"]!({
        include: { visits: { where: { reason: "checkup" }, take: 1 } },
      }),
    ).rejects.toThrow(/\(under `visits`\)/);
  });
});

// -------------------------------------------- unattributable combinations ----

describe("an encrypted term under OR or NOT", () => {
  it("refuses `OR`, because a returned row may be there for the other branch", async () => {
    await expect(
      lp["patient"]!["findMany"]!({
        where: { OR: [{ email: ADA }, { plainName: "2-alan" }] },
      }),
    ).rejects.toThrow(/may be there because the \*other\* branch matched/);
  });

  it("refuses `NOT`", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { NOT: [{ email: ADA }] } }),
    ).rejects.toThrow(FieldsealNotSupported);
  });

  it("refuses an encrypted term nested under OR inside AND", async () => {
    await expect(
      lp["patient"]!["findMany"]!({
        where: { AND: [{ OR: [{ email: ADA }, { plainName: "x" }] }] },
      }),
    ).rejects.toThrow(FieldsealNotSupported);
  });

  it("still serves OR over plaintext columns of a model that has encrypted ones", async () => {
    await seedWithCollision();
    const rows = await lp["patient"]!["findMany"]!({
      where: { OR: [{ plainName: "1-ada" }, { plainName: "2-alan" }] },
    });
    expect(rows).toHaveLength(2);
  });
});

// ----------------------------------------------------- relation filters ----

describe("a relation filter reaching an encrypted column", () => {
  const shapes: Array<[string, () => Promise<unknown>]> = [
    [
      "unwrapped to-one",
      () => lp["visit"]!["findMany"]!({ where: { patient: { email: ADA } } }),
    ],
    ["is", () => lp["visit"]!["findMany"]!({ where: { patient: { is: { email: ADA } } } })],
    ["some", () => lp["patient"]!["findMany"]!({ where: { visits: { some: { reason: "c" } } } })],
    ["every", () => lp["patient"]!["findMany"]!({ where: { visits: { every: { reason: "c" } } } })],
    ["none", () => lp["patient"]!["findMany"]!({ where: { visits: { none: { reason: "c" } } } })],
  ];

  for (const [name, run] of shapes) {
    it(`refuses the \`${name}\` form`, async () => {
      await expect(run()).rejects.toThrow(FieldsealNotSupported);
    });
  }

  it("explains it as a path the interception surface does not reach, with the join to run instead", async () => {
    // `docs/13` §2.1 listed some/every/none as *rewritten*. They cannot be:
    // the rewrite lands in a join or subquery and only the parent rows come
    // back, so §7.5 has nothing to verify. Spec §10.2 settles it directly.
    await expect(
      lp["visit"]!["findMany"]!({ where: { patient: { email: ADA } } }),
    ).rejects.toThrow(/join or subquery[\s\S]*select: \{ id: true, <col>: true \}/);
  });

  it("refuses a `_count` whose relation filter names an encrypted column", async () => {
    await expect(
      lp["patient"]!["findMany"]!({
        select: { id: true, _count: { select: { visits: { where: { reason: "c" } } } } },
      }),
    ).rejects.toThrow(/`_count` is computed by the database/);
  });

  it("refuses the filter a nested write carries", async () => {
    await expect(
      lp["patient"]!["update"]!({
        where: { id: "p" },
        data: { visits: { updateMany: { where: { reason: "c" }, data: { reason: "d" } } } },
      }),
    ).rejects.toThrow(/nested write acts on/);
  });
});

// ------------------------------------------------------- candidateScope ----

describe("candidateScope: what it hands over, and what it does not", () => {
  it("serves count, at bucket semantics", async () => {
    await seedWithCollision();
    expect(await candidateScope(() => lp["patient"]!["count"]!({ where: { email: ADA } }))).toBe(2);
  });

  it("serves a relation filter, at bucket semantics", async () => {
    const { ada, grace } = await seedWithCollision();
    // Through the extended client: a visit written past the pipeline would hold
    // raw plaintext and fail the read as NOT_CIPHERTEXT.
    await lp["visit"]!["create"]!({ data: { id: "v-ada", patientId: ada, reason: "x" } });
    await lp["visit"]!["create"]!({ data: { id: "v-grace", patientId: grace, reason: "x" } });
    const rows = (await candidateScope(() =>
      lp["visit"]!["findMany"]!({ where: { patient: { email: ADA } } }),
    )) as Array<{ id: string }>;
    expect(rows.map((r) => r.id).sort()).toEqual(["v-ada", "v-grace"]);
  });

  it("serves OR", async () => {
    await seedWithCollision();
    const rows = await candidateScope(() =>
      lp["patient"]!["findMany"]!({ where: { OR: [{ email: ADA }, { plainName: "2-alan" }] } }),
    );
    expect(rows).toHaveLength(3); // ada + the forged collision + alan
  });

  it("serves a projection that drops the encrypted column, since nothing verifies it", async () => {
    await seedWithCollision();
    const rows = await candidateScope(() =>
      lp["patient"]!["findMany"]!({ where: { email: ADA }, select: { id: true } }),
    );
    expect(rows).toHaveLength(2);
  });

  it("does NOT lift the G20 family -- ciphertext order has no semantics to accept", async () => {
    await expect(
      candidateScope(() => lp["patient"]!["findMany"]!({ orderBy: { email: "asc" } })),
    ).rejects.toThrow(/sorts envelope bytes/);
  });

  /**
   * G24 ([#100]), decided 2026-09-06: neither adapter's hatch lifts negation.
   *
   * This adapter already refused the two scalar operators, which is the half
   * the issue recorded. It lifted every *other* negated position -- `NOT`, and
   * the two relation wrappers that are negations -- and those are the cases
   * below that failed before the decision landed. `some`, `every`, `is` and
   * `OR` all widen the result when the bucket widens, so they stay lifted.
   */
  it("does NOT lift `notIn` or `not`", async () => {
    await expect(
      candidateScope(() => lp["patient"]!["findMany"]!({ where: { email: { notIn: [ADA] } } })),
    ).rejects.toThrow(/does not lift this/);
    await expect(
      candidateScope(() => lp["patient"]!["findMany"]!({ where: { email: { not: ADA } } })),
    ).rejects.toThrow(/does not lift this/);
  });

  const negated: Array<[string, () => Promise<unknown>]> = [
    ["NOT", () => lp["patient"]!["findMany"]!({ where: { NOT: { email: ADA } } })],
    [
      // The `OR` claims `combinator` first, so a visitor reading negation off
      // that slot walks straight past this one.
      "NOT nested under OR",
      () =>
        lp["patient"]!["findMany"]!({
          where: { OR: [{ NOT: { email: ADA } }, { plainName: "2-alan" }] },
        }),
    ],
    [
      "the relation filter `none`",
      () => lp["patient"]!["findMany"]!({ where: { visits: { none: { reason: "c" } } } }),
    ],
    [
      "the relation filter `isNot`",
      () => lp["visit"]!["findMany"]!({ where: { patient: { isNot: { email: ADA } } } }),
    ],
  ];

  for (const [name, run] of negated) {
    it(`does NOT lift ${name}`, async () => {
      await expect(candidateScope(run)).rejects.toThrow(/false negatives are not/);
    });
  }

  it("measures the answer the negation refusal prevents", async () => {
    // The SQL the extension used to compile inside the scope, run on the
    // unextended client -- the only way left to produce it. Grace holds
    // `grace@example.com`, so she belongs in `NOT (email = ada@example.com)`;
    // the forged bucket drops her, and nothing is raised.
    const { ada, grace } = await seedWithCollision();
    const bucket = (await rawColumn(base, "Patient", "emailBidx", ada)) as Uint8Array;
    const kept = await base.patient.findMany({
      where: { NOT: { emailBidx: Buffer.from(bucket) } },
      select: { id: true, plainName: true },
    });
    expect(kept.map((r) => r.id)).not.toContain(grace);
    expect(kept.map((r) => r.plainName)).toEqual(["2-alan"]);
  });

  it("still lifts the relation filters that widen rather than narrow", async () => {
    const { ada } = await seedWithCollision();
    await lp["visit"]!["create"]!({ data: { id: "v-ada", patientId: ada, reason: "x" } });
    for (const where of [
      { visits: { some: { reason: "x" } } },
      { visits: { every: { reason: "x" } } },
    ]) {
      await expect(
        candidateScope(() => lp["patient"]!["findMany"]!({ where })),
      ).resolves.toBeInstanceOf(Array);
    }
  });

  it("still serves `NOT` over an exact NULL, which touches no bucket", async () => {
    // §10.2's NULL-preservation invariant makes `IS NOT NULL` exact on the
    // envelope column: no index is read, so negation loses nothing and there
    // is no subtractive position to refuse.
    await lp["patient"]!["create"]!({ data: { ...patient(ADA, "1-ada"), nickname: "ada" } });
    const rows = await candidateScope(() =>
      lp["patient"]!["findMany"]!({ where: { NOT: { nickname: null } } }),
    );
    expect(rows).toHaveLength(1);
  });

  it("does NOT lift equality on a column with no declared index", async () => {
    await expect(
      candidateScope(() => lp["patient"]!["findMany"]!({ where: { note: "n" } })),
    ).rejects.toThrow(/needs a declared blind index/);
  });

  it("does NOT lift findUnique on an encrypted column -- that refusal is structural", async () => {
    await expect(
      candidateScope(() => lp["patient"]!["findUnique"]!({ where: { email: ADA } })),
    ).rejects.toThrow(/§7\.10/);
  });

  it("does NOT leak out of the callback", async () => {
    await seedWithCollision();
    await candidateScope(() => lp["patient"]!["count"]!({ where: { email: ADA } }));
    // The next operation verifies again: the scope is the callback, not a mode.
    await expect(lp["patient"]!["count"]!({ where: { email: ADA } })).rejects.toThrow(
      FieldsealNotSupported,
    );
  });

  it("covers a promise constructed OUTSIDE the scope but first awaited inside -- the boundary is dispatch", async () => {
    // A Prisma promise is lazy: construction dispatches nothing, so nothing is
    // analyzed or refused here even though no scope is open yet...
    await seedWithCollision();
    const constructedOutside = lp["patient"]!["count"]!({ where: { email: ADA } });
    // ...and awaiting it inside the scope dispatches it inside, where it is
    // served at bucket semantics. The scope covers whatever dispatches within
    // it, in both directions; the README says to construct inside the callback.
    expect(await candidateScope(() => constructedOutside)).toBe(2);
  });

  it("covers operations awaited concurrently inside the callback", async () => {
    await seedWithCollision();
    const [a, b] = (await candidateScope(() =>
      Promise.all([
        lp["patient"]!["count"]!({ where: { email: ADA } }),
        lp["patient"]!["findMany"]!({ where: { email: ADA }, take: 1 }),
      ]),
    )) as unknown as [number, unknown[]];
    expect(a).toBe(2);
    expect(b).toHaveLength(1);
  });
});

/**
 * The G24 review's item 5: three refusals justified themselves with §7.4
 * bucket mechanics on a column that has no bucket, and prescribed a remedy
 * refused on its own account.
 *
 * `NOT: { note: "x" }` said "the SQL excludes whole index buckets" for a
 * column with no declared index, and sent the caller to "fetch the matching
 * rows with the positive form", which raises "needs a declared blind index".
 * The `count` and `OR` refusals one clause over said the same kind of thing.
 *
 * The order of the checks is *not* the fix and is unchanged: `record()`'s
 * comment gives the reason, and reversing it sends a caller to run a schema
 * migration for a shape refused with the index too. The fact travels in the
 * message. G23 settled the principle: a refusal MUST NOT be justified by a
 * mechanism that is not operating.
 */
describe("a refusal does not invent a bucket the column does not have", () => {
  const NO_INDEX = /declares no blind index/;
  const BUCKET_CLAIM = /SQL excludes whole index buckets/;
  const FALLBACK = /filter after decryption in application code/;

  const unindexed: Array<[string, () => Promise<unknown>]> = [
    ["NOT", () => lp["patient"]!["findMany"]!({ where: { NOT: { note: "x" } } })],
    ["the scalar `not`", () => lp["patient"]!["findMany"]!({ where: { note: { not: "x" } } })],
    ["the scalar `notIn`", () => lp["patient"]!["findMany"]!({ where: { note: { notIn: ["x"] } } })],
    [
      // A negating relation wrapper, onto an *unindexed* column on the far
      // side: the site is subtractive and the column still has no bucket.
      "the relation filter `isNot`",
      () => lp["visit"]!["findMany"]!({ where: { patient: { isNot: { note: "x" } } } }),
    ],
    [
      "NOT under candidateScope",
      () => candidateScope(() => lp["patient"]!["findMany"]!({ where: { NOT: { note: "x" } } })),
    ],
  ];

  for (const [name, run] of unindexed) {
    it(`names the real reason under ${name}`, async () => {
      const err = await run().then(
        () => null,
        (e: unknown) => e as Error,
      );
      expect(err).toBeInstanceOf(FieldsealNotSupported);
      expect(err!.message).toMatch(NO_INDEX);
      expect(err!.message).not.toMatch(BUCKET_CLAIM);
      expect(err!.message).toMatch(FALLBACK);
    });
  }

  it("names the real reason for a database-answered operation", async () => {
    const err = await lp["patient"]!["count"]!({ where: { note: "x" } }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err!.message).toMatch(NO_INDEX);
    // The two sentences that asserted this column's own bucket are gone. What
    // remains is the counterfactual -- refused with an index too -- which is a
    // statement about the indexed case, not about this column.
    expect(err!.message).not.toMatch(/COUNT over the index bucket/);
    expect(err!.message).not.toMatch(/the answer would be computed over/);
    expect(err!.message).toMatch(/not by rows this adapter can re-verify/);
  });

  it("names the real reason under OR", async () => {
    const err = await lp["patient"]!["findMany"]!({
      where: { OR: [{ note: "x" }, { plainName: "a" }] },
    }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err!.message).toMatch(NO_INDEX);
    expect(err!.message).not.toMatch(/A returned row may be there/);
    expect(err!.message).toMatch(FALLBACK);
  });

  it("leaves the refusal that owns the remedy saying it", async () => {
    // The positive form is where "declare a blind index" is the right advice,
    // because declaring one makes *that* shape work.
    await expect(
      lp["patient"]!["findMany"]!({ where: { note: "x" } }),
    ).rejects.toThrow(/needs a declared blind index/);
  });

  const indexed: Array<[string, () => Promise<unknown>]> = [
    ["NOT", () => lp["patient"]!["findMany"]!({ where: { NOT: { email: ADA } } })],
    ["the scalar `not`", () => lp["patient"]!["findMany"]!({ where: { email: { not: ADA } } })],
    [
      "NOT under candidateScope",
      () => candidateScope(() => lp["patient"]!["findMany"]!({ where: { NOT: { email: ADA } } })),
    ],
  ];

  for (const [name, run] of indexed) {
    it(`keeps the bucket justification on an indexed column under ${name}`, async () => {
      const err = await run().then(
        () => null,
        (e: unknown) => e as Error,
      );
      expect(err!.message).toMatch(BUCKET_CLAIM);
      expect(err!.message).not.toMatch(NO_INDEX);
    });
  }

  it("keeps the bucket justification for `none` over an indexed column", async () => {
    // The mirror of the `isNot` case above: same subtractive relation family,
    // but `Visit.reason` has an index, so the claim is true and stays.
    await expect(
      lp["patient"]!["findMany"]!({ where: { visits: { none: { reason: "c" } } } }),
    ).rejects.toThrow(BUCKET_CLAIM);
  });

  it("keeps the candidate justification on an indexed column under OR", async () => {
    await expect(
      lp["patient"]!["findMany"]!({ where: { OR: [{ email: ADA }, { plainName: "a" }] } }),
    ).rejects.toThrow(/A returned row may be there/);
  });

  // ---- what the review round on this PR found the first cut got wrong ----

  const writes: Array<[string, () => Promise<unknown>]> = [
    [
      "updateMany",
      () => lp["patient"]!["updateMany"]!({ where: { note: "x" }, data: { plainName: "z" } }),
    ],
    ["deleteMany", () => lp["patient"]!["deleteMany"]!({ where: { note: "x" } })],
  ];

  for (const [name, run] of writes) {
    it(`keeps the operation's own fallback for ${name}`, async () => {
      // The first cut replaced `answered.fallback` with the read-side tail, so
      // the remedy a caller followed no longer performed the write at all --
      // the same defect class this describe block exists to remove, one layer
      // down. The operation-specific sentence is what names the shape to run.
      const err = await run().then(
        () => null,
        (e: unknown) => e as Error,
      );
      expect(err!.message).toMatch(NO_INDEX);
      expect(err!.message).toMatch(/act on their primary keys/);
      // And the clause that contradicted `why` two sentences earlier is gone:
      // a write does not "return an answer rather than the rows".
      expect(err!.message).not.toMatch(/returns an answer rather than the rows/);
      expect(err!.message).toMatch(/cannot go in the `where` at all/);
    });
  }

  it("keeps the relation-site fallback, which is a findMany that does return rows", async () => {
    const err = await lp["visit"]!["findMany"]!({
      where: { patient: { is: { note: "x" } } },
    }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err!.message).toMatch(NO_INDEX);
    expect(err!.message).toMatch(/Query that model directly and join on the result/);
    expect(err!.message).not.toMatch(/returns an answer rather than the rows/);
  });

  it("keeps `notIn`'s own §7.10 reason, which holds with or without an index", async () => {
    // `extra` was dropped along with the bucket paragraph in the first cut.
    // It is the operator's reason, not the bucket's.
    await expect(
      lp["patient"]!["findMany"]!({ where: { note: { notIn: ["x"] } } }),
    ).rejects.toThrow(/no row for negated membership/);
  });

  it("still justifies a database-answered refusal by the bucket when there is one", async () => {
    // The `why` clauses were reworded (the bucket claim moved out of them and
    // into the paragraph below), so this pins that the *justification* an
    // indexed column gets is still the bucket one.
    const err = await lp["patient"]!["count"]!({ where: { email: ADA } }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err!.message).toMatch(/Spec §7\.4 mandates that the index bucket/);
    expect(err!.message).not.toMatch(NO_INDEX);
    expect(err!.message).toMatch(/which counts verified rows/);
  });
});

// ---- the remedy an updateMany refusal names must not be refused itself ----

describe("updateMany over an encrypted equality: the way out is served (#250)", () => {
  const refusal = (where: Record<string, unknown>, data: Record<string, unknown>) =>
    lp["patient"]!["updateMany"]!({ where, data }).then(
      () => null,
      (e: unknown) => e as Error,
    );

  it("names one `update` per row, not an updateMany over the primary keys", async () => {
    const err = await refusal({ email: ADA }, { note: "x" });
    expect(err).toBeInstanceOf(FieldsealNotSupported);
    expect(err!.message).toMatch(/act on their primary keys/);
    expect(err!.message).toMatch(/one `update` per row when the payload writes an encrypted column/);
    expect(err!.message).toMatch(/is refused for that \(#250\)/);
  });

  it("names no scope as the way out, since neither one lifts it", async () => {
    const err = await refusal({ email: ADA }, { note: "x" });
    expect(err!.message).toMatch(/candidateScope\(\) does not lift this/);
    expect(err!.message).not.toMatch(/candidateScope\(\(\) => …\)/);
    expect(err!.message).not.toMatch(/sharedEnvelopeScope/);
  });

  it("says the same of deleteMany, without the per-row `update`", async () => {
    const err = await lp["patient"]!["deleteMany"]!({ where: { email: ADA } }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err!.message).toMatch(/act on their primary keys/);
    expect(err!.message).not.toMatch(/one `update` per row|sharedEnvelopeScope/);
  });

  it("serves the remedy it names: verified rows, then one write per primary key", async () => {
    const a = await lp["patient"]!["create"]!({
      data: { email: ADA, note: "n", age: 1, plainName: "a" },
    });
    const b = await lp["patient"]!["create"]!({
      data: { email: ADA, note: "n", age: 1, plainName: "b" },
    });
    const rows = await lp["patient"]!["findMany"]!({ where: { email: ADA } });
    const ids = (rows as unknown as Array<{ id: string }>).map((r) => r.id);
    expect(ids.sort()).toEqual([a.id, b.id].sort());

    // `update`, or an `updateMany` pinned by the key: one row each, one draw each.
    await lp["patient"]!["update"]!({ where: { id: a.id }, data: { note: "moved" } });
    await lp["patient"]!["updateMany"]!({ where: { id: b.id }, data: { note: "moved" } });
    const na = await rawColumn(base, "Patient", "note", a.id);
    const nb = await rawColumn(base, "Patient", "note", b.id);
    expect(Buffer.from(na as Uint8Array).equals(Buffer.from(nb as Uint8Array))).toBe(false);
    for (const id of ids) {
      expect((await lp["patient"]!["findUnique"]!({ where: { id } }))["note"]).toBe("moved");
    }
  });

  it("refuses the bucket route with both scopes open, and writes nothing", async () => {
    const a = await lp["patient"]!["create"]!({
      data: { email: ADA, note: "n", age: 1, plainName: "a" },
    });
    await expect(
      sharedEnvelopeScope(() =>
        candidateScope(() =>
          lp["patient"]!["updateMany"]!({ where: { email: ADA }, data: { note: "bucket" } }),
        ),
      ),
    ).rejects.toThrow(/candidateScope\(\) does not lift this/);
    expect((await lp["patient"]!["findUnique"]!({ where: { id: a.id } }))["note"]).toBe("n");
  });
});

// ---------------- candidateScope hands over reads, never a write (0.5.0) ----

/**
 * Every route by which a lookup can pick the rows a write acts on. Each one ran
 * inside `candidateScope` up to 0.4.1 and acted on `0-grace`, which only shares
 * the index value (GHSA-8j3g-9cp4-m55p, route A, is the same statement meeting
 * another tenant's row).
 */
describe("candidateScope does NOT lift a write that a lookup picks the rows of", () => {
  type Ids = { ada: string; grace: string };
  const ADA_LINK = { patient: { email: ADA } };

  const writes: Array<[string, (ids: Ids) => Promise<unknown>]> = [
    [
      "updateMany",
      () => lp["patient"]!["updateMany"]!({ where: { email: ADA }, data: { plainName: "x" } }),
    ],
    [
      "updateMany, by `in`",
      () =>
        lp["patient"]!["updateMany"]!({
          where: { email: { in: [ADA, "x@example.com"] } },
          data: { plainName: "x" },
        }),
    ],
    [
      "updateMany, with a plaintext term beside the lookup",
      () =>
        lp["patient"]!["updateMany"]!({
          where: { AND: [{ email: ADA }, { plainName: { contains: "a" } }] },
          data: { plainName: "x" },
        }),
    ],
    [
      "updateMany, with the lookup under `OR`",
      () =>
        lp["patient"]!["updateMany"]!({
          where: { OR: [{ email: ADA }, { plainName: "2-alan" }] },
          data: { plainName: "x" },
        }),
    ],
    [
      "updateManyAndReturn",
      () =>
        lp["patient"]!["updateManyAndReturn"]!({
          where: { email: ADA },
          data: { plainName: "x" },
        }),
    ],
    ["deleteMany", () => lp["patient"]!["deleteMany"]!({ where: { email: ADA } })],
    [
      "deleteMany, through a relation filter",
      () => lp["visit"]!["deleteMany"]!({ where: ADA_LINK }),
    ],
    [
      "deleteMany, through `some` on an undeclared model's relation",
      () => lp["referral"]!["deleteMany"]!({ where: { patient: { visits: { some: { reason: "x" } } } } }),
    ],
    [
      "updateMany, through `is`",
      () =>
        lp["visit"]!["updateMany"]!({
          where: { patient: { is: { email: ADA } } },
          data: { patientId: "nobody" },
        }),
    ],
    // By primary key, with the lookup as a guard: it lets the collision pass.
    [
      "update, guarded by the lookup",
      ({ grace }) =>
        lp["patient"]!["update"]!({ where: { id: grace, email: ADA }, data: { plainName: "x" } }),
    ],
    [
      "delete, guarded by the lookup",
      ({ grace }) => lp["visit"]!["delete"]!({ where: { id: "v-grace", patient: { id: grace, email: ADA } } }),
    ],
    [
      "upsert, guarded by the lookup",
      ({ grace }) =>
        lp["patient"]!["upsert"]!({
          where: { id: grace, email: ADA },
          create: patient(ADA, "x"),
          update: { plainName: "x" },
        }),
    ],
    // Nested writes, from an update and from a create.
    [
      "a nested updateMany",
      ({ grace }) =>
        lp["patient"]!["update"]!({
          where: { id: grace },
          data: { visits: { updateMany: { where: ADA_LINK, data: { patientId: "nobody" } } } },
        }),
    ],
    [
      "a nested deleteMany",
      ({ grace }) =>
        lp["patient"]!["update"]!({
          where: { id: grace },
          data: { visits: { deleteMany: { reason: "x" } } },
        }),
    ],
    [
      "a nested update",
      ({ grace }) =>
        lp["patient"]!["update"]!({
          where: { id: grace },
          data: {
            visits: { update: { where: { id: "v-grace", reason: "x" }, data: { reason: "y" } } },
          },
        }),
    ],
    [
      "a nested upsert",
      ({ grace }) =>
        lp["patient"]!["update"]!({
          where: { id: grace },
          data: {
            visits: {
              upsert: {
                where: { id: "v-grace", reason: "x" },
                create: { reason: "y" },
                update: { reason: "y" },
              },
            },
          },
        }),
    ],
    [
      "a nested delete",
      ({ grace }) =>
        lp["patient"]!["update"]!({
          where: { id: grace },
          data: { visits: { delete: { id: "v-grace", reason: "x" } } },
        }),
    ],
    ...(["connect", "disconnect", "set"] as const).map(
      (op): [string, (ids: Ids) => Promise<unknown>] => [
        `a nested ${op}`,
        ({ ada }) =>
          lp["patient"]!["update"]!({
            where: { id: ada },
            data: { visits: { [op]: [{ id: "v-grace", reason: "x" }] } },
          }),
      ],
    ),
    [
      "a nested connect in a create",
      ({ grace }) =>
        lp["referral"]!["create"]!({
          data: { source: "s", patient: { connect: { id: grace, email: ADA } } },
        }),
    ],
    [
      "a nested connectOrCreate in a create",
      ({ grace }) =>
        lp["referral"]!["create"]!({
          data: {
            source: "s",
            patient: {
              connectOrCreate: { where: { id: grace, email: ADA }, create: patient(ADA, "x") },
            },
          },
        }),
    ],
    [
      "a write two relations down",
      () =>
        lp["referral"]!["update"]!({
          where: { id: "r-grace" },
          data: { patient: { update: { visits: { deleteMany: { reason: "x" } } } } },
        }),
    ],
  ];

  async function seedAll(): Promise<Ids> {
    const ids = await seedWithCollision();
    await lp["visit"]!["create"]!({ data: { id: "v-ada", patientId: ids.ada, reason: "x" } });
    await lp["visit"]!["create"]!({ data: { id: "v-grace", patientId: ids.grace, reason: "x" } });
    await base.referral.create({ data: { id: "r-grace", source: "s", patientId: ids.grace } });
    return ids;
  }

  /** Every stored byte, through the unextended client. */
  const stored = async () =>
    JSON.stringify([
      await base.patient.findMany({ orderBy: { id: "asc" } }),
      await base.visit.findMany({ orderBy: { id: "asc" } }),
      await base.referral.findMany({ orderBy: { id: "asc" } }),
    ]);

  it.each(writes)("refuses %s, and writes nothing", async (_name, run) => {
    const ids = await seedAll();
    const before = await stored();
    const err = await candidateScope(() => run(ids)).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(err).toBeInstanceOf(FieldsealNotSupported);
    // What to run instead, and no pointer back to the scope.
    expect(err!.message).toMatch(/findMany/);
    expect(err!.message).toMatch(/candidateScope\(\) does not lift this/);
    expect(err!.message).not.toMatch(/candidateScope\(\(\) => …\)/);
    expect(await stored()).toBe(before);
  });

  it("refuses it inside an interactive transaction and a batch one", async () => {
    await seedAll();
    const before = await stored();
    await expect(
      candidateScope(() =>
        prisma.$transaction(async (tx) => {
          await loose(tx as unknown as typeof prisma)["patient"]!["deleteMany"]!({
            where: { email: ADA },
          });
        }),
      ),
    ).rejects.toThrow(/does not lift this/);
    await expect(
      candidateScope(() =>
        prisma.$transaction([prisma.patient.deleteMany({ where: { email: ADA as never } })]),
      ),
    ).rejects.toThrow(/does not lift this/);
    expect(await stored()).toBe(before);
  });

  it("refuses it wherever the promise was made, in the scope or before it", async () => {
    await seedAll();
    const before = await stored();
    const made = lp["patient"]!["deleteMany"]!({ where: { email: ADA } });
    await expect(candidateScope(() => made)).rejects.toThrow(/does not lift this/);
    expect(await stored()).toBe(before);
  });

  it("keeps the no-index reason on a column that has none", async () => {
    await expect(
      candidateScope(() => lp["patient"]!["deleteMany"]!({ where: { note: "n" } })),
    ).rejects.toThrow(/declares no blind index[\s\S]*act on their primary keys/);
  });

  // ---- what stays served: nothing here lets a lookup pick the rows ----

  it("serves a write whose filter names no encrypted column", async () => {
    const { ada } = await seedAll();
    await candidateScope(async () => {
      await lp["patient"]!["update"]!({ where: { id: ada }, data: { plainName: "by id" } });
      await lp["patient"]!["updateMany"]!({
        where: { plainName: "2-alan" },
        data: { plainName: "by name" },
      });
      await lp["visit"]!["deleteMany"]!({ where: { patient: { plainName: "0-grace" } } });
    });
    const names = (await base.patient.findMany({ orderBy: { plainName: "asc" } })).map(
      (r) => r.plainName,
    );
    expect(names).toEqual(["0-grace", "by id", "by name"]);
    expect((await base.visit.findMany({})).map((r) => r.id)).toEqual(["v-ada"]);
  });

  it("serves a write filtered by an exact NULL, which touches no bucket", async () => {
    const { ada } = await seedAll();
    await lp["patient"]!["update"]!({ where: { id: ada }, data: { nickname: "ace" } });
    expect(
      await candidateScope(() =>
        lp["patient"]!["updateMany"]!({ where: { nickname: null }, data: { plainName: "none" } }),
      ),
    ).toEqual({ count: 2 });
  });

  it("serves a lookup in what a write returns: that part only reads", async () => {
    const { ada } = await seedAll();
    const row = await candidateScope(() =>
      lp["patient"]!["update"]!({
        where: { id: ada },
        data: { plainName: "read" },
        select: {
          visits: { where: { reason: "x" }, select: { id: true } },
          _count: { select: { visits: { where: { reason: "x" } } } },
        },
      }),
    );
    expect(row).toEqual({ visits: [{ id: "v-ada" }], _count: { visits: 1 } });
  });

  it("serves the remedy it names, in the scope or out of it", async () => {
    const { ada } = await seedWithCollision();
    const rows = (await lp["patient"]!["findMany"]!({
      where: { email: ADA },
    })) as unknown as Array<{ id: string }>;
    expect(rows.map((r) => r.id)).toEqual([ada]);
    expect(
      await candidateScope(() =>
        lp["patient"]!["deleteMany"]!({ where: { id: { in: rows.map((r) => r.id) } } }),
      ),
    ).toEqual({ count: 1 });
    expect((await base.patient.findMany({})).map((r) => r.plainName).sort()).toEqual([
      "0-grace",
      "2-alan",
    ]);
  });
});
