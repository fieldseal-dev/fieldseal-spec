/**
 * #577: a filter that compares a plain column with an encrypted one, through
 * Prisma's field references (`prisma.patient.fields.nickname`).
 *
 * `nickname` is encrypted with `storage: "base64"`, so to Prisma it is a
 * `String` like `plainName`, and the comparison type-checks. Every patient here
 * has equal names, so `equals` should match all of them and `NOT` none. The
 * database compares the name with an envelope and answers the opposite, which
 * the first test measures on a client without the extension.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { candidateScope, FieldsealNotSupported } from "../src/index.ts";
import { clearDb, loose, makeClient } from "./helpers.ts";

const { base, prisma } = makeClient();
const lp = loose(prisma);
const lb = loose(base);
const f = (prisma as unknown as { patient: { fields: Record<string, unknown> } }).patient.fields;

beforeEach(async () => {
  await clearDb(base);
  for (const n of ["ada", "grace", "bob"]) {
    const p = await lp["patient"]!["create"]!({
      data: { email: `${n}@x.com`, nickname: n, note: "n", age: 1, plainName: n },
    });
    await lb["referral"]!["create"]!({ data: { patientId: p.id, source: "s" } });
  }
});
afterAll(async () => {
  await base.$disconnect();
});

const same = { plainName: { equals: f["nickname"] } };

const PATIENT_FILTERS: Record<string, unknown> = {
  equals: same,
  "NOT equals": { NOT: same },
  "NOT, as an array": { NOT: [same] },
  "not: { equals }": { plainName: { not: { equals: f["nickname"] } } },
  OR: { OR: [{ id: "x" }, same] },
  AND: { AND: [same] },
  gte: { plainName: { gte: f["nickname"] } },
  contains: { plainName: { contains: f["nickname"] } },
  "a relation back to the model": { visits: { none: { patient: same } } },
};

describe("a plain column compared with an encrypted one", () => {
  it("measures the wrong answer the refusal prevents", async () => {
    expect(await lb["patient"]!["count"]!({ where: same })).toBe(0); // 3 are equal
    expect(await lb["patient"]!["count"]!({ where: { NOT: same } })).toBe(3); // none differ
  });

  for (const [name, where] of Object.entries(PATIENT_FILTERS)) {
    for (const op of ["findMany", "findFirst", "count", "updateMany", "deleteMany"]) {
      it(`refuses ${name} in ${op}, on the model and through a relation`, async () => {
        const data = (d: object) => (op === "updateMany" ? { data: d } : {});
        for (const run of [
          () => lp["patient"]![op]!({ where, ...data({ plainName: "HIT" }) }),
          () => lp["referral"]![op]!({ where: { patient: where }, ...data({ source: "HIT" }) }),
          () => candidateScope(() => lp["referral"]![op]!({ where: { patient: where }, ...data({ source: "HIT" }) })),
        ]) {
          const refusal = await Promise.resolve().then(run).then(
            () => undefined,
            (e: unknown) => e as Error,
          );
          expect(refusal).toBeInstanceOf(FieldsealNotSupported);
          expect(refusal!.message).toContain("Patient.nickname");
          expect(refusal!.message).toContain("in application code");
        }
        expect(await lb["referral"]!["count"]!({ where: { source: "s" } })).toBe(3);
        expect(await lb["patient"]!["count"]!({ where: { plainName: "HIT" } })).toBe(0);
      });
    }
  }

  it("refuses it in the filters of nested writes, includes and having", async () => {
    const id = ((await lb["patient"]!["findFirst"]!({})) as unknown as { id: string }).id;
    const patient = { patient: same };
    await expect(
      lp["patient"]!["update"]!({ where: { id }, data: { referrals: { deleteMany: { NOT: patient } } } }),
    ).rejects.toThrow(/Patient\.nickname/);
    await expect(
      lp["patient"]!["findMany"]!({ include: { referrals: { where: patient } } }),
    ).rejects.toThrow(/Patient\.nickname/);
    await expect(
      lp["patient"]!["groupBy"]!({ by: ["plainName", "id"], having: same, _count: true }),
    ).rejects.toThrow(/Patient\.nickname/);
    await expect(
      lp["patient"]!["groupBy"]!({ by: ["id"], having: { plainName: { _max: { equals: f["nickname"] } } } }),
    ).rejects.toThrow(/Patient\.nickname/);
    expect(await lb["referral"]!["count"]!({})).toBe(3);
  });

  it("refuses a reference to a binary column and to an index column", async () => {
    // The fixture has no plain `Bytes` column beside these, so Prisma would
    // refuse the types itself; the refusal here comes first and says why.
    await expect(
      lp["patient"]!["findMany"]!({ where: { plainName: { equals: f["email"] } } }),
    ).rejects.toThrow(/Patient\.email, an encrypted column/);
    await expect(
      lp["patient"]!["findMany"]!({ where: { plainName: { equals: f["emailBidx"] } } }),
    ).rejects.toThrow(/Patient\.emailBidx, a blind-index column/);
  });

  it("names both columns when the encrypted one is on the left", async () => {
    for (const where of [
      { nickname: { equals: f["plainName"] } },
      { nickname: f["plainName"] },
      { nickname: { in: [f["plainName"]] } },
      { email: { not: f["nickname"] } },
    ]) {
      await expect(lp["patient"]!["findMany"]!({ where })).rejects.toThrow(
        /compares the encrypted column with the column Patient\.(plainName|nickname) in the database/,
      );
    }
  });
});

describe("what stays served", () => {
  it("a reference between two plain columns", async () => {
    const where = { plainName: { not: { equals: f["id"] } } };
    expect(await lp["patient"]!["findMany"]!({ where })).toHaveLength(3);
    expect(await lp["referral"]!["findMany"]!({ where: { patient: where } })).toHaveLength(3);
  });

  it("a plain value that only looks like a reference", async () => {
    // A `Json` filter can hold any object; ours has no such column, so the
    // shape is checked on the walk itself: Prisma, not this adapter, refuses.
    const where = {
      plainName: { equals: { modelName: "Patient", name: "nickname", typeName: "String" } },
    };
    await expect(lp["patient"]!["findMany"]!({ where })).rejects.toThrow(/Invalid value|Argument/);
  });
});
