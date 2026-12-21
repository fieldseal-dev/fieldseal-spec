/**
 * Prisma's fluent relation reads (#518): `holder.findUnique(…).dataText()`.
 *
 * A fluent call reaches the extension as the parent's operation, with the
 * relation added as a `select`, and its `query(args)` resolves to the
 * relation's rows: Prisma unpacks them below the extension (`src/fluent.ts`).
 * Before #518 the read pass walked those rows against the parent's shape and
 * returned the stored envelope as the value, and the re-verify pass looked for
 * a relation key that was not there and skipped spec §7.5: a filtered fluent
 * read returned §7.4 collision rows as matches. The "measures why" tests run
 * the same query inside `candidateScope()`, so the wrong answer sits beside the
 * right one, as in `l2.test.ts`.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { NotCiphertextError, type ReadMode } from "@fieldseal/core";

import {
  candidateScope,
  fieldsealExtension,
  FieldsealConfigurationError,
  FieldsealNotSupported,
  tenantScope,
  type ExtensionWarning,
} from "../src/index.ts";
import { rerootObligations } from "../src/fluent.ts";
import { resolveMap } from "../src/fieldmap.ts";
import type { Obligation } from "../src/visitor/rewrite.ts";
import { fieldsealFieldMap } from "./fixture/generated/fieldseal-map.ts";
import { clearDb, keyProvider, makeClient, rawColumn, setColumn, SUITE } from "./helpers.ts";

const { base, prisma } = makeClient();
/** Prisma's fluent methods are on the promise, so the loose type is `any`. */
const fp = prisma as unknown as Record<string, Record<string, (a?: unknown) => any>>;

async function clear(): Promise<void> {
  await base.dataText.deleteMany({});
  await base.dataBytes.deleteMany({});
  await base.dataItem.deleteMany({});
  await base.holder.deleteMany({});
  await base.folderNote.deleteMany({});
  await base.folder.deleteMany({});
  await clearDb(base);
}

beforeEach(clear);
afterAll(async () => {
  await clear();
  await base.$disconnect();
});

const patient = (plainName: string) => ({
  email: `${plainName}@example.com`,
  note: "n",
  age: 1,
  plainName,
});

/** A holder with an encrypted to-one child in each of two storages, and two to-many items. */
async function holder(): Promise<string> {
  const row = await fp["holder"]!["create"]!({
    data: {
      label: "h",
      dataText: { create: { data: "fluent-secret" } },
      dataBytes: { create: { data: "fluent-bytes" } },
      items: { create: [{ data: "item-a" }, { data: "item-b" }] },
    },
  });
  return row.id as string;
}

/** A patient with two visits; returns the ids of each. */
async function withVisits() {
  const row = await fp["patient"]!["create"]!({
    data: { ...patient("P"), visits: { create: [{ reason: "checkup" }, { reason: "followup" }] } },
  });
  const visits = (await fp["visit"]!["findMany"]!({ where: { patientId: row.id } })) as Array<{
    id: string;
    reason: string;
  }>;
  const id = (reason: string) => visits.find((v) => v.reason === reason)!.id;
  return { patientId: row.id as string, checkup: id("checkup"), followup: id("followup") };
}

/** Write `like`'s index value onto `onto`, through the unextended client (as `l2.test.ts`). */
async function forge(table: string, column: string, onto: string, like: string) {
  const value = (await rawColumn(base, table, column, like)) as Uint8Array;
  await setColumn(base, table, column, onto, Buffer.from(value));
}

const reasons = (rows: unknown): string[] =>
  (rows as Array<{ reason: string }>).map((r) => r.reason).sort();

// ----------------------------------------------------------- the read pass ----

describe("a fluent relation read decrypts the relation it returns (#518)", () => {
  it("to-one: returns the value, as findFirst and include do", async () => {
    const id = await holder();
    const viaFind = (await fp["dataText"]!["findFirst"]!({ where: { holderId: id } })) as {
      data: string;
    };
    const viaInclude = (await fp["holder"]!["findUnique"]!({
      where: { id },
      include: { dataText: true },
    })) as { dataText: { data: string } };
    const viaFluent = (await fp["holder"]!["findUnique"]!({ where: { id } }).dataText()) as {
      data: string;
    };

    expect(viaFind.data).toBe("fluent-secret");
    expect(viaInclude.dataText.data).toBe("fluent-secret");
    expect(viaFluent.data).toBe("fluent-secret");
  });

  it("to-one on a binary column: returns the value, not the envelope bytes", async () => {
    const id = await holder();
    const row = (await fp["holder"]!["findUnique"]!({ where: { id } }).dataBytes()) as {
      data: unknown;
    };
    expect(row.data).toBe("fluent-bytes");
  });

  it("to-many: decrypts every row and strips the index sibling", async () => {
    const { patientId } = await withVisits();
    const rows = (await fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits()) as Array<
      Record<string, unknown>
    >;
    expect(reasons(rows)).toEqual(["checkup", "followup"]);
    for (const r of rows) expect(r).not.toHaveProperty("reasonBidx");
  });

  it("to-many on an undeclared parent: decrypts the items", async () => {
    const id = await holder();
    const rows = (await fp["holder"]!["findUnique"]!({ where: { id } }).items()) as Array<{
      data: string;
    }>;
    expect(rows.map((r) => r.data).sort()).toEqual(["item-a", "item-b"]);
  });

  it("with its own select: decrypts what the select names", async () => {
    const { patientId } = await withVisits();
    const rows = (await fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
      select: { reason: true },
    })) as Array<Record<string, unknown>>;
    expect(reasons(rows)).toEqual(["checkup", "followup"]);
    for (const r of rows) expect(Object.keys(r)).toEqual(["reason"]);
  });

  it("chained: decrypts the last relation of the chain", async () => {
    const id = await holder();
    const text = (await fp["dataText"]!["findFirst"]!({ where: { holderId: id } })) as { id: string };
    const back = (await fp["dataText"]!["findUnique"]!({ where: { id: text.id } })
      .holder()
      .dataText()) as { data: string };
    expect(back.data).toBe("fluent-secret");

    const { checkup } = await withVisits();
    const visits = (await fp["visit"]!["findUnique"]!({ where: { id: checkup } })
      .patient()
      .visits()) as Array<{ reason: string }>;
    expect(reasons(visits)).toEqual(["checkup", "followup"]);
  });

  it("chained to a declared parent: decrypts the parent's own columns", async () => {
    const { checkup } = await withVisits();
    const owner = (await fp["visit"]!["findUnique"]!({ where: { id: checkup } }).patient()) as {
      email: string;
      plainName: string;
    } & Record<string, unknown>;
    expect(owner.email).toBe("P@example.com");
    expect(owner).not.toHaveProperty("emailBidx");
  });

  it("from create: encrypts the write and decrypts the relation it returns", async () => {
    const created = (await fp["holder"]!["create"]!({
      data: { label: "c", dataText: { create: { data: "created-secret" } } },
    }).dataText()) as { id: string; data: string };
    expect(created.data).toBe("created-secret");

    // And the row the one statement wrote holds an envelope, not the value.
    const stored = (await rawColumn(base, "DataText", "data", created.id)) as string;
    expect(stored).not.toBe("created-secret");
    expect(Buffer.from(stored, "base64").length).toBeGreaterThan(100);
  });

  it("from update: decrypts the relation it returns", async () => {
    const { patientId } = await withVisits();
    const rows = (await fp["patient"]!["update"]!({
      where: { id: patientId },
      data: { plainName: "P2" },
    }).visits()) as Array<{ reason: string }>;
    expect(reasons(rows)).toEqual(["checkup", "followup"]);
  });

  it("over a missing parent: returns null, for a to-one and a to-many", async () => {
    expect(await fp["holder"]!["findUnique"]!({ where: { id: "nope" } }).dataText()).toBeNull();
    expect(await fp["patient"]!["findUnique"]!({ where: { id: "nope" } }).visits()).toBeNull();
    expect(
      await fp["patient"]!["findUnique"]!({ where: { id: "nope" } }).visits({
        where: { reason: "checkup" },
      }),
    ).toBeNull();
  });

  it("over a parent with no child: returns null", async () => {
    const row = await fp["holder"]!["create"]!({ data: { label: "empty" } });
    expect(await fp["holder"]!["findUnique"]!({ where: { id: row.id } }).dataText()).toBeNull();
  });
});

// ------------------------------------------------- read modes and the hook ----

describe("a fluent read applies the read mode to the child's field", () => {
  function counted(readMode: ReadMode) {
    const hook: string[] = [];
    let core = 0;
    const c = makeClient({
      readMode,
      onPlaintextRead: (model, field) => {
        hook.push(`${model}.${field}`);
      },
      onWarning: (w: ExtensionWarning) => {
        if (w.kind === "plaintext-read") core += 1;
      },
    });
    return {
      fp: c.prisma as unknown as typeof fp,
      hook,
      core: () => core,
      close: () => c.base.$disconnect(),
    };
  }

  /** A holder whose DataText.data holds legacy plaintext, planted raw. */
  async function legacy(): Promise<string> {
    const id = await holder();
    const text = await base.dataText.findFirst({ where: { holderId: id } });
    await setColumn(base, "DataText", "data", text!.id, "legacy text");
    return id;
  }

  it("strict: NOT_CIPHERTEXT on the child's legacy value, and the hook does not fire", async () => {
    const id = await legacy();
    const c = counted("strict");
    try {
      await expect(
        c.fp["holder"]!["findUnique"]!({ where: { id } }).dataText(),
      ).rejects.toBeInstanceOf(NotCiphertextError);
      expect(c.hook).toEqual([]);
      expect(c.core()).toBe(0);
    } finally {
      await c.close();
    }
  });

  it.each(["permissive", "readonly"] as const)(
    "%s: returns the child's legacy value, and the hook names the child's model and field",
    async (mode) => {
      const id = await legacy();
      const c = counted(mode);
      try {
        const row = (await c.fp["holder"]!["findUnique"]!({ where: { id } }).dataText()) as {
          data: string;
        };
        expect(row.data).toBe("legacy text");
        expect(c.hook).toEqual(["DataText.data"]);
        expect(c.core()).toBe(1);
      } finally {
        await c.close();
      }
    },
  );
});

// --------------------------------------------- the §7.5 half: what shrinks ----

describe("a filtered fluent read is re-verified (#518)", () => {
  it("drops the §7.4 collision candidate", async () => {
    const { patientId, followup, checkup } = await withVisits();
    await forge("Visit", "reasonBidx", followup, checkup);

    const rows = await fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
      where: { reason: "checkup" },
    });
    expect(reasons(rows)).toEqual(["checkup"]);
  });

  it("measures why: with §7.5 off the collision comes back too", async () => {
    const { patientId, followup, checkup } = await withVisits();
    await forge("Visit", "reasonBidx", followup, checkup);

    const rows = await candidateScope(() =>
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
        where: { reason: "checkup" },
      }),
    );
    expect(reasons(rows)).toEqual(["checkup", "followup"]);
  });

  it("strips the index sibling from the verified rows", async () => {
    const { patientId } = await withVisits();
    const rows = (await fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
      where: { reason: "checkup" },
    })) as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(1);
    expect(rows[0]!["reason"]).toBe("checkup");
    expect(rows[0]).not.toHaveProperty("reasonBidx");
  });

  it("with exposeIndexColumns: keeps the sibling, and still drops the collision", async () => {
    const exposed = makeClient({ exposeIndexColumns: true });
    const xp = exposed.prisma as unknown as typeof fp;
    try {
      const { patientId, followup, checkup } = await withVisits();
      await forge("Visit", "reasonBidx", followup, checkup);
      const rows = (await xp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
        where: { reason: "checkup" },
      })) as Array<Record<string, unknown>>;
      expect(reasons(rows)).toEqual(["checkup"]);
      expect(rows[0]!["reasonBidx"]).toBeInstanceOf(Uint8Array);
    } finally {
      await exposed.base.$disconnect();
    }
  });

  it("through a chain: drops the collision under the last relation", async () => {
    const { followup, checkup } = await withVisits();
    await forge("Visit", "reasonBidx", followup, checkup);
    const rows = await fp["visit"]!["findUnique"]!({ where: { id: followup } })
      .patient()
      .visits({ where: { reason: "checkup" } });
    expect(reasons(rows)).toEqual(["checkup"]);
  });

  it("refuses a filter on a column the fluent select projects away", async () => {
    const { patientId } = await withVisits();
    await expect(
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits({
        where: { reason: "checkup" },
        select: { id: true },
      }),
    ).rejects.toThrow(FieldsealNotSupported);
  });
});

// ------------------------------------------------------------- the tenant ----

describe("a fluent read of a tenant-bound child", () => {
  it("decrypts and filters under the scope's tenant", async () => {
    const id = await tenantScope("tenant-0001", async () => {
      const folder = await fp["folder"]!["create"]!({
        data: {
          label: "f",
          notes: { create: [{ body: "note-a", tag: "red" }, { body: "note-b", tag: "blue" }] },
        },
      });
      const notes = (await fp["folder"]!["findUnique"]!({ where: { id: folder.id } }).notes()) as Array<{
        body: string;
      }>;
      expect(notes.map((n) => n.body).sort()).toEqual(["note-a", "note-b"]);

      const red = (await fp["folder"]!["findUnique"]!({ where: { id: folder.id } }).notes({
        where: { tag: "red" },
      })) as Array<{ body: string }>;
      expect(red.map((n) => n.body)).toEqual(["note-a"]);
      return folder.id as string;
    });

    // The binding is cryptographic, through the fluent path as through any other.
    await tenantScope("tenant-0002", async () => {
      await expect(fp["folder"]!["findUnique"]!({ where: { id } }).notes()).rejects.toThrow(
        /COMMITMENT_INVALID|commitment/i,
      );
    });
  });
});

// -------------------------------------------------- batching and ordering ----

describe("fluent reads batched and composed", () => {
  it("two different fluent findUnique calls in one Promise.all each decrypt their own relation", async () => {
    const id = await holder();
    const { patientId } = await withVisits();
    const [text, visits] = (await Promise.all([
      fp["holder"]!["findUnique"]!({ where: { id } }).dataText(),
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits(),
    ])) as [{ data: string }, Array<{ reason: string }>];
    expect(text.data).toBe("fluent-secret");
    expect(reasons(visits)).toEqual(["checkup", "followup"]);
  });

  it("a fluent and a plain findUnique of one model in one Promise.all each read their own shape", async () => {
    const { patientId } = await withVisits();
    const [plain, visits] = (await Promise.all([
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }),
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits(),
    ])) as [{ email: string }, Array<{ reason: string }>];
    expect(plain.email).toBe("P@example.com");
    expect(reasons(visits)).toEqual(["checkup", "followup"]);
  });

  it("inside a batch $transaction and an interactive one", async () => {
    const { patientId } = await withVisits();
    const p = prisma as unknown as {
      $transaction: (x: unknown) => Promise<unknown>;
    };
    const [batched] = (await p.$transaction([
      fp["patient"]!["findUnique"]!({ where: { id: patientId } }).visits(),
    ])) as [Array<{ reason: string }>];
    expect(reasons(batched)).toEqual(["checkup", "followup"]);

    const interactive = await p.$transaction(async (tx: unknown) =>
      (tx as typeof fp)["patient"]!["findUnique"]!({ where: { id: patientId } }).visits(),
    );
    expect(reasons(interactive)).toEqual(["checkup", "followup"]);
  });

  it("composed under an outer extension that calls query(args) with one argument", async () => {
    // Registered first, so outermost; fieldseal is registered last, as the
    // README says. The outer extension does what nearly all do: pass the args
    // on and nothing else. fieldseal must still see the fluent path.
    const { extension, base: b } = makeClient();
    const outer = b
      .$extends({
        name: "outer",
        query: {
          async $allOperations({ args, query }: never) {
            return (query as (x: unknown) => Promise<unknown>)(args);
          },
        },
      } as never)
      .$extends(extension as never) as unknown as typeof fp;
    try {
      const id = await holder();
      const row = (await outer["holder"]!["findUnique"]!({ where: { id } }).dataText()) as {
        data: string;
      };
      expect(row.data).toBe("fluent-secret");
      const plain = (await outer["dataText"]!["findFirst"]!({ where: { holderId: id } })) as {
        data: string;
      };
      expect(plain.data).toBe("fluent-secret");
    } finally {
      await b.$disconnect();
    }
  });
});

// ------------------------------------------------------- failing closed ----

describe("the fluent path fails closed (#518)", () => {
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
  const call = (internal: Record<string, unknown>, ran: { n: number } = { n: 0 }) =>
    ext.query.$allOperations({
      model: "Holder",
      operation: "findUnique",
      args: { where: { id: "x" }, select: { dataText: true } },
      query: async () => {
        ran.n += 1;
        return null;
      },
      ...internal,
    });

  it("refuses a model operation with no __internalParams, naming the Prisma version, before the query runs", async () => {
    const ran = { n: 0 };
    const err = await call({}, ran).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FieldsealConfigurationError);
    expect(String((err as Error).message)).toMatch(/__internalParams/);
    expect(String((err as Error).message)).toMatch(/installed @prisma\/client: 7\.\d+\.\d+/);
    expect(ran.n).toBe(0);
  });

  it("refuses a dataPath that is missing, not a list, or holds a non-string", async () => {
    for (const internal of [{}, { dataPath: "select.dataText" }, { dataPath: null }, { dataPath: ["select", 1] }]) {
      await expect(call({ __internalParams: internal })).rejects.toThrow(FieldsealConfigurationError);
    }
  });

  it("serves an ordinary call, dataPath [], as before", async () => {
    await expect(call({ __internalParams: { dataPath: [] } })).resolves.toBeNull();
  });

  it("refuses an include segment, an unknown relation, an odd length and a hop past a list", async () => {
    for (const dataPath of [
      ["include", "dataText"],
      ["select", "nope"],
      ["select", "label"],
      ["select"],
      ["select", "dataText", "select"],
      ["select", "items", "select", "holder"],
    ]) {
      await expect(call({ __internalParams: { dataPath } }), JSON.stringify(dataPath)).rejects.toThrow(
        FieldsealNotSupported,
      );
    }
  });

  it("passes raw operations through without reading it", async () => {
    await expect(
      ext.query.$allOperations({
        model: undefined,
        operation: "$queryRaw",
        args: {},
        query: async () => [],
      }),
    ).resolves.toEqual([]);
  });

  it("refuses an obligation outside the fluent chain rather than leaving it unverified", () => {
    const map = resolveMap(fieldsealFieldMap);
    const o = { resultPath: ["visits"], model: "Visit", field: "reason" } as unknown as Obligation;
    const target = { model: map.byModel.get("Visit")!, chain: ["visits"] };
    expect(rerootObligations([o], target)[0]!.resultPath).toEqual([]);
    expect(() =>
      rerootObligations([{ ...o, resultPath: ["referrals"] } as Obligation], target),
    ).toThrow(FieldsealNotSupported);
    expect(() => rerootObligations([{ ...o, resultPath: [] } as Obligation], target)).toThrow(
      FieldsealNotSupported,
    );
  });
});
