/**
 * A lookup on a `tenant_bound` field needs the application's tenant filter
 * (#556, docs/13 §3).
 *
 * Another tenant's row can share the looked-up value's index value, and cannot
 * be decrypted under the tenant in scope. The collision here is a real one:
 * values of A are tried until one shares its index value with a row of B, under
 * fixed keys, so the same one does on every run. `TextKeyed.region` is the
 * plaintext tenant field.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import {
  CommitmentInvalidError,
  type EnvelopeHeader,
  EnvelopeKeyProvider,
  type Fieldseal,
  InMemoryKeyDirectory,
  type KeyProvider,
  KeyUnavailableError,
  StaticKeyProvider,
} from "@fieldseal/core";

import { buildContext, indexContext } from "../src/context.ts";
import { extensionInternals } from "../src/internals.ts";
import { candidateScope, tenantScope } from "../src/index.ts";
import { tenantLookups } from "../src/tenantlookup.ts";
import { applyReads, type ReadCtx } from "../src/visitor/read.ts";
import type { RewriteIntent } from "../src/visitor/rewrite.ts";
import { clearDb, DEK, INDEX_KEY, KEY_ID, loose, makeClient } from "./helpers.ts";

const B_ROWS = 400;
const CAUSE = "another tenant's row";
const FILTER = "filter on your own plaintext tenant field";
const OWN_KEY = "a key of the tenant in scope is not available";

const { base, prisma, extension } = makeClient();
const db = loose(prisma);

async function clear(): Promise<void> {
  await base.textKeyed.deleteMany({});
  await base.folderNote.deleteMany({});
  await base.folder.deleteMany({});
  await clearDb(base);
}

beforeEach(clear);
afterAll(async () => {
  await clear();
  await base.$disconnect();
});

type Extension = ReturnType<typeof makeClient>["extension"];

/** The index value of `value` in `model.field` under `tenant`, as the adapter derives it. */
function index(ext: Extension, tenant: string, model: string, field: string, value: string): string {
  const { client, map, contextOptions } = extensionInternals(ext)!;
  const m = map.byModel.get(model)!;
  const enc = m.encrypted.find((e) => e.field === field)!;
  return tenantScope(tenant, () => {
    const ctx = buildContext(m, enc, {}, "findMany", contextOptions);
    return Buffer.from(
      (client as Fieldseal).blindIndex(value, indexContext(ctx, "exact", contextOptions)),
    ).toString("hex");
  });
}

const ofB = Array.from({ length: B_ROWS }, (_, i) => `b-${String(i)}@example.com`);

/** A value `{prefix}-N` whose index value under A is that of one of `ofB` under B, and that one. */
function colliding(ext: Extension, prefix: string, model = "TextKeyed", field = "body") {
  const held = new Map(ofB.map((v) => [index(ext, "b", model, field, v), v]));
  for (let i = 0; ; i++) {
    const value = `${prefix}-${String(i)}@example.com`;
    const other = held.get(index(ext, "a", model, field, value));
    if (other !== undefined) return { value, other };
  }
}

/** B's rows and A's, through `client`; returns A's colliding value. */
async function store(client = db, ext = extension): Promise<string> {
  const { value } = colliding(ext, "a");
  await tenantScope("b", () =>
    client["textKeyed"]!["createMany"]!({
      data: ofB.map((body, i) => ({ id: `b${String(i)}`, region: "b", body })),
    }),
  );
  await tenantScope("a", () =>
    client["textKeyed"]!["createMany"]!({
      data: [
        { id: "a0", region: "a", body: value },
        { id: "a1", region: "a", body: "other@example.com" },
      ],
    }),
  );
  return value;
}

async function failure(run: () => Promise<unknown>): Promise<Error & { code: string }> {
  try {
    await run();
  } catch (e) {
    return e as Error & { code: string };
  }
  throw new Error("nothing was raised");
}

function expectNamed(e: Error & { code: string }): void {
  expect(e.message.split(FILTER)).toHaveLength(2);
  expect(e.message).not.toContain("@example.com");
  // What a log or an uncaught error prints.
  expect(e.stack!.split(FILTER)).toHaveLength(2);
  expect(e.stack).toMatch(/\n\s+at /);
  // Another tenant's row is blamed on a condition the reader can check, since
  // the query may already have the filter; a missing key of the tenant's own
  // comes before it.
  const filter = e.message.indexOf(FILTER);
  expect(e.message.indexOf(CAUSE)).toBeGreaterThan(filter);
  const own = e.message.indexOf(OWN_KEY);
  if (e.code === "KEY_UNAVAILABLE") {
    expect(own).toBeGreaterThan(0);
    expect(own).toBeLessThan(filter);
  } else {
    expect(own).toBe(-1);
  }
}

/** Flip the last bit of a stored envelope, which its commitment covers. */
function damaged(sealed: Uint8Array): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.from(sealed);
  bytes[bytes.length - 1]! ^= 1;
  return bytes;
}

describe("a lookup that another tenant's row collides with (#556)", () => {
  it("raises COMMITMENT_INVALID naming the tenant filter, and the filter returns the row", async () => {
    const value = await store();
    for (const where of [{ body: value }, { body: { equals: value } }, { body: { in: [value] } }]) {
      const e = await failure(() => tenantScope("a", () => db["textKeyed"]!["findMany"]!({ where })));
      expect(e).toBeInstanceOf(CommitmentInvalidError);
      expect(e.name).toBe("CommitmentInvalidError");
      expect(e.code).toBe("COMMITMENT_INVALID");
      expectNamed(e);
      const rows = await tenantScope("a", () =>
        db["textKeyed"]!["findMany"]!({ where: { ...where, region: "a" } }),
      );
      expect(rows.map((r: { id: string; body: string }) => [r.id, r.body])).toEqual([["a0", value]]);
    }
  });

  it("fails the same way for a value nobody has, and finds nothing with the filter", async () => {
    await store();
    const { value: body } = colliding(extension, "nobody");
    const find = (where: object) =>
      tenantScope("a", () => db["textKeyed"]!["findMany"]!({ where }));
    expectNamed(await failure(() => find({ body })));
    expect(await find({ body, region: "a" })).toEqual([]);
  });

  it("names it when candidateScope reads the field", async () => {
    const body = await store();
    const e = await failure(() =>
      tenantScope("a", () => candidateScope(() => db["textKeyed"]!["findMany"]!({ where: { body } }))),
    );
    expect(e.code).toBe("COMMITMENT_INVALID");
    expectNamed(e);
  });

  // Nothing is decrypted here, so nothing raises: the filter is all that keeps
  // B's colliding row out, as the README says.
  it.each([
    { named: "with the filter", mine: { region: "a" }, reached: 0 },
    { named: "without it", mine: {}, reached: 1 },
  ])("reads another tenant's row in candidateScope unless filtered: $named", async ({ mine, reached }) => {
    const scoped = (operation: string, args: object) =>
      tenantScope("a", () => candidateScope(() => db["textKeyed"]![operation]!(args)));
    const where = { body: await store(), ...mine };
    expect(await scoped("count", { where })).toBe(1 + reached);
    expect(await scoped("findMany", { where, select: { id: true } })).toHaveLength(1 + reached);
  });

  // Up to 0.4.1 these changed and deleted B's colliding row without the filter
  // (GHSA-8j3g-9cp4-m55p, route A), and with it A's own collisions.
  it.each([
    { named: "with the filter", mine: { region: "a" } },
    { named: "without it", mine: {} },
  ])("writes to no row picked by a lookup in candidateScope: $named", async ({ mine }) => {
    const where = { body: await store(), ...mine };
    const stored = async () =>
      JSON.stringify(await base.textKeyed.findMany({ orderBy: { id: "asc" } }));
    const before = await stored();
    const data = { region: "changed" };
    for (const [operation, args] of [
      ["deleteMany", { where }],
      ["updateMany", { where, data }],
      ["updateManyAndReturn", { where, data }],
      ["updateManyAndReturn", { where, data, select: { id: true } }],
    ] as const) {
      const e = await failure(() =>
        tenantScope("a", () => candidateScope(() => db["textKeyed"]![operation]!(args))),
      );
      expect(e.name).toBe("FieldsealNotSupported");
      expect(e.message).toContain("`body` is tenant_bound");
      expect(e.message).toContain("filter that findMany on your own plaintext tenant field");
      expect(e.message).not.toContain("@example.com");
      expect(await stored()).toBe(before);
    }
  });

  it("the way out it names deletes the tenant's own row and no other", async () => {
    const body = await store();
    await tenantScope("a", async () => {
      const rows = await db["textKeyed"]!["findMany"]!({ where: { body, region: "a" } });
      const ids = rows.map((r: { id: string }) => r.id);
      expect(ids).toEqual(["a0"]);
      await db["textKeyed"]!["deleteMany"]!({ where: { id: { in: ids } } });
    });
    const left = (region: string) => base.textKeyed.count({ where: { region } });
    expect([await left("a"), await left("b")]).toEqual([1, B_ROWS]);
  });

  it("names it for a relation filtered under include, and for a fluent read", async () => {
    const { value: tag, other } = colliding(extension, "a", "FolderNote", "tag");
    const folder = await db["folder"]!["create"]!({ data: { label: "shared" } });
    const note = (tenant: string, value: string) =>
      tenantScope(tenant, () =>
        db["folderNote"]!["create"]!({ data: { tag: value, folderId: folder.id } }),
      );
    await note("a", tag);
    await note("b", other);
    const where = { id: folder.id };
    expectNamed(
      await failure(() =>
        tenantScope("a", () =>
          db["folder"]!["findMany"]!({ where, include: { notes: { where: { tag } } } }),
        ),
      ),
    );
    const fluent = prisma as unknown as { folder: { findUnique(a: unknown): any } };
    expectNamed(
      await failure(() =>
        tenantScope("a", async () => await fluent.folder.findUnique({ where }).notes({ where: { tag } })),
      ),
    );
  });

  it("leaves the message of a read that is not such a lookup alone", async () => {
    await store();
    const e = await failure(() => tenantScope("a", () => db["textKeyed"]!["findMany"]!({})));
    expect(e.code).toBe("COMMITMENT_INVALID");
    expect(e.message).not.toContain(FILTER);
  });

  it("names it for a related row of another tenant, loaded with the tenant's own", async () => {
    const folder = await db["folder"]!["create"]!({ data: { label: "shared" } });
    for (const [tenant, tag] of [["a", "mine"], ["b", "theirs"]] as const) {
      await tenantScope(tenant, () =>
        db["folderNote"]!["create"]!({ data: { id: `n${tenant}`, tag, folderId: folder.id } }),
      );
    }
    const mine = { where: { tag: "mine", id: "na" } };
    const find = (args: object) =>
      tenantScope("a", () => db["folderNote"]!["findMany"]!({ ...mine, ...args }));
    expect(await find({})).toHaveLength(1);
    const e = await failure(() => find({ include: { folder: { include: { notes: true } } } }));
    expectNamed(e);
    expect(e.message).toContain("A related row loaded with it can be another tenant's too");
  });

  it("says nothing for a field that is not tenant-bound", async () => {
    const create = (data: object) =>
      tenantScope("a", () => db["textKeyed"]!["create"]!({ data }));
    await create({ id: "a0", region: "a", body: "mine", note: "n" });
    const { note } = (await base.textKeyed.findFirst({ where: { id: "a0" } }))!;
    await base.textKeyed.update({
      where: { id: "a0" },
      data: { note: Buffer.from(damaged(Buffer.from(note!, "base64"))).toString("base64") },
    });
    const where = { body: "mine", region: "a" };
    const field = await failure(() =>
      tenantScope("a", () => db["textKeyed"]!["findMany"]!({ where })),
    );
    expect(field.code).toBe("COMMITMENT_INVALID");
    expect(field.message).not.toContain(FILTER);
  });

  it("counts lookups on tenant-bound fields only, and the rows under them", async () => {
    const { client, map, contextOptions } = extensionInternals(extension)!;
    const model = (name: string) => map.byModel.get(name)!;
    const intent = (name: string, field: string) =>
      ({ model: model(name), enc: model(name).encrypted.find((e) => e.field === field)! }) as RewriteIntent;
    expect([...tenantLookups([intent("Patient", "email"), intent("TextKeyed", "body")])]).toEqual([
      "TextKeyed",
    ]);

    // No fixture model has a relation to another with a tenant-bound field, so
    // the read pass is called as the extension calls it: `Folder` stands for
    // the model looked up, and the note under it is B's.
    const folder = await db["folder"]!["create"]!({ data: { label: "shared" } });
    await tenantScope("b", () =>
      db["folderNote"]!["create"]!({ data: { tag: "theirs", folderId: folder.id } }),
    );
    const read = (looked: string) =>
      failure(async () => {
        const row = await base.folder.findFirst({ include: { notes: true } });
        tenantScope("a", () =>
          applyReads(model("Folder"), row, {
            client,
            map,
            rootArgs: {},
            operation: "findMany",
            context: contextOptions,
            exposeIndexColumns: false,
            tenantLookups: new Set([looked]),
          } as unknown as ReadCtx),
        );
      });
    expectNamed(await read("Folder"));
    expect((await read("Patient")).message).not.toContain(FILTER);
  });

  it("leaves a stored or frozen error the provider throws as it was", async () => {
    class Down extends StaticKeyProvider {
      error: Error | undefined;
      override decryptionKeys(header: EnvelopeHeader) {
        if (this.error !== undefined) throw this.error;
        return super.decryptionKeys(header);
      }
    }
    const keyProvider = new Down({ dek: DEK, indexKey: INDEX_KEY, keyId: KEY_ID });
    const c = makeClient({ keyProvider });
    const texts = loose(c.prisma)["textKeyed"]!;
    await tenantScope("a", () =>
      texts["create"]!({ data: { id: "a0", region: "a", body: "mine" } }),
    );
    const cause = new Error("timeout");
    for (const stackReadBefore of [true, false]) {
      const stored = Object.assign(new KeyUnavailableError(KEY_ID, "breaker open"), { cause });
      if (stackReadBefore) expect(stored.stack).not.toContain(FILTER);
      keyProvider.error = Object.freeze(stored);
      const e = await failure(() =>
        tenantScope("a", () => texts["findMany"]!({ where: { body: "mine", region: "a" } })),
      );
      expect(e).toBeInstanceOf(KeyUnavailableError);
      expect({ ...e }).toEqual({ ...stored });
      expectNamed(e);
      const plain = await failure(() => tenantScope("a", () => texts["findMany"]!({})));
      expect(plain).toBe(stored);
      expect(`${plain.message}${plain.stack!}`).not.toContain(FILTER);
    }
    await c.base.$disconnect();
  });
});

describe("KEY_UNAVAILABLE, with only this tenant's keys loaded (#556)", () => {
  const scope = (tenant: string, n: number) => ({
    scope: Buffer.from(tenant, "utf8"),
    activeVersion: 1,
    versions: [
      { version: 1, keyId: new Uint8Array(16).fill(n), wrappedDek: new Uint8Array(32).fill(n + 1) },
    ],
    indexKeys: [{ version: 1, wrapped: new Uint8Array(32).fill(n + 2) }],
  });
  const provider = (...scopes: ReturnType<typeof scope>[]): KeyProvider =>
    new EnvelopeKeyProvider({
      wrapper: { unwrap: async (wrapped) => wrapped.map((b) => b ^ 0x55) },
      directory: new InMemoryKeyDirectory(scopes),
      cache: { maxAgeMs: 60_000, maxUses: 1_000_000, capacity: 16 },
    });

  it("names the tenant filter, and the filter returns the row", async () => {
    // One process holds both tenants' keys and stores their rows.
    const both = makeClient({ keyProvider: provider(scope("a", 1), scope("b", 11)) });
    const warm = extensionInternals(both.extension)!;
    const m = warm.map.byModel.get("TextKeyed")!;
    const enc = m.encrypted.find((f) => f.field === "body")!;
    for (const tenant of ["a", "b"]) {
      const ctx = tenantScope(tenant, () => buildContext(m, enc, {}, "findMany", {}));
      await (warm.client as Fieldseal).warm([ctx, indexContext(ctx, "exact", {})]);
    }
    const body = await store(loose(both.prisma), both.extension);

    // Another starts cold. L4 warms what the lookup asked for, tenant A's.
    const cold = makeClient({ keyProvider: provider(scope("a", 1), scope("b", 11)) });
    const find = (where: object) =>
      tenantScope("a", () => loose(cold.prisma)["textKeyed"]!["findMany"]!({ where }));
    const e = await failure(() => find({ body }));
    expect(e).toBeInstanceOf(KeyUnavailableError);
    expect(e.code).toBe("KEY_UNAVAILABLE");
    expectNamed(e);
    expect((await find({ body, region: "a" })).map((r: { body: string }) => r.body)).toEqual([body]);

    // A lookup whose own key is missing read no row, so no row is to blame.
    const none = makeClient({ keyProvider: provider(scope("b", 11)) });
    const own = await failure(() =>
      tenantScope("a", () => loose(none.prisma)["textKeyed"]!["findMany"]!({ where: { body } })),
    );
    expect(own.code).toBe("KEY_UNAVAILABLE");
    expect(own.message).not.toContain(FILTER);
    await Promise.all([both, cold, none].map((c) => c.base.$disconnect()));
  });
});
