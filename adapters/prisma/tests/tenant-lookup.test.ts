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
  EnvelopeKeyProvider,
  type Fieldseal,
  InMemoryKeyDirectory,
  type KeyProvider,
  KeyUnavailableError,
} from "@fieldseal/core";

import { buildContext, indexContext } from "../src/context.ts";
import { extensionInternals } from "../src/internals.ts";
import { candidateScope, tenantScope } from "../src/index.ts";
import { clearDb, loose, makeClient } from "./helpers.ts";

const B_ROWS = 400;
const CAUSE = "another tenant's row";
const FILTER = "Filter on your own plaintext tenant field";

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

function expectNamed(e: Error): void {
  expect(e.message).toContain(CAUSE);
  expect(e.message.split(FILTER)).toHaveLength(2);
  expect(e.message).not.toContain("@example.com");
  // What a log or an uncaught error prints.
  expect(e.stack).toContain(FILTER);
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
