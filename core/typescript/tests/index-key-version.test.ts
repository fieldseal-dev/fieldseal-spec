/**
 * Tenant index-key versions (spec §5.6 "Index-key versions", §7.2 "The
 * index's key version", §7.8 "Rotating the tenant index key", §8; #332).
 *
 * An index declaration names the version of the tenant index key it derives
 * under (`indexKeyVersion`, default 1), the client asks the provider for
 * exactly that version through `indexKey(ctx, version)`, and the provider
 * returns that version or raises KEY_UNAVAILABLE -- never the DEK, never
 * another version, never one chosen as active for DEK writes.
 *
 * Byte stability of version 1 is carried by the pinned vectors, which run
 * unchanged; this file pins what the vectors cannot see.
 */

import { describe, expect, it } from "vitest";
import { MAX_INDEX_KEY_VERSION, SUITE_FF01, type IndexDeclaration, type KeyProvider } from "../src/index.ts";
import type { ResolvedContext } from "../src/context.ts";
import {
  DerivedKeyProvider,
  EnvelopeKeyProvider,
  InMemoryKeyDirectory,
  StaticKeyProvider,
  type KeyDirectory,
  type WrappedKeySet,
  type Wrapper,
} from "../src/keyprovider.ts";
import { validateIndexDeclaration } from "../src/blindindex.ts";
import { bytes, codeOf, codeOfAsync, CTX, DEK, INDEX_KEY, KEY_ID, makeClient, messageOf } from "./helpers.ts";

const PT = bytes("alice@example.com");
const IDX_CTX = { ...CTX, purpose: "index:exact" };
const RESOLVED: ResolvedContext = { ...IDX_CTX, suiteId: SUITE_FF01 };
const IK2 = new Uint8Array(32).map((_, i) => 0x40 + i);
const IK3 = new Uint8Array(32).map((_, i) => 0x60 + i);

/** An HMAC equality index on CTX's column; identity normalization keeps the value a function of the key alone. */
const decl = (over: Partial<IndexDeclaration> = {}): IndexDeclaration => ({
  tableUuid: CTX.tableUuid,
  columnUuid: CTX.columnUuid,
  indexId: "exact",
  suiteId: SUITE_FF01,
  idf: "hmac-sha512",
  normalize: "identity",
  truncateBits: 15,
  projectedPopulation: 65536,
  ...over,
});

const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");

describe("the declaration's indexKeyVersion (spec §5.6, §7.2; #332)", () => {
  it("absent means 1, in the validated declaration and in fs.indexes", () => {
    expect(validateIndexDeclaration(decl()).indexKeyVersion).toBe(1);
    const c = makeClient({ indexes: [decl()] });
    expect([...c.indexes.values()][0]?.indexKeyVersion).toBe(1);
  });

  it("an explicit version is accepted and reflected, frozen with the rest", () => {
    const v = validateIndexDeclaration(decl({ indexKeyVersion: 2 }));
    expect(v.indexKeyVersion).toBe(2);
    expect(Object.isFrozen(v)).toBe(true);
    expect(() => {
      (v as { indexKeyVersion: number }).indexKeyVersion = 1;
    }).toThrow(TypeError);
    const top = validateIndexDeclaration(decl({ indexKeyVersion: MAX_INDEX_KEY_VERSION }));
    expect(top.indexKeyVersion).toBe(2 ** 31 - 1);
    const c = makeClient({ keyProvider: new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKeys: { 2: IK2 } }), indexes: [decl({ indexKeyVersion: 2 })] });
    expect([...c.indexes.values()][0]?.indexKeyVersion).toBe(2);
  });

  it("refuses at construction a version that is not an integer in 1..2^31-1", () => {
    for (const bad of [0, -1, 2 ** 31, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "2", null, true, 2n]) {
      const label = typeof bad === "bigint" ? `${bad}n` : String(bad);
      expect(codeOf(() => makeClient({ indexes: [decl({ indexKeyVersion: bad as never })] })), label).toBe("CONFIGURATION_ERROR");
      expect(messageOf(() => validateIndexDeclaration(decl({ indexKeyVersion: bad as never }))), label).toMatch(/indexKeyVersion/);
    }
  });

  it("is not read back from the caller's object after validation", () => {
    const d = { ...decl({ indexKeyVersion: 2 }) } as { indexKeyVersion: number } & IndexDeclaration;
    const c = makeClient({ keyProvider: new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY, indexKeys: { 2: IK2 } }), indexes: [d] });
    const before = hexOf(c.blindIndex(PT, IDX_CTX));
    d.indexKeyVersion = 1;
    expect(hexOf(c.blindIndex(PT, IDX_CTX))).toBe(before);
    expect([...c.indexes.values()][0]?.indexKeyVersion).toBe(2);
  });
});

describe("blindIndex derives under the version the declaration names", () => {
  const both = (): StaticKeyProvider => new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY, indexKeys: { 2: IK2 } });

  it("version 1 named explicitly derives exactly what an absent version derives", () => {
    const absent = makeClient({ indexes: [decl()] });
    const explicit = makeClient({ indexes: [decl({ indexKeyVersion: 1 })] });
    expect(explicit.blindIndex(PT, IDX_CTX)).toEqual(absent.blindIndex(PT, IDX_CTX));
    // and a provider that also holds version 2 changes nothing for version 1
    expect(makeClient({ keyProvider: both(), indexes: [decl()] }).blindIndex(PT, IDX_CTX)).toEqual(absent.blindIndex(PT, IDX_CTX));
  });

  it("version 2 equals the derivation from the version-2 key, and differs from version 1", () => {
    const v2 = makeClient({ keyProvider: both(), indexes: [decl({ indexKeyVersion: 2 })] });
    // The reference: the same column derived with IK2 as the only key, in version 1.
    const reference = makeClient({ keyProvider: new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: IK2 }), indexes: [decl()] });
    const v1 = makeClient({ keyProvider: both(), indexes: [decl()] });
    expect(v2.blindIndex(PT, IDX_CTX)).toEqual(reference.blindIndex(PT, IDX_CTX));
    expect(v2.blindIndex(PT, IDX_CTX)).not.toEqual(v1.blindIndex(PT, IDX_CTX));
    expect(v2.unindexableMarker(IDX_CTX)).toEqual(reference.unindexableMarker(IDX_CTX));
  });

  it("two indexes of one column, under two versions, are each served their own (the §7.8 rebuild window)", async () => {
    const c = makeClient({
      keyProvider: both(),
      indexes: [decl({ indexId: "old" }), decl({ indexId: "new", indexKeyVersion: 2 })],
    });
    const old = c.blindIndex(PT, { ...CTX, purpose: "index:old" });
    const neu = c.blindIndex(PT, { ...CTX, purpose: "index:new" });
    expect(old).toEqual(makeClient({ indexes: [decl({ indexId: "old" })] }).blindIndex(PT, { ...CTX, purpose: "index:old" }));
    expect(neu).not.toEqual(old);
    expect(await c.blindIndexAsync(PT, { ...CTX, purpose: "index:new" })).toEqual(neu);
  });

  it("every index entry point asks indexKey for the declared version, and never encryptionKey", async () => {
    const asked: number[] = [];
    let encryptionKeyCalls = 0;
    const p: KeyProvider = {
      encryptionKey: () => {
        encryptionKeyCalls++;
        throw new Error("an index path asked encryptionKey");
      },
      indexKey: (_ctx, version) => {
        asked.push(version);
        return new Uint8Array(IK3);
      },
      decryptionKeys: () => [],
    };
    const c = makeClient({ keyProvider: p, indexes: [decl({ indexKeyVersion: 3, normalize: "nfc-casefold-v1" })] });
    c.blindIndex(PT, IDX_CTX);
    await c.blindIndexAsync(PT, IDX_CTX);
    c.unindexableMarker(IDX_CTX);
    await c.unindexableMarkerAsync(IDX_CTX);
    expect(asked).toEqual([3, 3, 3, 3]);
    expect(encryptionKeyCalls).toBe(0);
  });

  it("a version the provider does not hold is KEY_UNAVAILABLE, sync and async, never a fallback", async () => {
    const c = makeClient({ keyProvider: both(), indexes: [decl({ indexKeyVersion: 3 })] });
    expect(codeOf(() => c.blindIndex(PT, IDX_CTX))).toBe("KEY_UNAVAILABLE");
    expect(await codeOfAsync(() => c.blindIndexAsync(PT, IDX_CTX))).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => c.unindexableMarker(IDX_CTX))).toBe("KEY_UNAVAILABLE");
    expect(await codeOfAsync(() => c.unindexableMarkerAsync(IDX_CTX))).toBe("KEY_UNAVAILABLE");
  });

  it("an index key of the wrong length from a custom provider is KEY_UNAVAILABLE", () => {
    const p: KeyProvider = { encryptionKey: () => ({ key: DEK, keyId: KEY_ID }), indexKey: () => new Uint8Array(16), decryptionKeys: () => [] };
    expect(codeOf(() => makeClient({ keyProvider: p, indexes: [decl()] }).blindIndex(PT, IDX_CTX))).toBe("KEY_UNAVAILABLE");
  });
});

describe("a provider without indexKey (spec §8, #332)", () => {
  // A provider written to the earlier interface: it served index keys from encryptionKey.
  const legacy = {
    encryptionKey: (ctx: ResolvedContext) => ({ key: ctx.purpose === "encrypt" ? DEK : INDEX_KEY, keyId: KEY_ID }),
    decryptionKeys: () => [DEK],
  } as unknown as KeyProvider;

  it("is refused at construction by a client that declares an index", () => {
    expect(codeOf(() => makeClient({ keyProvider: legacy, indexes: [decl()] }))).toBe("CONFIGURATION_ERROR");
    expect(messageOf(() => makeClient({ keyProvider: legacy, indexes: [decl()] }))).toMatch(/indexKey/);
  });

  it("is accepted by a client that declares none, which never derives an index", () => {
    const c = makeClient({ keyProvider: legacy });
    expect(Buffer.from(c.decrypt(c.encrypt(PT, CTX), CTX)).equals(Buffer.from(PT))).toBe(true);
  });
});

describe("the shipped providers refuse encryptionKey for an index purpose (spec §8, #332)", () => {
  it("StaticKeyProvider, DerivedKeyProvider, EnvelopeKeyProvider", async () => {
    const st = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY });
    const de = new DerivedKeyProvider({ rootSecret: new Uint8Array(32).fill(0x5a) });
    const wrapper: Wrapper = { unwrap: async (w) => new Uint8Array(w) };
    const en = new EnvelopeKeyProvider({
      wrapper,
      directory: new InMemoryKeyDirectory([
        { scope: CTX.tenantId as Uint8Array, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: DEK }], indexKeys: [{ version: 1, wrapped: INDEX_KEY }] },
      ]),
      cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 },
    });
    await en.warm([CTX]);
    for (const p of [st, de, en]) {
      expect(codeOf(() => p.encryptionKey(RESOLVED)), p.constructor.name).toBe("KEY_UNAVAILABLE");
      expect(messageOf(() => p.encryptionKey(RESOLVED)), p.constructor.name).toMatch(/indexKey/);
      expect(p.indexKey(RESOLVED, 1)).toHaveLength(32); // and the index key is there, through indexKey
      expect(p.encryptionKey({ ...CTX, suiteId: SUITE_FF01 }).key).toHaveLength(32); // the DEK path is unchanged
    }
  });
});

describe("StaticKeyProvider index-key versions", () => {
  it("serves several versions by number; indexKey is version 1", () => {
    const p = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY, indexKeys: { 2: IK2, 7: IK3 } });
    expect(p.indexKey(RESOLVED, 1)).toEqual(INDEX_KEY);
    expect(p.indexKey(RESOLVED, 2)).toEqual(IK2);
    expect(p.indexKey(RESOLVED, 7)).toEqual(IK3);
    const only = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKeys: { 1: INDEX_KEY, 2: IK2 } });
    expect(only.indexKey(RESOLVED, 1)).toEqual(INDEX_KEY);
  });

  it("a version it was not given is KEY_UNAVAILABLE, as is one outside 1..2^31-1", () => {
    const p = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY, indexKeys: { 2: IK2 } });
    for (const v of [3, 0, -1, 2 ** 31, 1.5]) expect(codeOf(() => p.indexKey(RESOLVED, v)), String(v)).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => new StaticKeyProvider({ dek: DEK, keyId: KEY_ID }).indexKey(RESOLVED, 1))).toBe("KEY_UNAVAILABLE");
  });

  it("returns copies", () => {
    const p = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKeys: { 2: IK2 } });
    p.indexKey(RESOLVED, 2).fill(0);
    expect(p.indexKey(RESOLVED, 2)).toEqual(IK2);
  });

  it("refuses equal versions, a version equal to the DEK, version 1 given twice, and malformed versions or keys", () => {
    const make = (indexKeys: Record<string, Uint8Array>, indexKey?: Uint8Array) => () =>
      new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, ...(indexKey ? { indexKey } : {}), indexKeys });
    expect(messageOf(make({ 2: INDEX_KEY }, INDEX_KEY))).toMatch(/same key/);
    expect(messageOf(make({ 2: IK2, 3: new Uint8Array(IK2) }))).toMatch(/same key/);
    expect(messageOf(make({ 2: DEK }))).toMatch(/sibling/);
    expect(messageOf(make({ 1: IK2 }, INDEX_KEY))).toMatch(/version 1/);
    for (const name of ["0", "-1", "01", "1.5", "2147483648", "abc"]) {
      expect(codeOf(make({ [name]: IK2 })), name).toBe("CONFIGURATION_ERROR");
    }
    expect(codeOf(make({ 2: new Uint8Array(16) }))).toBe("CONFIGURATION_ERROR");
  });
});

describe("DerivedKeyProvider index-key versions", () => {
  const root = new Uint8Array(32).fill(0x5a);
  const noTenant: ResolvedContext = { ...RESOLVED, tenantId: null };

  it("version 1 derives exactly the bytes it derived before #332", () => {
    // Computed with the pre-#332 provider (encryptionKey, purpose index:exact)
    // before the change, for this root and these two scopes.
    const p = new DerivedKeyProvider({ rootSecret: root });
    expect(hexOf(p.indexKey(RESOLVED, 1))).toBe("5f3557a795e552077e69bd374fbb2c8bebce55debf36a15ed6c833f716b8d141");
    expect(hexOf(p.indexKey(noTenant, 1))).toBe("84ded2e5bdd9f0e099073593f86d5c33c5e216a5382f4be2e573354d5e931762");
  });

  it("version 2 differs from version 1, both are stable, and neither follows the DEK versions", () => {
    const a = new DerivedKeyProvider({ rootSecret: root, versions: [1], activeVersion: 1 });
    const b = new DerivedKeyProvider({ rootSecret: root, versions: [1, 2, 5], activeVersion: 5 });
    const v1 = a.indexKey(RESOLVED, 1);
    const v2 = a.indexKey(RESOLVED, 2);
    expect(v2).not.toEqual(v1);
    expect(a.indexKey(RESOLVED, 3)).not.toEqual(v2);
    expect(b.indexKey(RESOLVED, 1)).toEqual(v1);
    expect(b.indexKey(RESOLVED, 2)).toEqual(v2);
    expect(a.indexKey(RESOLVED, MAX_INDEX_KEY_VERSION)).toHaveLength(32);
    // Scoped: another tenant's version 2 is another key.
    expect(a.indexKey({ ...RESOLVED, tenantId: bytes("tenant-0002") }, 2)).not.toEqual(v2);
  });

  it("a version outside 1..2^31-1 is KEY_UNAVAILABLE", () => {
    const p = new DerivedKeyProvider({ rootSecret: root });
    for (const v of [0, -1, 2 ** 31, 1.5]) expect(codeOf(() => p.indexKey(RESOLVED, v)), String(v)).toBe("KEY_UNAVAILABLE");
  });
});

describe("EnvelopeKeyProvider index-key versions are independent of DEK versions", () => {
  const scope = CTX.tenantId as Uint8Array;
  const wrap = (k: Uint8Array): Uint8Array => k.map((b) => b ^ 0x55);
  const unwraps: number[] = [];
  const wrapper: Wrapper = {
    async unwrap(w) {
      unwraps.push(1);
      return w.map((b) => b ^ 0x55);
    },
  };
  const DEK2 = new Uint8Array(32).fill(0x77);
  const KEY_ID2 = new Uint8Array(16).fill(0x02);
  const set = (activeVersion: number): WrappedKeySet => ({
    scope,
    activeVersion,
    versions: [
      { version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK) },
      { version: 2, keyId: KEY_ID2, wrappedDek: wrap(DEK2) },
    ],
    indexKeys: [
      { version: 1, wrapped: wrap(INDEX_KEY) },
      { version: 2, wrapped: wrap(IK2) },
    ],
  });
  const cache = { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 };

  it("REGRESSION: promoting a DEK version leaves blindIndex and indexKey unchanged", async () => {
    // A directory whose active DEK version moves, as an operator's rotation does.
    let active = 1;
    const sets = [set(1), set(2)];
    const inner = [new InMemoryKeyDirectory([sets[0]!]), new InMemoryKeyDirectory([sets[1]!])];
    const directory: KeyDirectory = {
      byScope: (s) => inner[active - 1]!.byScope(s),
      byKeyId: (k) => inner[active - 1]!.byKeyId(k),
    };
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache });
    const c = makeClient({ keyProvider: p, indexes: [decl(), decl({ indexId: "v2", indexKeyVersion: 2 })] });
    await c.warm([CTX]);
    const before1 = c.blindIndex(PT, IDX_CTX);
    const before2 = c.blindIndex(PT, { ...CTX, purpose: "index:v2" });
    const ik1 = p.indexKey(RESOLVED, 1);
    const envBefore = c.encrypt(PT, CTX);

    active = 2; // promote DEK version 2
    const envAfter = c.encrypt(PT, CTX);
    // The promotion took effect on the DEK path: the new envelope names version 2's key_id ...
    expect(Buffer.from(envAfter.subarray(3, 19))).toEqual(Buffer.from(KEY_ID2));
    expect(Buffer.from(envBefore.subarray(3, 19))).toEqual(Buffer.from(KEY_ID));
    // ... and on the index path nothing moved.
    expect(c.blindIndex(PT, IDX_CTX)).toEqual(before1);
    expect(c.blindIndex(PT, { ...CTX, purpose: "index:v2" })).toEqual(before2);
    expect(p.indexKey(RESOLVED, 1)).toEqual(ik1);
    expect(ik1).toEqual(INDEX_KEY);
    // Both envelopes still decrypt: the DEK versions are both valid.
    expect(Buffer.from(c.decrypt(envBefore, CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(Buffer.from(c.decrypt(envAfter, CTX)).equals(Buffer.from(PT))).toBe(true);
  });

  it("serves each index-key version by number; warm unwraps every DEK and index-key version once", async () => {
    const p = new EnvelopeKeyProvider({ wrapper, directory: new InMemoryKeyDirectory([set(1)]), cache });
    unwraps.length = 0;
    await p.warm([CTX]);
    expect(unwraps.length).toBe(4); // two DEK versions + two index-key versions
    expect(p.cache.size).toBe(4); // index version 1 and DEK version 1 are separate slots
    expect(p.indexKey(RESOLVED, 1)).toEqual(INDEX_KEY);
    expect(p.indexKey(RESOLVED, 2)).toEqual(IK2);
  });

  it("an unlisted version is KEY_UNAVAILABLE; a listed version not yet warmed is KEY_UNAVAILABLE", async () => {
    const p = new EnvelopeKeyProvider({ wrapper, directory: new InMemoryKeyDirectory([set(1)]), cache });
    expect(codeOf(() => p.indexKey(RESOLVED, 1))).toBe("KEY_UNAVAILABLE");
    expect(messageOf(() => p.indexKey(RESOLVED, 1))).toMatch(/warm/);
    await p.warm([CTX]);
    expect(codeOf(() => p.indexKey(RESOLVED, 3))).toBe("KEY_UNAVAILABLE");
    expect(messageOf(() => p.indexKey(RESOLVED, 3))).toMatch(/no index key version 3 is registered/);
    expect(codeOf(() => p.indexKey({ ...RESOLVED, tenantId: bytes("nobody") }, 1))).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => p.indexKey(RESOLVED, 0))).toBe("KEY_UNAVAILABLE");
  });

  it("a scope with no index keys serves its DEK and refuses every index-key version", async () => {
    const p = new EnvelopeKeyProvider({
      wrapper,
      directory: new InMemoryKeyDirectory([{ scope, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK) }] }]),
      cache,
    });
    const c = makeClient({ keyProvider: p, indexes: [decl()] });
    await c.warm([CTX]);
    expect(Buffer.from(c.decrypt(c.encrypt(PT, CTX), CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(codeOf(() => c.blindIndex(PT, IDX_CTX))).toBe("KEY_UNAVAILABLE");
  });

  it("InMemoryKeyDirectory validates index-key versions and refuses the pre-#332 wrappedIndexKey member", () => {
    const base = { scope, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK) }] };
    const bad = (indexKeys: unknown) => () => new InMemoryKeyDirectory([{ ...base, indexKeys } as WrappedKeySet]);
    expect(messageOf(bad([{ version: 1, wrapped: wrap(INDEX_KEY) }, { version: 1, wrapped: wrap(IK2) }]))).toMatch(/twice/);
    for (const v of [0, -1, 2 ** 31, 1.5, "1", null]) {
      expect(codeOf(bad([{ version: v, wrapped: wrap(INDEX_KEY) }])), String(v)).toBe("CONFIGURATION_ERROR");
    }
    expect(codeOf(bad([{ version: 1 }]))).toBe("CONFIGURATION_ERROR");
    expect(codeOf(bad({ version: 1, wrapped: wrap(INDEX_KEY) }))).toBe("CONFIGURATION_ERROR");
    expect(() => bad([{ version: MAX_INDEX_KEY_VERSION, wrapped: wrap(INDEX_KEY) }])()).not.toThrow();
    const legacy = { ...base, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK), wrappedIndexKey: wrap(INDEX_KEY) }] };
    expect(messageOf(() => new InMemoryKeyDirectory([legacy as WrappedKeySet]))).toMatch(/wrappedIndexKey.*indexKeys/);
  });

  // #347 review, points 2 and 6: a custom KeyDirectory reaches the provider
  // unchecked, so warm checks the same shapes before it unwraps anything.
  const custom = (s: unknown): KeyDirectory => ({
    byScope: () => s as WrappedKeySet,
    byKeyId: () => ({ scope, version: 1 }),
  });

  it("warm refuses a custom directory's pre-#332 wrappedIndexKey, naming the migration, and unwraps nothing", async () => {
    const legacy = {
      scope,
      activeVersion: 1,
      versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK), wrappedIndexKey: wrap(INDEX_KEY) }],
    };
    const p = new EnvelopeKeyProvider({ wrapper, directory: custom(legacy), cache });
    unwraps.length = 0;
    expect(await codeOfAsync(() => p.warm([CTX]))).toBe("KEY_UNAVAILABLE");
    await expect(p.warm([CTX])).rejects.toThrow(/wrappedIndexKey.*version 1 being the key the active DEK version carried/);
    expect(unwraps.length).toBe(0);
  });

  it("warm refuses a custom directory listing an index-key version twice, or a malformed one, and unwraps nothing", async () => {
    const base = { scope, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(DEK) }] };
    const twice = { ...base, indexKeys: [{ version: 2, wrapped: wrap(INDEX_KEY) }, { version: 2, wrapped: wrap(IK2) }] };
    const p = new EnvelopeKeyProvider({ wrapper, directory: custom(twice), cache });
    unwraps.length = 0;
    await expect(p.warm([CTX])).rejects.toThrow(/version 2 twice/);
    expect(unwraps.length).toBe(0);
    expect(codeOf(() => p.indexKey(RESOLVED, 2))).toBe("KEY_UNAVAILABLE");
    for (const indexKeys of [[{ version: 0, wrapped: wrap(INDEX_KEY) }], [{ version: 1 }], { version: 1, wrapped: wrap(INDEX_KEY) }]) {
      const q = new EnvelopeKeyProvider({ wrapper, directory: custom({ ...base, indexKeys }), cache });
      expect(await codeOfAsync(() => q.warm([CTX])), JSON.stringify(indexKeys)).toBe("KEY_UNAVAILABLE");
    }
  });
});
