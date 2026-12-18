/**
 * Key providers, the DEK cache, and construction-time configuration gates
 * (spec §5.5, §5.6, §7.6, §8; docs/09 §2, §7, §8). Out of scope for the
 * vector suite by design (docs/08 §8).
 */

import { describe, expect, it } from "vitest";
import { DekCache } from "../src/cache.ts";
import { DerivedKeyProvider, EnvelopeKeyProvider, InMemoryKeyDirectory, type KeyDirectory, StaticKeyProvider, type WrappedKeySet, type Wrapper } from "../src/keyprovider.ts";
import { Fieldseal, SUITE_FF01, type Warning } from "../src/index.ts";
import type { FieldContext } from "../src/context.ts";
import { BorrowingProvider, bytes, codeOf, COLUMN, CTX, DEK, INDEX_KEY, KEY_ID, makeClient, messageOf, noIndexKey, TABLE, withEnv } from "./helpers.ts";

const PT = bytes("123456789");

describe("DekCache (spec §5.5)", () => {
  it("validates thresholds: max-age > 0, 1 ≤ max-uses ≤ 2^32, capacity ≥ 1", () => {
    expect(() => new DekCache({ maxAgeMs: 0, maxUses: 1, capacity: 1 })).toThrow(/maxAgeMs/);
    expect(() => new DekCache({ maxAgeMs: 1, maxUses: 0, capacity: 1 })).toThrow(/maxUses/);
    expect(() => new DekCache({ maxAgeMs: 1, maxUses: 2 ** 32 + 1, capacity: 1 })).toThrow(/maxUses/);
    expect(() => new DekCache({ maxAgeMs: 1, maxUses: 2 ** 32, capacity: 1 })).not.toThrow();
    expect(() => new DekCache({ maxAgeMs: 1, maxUses: 1, capacity: 0 })).toThrow(/capacity/);
  });

  it("evicts on max-age and zeroizes", () => {
    let now = 1000;
    const evicted: string[] = [];
    const c = new DekCache({ maxAgeMs: 100, maxUses: 1000, capacity: 10 }, { now: () => now, onEvict: (k, cause) => evicted.push(`${k}:${cause}`) });
    const material = new Uint8Array(32).fill(9);
    c.put("k", material);
    expect(c.get("k")![0]).toBe(9);
    now = 1099;
    expect(c.get("k")).toBeDefined();
    now = 1100;
    expect(c.get("k")).toBeUndefined();
    expect(evicted).toEqual(["k:max-age"]);
    expect(material[0]).toBe(9); // the caller's copy is untouched; the cache held its own
  });

  it("sweeps expired entries on put(), without waiting for their key to be read", () => {
    let now = 0;
    const evicted: string[] = [];
    const c = new DekCache({ maxAgeMs: 100, maxUses: 1000, capacity: 10 }, { now: () => now, onEvict: (k, cause) => evicted.push(`${k}:${cause}`) });
    c.put("a", new Uint8Array(32).fill(1));
    c.put("b", new Uint8Array(32).fill(2));
    now = 100; // both expired; neither is ever get()
    c.put("c", new Uint8Array(32).fill(3));
    expect(c.size).toBe(1);
    expect(evicted.sort()).toEqual(["a:max-age", "b:max-age"]);
  });

  it("has() does not claim an expired entry", () => {
    let now = 0;
    const c = new DekCache({ maxAgeMs: 100, maxUses: 1000, capacity: 10 }, { now: () => now });
    c.put("k", new Uint8Array(32));
    expect(c.has("k")).toBe(true);
    now = 100;
    expect(c.has("k")).toBe(false);
    expect(c.size).toBe(0);
    expect(c.metrics.evictions["max-age"]).toBe(1);
  });

  it("peek() returns a copy without counting a §5.5 use, but still enforces max-age", () => {
    let now = 0;
    const c = new DekCache({ maxAgeMs: 100, maxUses: 2, capacity: 10 }, { now: () => now });
    c.put("k", new Uint8Array(32).fill(7));
    for (let i = 0; i < 50; i++) expect(c.peek("k")![0]).toBe(7); // never depletes max-uses
    const copy = c.peek("k")!;
    copy.fill(0);
    expect(c.peek("k")![0]).toBe(7); // a copy, not the cached material
    expect(c.get("k")).toBeDefined(); // use 1
    expect(c.get("k")).toBeDefined(); // use 2 → evicted
    expect(c.peek("k")).toBeUndefined();
    c.put("k2", new Uint8Array(32));
    now = 100;
    expect(c.peek("k2")).toBeUndefined();
    expect(c.metrics.evictions["max-age"]).toBe(1);
  });

  it("evicts on max-uses exactly, and returns copies (no aliasing)", () => {
    const c = new DekCache({ maxAgeMs: 1e9, maxUses: 3, capacity: 10 });
    c.put("k", new Uint8Array(32).fill(1));
    const a = c.get("k")!;
    a.fill(0xff);
    expect(c.get("k")![0]).toBe(1);
    expect(c.get("k")).toBeDefined(); // third use
    expect(c.get("k")).toBeUndefined();
    expect(c.metrics.evictions["max-uses"]).toBe(1);
  });

  it("evicts least-recently-used beyond capacity", () => {
    const c = new DekCache({ maxAgeMs: 1e9, maxUses: 1e6, capacity: 2 });
    c.put("a", new Uint8Array(32));
    c.put("b", new Uint8Array(32));
    c.get("a"); // a is now most recent
    c.put("c", new Uint8Array(32));
    expect(c.has("a")).toBe(true);
    expect(c.has("b")).toBe(false);
    expect(c.has("c")).toBe(true);
    expect(c.metrics.evictions.capacity).toBe(1);
  });

  it("clear() zeroizes everything", () => {
    const c = new DekCache({ maxAgeMs: 1e9, maxUses: 1e6, capacity: 5 });
    c.put("a", new Uint8Array(32).fill(1));
    c.clear();
    expect(c.size).toBe(0);
    expect(c.metrics.evictions.clear).toBe(1);
  });
});

describe("StaticKeyProvider (spec §8)", () => {
  it("warns through onWarning outside test configuration, and not inside it", () => {
    const w1: Warning[] = [];
    withEnv("FIELDSEAL_TEST_MODE", undefined, () => makeClient({}, undefined, w1));
    expect(w1.map((w) => w.kind)).toContain("static-key-provider");
    const w2: Warning[] = [];
    withEnv("FIELDSEAL_TEST_MODE", "1", () => makeClient({}, undefined, w2));
    expect(w2.map((w) => w.kind)).not.toContain("static-key-provider");
  });
  it("refuses an index key equal to the DEK (spec §5.2 sibling rule)", () => {
    expect(() => new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: DEK })).toThrow(/sibling/);
  });
  it("blindIndex without an index key → KEY_UNAVAILABLE", () => {
    const c = makeClient({
      keyProvider: new StaticKeyProvider({ dek: DEK, keyId: KEY_ID }),
      indexes: [{ tableUuid: TABLE, columnUuid: COLUMN, suiteId: SUITE_FF01, idf: "hmac-sha512", normalize: "identity", truncateBits: 15, projectedPopulation: 65536 }],
    });
    expect(codeOf(() => c.blindIndex(PT, { ...CTX, purpose: "index:exact" }))).toBe("KEY_UNAVAILABLE");
  });
});

describe("DerivedKeyProvider (docs/09 §8.2)", () => {
  const root = new Uint8Array(32).fill(0x5a);
  it("round-trips across tenants, versions, and without a tenant; index key is a sibling", async () => {
    const p = new DerivedKeyProvider({ rootSecret: root, versions: [1, 2], activeVersion: 2 });
    const c = makeClient({ keyProvider: p });
    const ctxA = CTX;
    const ctxB = { ...CTX, tenantId: bytes("tenant-0002") };
    const ctxNone = { ...CTX, tenantId: null };
    for (const ctx of [ctxA, ctxB, ctxNone]) {
      const env = c.encrypt(PT, ctx);
      expect(Buffer.from(c.decrypt(env, ctx)).equals(Buffer.from(PT))).toBe(true);
    }
    // Tenant A's envelope does not decrypt under tenant B's context.
    expect(codeOf(() => c.decrypt(c.encrypt(PT, ctxA), ctxB))).toBe("COMMITMENT_INVALID");
    // key_id carries the version; v1 and v2 differ; index key ≠ dek.
    const ek2 = p.encryptionKey({ ...ctxA, suiteId: SUITE_FF01 });
    expect(ek2.keyId.subarray(12, 16)).toEqual(new Uint8Array([0, 0, 0, 2]));
    const ik = p.indexKey({ ...ctxA, suiteId: SUITE_FF01, purpose: "index:exact" }, 1);
    expect(Buffer.from(ik).equals(Buffer.from(ek2.key))).toBe(false);
    // A v1 envelope (written by an older configuration) still decrypts with v2 active.
    const old = new DerivedKeyProvider({ rootSecret: root, versions: [1], activeVersion: 1 });
    const envV1 = makeClient({ keyProvider: old }).encrypt(PT, ctxA);
    expect(Buffer.from(c.decrypt(envV1, ctxA)).equals(Buffer.from(PT))).toBe(true);
    // A version no longer valid is never a silent fallback. Before warm()
    // the scope itself is unresolved -- KEY_UNAVAILABLE (no candidates).
    // After warm() the scope resolves, the retired v1 is excluded, and the
    // remaining v2 candidate is tried and fails the commitment check --
    // COMMITMENT_INVALID, the candidate loop's honest exhaustion code.
    const onlyV2 = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root, versions: [2] }) });
    expect(codeOf(() => onlyV2.decrypt(envV1, ctxA))).toBe("KEY_UNAVAILABLE");
    await onlyV2.warm([ctxA]);
    expect(codeOf(() => onlyV2.decrypt(envV1, ctxA))).toBe("COMMITMENT_INVALID");
  });
  it("resolves scopes it has not seen only after warm()", async () => {
    const writer = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) });
    const env = writer.encrypt(PT, CTX);
    const reader = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) });
    expect(codeOf(() => reader.decrypt(env, CTX))).toBe("KEY_UNAVAILABLE");
    await reader.warm([CTX]);
    expect(Buffer.from(reader.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
  });
  it("decrypts tenantless data in a fresh process with no warm (#480)", () => {
    // A restart: the reader shares only the root secret with the writer.
    const tenantless: FieldContext = { tableUuid: CTX.tableUuid, columnUuid: CTX.columnUuid, rowId: null, purpose: "encrypt" };
    const env = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) }).encrypt(PT, tenantless);
    const reader = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) });
    expect(Buffer.from(reader.decrypt(env, tenantless)).equals(Buffer.from(PT))).toBe(true);
    // `null` is the same empty scope as an absent tenant.
    expect(Buffer.from(reader.decrypt(env, { ...CTX, tenantId: null })).equals(Buffer.from(PT))).toBe(true);
    // Every valid version of the empty scope resolves, not only the active one.
    const v1 = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root, versions: [1], activeVersion: 1 }) }).encrypt(PT, tenantless);
    const v2Reader = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root, versions: [1, 2], activeVersion: 2 }) });
    expect(Buffer.from(v2Reader.decrypt(v1, tenantless)).equals(Buffer.from(PT))).toBe(true);
    // The empty scope's entry resolves nothing else: a tenant's data still
    // needs a warm, and is not read under the empty scope.
    const tenanted = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) }).encrypt(PT, CTX);
    expect(codeOf(() => reader.decrypt(tenanted, CTX))).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => reader.decrypt(tenanted, tenantless))).toBe("KEY_UNAVAILABLE");
    // A tenantless envelope read under a tenant's context is not accepted
    // either: the scope resolves, but the context does not match.
    expect(codeOf(() => reader.decrypt(env, CTX))).toBe("COMMITMENT_INVALID");
  });
  it("resolves a tenant seen only on the index path, which is why the rule is to warm before any read (#480)", () => {
    // A process that looks a row up by its blind index first remembers the
    // tenant on the way, so a later decrypt works without a warm. A process
    // that reads by primary key first does not: the README says to warm.
    const env = makeClient({ keyProvider: new DerivedKeyProvider({ rootSecret: root }) }).encrypt(PT, CTX);
    const byKey = new DerivedKeyProvider({ rootSecret: root });
    expect(codeOf(() => makeClient({ keyProvider: byKey }).decrypt(env, CTX))).toBe("KEY_UNAVAILABLE");
    const byIndex = new DerivedKeyProvider({ rootSecret: root });
    byIndex.indexKey({ ...CTX, suiteId: SUITE_FF01 }, 1);
    expect(Buffer.from(makeClient({ keyProvider: byIndex }).decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
  });
  it("validates its options", () => {
    expect(() => new DerivedKeyProvider({ rootSecret: new Uint8Array(16) })).toThrow(/32 bytes/);
    expect(() => new DerivedKeyProvider({ rootSecret: root, versions: [1, 1] })).toThrow(/distinct/);
    expect(() => new DerivedKeyProvider({ rootSecret: root, versions: [1], activeVersion: 2 })).toThrow(/activeVersion/);
  });
});

describe("EnvelopeKeyProvider (docs/09 §8.2)", () => {
  const scope = bytes("tenant-0001");
  const dekPlain = new Uint8Array(32).fill(0x11);
  const ikPlain = new Uint8Array(32).fill(0x22);
  // A toy wrapper: "wrapping" is XOR with 0x55, and every unwrap is counted.
  const unwraps: number[] = [];
  const wrapper: Wrapper = {
    async unwrap(wrapped) {
      unwraps.push(1);
      return wrapped.map((b) => b ^ 0x55);
    },
  };
  const wrap = (k: Uint8Array): Uint8Array => k.map((b) => b ^ 0x55);
  const directory = new InMemoryKeyDirectory([
    { scope, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(dekPlain) }], indexKeys: [{ version: 1, wrapped: wrap(ikPlain) }] },
  ]);
  const provider = (): EnvelopeKeyProvider => new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } });
  // An `hmac-sha512` equality index on CTX's column: cheap enough that the
  // index-role tests stay fast, and identity normalization keeps the derived
  // value a function of the index key alone.
  const idxDecl = { tableUuid: TABLE, columnUuid: COLUMN, indexId: "exact", suiteId: SUITE_FF01, idf: "hmac-sha512" as const, normalize: "identity" as const, truncateBits: 15, projectedPopulation: 65536 };

  it("refuses a directory missing either lookup at construction, not at the first decrypt (#484)", () => {
    // TypeScript's types catch this for typed callers; a plain JavaScript
    // caller got a provider whose first decrypt threw a raw TypeError.
    for (const missing of ["byScope", "byKeyId"] as const) {
      const partial = {
        byScope: (s: Uint8Array) => directory.byScope(s),
        byKeyId: (k: Uint8Array) => directory.byKeyId(k),
      } as Record<string, unknown>;
      delete partial[missing];
      expect(() => new EnvelopeKeyProvider({ wrapper, directory: partial as unknown as InMemoryKeyDirectory, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } }))
        .toThrow(`directory.${missing} is required`);
    }
  });

  it("value path is cache-only: KEY_UNAVAILABLE before warm(), works after, never unwraps on the value path", async () => {
    const p = provider();
    const c = makeClient({ keyProvider: p });
    unwraps.length = 0;
    expect(codeOf(() => c.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
    expect(unwraps.length).toBe(0);
    await c.warm([CTX, CTX]);
    expect(unwraps.length).toBe(2); // dek + index key, once each (single-flight)
    const env = c.encrypt(PT, CTX);
    expect(Buffer.from(c.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(unwraps.length).toBe(2);
    expect(p.cache.metrics.hits).toBeGreaterThan(0);
  });

  it("an unknown tenant scope is KEY_UNAVAILABLE, and warm() reports it", async () => {
    const c = makeClient({ keyProvider: provider() });
    const other = { ...CTX, tenantId: bytes("nobody") };
    expect(codeOf(() => c.encrypt(PT, other))).toBe("KEY_UNAVAILABLE");
    await expect(c.warm([other])).rejects.toThrow(/scope/);
  });

  it("a failed unwrap never poisons the cache", async () => {
    const failing: Wrapper = {
      async unwrap() {
        throw new Error("KMS unreachable");
      },
    };
    const p = new EnvelopeKeyProvider({ wrapper: failing, directory, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } });
    const c = makeClient({ keyProvider: p });
    await expect(c.warm([CTX])).rejects.toThrow(/KMS/);
    expect(p.cache.size).toBe(0);
    expect(codeOf(() => c.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
  });

  it("max-uses eviction takes effect on the value path", async () => {
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: 2, capacity: 16 } });
    const c = makeClient({ keyProvider: p });
    await c.warm([CTX]);
    c.encrypt(PT, CTX);
    c.encrypt(PT, CTX);
    expect(codeOf(() => c.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
  });

  it("decrypt-path candidate reads do not deplete §5.5 max-uses (docs/09 §8.3: uses count per encryptionKey return)", async () => {
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: 3, capacity: 16 } });
    const c = makeClient({ keyProvider: p });
    await c.warm([CTX]);
    const env = c.encrypt(PT, CTX); // use 1
    for (let i = 0; i < 20; i++) {
      expect(Buffer.from(c.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
    }
    c.encrypt(PT, CTX); // use 2
    c.encrypt(PT, CTX); // use 3 → evicted on return
    expect(codeOf(() => c.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
  });
  it("index-role returns do not deplete max-uses; the index role has no use budget (docs/09 §8.3)", async () => {
    // `max_uses` counts DEK-role returns only. An index key is never AEAD key
    // material (spec §8) and draws no nonce, which is the whole reason
    // spec §5.5 sets the threshold, and `maxUses` is configurable as low as 1.
    // The assertion is the negative one — fetched well past maxUses and still
    // served — because "does not count" and "counts" differ only there.
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: 2, capacity: 16 } });
    const c = makeClient({ keyProvider: p, indexes: [idxDecl] });
    await c.warm([CTX]);
    const ictx = { ...CTX, purpose: "index:exact" as const };
    const first = c.blindIndex(PT, ictx);
    for (let i = 0; i < 10; i++) {
      expect(Buffer.from(c.blindIndex(PT, ictx)).equals(Buffer.from(first))).toBe(true);
    }
    expect(p.cache.metrics.evictions["max-uses"]).toBe(0);
  });

  it("an index key is still evicted on max-age (docs/09 §8.3: max_age applies to both roles)", async () => {
    // Dropping the index role's use counter must not drop the TTL check with
    // it.
    let now = Date.now();
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 100, maxUses: 2, capacity: 16 }, cacheHooks: { now: () => now } });
    const c = makeClient({ keyProvider: p, indexes: [idxDecl] });
    await c.warm([CTX]);
    const ictx = { ...CTX, purpose: "index:exact" as const };
    for (let i = 0; i < 10; i++) {
      c.blindIndex(PT, ictx); // past maxUses; TTL is now the only cause
    }
    now += 100;
    expect(codeOf(() => c.blindIndex(PT, ictx))).toBe("KEY_UNAVAILABLE");
    expect(p.cache.metrics.evictions["max-age"]).toBe(1);
    expect(p.cache.metrics.evictions["max-uses"]).toBe(0);
  });

  it("index traffic does not spend the DEK's budget (green before #212, by design)", async () => {
    // The role has always been part of the cache key, so the entries were
    // always separate and index traffic never touched the DEK's counter; what
    // #212 changed is the index entry's own counter, which the two cases above
    // pin. This one bites the mutation its name is about — a cache key that
    // dropped the role, where warm() would put the index key over the DEK and
    // size would read 1.
    const q = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: 3, capacity: 16 } });
    const d = makeClient({ keyProvider: q, indexes: [idxDecl] });
    await d.warm([CTX]);
    expect(q.cache.size).toBe(2); // one entry per role
    const ictx = { ...CTX, purpose: "index:exact" as const };
    for (let i = 0; i < 3; i++) {
      expect(d.blindIndex(PT, ictx)).toBeDefined(); // three of the DEK's three, unspent
    }
    d.encrypt(PT, CTX); // DEK use 1
    d.encrypt(PT, CTX); // DEK use 2
    d.encrypt(PT, CTX); // DEK use 3 → evicted on return
    expect(codeOf(() => d.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
  });

  // Clients sharing one provider (docs/09 §8.3, "What sharing one provider
  // means"; #215). Written from that text alone.

  it("clients sharing a provider share its cache: the second client never unwraps (docs/09 §8.3)", async () => {
    // A key is unwrapped once per residency, whichever client first needs it.
    // The second client is not warmed: it is served from the cache the first
    // client's warm filled.
    const p = provider();
    const a = makeClient({ keyProvider: p });
    const b = makeClient({ keyProvider: p });
    unwraps.length = 0;
    await a.warm([CTX]);
    expect(unwraps.length).toBe(2); // dek + index key, once each
    const envB = b.encrypt(PT, CTX); // b never warmed
    expect(Buffer.from(a.decrypt(envB, CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(Buffer.from(b.decrypt(a.encrypt(PT, CTX), CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(unwraps.length).toBe(2); // no client unwrapped again
    expect(p.cache.size).toBe(2); // one entry per role, not per client
  });

  it("clients sharing a provider spend one max-uses budget: N encryptions across both exhaust maxUses = N (docs/09 §8.3)", async () => {
    // Every client's returns of a DEK spend one budget, not one each.
    const n = 4;
    const p = new EnvelopeKeyProvider({ wrapper, directory, cache: { maxAgeMs: 60_000, maxUses: n, capacity: 16 } });
    const a = makeClient({ keyProvider: p });
    const b = makeClient({ keyProvider: p });
    await a.warm([CTX]);
    for (let i = 0; i < n; i++) {
      expect((i % 2 === 0 ? a : b).encrypt(PT, CTX)).toBeDefined(); // a, b, a, b
    }
    expect(codeOf(() => a.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => b.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
    expect(p.cache.metrics.evictions["max-uses"]).toBe(1); // one budget, spent once
  });

  it("one capacity covers every tenant: one client's warms evict another's key, which fails closed with KEY_UNAVAILABLE (docs/09 §8.3)", async () => {
    // The evicted key fails closed until it is warmed again. capacity = 2 and
    // a warm puts two entries (dek + index key), so B's warm must evict both
    // of A's whatever their LRU order.
    const scopeB = bytes("tenant-0002");
    const keyIdB = new Uint8Array(16).fill(0x0b); // differs from KEY_ID: the directory refuses duplicates
    const dekB = new Uint8Array(32).fill(0x33);
    const ikB = new Uint8Array(32).fill(0x44);
    const twoTenants = new InMemoryKeyDirectory([
      { scope, activeVersion: 1, versions: [{ version: 1, keyId: KEY_ID, wrappedDek: wrap(dekPlain) }], indexKeys: [{ version: 1, wrapped: wrap(ikPlain) }] },
      { scope: scopeB, activeVersion: 1, versions: [{ version: 1, keyId: keyIdB, wrappedDek: wrap(dekB) }], indexKeys: [{ version: 1, wrapped: wrap(ikB) }] },
    ]);
    const p = new EnvelopeKeyProvider({ wrapper, directory: twoTenants, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 2 } });
    const a = makeClient({ keyProvider: p }); // serves tenant A (CTX)
    const b = makeClient({ keyProvider: p }); // serves tenant B (ctxB)
    const ctxB = { ...CTX, tenantId: scopeB };
    await a.warm([CTX]);
    expect(a.encrypt(PT, CTX)).toBeDefined();
    await b.warm([ctxB]);
    expect(b.encrypt(PT, ctxB)).toBeDefined();
    expect(p.cache.metrics.evictions.capacity).toBe(2);
    expect(p.cache.size).toBe(2);
    expect(codeOf(() => a.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
    // "until it is warmed again": re-warming A restores it, and evicts B.
    await a.warm([CTX]);
    expect(a.encrypt(PT, CTX)).toBeDefined();
    expect(codeOf(() => b.encrypt(PT, ctxB))).toBe("KEY_UNAVAILABLE");
  });
});

describe("construction-time configuration gates (docs/09 §2, §7)", () => {
  const base = { keyProvider: new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY }) };
  const idx = { tableUuid: TABLE, columnUuid: COLUMN, suiteId: SUITE_FF01, idf: "hmac-sha512" as const, normalize: "identity" as const, truncateBits: 15, projectedPopulation: 65536 };

  it("allow-list: required, non-empty, registered, implemented; writeSuite in allow-list", () => {
    expect(messageOf(() => new Fieldseal({ ...base, allowedSuites: [], writeSuite: SUITE_FF01 }))).toMatch(/non-empty/);
    expect(messageOf(() => new Fieldseal({ ...base, allowedSuites: [0x0001], writeSuite: 0x0001 }))).toMatch(/not a registered suite/);
    expect(messageOf(() => new Fieldseal({ ...base, allowedSuites: [0xff02], writeSuite: 0xff02 }))).toMatch(/G7/);
    expect(messageOf(() => new Fieldseal({ ...base, allowedSuites: [SUITE_FF01], writeSuite: 0xff02 }))).toMatch(/writeSuite/);
    expect(messageOf(() => new Fieldseal({ ...base, allowedSuites: [SUITE_FF01], writeSuite: SUITE_FF01, readMode: "lenient" as never }))).toMatch(/readMode/);
  });

  it("index-id grammar refusals at declaration time (docs/08 §4.3: Exact, é, empty, 33 chars)", () => {
    for (const bad of ["Exact", "é", "", "a".repeat(33), "index:exact", "under_score"]) {
      expect(codeOf(() => makeClient({ indexes: [{ ...idx, indexId: bad }] })), JSON.stringify(bad)).toBe("CONFIGURATION_ERROR");
    }
    for (const good of ["exact", "prefix3", "email-domain", "a".repeat(32), "0"]) {
      expect(() => makeClient({ indexes: [{ ...idx, indexId: good }] }), good).not.toThrow();
    }
    // And at call time a malformed purpose is INVALID_ARGUMENT, never a derivation.
    const c = makeClient({ indexes: [idx] });
    expect(codeOf(() => c.blindIndex(PT, { ...CTX, purpose: "index:Exact" }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => c.blindIndex(PT, { ...CTX, purpose: "encrypt" }))).toBe("INVALID_ARGUMENT");
    // An undeclared index fails closed rather than falling back to a default IDF.
    expect(codeOf(() => c.blindIndex(PT, { ...CTX, purpose: "index:other" }))).toBe("CONFIGURATION_ERROR");
  });

  it("spec §7.6 cardinality gate: P < 2^10 or skewed needs a logged override", () => {
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, truncateBits: 7, projectedPopulation: 512 }] }))).toMatch(/§7.6/);
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, skewed: true }] }))).toMatch(/skewed/);
    expect(() =>
      makeClient({ indexes: [{ ...idx, truncateBits: 7, projectedPopulation: 512, cardinalityOverride: { reason: "reviewed", approvedBy: "ciso", date: "2026-08-22" } }] }),
    ).not.toThrow();
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, projectedPopulation: 15, truncateBits: 2 }] }))).toMatch(/≥ 16/);
  });

  it("spec §7.4 band: 2 ≤ P·2^−b < √P", () => {
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, truncateBits: 16, projectedPopulation: 100_000 }] }))).toMatch(/§7.4/); // 1.53 < 2
    expect(() => makeClient({ indexes: [{ ...idx, truncateBits: 15, projectedPopulation: 100_000 }] })).not.toThrow(); // 3.05
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, truncateBits: 8, projectedPopulation: 100_000 }] }))).toMatch(/§7.4/); // 390 ≥ √P
  });

  it("argon2 parameters: minima enforced, forbidden on hmac", () => {
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, idf: "argon2id", argon2: { timeCost: 2, memoryKib: 32768 } }] }))).toMatch(/timeCost/);
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, idf: "argon2id", argon2: { timeCost: 3, memoryKib: 1024 } }] }))).toMatch(/memoryKib/);
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, argon2: { timeCost: 3, memoryKib: 32768 } }] }))).toMatch(/hmac-sha512/);
  });

  it("argon2 cost reaches the derivation: a raised cost is a different index (#62)", () => {
    // The parity half of the gate above. A core that read t and m from a
    // module constant would return the minimum’s value for all three of
    // these and still agree with every shipped vector — the vectors pin the
    // minima — then disagree with this core the first time an operator raised
    // the cost, same column, two index values, lookup finds nothing. This
    // asserts only that the declared parameters are what the primitive is
    // invoked with; whether the primitive agrees with another core’s at a
    // raised cost is a vector obligation, and since suite 0.6.0-provisional
    // blind-index/argon2id.json carries it: raised-cost-t4-b15 and
    // unindexable-marker-t4-b15, both at t = 4.
    const at = (argon2?: { timeCost: number; memoryKib: number }): string =>
      makeClient({ indexes: [{ ...idx, idf: "argon2id" as const, ...(argon2 ? { argon2 } : {}) }] })
        .blindIndex(PT, { ...CTX, purpose: "index:exact" })
        .toString("hex");
    const minimum = at();
    expect(at({ timeCost: 3, memoryKib: 32768 })).toBe(minimum); // absent means the §7.3 minima
    expect(at({ timeCost: 4, memoryKib: 32768 })).not.toBe(minimum);
  });

  it("custom normalizers are refused; duplicate declarations are refused", () => {
    expect(messageOf(() => makeClient({ indexes: [{ ...idx, normalize: "my-normalizer" as never }] }))).toMatch(/portability/);
    expect(messageOf(() => makeClient({ indexes: [idx, idx] }))).toMatch(/duplicate/);
  });

  it("context validation at call time is typed", () => {
    const c = makeClient();
    expect(codeOf(() => c.encrypt(PT, { ...CTX, tableUuid: new Uint8Array(15) }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => c.encrypt(PT, { ...CTX, tenantId: "t" as never }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => c.encrypt(PT, { ...CTX, purpose: "index:exact" }))).toBe("INVALID_ARGUMENT");
    expect(codeOf(() => c.encrypt(PT, null as never))).toBe("INVALID_ARGUMENT");
  });

  it("a provider returning malformed material is KEY_UNAVAILABLE", () => {
    const c = makeClient({ keyProvider: { encryptionKey: () => ({ key: new Uint8Array(16), keyId: KEY_ID }), decryptionKeys: () => [], indexKey: noIndexKey } });
    expect(codeOf(() => c.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
    const c2 = makeClient({ keyProvider: { encryptionKey: () => ({ key: DEK, keyId: new Uint8Array(3) }), decryptionKeys: () => [], indexKey: noIndexKey } });
    expect(codeOf(() => c2.encrypt(PT, CTX))).toBe("KEY_UNAVAILABLE");
  });

  it("a client-level cache policy is refused, not silently dropped", () => {
    const msg = messageOf(() => makeClient({ cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } } as unknown as Record<string, never>));
    expect(msg).toMatch(/EnvelopeKeyProvider/);
    expect(msg).toMatch(/no effect/);
  });

  it("returned Buffers never alias caller or internal memory", () => {
    const c = makeClient();
    const env = c.encrypt(PT, CTX);
    const pt = c.decrypt(env, CTX);
    pt.fill(0);
    expect(Buffer.from(c.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
    const copy = new Uint8Array(env);
    env.fill(0);
    expect(Buffer.from(c.decrypt(copy, CTX)).equals(Buffer.from(PT))).toBe(true);
  });

  it("returned Buffers do not alias Node's shared Buffer pool either (docs/11 §5)", () => {
    const c = makeClient({
      readMode: "permissive",
      indexes: [{ tableUuid: TABLE, columnUuid: COLUMN, suiteId: SUITE_FF01, idf: "hmac-sha512", normalize: "identity", truncateBits: 15, projectedPopulation: 65536 }],
    });
    const env = c.encrypt(PT, CTX);
    const outputs = [env, c.decrypt(env, CTX), c.decrypt(bytes("plain pass-through"), CTX), c.blindIndex(PT, { ...CTX, purpose: "index:exact" })];
    for (const out of outputs) {
      // A pool-backed Buffer is a view into a shared ArrayBuffer larger than
      // itself; an owned allocation's ArrayBuffer is exactly the Buffer.
      expect(out.buffer.byteLength).toBe(out.length);
      expect(out.byteOffset).toBe(0);
    }
  });
});

describe("key-material ownership (docs/09 §8.1; G17, issue #67)", () => {
  const IDX_CTX = { ...CTX, purpose: "index:exact" };
  const INDEX = {
    tableUuid: CTX.tableUuid, columnUuid: CTX.columnUuid,
    suiteId: SUITE_FF01, idf: "hmac-sha512" as const, normalize: "identity" as const,
    truncateBits: 15, projectedPopulation: 65536,
  };

  /**
   * A provider that hands out references to its own buffers instead of copies.
   * §8.1 permits this -- the three shipped providers return copies, but nothing
   * obliges a custom one to, and returning a reference is the obvious efficient
   * implementation for a provider backed by a key cache it already has.
   *
   * If the core erased what a provider returned, every assertion below would
   * fail against 32 zero bytes, and in a real deployment the damage would
   * surface one operation later as COMMITMENT_INVALID on a read of data
   * written moments earlier -- a decrypt-side error for a write-side memory
   * bug. That is the regression this block exists to hold.
   */
  it("encrypt() leaves the material encryptionKey returned intact", () => {
    const p = new BorrowingProvider();
    makeClient({ keyProvider: p }).encrypt(PT, CTX);
    expect(p.dek).toEqual(DEK);
    expect(p.keyId).toEqual(KEY_ID);
  });

  it("a second write under the same provider still round-trips", () => {
    // The failure mode is not visible on the write that does the damage.
    const p = new BorrowingProvider();
    const c = makeClient({ keyProvider: p });
    c.encrypt(PT, CTX);
    expect(Buffer.from(c.decrypt(c.encrypt(PT, CTX), CTX)).equals(Buffer.from(PT))).toBe(true);
  });

  it("decrypt() leaves the candidates decryptionKeys returned intact", () => {
    const p = new BorrowingProvider();
    const c = makeClient({ keyProvider: p });
    const env = c.encrypt(PT, CTX);
    expect(Buffer.from(c.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
    expect(p.dek).toEqual(DEK);
    // ... and the same envelope decrypts again, which it could not if the
    // first read had consumed the key it borrowed.
    expect(Buffer.from(c.decrypt(env, CTX)).equals(Buffer.from(PT))).toBe(true);
  });

  it("blindIndex() leaves the index key intact, and stays deterministic", () => {
    const p = new BorrowingProvider();
    const c = makeClient({ keyProvider: p, indexes: [INDEX] });
    const first = c.blindIndex(PT, IDX_CTX);
    expect(p.tenantIndexKey).toEqual(INDEX_KEY);
    expect(c.blindIndex(PT, IDX_CTX)).toEqual(first);
  });

  it("the shipped providers return copies, so a caller's own buffer is never aliased", () => {
    // Not required by §8.1 -- a provider MAY return a reference. It is the
    // reason the pre-G17 `ek.key.fill(0)` never showed up in this suite, and
    // asserting it keeps that accident from being reintroduced as a silent
    // dependency of some other test.
    const p = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY });
    const a = p.encryptionKey({ ...CTX, suiteId: SUITE_FF01 });
    expect(a.key).toEqual(DEK);
    expect(a.key).not.toBe(DEK);
    a.key.fill(0);
    expect(DEK).toEqual(new Uint8Array(32).map((_, i) => i));
  });
});

describe("EnvelopeKeyProvider warms across a key rotation (#498, #471)", () => {
  // Neither #471's rollback nor #498's stale join, in this core. The value
  // path reads the directory on every call and a warm only puts what it read,
  // so a warm that read the directory before a rotation cannot move writes
  // back (#471). But a warm called after the rotation used to join that warm
  // and return without the new version (#498).
  const scope = CTX.tenantId as Uint8Array;
  const wrap = (k: Uint8Array): Uint8Array => k.map((b) => b ^ 0x55);
  const keyId1 = KEY_ID;
  const keyId2 = new Uint8Array(16).fill(0xc2);
  const dek1 = new Uint8Array(32).fill(0x11);
  const dek2 = new Uint8Array(32).fill(0x12);
  const ik1 = new Uint8Array(32).fill(0x21);
  const ik2 = new Uint8Array(32).fill(0x22);
  const v1 = { version: 1, keyId: keyId1, wrappedDek: wrap(dek1) };
  const v2 = { version: 2, keyId: keyId2, wrappedDek: wrap(dek2) };
  const i1 = { version: 1, wrapped: wrap(ik1) };
  const i2 = { version: 2, wrapped: wrap(ik2) };
  type Rotation = [WrappedKeySet, WrappedKeySet];
  const rotations: Record<string, Rotation> = {
    "dek-added": [
      { scope, activeVersion: 1, versions: [v1], indexKeys: [i1] },
      { scope, activeVersion: 2, versions: [v2, v1], indexKeys: [i1] },
    ],
    "dek-revoked": [
      { scope, activeVersion: 1, versions: [v1], indexKeys: [i1] },
      { scope, activeVersion: 2, versions: [v2], indexKeys: [i1] },
    ],
    "index-key-added": [
      { scope, activeVersion: 1, versions: [v1], indexKeys: [i1] },
      { scope, activeVersion: 1, versions: [v1], indexKeys: [i1, i2] },
    ],
  };
  // A directory that builds a fresh set object on every read, as one backed
  // by a database would, so the single-flight cannot lean on identity.
  const rotating = (initial: WrappedKeySet): { dir: KeyDirectory; set: (s: WrappedKeySet) => void } => {
    let current = initial;
    const copy = (s: WrappedKeySet): WrappedKeySet => ({
      scope: s.scope,
      activeVersion: s.activeVersion,
      versions: s.versions.map((v) => ({ ...v, keyId: v.keyId.slice(), wrappedDek: v.wrappedDek.slice() })),
      indexKeys: (s.indexKeys ?? []).map((ik) => ({ ...ik, wrapped: ik.wrapped.slice() })),
    });
    return {
      dir: {
        byScope: (sc) => (Buffer.from(sc).equals(Buffer.from(scope)) ? copy(current) : undefined),
        byKeyId: (k) => {
          const v = current.versions.find((x) => Buffer.from(x.keyId).equals(Buffer.from(k)));
          return v === undefined ? undefined : { scope, version: v.version };
        },
      },
      set: (s) => {
        current = s;
      },
    };
  };
  const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

  for (const [name, [before, after]] of Object.entries(rotations)) {
    it(`${name}: a warm after the rotation loads the new keys, and the stale warm finishing last rolls nothing back`, async () => {
      const d = rotating(before);
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      let aStarted = false;
      const wrapper: Wrapper = {
        async unwrap(wrapped) {
          if (!aStarted) {
            aStarted = true; // warm A's first unwrap: it has read `before`
            await gate;
          }
          return wrapped.map((b) => b ^ 0x55);
        },
      };
      const p = new EnvelopeKeyProvider({ wrapper, directory: d.dir, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } });
      const a = p.warm([CTX]);
      d.set(after);
      const b = p.warm([CTX]);
      // Before the fix B joined A and could not settle until A did.
      const bFirst = await Promise.race([b.then(() => "b"), new Promise((r) => setTimeout(() => r("timeout"), 200))]);
      expect(bFirst).toBe("b");
      // B alone loaded the new keys...
      if (name === "index-key-added") expect(hex(p.indexKey(CTX as never, 2))).toBe(hex(ik2));
      else expect(hex(p.encryptionKey(CTX as never).keyId)).toBe(hex(keyId2));
      // ...and the stale warm finishing last changes nothing (#471).
      release();
      await a;
      if (name === "index-key-added") {
        expect(hex(p.indexKey(CTX as never, 2))).toBe(hex(ik2));
        expect(hex(p.encryptionKey(CTX as never).keyId)).toBe(hex(keyId1));
      } else {
        const k = p.encryptionKey(CTX as never);
        expect(hex(k.keyId)).toBe(hex(keyId2));
        expect(hex(k.key)).toBe(hex(dek2));
      }
      if (name === "dek-revoked") {
        // v1 is no longer listed, so nothing offers it (and A no longer
        // puts it back into the cache).
        expect(p.decryptionKeys({ keyId: keyId1 } as never)).toEqual([]);
      }
    });
  }

  it("a stale warm finishing last does not evict the new DEK from a full cache (#498 review)", async () => {
    const [before, after] = rotations["dek-revoked"]!;
    const d = rotating(before);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let sawV1 = false;
    const wrapper: Wrapper = {
      async unwrap(wrapped) {
        if (hex(wrapped) === hex(v1.wrappedDek) && !sawV1) {
          sawV1 = true; // warm A is unwrapping v1: hold it
          await gate;
        }
        return wrapped.map((b) => b ^ 0x55);
      },
    };
    // Capacity 2: v2 and the index key fill it.
    const p = new EnvelopeKeyProvider({ wrapper, directory: d.dir, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 2 } });
    const a = p.warm([CTX]);
    d.set(after);
    await p.warm([CTX]);
    release();
    await a;
    expect(sawV1).toBe(true);
    const k = p.encryptionKey(CTX as never);
    expect(hex(k.keyId)).toBe(hex(keyId2));
    expect(hex(p.indexKey(CTX as never, 1))).toBe(hex(ik1));
  });

  it("concurrent warms that read equal sets still share one unwrap per key, though the directory builds a new object per read", async () => {
    const d = rotating(rotations["dek-added"]![0]);
    let calls = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const wrapper: Wrapper = {
      async unwrap(wrapped) {
        calls++;
        await gate;
        return wrapped.map((b) => b ^ 0x55);
      },
    };
    const p = new EnvelopeKeyProvider({ wrapper, directory: d.dir, cache: { maxAgeMs: 60_000, maxUses: 1000, capacity: 16 } });
    const warms = Array.from({ length: 8 }, () => p.warm([CTX]));
    release();
    await Promise.all(warms);
    expect(calls).toBe(2); // dek + index key, once
  });
});
