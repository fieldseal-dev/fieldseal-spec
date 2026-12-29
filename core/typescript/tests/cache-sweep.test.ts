/**
 * The max-age sweep on `put` (#478; spec §5.5; docs/09 §8.3).
 *
 * Every `put` sweeps expired entries before it evicts anything for capacity,
 * so an expired entry never takes a capacity eviction owed to a live one.
 * Before #478 the sweep walked the whole cache on every put, so a fill was
 * quadratic. It now walks an insertion-time list from its oldest end and stops
 * at the first live entry. Mirrors `core/python/tests/test_cache_sweep.py`.
 *
 * These tests pin both halves: the cost no longer grows with the cache, and
 * the result is still exactly what a walk of every entry gives, including the
 * cases a cheaper sweep gets wrong (an LRU-ordered early stop, a throttled
 * sweep, a clock that steps back — the default clock, `Date.now`, can).
 */

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { DekCache, type EvictionCause } from "../src/cache.ts";

const MAX_AGE = 100;

function notSwept(evicted: string[]): string[] {
  return evicted.filter((e) => !e.endsWith(":max-age"));
}

function cache(capacity: number, now: { t: number }, evicted: string[]): DekCache {
  return new DekCache(
    { maxAgeMs: MAX_AGE, maxUses: 3, capacity },
    { now: () => now.t, onEvict: (k, cause) => evicted.push(`${k}:${cause}`) },
  );
}

/**
 * The reference: the cache as it was before #478, with a sweep that walks
 * every entry. Only what the comparison reads is kept.
 */
class FullWalkCache {
  readonly metrics = { hits: 0, misses: 0, evictions: { "max-age": 0, "max-uses": 0, capacity: 0, explicit: 0, clear: 0 } };
  readonly #entries = new Map<string, { insertedAt: number; uses: number; counted: boolean; v: number }>();
  readonly capacity: number;
  readonly now: { t: number };
  readonly evicted: string[];
  constructor(capacity: number, now: { t: number }, evicted: string[]) {
    this.capacity = capacity;
    this.now = now;
    this.evicted = evicted;
  }
  get size(): number {
    return this.#entries.size;
  }
  #drop(k: string, cause: EvictionCause, count: boolean): void {
    this.#entries.delete(k);
    if (count) {
      this.metrics.evictions[cause]++;
      this.evicted.push(`${k}:${cause}`);
    }
  }
  #expired(e: { insertedAt: number }): boolean {
    return this.now.t - e.insertedAt >= MAX_AGE;
  }
  put(k: string, v: number, counted: boolean): void {
    for (const [key, e] of [...this.#entries]) if (this.#expired(e)) this.#drop(key, "max-age", true);
    if (this.#entries.has(k)) this.#drop(k, "explicit", false);
    while (this.#entries.size >= this.capacity) this.#drop(this.#entries.keys().next().value as string, "capacity", true);
    this.#entries.set(k, { insertedAt: this.now.t, uses: 0, counted, v });
  }
  #read(k: string, touch: boolean): number | undefined {
    const e = this.#entries.get(k);
    if (e === undefined || this.#expired(e)) {
      if (e !== undefined) this.#drop(k, "max-age", true);
      this.metrics.misses++;
      return undefined;
    }
    this.metrics.hits++;
    if (!touch) return e.v;
    if (e.counted && ++e.uses >= 3) {
      this.#drop(k, "max-uses", true);
      return e.v;
    }
    this.#entries.delete(k);
    this.#entries.set(k, e);
    return e.v;
  }
  get(k: string): number | undefined {
    return this.#read(k, true);
  }
  peek(k: string): number | undefined {
    return this.#read(k, false);
  }
  has(k: string): boolean {
    const e = this.#entries.get(k);
    if (e === undefined) return false;
    if (this.#expired(e)) {
      this.#drop(k, "max-age", true);
      return false;
    }
    return true;
  }
  evict(k: string): void {
    if (this.#entries.has(k)) this.#drop(k, "explicit", true);
  }
  clear(): void {
    for (const k of [...this.#entries.keys()]) this.#drop(k, "clear", true);
  }
}

describe("max-age sweep result (#478)", () => {
  it("sweeps an expired entry that sits behind a live one in LRU order", () => {
    // `a` is the oldest entry but the most recently used, so the LRU front is
    // `b`, still live. An early stop in LRU order would keep `a` and evict `b`
    // for capacity.
    const now = { t: 0 };
    const evicted: string[] = [];
    const c = cache(2, now, evicted);
    c.put("a", new Uint8Array(32));
    now.t = 10;
    c.put("b", new Uint8Array(32));
    expect(c.get("a")).toBeDefined(); // a moves to the LRU back
    now.t = MAX_AGE; // a is expired (age 100); b is not (age 90)
    c.put("c", new Uint8Array(32));
    expect(evicted).toEqual(["a:max-age"]);
    expect(c.has("b") && c.has("c")).toBe(true);
    expect(c.metrics.evictions.capacity).toBe(0);
  });

  it("sweeps on every put, so no live key is evicted for capacity", () => {
    // A sweep throttled to once a second would leave "old" in its slot and
    // evict "live" for capacity in its place.
    const now = { t: 0 };
    const evicted: string[] = [];
    const c = cache(2, now, evicted);
    c.put("old", new Uint8Array(32));
    now.t = MAX_AGE - 0.5;
    c.put("live", new Uint8Array(32));
    now.t = MAX_AGE;
    c.put("new", new Uint8Array(32));
    expect(evicted).toEqual(["old:max-age"]);
    expect(c.has("live") && c.has("new")).toBe(true);
    expect(c.metrics.evictions.capacity).toBe(0);
  });

  it("stays exact when the clock steps back", () => {
    // `b` is put after `a` but stamped earlier, so it expires first.
    const now = { t: MAX_AGE };
    const evicted: string[] = [];
    const c = cache(2, now, evicted);
    c.put("a", new Uint8Array(32)); // inserted at 100
    now.t = 0;
    c.put("b", new Uint8Array(32)); // inserted at 0: the clock stepped back
    now.t = MAX_AGE; // b is expired (age 100); a is not (age 0)
    c.put("c", new Uint8Array(32));
    expect(evicted).toEqual(["b:max-age"]);
    expect(c.has("a") && c.has("c")).toBe(true);
    expect(c.metrics.evictions.capacity).toBe(0);
  });

  it("matches a walk of every entry for any sequence of operations", () => {
    // Return values, evictions, size and metrics after every step. The order
    // of the evictions within one sweep is not compared: the old walk went in
    // LRU order, the new one goes oldest first. Every other eviction is
    // compared in order.
    const key = fc.integer({ min: 0, max: 7 });
    const op = fc.oneof(
      fc.tuple(fc.constant("put" as const), key, fc.boolean()),
      fc.tuple(fc.constantFrom("get" as const, "peek" as const, "has" as const, "evict" as const), key),
      fc.tuple(fc.constant("tick" as const), fc.integer({ min: -30, max: 80 })),
      fc.tuple(fc.constant("clear" as const)),
    );
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 5 }), fc.array(op, { maxLength: 60 }), (capacity, ops) => {
        const now = { t: 1000 };
        const evA: string[] = [];
        const evB: string[] = [];
        const a = cache(capacity, now, evA);
        const b = new FullWalkCache(capacity, now, evB);
        for (const o of ops) {
          evA.length = 0;
          evB.length = 0;
          if (o[0] === "tick") {
            now.t += o[1];
            continue;
          }
          if (o[0] === "put") {
            a.put(`k${o[1]}`, new Uint8Array(32).fill(o[1]), { counted: o[2] });
            b.put(`k${o[1]}`, o[1], o[2]);
          } else if (o[0] === "clear") {
            a.clear();
            b.clear();
          } else if (o[0] === "has") {
            expect(a.has(`k${o[1]}`)).toBe(b.has(`k${o[1]}`));
          } else if (o[0] === "evict") {
            a.evict(`k${o[1]}`);
            b.evict(`k${o[1]}`);
          } else {
            expect(a[o[0]](`k${o[1]}`)?.[0]).toBe(b[o[0]](`k${o[1]}`));
          }
          expect([...evA].sort()).toEqual([...evB].sort());
          // Outside a sweep the order is LRU order in both: the capacity
          // victim and the order `clear` drops in. The reference keeps LRU
          // order in its Map; the cache under test keeps it in a list.
          expect(notSwept(evA)).toEqual(notSwept(evB));
          expect(a.size).toBe(b.size);
          expect(a.metrics).toEqual(b.metrics);
        }
      }),
      { numRuns: 300 },
    );
  });
});

describe("max-age sweep cost (#478)", () => {
  function putCostAtFull(capacity: number): number {
    // Median ms per put on a full cache of live entries: each put sweeps
    // (finding nothing expired) and evicts one entry for capacity.
    const c = new DekCache({ maxAgeMs: 86_400_000, maxUses: 3, capacity });
    const m = new Uint8Array(32);
    for (let i = 0; i < capacity; i++) c.put(`fill${i}`, m);
    const batches: number[] = [];
    for (let b = 0; b < 5; b++) {
      const start = performance.now();
      for (let i = 0; i < 2000; i++) c.put(`b${b}-${i}`, m);
      batches.push((performance.now() - start) / 2000);
    }
    batches.sort((x, y) => x - y);
    return batches[2] as number;
  }

  it("a put costs about the same in a cache 32 times larger", () => {
    // A full walk gives a ratio near 32. The bound is a quarter of that, so a
    // slow or busy runner does not trip it.
    const small = putCostAtFull(256);
    const large = putCostAtFull(256 * 32);
    expect(large / small).toBeLessThan(8);
  });

  function churnCost(capacity: number): number {
    // Median ms per put on a full cache that has already turned over once, so
    // every put evicts the least recently used entry and the evictions have
    // piled up behind the front of the LRU order.
    const c = new DekCache({ maxAgeMs: 86_400_000, maxUses: 3, capacity });
    const m = new Uint8Array(32);
    const start = performance.now();
    for (let i = 0; i < 2 * capacity; i++) {
      c.put(`fill${i}`, m);
      // A full walk on every put would take hours here; fail instead.
      if (i % 4096 === 0) expect(performance.now() - start).toBeLessThan(60_000);
    }
    const batches: number[] = [];
    for (let b = 0; b < 5; b++) {
      const t = performance.now();
      for (let i = 0; i < 2000; i++) c.put(`b${b}-${i}`, m);
      batches.push((performance.now() - t) / 2000);
    }
    batches.sort((x, y) => x - y);
    return batches[2] as number;
  }

  it("evicting for capacity costs about the same in a cache 256 times larger", () => {
    // With the Map as the LRU, each capacity eviction took the Map's first key,
    // and `keys().next()` skips every entry deleted since the Map last
    // compacted, so a put's cost grew with the cache. The list takes its least
    // recent entry in constant time.
    //
    // The lowest of several ratios, because one is noise: a pause that lands in
    // the larger cache's batches took it past 4 on a CI runner, and past 9 on a
    // busy machine, with nothing wrong. A pause raises one ratio; the old cost
    // raises all of them.
    //
    // The bound is between two measured ranges. This cache mostly gives 1 to
    // 2.6, not 1, because the larger one no longer fits in the processor's
    // cache. The Map gave 3.1 to 15, and never less.
    let lowest = Infinity;
    for (let attempt = 0; attempt < 5 && lowest >= 3; attempt++) {
      lowest = Math.min(lowest, churnCost(256 * 256) / churnCost(256));
    }
    expect(lowest).toBeLessThan(3);
  });
});
