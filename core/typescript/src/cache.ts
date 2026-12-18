/**
 * In-memory tenant-DEK cache (spec §5.5; docs/09 §8.3).
 *
 * Eviction on max-age AND max-uses (≤ 2^32) AND capacity (LRU). Evicted
 * material is overwritten with zeros. Max-age is enforced on every read
 * (`get`, `peek`, `has`) and swept on every `put`, so expired material does
 * not linger until its exact key happens to be read again. The sweep walks an
 * insertion-time list from its oldest end and stops at the first live entry,
 * so a put costs amortized O(1) rather than a walk of the whole cache (#478).
 * Uses count per
 * cached entry, incremented per **DEK-role** `encryption_key` return
 * (docs/09 §8.3); the index role has no use budget, because an index key is
 * never AEAD key material and draws no nonce, so the SP 800-38D ceiling
 * `maxUses` exists for does not reach it while `maxUses` is configurable as
 * low as 1 — so whether an entry has a budget is decided once, in `put`, where
 * the role is known, and not on each read where a caller that forgot the role
 * would bring the bug back. Max-age and the capacity LRU apply to every entry,
 * counted or not. Decrypt-path candidate reads go through `peek` and likewise
 * do not count.
 *
 * Zeroization honesty (docs/11 §5): `fill(0)` overwrites the visible
 * allocation. V8 may have copied the bytes during earlier operations and
 * `node:crypto` may hold internal copies; no `mlock` is available for
 * GC-managed memory. This cache therefore reduces, and cannot eliminate, the
 * exposure of plaintext key material to memory dumps, core files and swap --
 * which is the residual risk spec §5.5 requires every implementation to
 * document. TTL is a security parameter, not a tuning knob.
 */

import { ConfigurationError } from "./errors.ts";

export interface CachePolicy {
  /** Max age of an entry in milliseconds; must be > 0. */
  readonly maxAgeMs: number;
  /** Max returns of an entry before eviction; 1..2^32 (spec §5.5). */
  readonly maxUses: number;
  /** Max entries; least-recently-used eviction beyond it. */
  readonly capacity: number;
}

export type EvictionCause = "max-age" | "max-uses" | "capacity" | "explicit" | "clear";

export interface CacheMetrics {
  hits: number;
  misses: number;
  evictions: Record<EvictionCause, number>;
}

export interface CacheHooks {
  readonly onEvict?: (key: string, cause: EvictionCause) => void;
  /** Injectable clock for tests; defaults to Date.now. */
  readonly now?: () => number;
}

interface Entry {
  material: Uint8Array;
  insertedAt: number;
  uses: number;
  /**
   * Whether this entry has a §5.5 use budget at all (docs/09 §8.3: the DEK
   * role only). Decided once, where the role is known — `put` — so no reader
   * can forget it and quietly spend a budget the entry does not have.
   */
  counted: boolean;
  /** This entry's key, so the age list can name what it drops. */
  readonly key: string;
  /**
   * The neighbours in `insertedAt` order (#478): a doubly linked list through
   * the entries, oldest first, which `get` never reorders. `undefined` at
   * either end and once the entry is dropped.
   */
  older: Entry | undefined;
  newer: Entry | undefined;
  /**
   * The neighbours in LRU order, least recently used first: `get` moves a hit
   * to the most recent end, and capacity eviction takes the least recent one.
   * `undefined` at either end and once the entry is dropped.
   */
  lessRecent: Entry | undefined;
  moreRecent: Entry | undefined;
}

export const MAX_USES_CEILING = 2 ** 32;

export function validateCachePolicy(p: CachePolicy): void {
  if (!(typeof p.maxAgeMs === "number") || !(p.maxAgeMs > 0) || !Number.isFinite(p.maxAgeMs)) {
    throw new ConfigurationError("cache.maxAgeMs must be a finite number > 0 (spec §5.5)");
  }
  if (!Number.isInteger(p.maxUses) || p.maxUses < 1 || p.maxUses > MAX_USES_CEILING) {
    throw new ConfigurationError(`cache.maxUses must be an integer in 1..2^32 (spec §5.5); got ${p.maxUses}`);
  }
  if (!Number.isInteger(p.capacity) || p.capacity < 1) {
    throw new ConfigurationError("cache.capacity must be an integer ≥ 1");
  }
}

export class DekCache {
  readonly policy: CachePolicy;
  readonly metrics: CacheMetrics = {
    hits: 0,
    misses: 0,
    evictions: { "max-age": 0, "max-uses": 0, capacity: 0, explicit: 0, clear: 0 },
  };
  // Key lookup only. LRU order is the `lessRecent`/`moreRecent` list from
  // `#leastRecent`, not this Map's insertion order: a full cache evicts from
  // the front on every put, and draining a Map from its front is quadratic
  // for the reason given below (#478).
  readonly #entries = new Map<string, Entry>();
  #leastRecent: Entry | undefined = undefined;
  #mostRecent: Entry | undefined = undefined;
  // The same entries in `insertedAt` order, oldest first (#478): the max-age
  // sweep walks from `#oldest` and stops at the first live entry instead of
  // walking the whole cache on every put. A linked list rather than a second
  // Map, because draining a Map from its front rescans the deleted slots on
  // each `keys().next()` and is quadratic again.
  #oldest: Entry | undefined = undefined;
  #newest: Entry | undefined = undefined;
  readonly #hooks: CacheHooks;
  readonly #now: () => number;

  constructor(policy: CachePolicy, hooks: CacheHooks = {}) {
    validateCachePolicy(policy);
    this.policy = policy;
    this.#hooks = hooks;
    this.#now = hooks.now ?? Date.now;
  }

  get size(): number {
    return this.#entries.size;
  }

  /**
   * Stores a private copy of `material`; the caller's buffer is never aliased.
   *
   * `counted: false` gives the entry no §5.5 use budget (docs/09 §8.3's index
   * role: an index key is never AEAD key material and draws no nonce, so the
   * ceiling `maxUses` bounds is not reached by using it). Max-age and the
   * capacity LRU still apply. It is set here, where the caller knows the role,
   * rather than on every read, so the rule cannot be forgotten on the path
   * that would break it.
   */
  put(key: string, material: Uint8Array, options: { readonly counted?: boolean } = {}): void {
    // TTL is a security parameter (spec §5.5): expired material must not sit
    // in memory until someone happens to `get` its exact key. Sweeping here
    // keeps eviction off the value path (`put` runs from warm()/refresh) and
    // stops expired entries from consuming capacity evictions of live ones.
    this.#sweepExpired();
    const existing = this.#entries.get(key);
    if (existing !== undefined) this.#drop(key, existing, "explicit", false);
    while (this.#entries.size >= this.policy.capacity) {
      const lru = this.#leastRecent as Entry;
      this.#drop(lru.key, lru, "capacity", true);
    }
    const entry: Entry = {
      material: new Uint8Array(material),
      insertedAt: this.#now(),
      uses: 0,
      counted: options.counted ?? true,
      key,
      older: undefined,
      newer: undefined,
      lessRecent: undefined,
      moreRecent: undefined,
    };
    this.#entries.set(key, entry);
    this.#linkByAge(entry);
    this.#linkMostRecent(entry);
  }

  /**
   * Returns a copy of the cached material, or undefined. Counts one use
   * against the entry's budget — an entry put with `counted: false` has no
   * budget, so an index-role lookup is a hit that never spends one. An entry
   * that reaches max-uses is returned this last time and then evicted, so the
   * threshold is an exact count of returns.
   */
  get(key: string): Uint8Array | undefined {
    const e = this.#entries.get(key);
    if (e === undefined) {
      this.metrics.misses++;
      return undefined;
    }
    if (this.#now() - e.insertedAt >= this.policy.maxAgeMs) {
      this.#drop(key, e, "max-age", true);
      this.metrics.misses++;
      return undefined;
    }
    this.metrics.hits++;
    const out = new Uint8Array(e.material);
    if (e.counted) {
      e.uses++;
      if (e.uses >= this.policy.maxUses) {
        this.#drop(key, e, "max-uses", true);
        return out;
      }
    }
    // LRU touch.
    this.#unlinkRecency(e);
    this.#linkMostRecent(e);
    return out;
  }

  /**
   * Returns a copy of the cached material without counting a §5.5 use.
   * docs/09 §8.3: use counting is incremented per **DEK-role**
   * `encryptionKey` return — a decrypt-path candidate read is a read of a DEK
   * entry and is not a use of it. Max-age is still enforced (an expired key
   * must never be served, counted or not); there is no LRU touch, so peeks do
   * not keep an otherwise-idle entry alive past capacity pressure.
   */
  peek(key: string): Uint8Array | undefined {
    const e = this.#entries.get(key);
    if (e === undefined) {
      this.metrics.misses++;
      return undefined;
    }
    if (this.#now() - e.insertedAt >= this.policy.maxAgeMs) {
      this.#drop(key, e, "max-age", true);
      this.metrics.misses++;
      return undefined;
    }
    this.metrics.hits++;
    return new Uint8Array(e.material);
  }

  has(key: string): boolean {
    const e = this.#entries.get(key);
    if (e === undefined) return false;
    if (this.#now() - e.insertedAt >= this.policy.maxAgeMs) {
      // An expired entry is not "had"; saying otherwise would let a caller
      // act on key material the TTL already retired.
      this.#drop(key, e, "max-age", true);
      return false;
    }
    return true;
  }

  evict(key: string): void {
    const e = this.#entries.get(key);
    if (e !== undefined) this.#drop(key, e, "explicit", true);
  }

  /** Evicts and zeroizes everything (e.g. before a fork, docs/09 §10). */
  clear(): void {
    // Least recent first, the order the Map kept before #478 moved LRU order
    // into the list, so `onEvict` hooks see the same sequence.
    const all: Entry[] = [];
    for (let e = this.#leastRecent; e !== undefined; e = e.moreRecent) all.push(e);
    for (const e of all) this.#drop(e.key, e, "clear", true);
  }

  #sweepExpired(): void {
    const now = this.#now();
    // The recency list is in LRU order (get() moves a hit), but the age list is in
    // insertion-time order, so every expired entry is at its oldest end and
    // the walk stops at the first live one: amortized O(1) per put, with the
    // same result as walking every entry (#478). Each entry is dropped at
    // most once, so a put that finds k expired entries does k steps, paid
    // for by the k puts that made them. `#oldest` is read again after each
    // drop, so an `onEvict` hook that puts cannot leave the walk stale.
    for (let e = this.#oldest; e !== undefined && now - e.insertedAt >= this.policy.maxAgeMs; e = this.#oldest) {
      this.#drop(e.key, e, "max-age", true);
    }
  }

  /**
   * Links `e` into the age list after the newest entry no newer than it.
   * With a clock that never steps back that is the newest entry, one step.
   * The default clock, `Date.now`, is a wall clock and can step back (an NTP
   * correction); the walk back keeps the list in `insertedAt` order then, so
   * the sweep's early stop cannot leave an expired entry holding a slot. Ties
   * keep put order.
   */
  #linkByAge(e: Entry): void {
    let after = this.#newest;
    while (after !== undefined && after.insertedAt > e.insertedAt) after = after.older;
    e.older = after;
    e.newer = after === undefined ? this.#oldest : after.newer;
    if (e.older === undefined) this.#oldest = e;
    else e.older.newer = e;
    if (e.newer === undefined) this.#newest = e;
    else e.newer.older = e;
  }

  #unlinkByAge(e: Entry): void {
    if (e.older === undefined) this.#oldest = e.newer;
    else e.older.newer = e.newer;
    if (e.newer === undefined) this.#newest = e.older;
    else e.newer.older = e.older;
    e.older = undefined;
    e.newer = undefined;
  }

  #linkMostRecent(e: Entry): void {
    e.lessRecent = this.#mostRecent;
    e.moreRecent = undefined;
    if (this.#mostRecent === undefined) this.#leastRecent = e;
    else this.#mostRecent.moreRecent = e;
    this.#mostRecent = e;
  }

  #unlinkRecency(e: Entry): void {
    if (e.lessRecent === undefined) this.#leastRecent = e.moreRecent;
    else e.lessRecent.moreRecent = e.moreRecent;
    if (e.moreRecent === undefined) this.#mostRecent = e.lessRecent;
    else e.moreRecent.lessRecent = e.lessRecent;
    e.lessRecent = undefined;
    e.moreRecent = undefined;
  }

  #drop(key: string, e: Entry, cause: EvictionCause, count: boolean): void {
    e.material.fill(0);
    this.#entries.delete(key);
    this.#unlinkByAge(e);
    this.#unlinkRecency(e);
    if (count) {
      this.metrics.evictions[cause]++;
      this.#hooks.onEvict?.(key, cause);
    }
  }
}
