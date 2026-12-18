/**
 * KeyProvider interface and the three shipped providers (spec §8; docs/09 §8).
 *
 *   StaticKeyProvider    one key; test/development only; warns outside test configuration
 *   DerivedKeyProvider   tenant DEK and index key derived from a root secret via HKDF; no I/O
 *   EnvelopeKeyProvider  KMS-wrapped DEKs; unwrap happens ONLY in warm(); value path is cache-only
 *
 * The value-path methods (`encryptionKey`, `decryptionKeys`, `indexKey`) are
 * synchronous and MUST NOT perform network I/O (spec §11.1). Only `warm` may.
 *
 * Index keys (spec §5.6, §8; #332). The tenant index key has versions of its
 * own, independent of the DEK's, and no active version: an index declaration
 * names the version it derives under, and `indexKey(ctx, version)` returns
 * exactly that version or raises KEY_UNAVAILABLE. `encryptionKey` serves
 * purpose "encrypt" only; every shipped provider refuses an index purpose
 * there.
 */

import { DekCache, type CachePolicy, type CacheHooks } from "./cache.ts";
import type { FieldContext, ResolvedContext } from "./context.ts";
import { PURPOSE_ENCRYPT } from "./context.ts";
import type { EnvelopeHeader } from "./envelope.ts";
import { isIndexKeyVersion, MAX_INDEX_KEY_VERSION } from "./blindindex.ts";
import { ConfigurationError, KeyUnavailableError } from "./errors.ts";
import { hkdfSha512 } from "./kdf.ts";
import { KEY_ID_LEN } from "./registry.ts";

export interface EncryptionKey {
  /** The tenant DEK, for purpose "encrypt" (spec §8). Index keys come from `KeyProvider.indexKey`. */
  readonly key: Uint8Array;
  /** 16 opaque bytes. Provider-defined structure; the core never interprets it. */
  readonly keyId: Uint8Array;
}

export interface KeyProvider {
  /**
   * The active-for-write tenant DEK, for purpose "encrypt" (spec §8). The core
   * never asks it for an index purpose (#332), and a provider may refuse one.
   */
  encryptionKey(ctx: ResolvedContext): EncryptionKey;
  /** All currently-valid candidate keys for the header, in preference order (spec §5.6, §8). */
  decryptionKeys(header: EnvelopeHeader): Uint8Array[];
  /**
   * The tenant index key of `ctx`'s scope in exactly `version` (spec §5.6,
   * §8; #332): never the DEK, never another version, never one chosen as
   * active for DEK writes. A scope without that version is KEY_UNAVAILABLE.
   * `ctx.purpose` names the index; `version` is the declaration's
   * `indexKeyVersion`. Value path: no network I/O. The returned buffer is
   * provider-owned, as `encryptionKey`'s is (docs/09 §8.1): the core copies
   * it and never erases the provider's own.
   *
   * Required. A client that declares at least one blind index refuses, at
   * construction, a provider object without it; a provider for a deployment
   * with no blind index may throw KEY_UNAVAILABLE here.
   */
  indexKey(ctx: ResolvedContext, version: number): Uint8Array;
  /** Optional async prefetch (spec §11.2). MUST NOT be required for correctness. */
  warm?(contexts: Iterable<FieldContext>): Promise<void>;
  /** Set by providers that MUST NOT be used outside test/development (StaticKeyProvider). */
  readonly developmentOnly?: boolean;
}

export function isIndexPurpose(ctx: FieldContext): boolean {
  return ctx.purpose !== PURPOSE_ENCRYPT;
}

/** What every shipped provider raises when `encryptionKey` is asked for an index purpose (spec §8, #332). */
function indexPurposeRefused(provider: string): KeyUnavailableError {
  return new KeyUnavailableError(
    null,
    `${provider}.encryptionKey serves purpose "encrypt" only; an index derivation obtains the tenant index key through indexKey(ctx, version) (spec §8, #332)`,
  );
}

/** A version outside 1..2^31-1 names no key any scope can hold (spec §5.6). */
function noSuchVersion(provider: string, version: unknown): KeyUnavailableError {
  return new KeyUnavailableError(null, `${provider}: index key version ${String(version)} is not an integer in 1..${MAX_INDEX_KEY_VERSION} (spec §5.6)`);
}

// ---------------------------------------------------------------------------
// StaticKeyProvider

export interface StaticKeyProviderOptions {
  readonly dek: Uint8Array;
  readonly keyId: Uint8Array;
  /**
   * The sibling tenant index key (spec §5.2), served as index-key version 1.
   * Required only if blind indexes are used.
   */
  readonly indexKey?: Uint8Array;
  /**
   * Tenant index keys by version (spec §5.6, #332), each 32 bytes, each
   * distinct from the DEK and from every other version. May be given with
   * `indexKey` only if it has no entry for version 1.
   */
  readonly indexKeys?: Readonly<Record<number, Uint8Array>>;
}

/**
 * A single key. Spec §8: test and development use only; the client emits the
 * §8 warning through `onWarning` when it sees `developmentOnly`.
 */
export class StaticKeyProvider implements KeyProvider {
  readonly developmentOnly = true as const;
  readonly #dek: Uint8Array;
  readonly #keyId: Uint8Array;
  readonly #indexKeys = new Map<number, Uint8Array>(); // index-key version -> key

  constructor(opts: StaticKeyProviderOptions) {
    if (!(opts.dek instanceof Uint8Array) || opts.dek.length !== 32) {
      throw new ConfigurationError("StaticKeyProvider: dek must be 32 bytes");
    }
    if (!(opts.keyId instanceof Uint8Array) || opts.keyId.length !== KEY_ID_LEN) {
      throw new ConfigurationError(`StaticKeyProvider: keyId must be ${KEY_ID_LEN} bytes`);
    }
    if (opts.indexKey !== undefined && (!(opts.indexKey instanceof Uint8Array) || opts.indexKey.length !== 32)) {
      throw new ConfigurationError("StaticKeyProvider: indexKey must be 32 bytes when given");
    }
    if (opts.indexKey !== undefined && Buffer.from(opts.indexKey).equals(Buffer.from(opts.dek))) {
      // Spec §5.2 / §7.2: the index key MUST NOT be the tenant DEK.
      throw new ConfigurationError("StaticKeyProvider: indexKey MUST NOT equal the dek (spec §5.2 sibling-key rule)");
    }
    const given = new Map<number, Uint8Array>();
    if (opts.indexKey !== undefined) given.set(1, opts.indexKey);
    if (opts.indexKeys !== undefined) {
      if (opts.indexKeys === null || typeof opts.indexKeys !== "object") {
        throw new ConfigurationError("StaticKeyProvider: indexKeys must be an object mapping index-key versions to 32-byte keys");
      }
      for (const [name, key] of Object.entries(opts.indexKeys)) {
        const version = Number(name);
        // `String(version) === name` refuses "01", "1.0", " 1" and the like:
        // a record key is a string, and only the canonical spelling names a version.
        if (!isIndexKeyVersion(version) || String(version) !== name) {
          throw new ConfigurationError(`StaticKeyProvider: indexKeys version ${JSON.stringify(name)} is not an integer in 1..${MAX_INDEX_KEY_VERSION} (spec §5.6)`);
        }
        if (version === 1 && opts.indexKey !== undefined) {
          throw new ConfigurationError("StaticKeyProvider: indexKey is version 1, and indexKeys names version 1 too; give it once");
        }
        if (!(key instanceof Uint8Array) || key.length !== 32) {
          throw new ConfigurationError(`StaticKeyProvider: indexKeys version ${version} must be 32 bytes`);
        }
        if (Buffer.from(key).equals(Buffer.from(opts.dek))) {
          throw new ConfigurationError(`StaticKeyProvider: indexKeys version ${version} MUST NOT equal the dek (spec §5.2 sibling-key rule)`);
        }
        given.set(version, key);
      }
    }
    // Spec §5.6: each version is generated fresh, so two versions holding the
    // same bytes are a configuration mistake, and serving them would make a
    // §7.8 rotation a rebuild under the same key.
    const seen = new Map<string, number>();
    for (const [version, key] of given) {
      const h = Buffer.from(key).toString("hex");
      const other = seen.get(h);
      if (other !== undefined) {
        throw new ConfigurationError(`StaticKeyProvider: index key versions ${other} and ${version} are the same key; each version is a distinct key (spec §5.6)`);
      }
      seen.set(h, version);
    }
    this.#dek = new Uint8Array(opts.dek);
    this.#keyId = new Uint8Array(opts.keyId);
    for (const [version, key] of given) this.#indexKeys.set(version, new Uint8Array(key));
  }

  encryptionKey(ctx: ResolvedContext): EncryptionKey {
    if (isIndexPurpose(ctx)) throw indexPurposeRefused("StaticKeyProvider");
    return { key: new Uint8Array(this.#dek), keyId: new Uint8Array(this.#keyId) };
  }

  /** The index key in exactly `version` (spec §5.6, §8); a version it was not given is KEY_UNAVAILABLE. */
  indexKey(_ctx: ResolvedContext, version: number): Uint8Array {
    if (!isIndexKeyVersion(version)) throw noSuchVersion("StaticKeyProvider", version);
    const key = this.#indexKeys.get(version);
    if (key === undefined) {
      throw new KeyUnavailableError(
        null,
        this.#indexKeys.size === 0
          ? "StaticKeyProvider was constructed without an index key"
          : `StaticKeyProvider holds no index key version ${version}`,
      );
    }
    return new Uint8Array(key);
  }

  decryptionKeys(header: EnvelopeHeader): Uint8Array[] {
    if (!Buffer.from(header.keyId).equals(Buffer.from(this.#keyId))) return [];
    return [new Uint8Array(this.#dek)];
  }
}

// ---------------------------------------------------------------------------
// DerivedKeyProvider

export interface DerivedKeyProviderOptions {
  /** Root secret, ≥ 32 bytes. Never leaves this object; never returned. */
  readonly rootSecret: Uint8Array;
  /** Simultaneously-decryptable key versions (spec §5.6). Default [1]. */
  readonly versions?: readonly number[];
  /** Exactly one active-for-write version. Default: the highest in `versions`. */
  readonly activeVersion?: number;
}

const DERIVED_SALT = new TextEncoder().encode("fieldseal-derived-provider-v1");
const DERIVED_TAG = new TextEncoder().encode("FSDK"); // 4-byte provider tag in key_id (docs/09 §8.1 layout)

function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function u64be(n: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** The DEK scope (spec §5.2): the tenant id, or the empty scope for deployments without tenancy. */
export function scopeOf(ctx: FieldContext): Uint8Array {
  return ctx.tenantId === undefined || ctx.tenantId === null ? new Uint8Array(0) : ctx.tenantId;
}

/**
 * Keys derived from a root secret with HKDF-SHA-512 under distinct labels:
 *
 *   dek(scope, v)       = HKDF(root, salt = "fieldseal-derived-provider-v1", info = "dek"               ‖ u32be(v) ‖ u64be(len) ‖ scope, 32)
 *   index(scope, 1)     = HKDF(root, salt = same,                            info = "index-key"         ‖ u64be(len) ‖ scope, 32)
 *   index(scope, v ≥ 2) = HKDF(root, salt = same,                            info = "index-key-version" ‖ u32be(v) ‖ u64be(len) ‖ scope, 32)
 *   tag(scope)          = HKDF(root, salt = same,                            info = "scope-tag"         ‖ u64be(len) ‖ scope, 8)
 *   key_id              = "FSDK" ‖ tag(scope) ‖ u32be(v)
 *
 * The index key is a sibling under a distinct label, never derived from the
 * DEK (spec §5.2); versions are independent derivations, never chained from
 * one another (spec §5.4). Index-key version 1 is the derivation this
 * provider made before index-key versions existed (#332), byte for byte, so
 * every stored index keeps matching; later versions use their own label and
 * carry the version. Index-key versions are independent of DEK versions and
 * of `activeVersion`: every version in 1..2^31-1 exists, because the provider
 * holds the root. `decryptionKeys` resolves the scope from the
 * 8-byte tag through a table populated by `encryptionKey`, `indexKey` and
 * `warm`, since the header alone cannot carry a tenant id the core never sees.
 * The empty scope (no tenant) is in the table from construction, so tenantless
 * data decrypts in a fresh process with no warm (#480). A tenant's scope is
 * not: a process that has not written under it or derived one of its index
 * keys must `warm` it before it reads, or the read is `KEY_UNAVAILABLE`.
 */
export class DerivedKeyProvider implements KeyProvider {
  readonly #root: Uint8Array;
  readonly #versions: readonly number[];
  readonly #active: number;
  readonly #scopes = new Map<string, Uint8Array>(); // tag hex -> scope bytes

  constructor(opts: DerivedKeyProviderOptions) {
    if (!(opts.rootSecret instanceof Uint8Array) || opts.rootSecret.length < 32) {
      throw new ConfigurationError("DerivedKeyProvider: rootSecret must be at least 32 bytes");
    }
    const versions = [...(opts.versions ?? [1])];
    if (versions.length === 0 || !versions.every((v) => Number.isInteger(v) && v >= 0 && v <= 0xffffffff)) {
      throw new ConfigurationError("DerivedKeyProvider: versions must be a non-empty list of integers in 0..2^32-1");
    }
    if (new Set(versions).size !== versions.length) {
      throw new ConfigurationError("DerivedKeyProvider: versions must be distinct");
    }
    const active = opts.activeVersion ?? Math.max(...versions);
    if (!versions.includes(active)) {
      throw new ConfigurationError("DerivedKeyProvider: activeVersion must be one of versions (spec §5.6)");
    }
    this.#root = new Uint8Array(opts.rootSecret);
    this.#versions = versions;
    this.#active = active;
    // The empty scope is the one scope every process knows without being
    // told, so tenantless data never needs a warm after a restart (#480).
    this.#remember(new Uint8Array(0));
  }

  get activeVersion(): number {
    return this.#active;
  }

  #derive(label: string, scope: Uint8Array, extra: Uint8Array, len: number): Uint8Array {
    const info = concat(new TextEncoder().encode(label), extra, u64be(scope.length), scope);
    return hkdfSha512(this.#root, DERIVED_SALT, info, len);
  }

  #tag(scope: Uint8Array): Uint8Array {
    return this.#derive("scope-tag", scope, new Uint8Array(0), 8);
  }

  keyIdFor(scope: Uint8Array, version: number): Uint8Array {
    return concat(DERIVED_TAG, this.#tag(scope), u32be(version));
  }

  #remember(scope: Uint8Array): Uint8Array {
    const tag = this.#tag(scope);
    this.#scopes.set(Buffer.from(tag).toString("hex"), new Uint8Array(scope));
    return tag;
  }

  encryptionKey(ctx: ResolvedContext): EncryptionKey {
    if (isIndexPurpose(ctx)) throw indexPurposeRefused("DerivedKeyProvider");
    const scope = scopeOf(ctx);
    const tag = this.#remember(scope);
    const keyId = concat(DERIVED_TAG, tag, u32be(this.#active));
    return { key: this.#derive("dek", scope, u32be(this.#active), 32), keyId };
  }

  /** The scope's index key in exactly `version` (spec §5.6, §8). Never reads `activeVersion`. */
  indexKey(ctx: ResolvedContext, version: number): Uint8Array {
    if (!isIndexKeyVersion(version)) throw noSuchVersion("DerivedKeyProvider", version);
    const scope = scopeOf(ctx);
    // Remembered as `encryptionKey` remembers it, as this path always did
    // before #332: a scope seen on the index path resolves on decrypt too.
    this.#remember(scope);
    return version === 1
      ? this.#derive("index-key", scope, new Uint8Array(0), 32)
      : this.#derive("index-key-version", scope, u32be(version), 32);
  }

  decryptionKeys(header: EnvelopeHeader): Uint8Array[] {
    const id = header.keyId;
    if (id.length !== KEY_ID_LEN || !Buffer.from(id.subarray(0, 4)).equals(Buffer.from(DERIVED_TAG))) return [];
    const scope = this.#scopes.get(Buffer.from(id.subarray(4, 12)).toString("hex"));
    if (scope === undefined) return [];
    const named = new DataView(id.buffer, id.byteOffset + 12, 4).getUint32(0, false);
    // Spec §8: all currently-valid versions. The one the header names goes
    // first, then the active version, then the rest.
    const order = [named, this.#active, ...this.#versions].filter((v, i, a) => this.#versions.includes(v) && a.indexOf(v) === i);
    return order.map((v) => this.#derive("dek", scope, u32be(v), 32));
  }

  async warm(contexts: Iterable<FieldContext>): Promise<void> {
    for (const ctx of contexts) this.#remember(scopeOf(ctx));
  }
}

// ---------------------------------------------------------------------------
// EnvelopeKeyProvider

/** The KMS integration seam (docs/09 §8.2): per-language, pluggable, optional dependency. */
export interface Wrapper {
  unwrap(wrapped: Uint8Array, scope: Uint8Array): Promise<Uint8Array>;
  wrap?(plaintextKey: Uint8Array, scope: Uint8Array): Promise<Uint8Array>;
}

/** One DEK version of a scope (spec §5.6). Index keys are listed separately, in `WrappedKeySet.indexKeys`. */
export interface WrappedKeyVersion {
  readonly version: number;
  /** 16 opaque bytes identifying this (scope, version) in envelope headers. */
  readonly keyId: Uint8Array;
  readonly wrappedDek: Uint8Array;
}

/**
 * One version of a scope's tenant index key (spec §5.2, §5.6; #332), wrapped
 * by the KEK. Its number is independent of every DEK version's.
 */
export interface WrappedIndexKey {
  /** An integer in 1..2^31-1, named by the index declarations that derive under it. */
  readonly version: number;
  readonly wrapped: Uint8Array;
}

export interface WrappedKeySet {
  readonly scope: Uint8Array;
  /** DEK versions. */
  readonly versions: readonly WrappedKeyVersion[];
  /** The DEK version new values are written under. Index keys have no active version (spec §5.6). */
  readonly activeVersion: number;
  /** The scope's tenant index-key versions; omit where no blind index exists. */
  readonly indexKeys?: readonly WrappedIndexKey[];
}

/** Where the deployment keeps its wrapped-key metadata. Lookups are synchronous and local. */
export interface KeyDirectory {
  byScope(scope: Uint8Array): WrappedKeySet | undefined;
  byKeyId(keyId: Uint8Array): { scope: Uint8Array; version: number } | undefined;
}

export class InMemoryKeyDirectory implements KeyDirectory {
  readonly #byScope = new Map<string, WrappedKeySet>();
  readonly #byKeyId = new Map<string, { scope: Uint8Array; version: number }>();

  constructor(sets: readonly WrappedKeySet[]) {
    for (const s of sets) {
      if (!s.versions.some((v) => v.version === s.activeVersion)) {
        throw new ConfigurationError("InMemoryKeyDirectory: activeVersion must be one of the key set's versions (spec §5.6)");
      }
      for (const v of s.versions) {
        if ((v as { wrappedIndexKey?: unknown }).wrappedIndexKey !== undefined) {
          // Before #332 an index key rode on each DEK version, and the one
          // beside the active version was served, so promoting a DEK version
          // re-keyed every index of the scope. Ignoring the member now would
          // drop the deployment's index keys without a word.
          throw new ConfigurationError(
            `InMemoryKeyDirectory: DEK version ${v.version} carries wrappedIndexKey, which is no longer read; list the scope's index keys in the set's indexKeys as { version, wrapped } (spec §5.6, #332)`,
          );
        }
      }
      if (s.indexKeys !== undefined) {
        if (!Array.isArray(s.indexKeys)) throw new ConfigurationError("InMemoryKeyDirectory: indexKeys must be a list of { version, wrapped }");
        const versions = new Set<number>();
        for (const ik of s.indexKeys as readonly WrappedIndexKey[]) {
          if (!isIndexKeyVersion(ik?.version)) {
            throw new ConfigurationError(`InMemoryKeyDirectory: index key version ${String(ik?.version)} is not an integer in 1..${MAX_INDEX_KEY_VERSION} (spec §5.6)`);
          }
          if (versions.has(ik.version)) {
            throw new ConfigurationError(`InMemoryKeyDirectory: index key version ${ik.version} is listed twice for one scope`);
          }
          if (!(ik.wrapped instanceof Uint8Array)) {
            throw new ConfigurationError(`InMemoryKeyDirectory: index key version ${ik.version} has no wrapped key`);
          }
          versions.add(ik.version);
        }
      }
      this.#byScope.set(Buffer.from(s.scope).toString("hex"), s);
      for (const v of s.versions) {
        if (v.keyId.length !== KEY_ID_LEN) throw new ConfigurationError(`InMemoryKeyDirectory: keyId must be ${KEY_ID_LEN} bytes`);
        const k = Buffer.from(v.keyId).toString("hex");
        if (this.#byKeyId.has(k)) throw new ConfigurationError(`InMemoryKeyDirectory: duplicate keyId ${k}`);
        this.#byKeyId.set(k, { scope: s.scope, version: v.version });
      }
    }
  }

  byScope(scope: Uint8Array): WrappedKeySet | undefined {
    return this.#byScope.get(Buffer.from(scope).toString("hex"));
  }

  byKeyId(keyId: Uint8Array): { scope: Uint8Array; version: number } | undefined {
    return this.#byKeyId.get(Buffer.from(keyId).toString("hex"));
  }
}

export interface EnvelopeKeyProviderOptions {
  readonly wrapper: Wrapper;
  readonly directory: KeyDirectory;
  readonly cache: CachePolicy;
  readonly cacheHooks?: CacheHooks;
  /**
   * Spec §8.1 degradation mode, recorded for documentation. On the value path
   * both modes behave identically (docs/09 §8.2): a cache miss is
   * KEY_UNAVAILABLE, because the value path never blocks on the network.
   */
  readonly degradation?: "fail-closed" | "serve-cached";
}

/** A cache slot: (scope, version, role). `version` is a DEK version for "dek" and an index-key version for "index". */
/**
 * What `warm` checks of any directory's key set before it unwraps anything
 * (#347 review). `InMemoryKeyDirectory` refuses the same shapes when it is
 * built; a custom `KeyDirectory` reaches the provider unchecked, so the
 * provider checks again rather than serve from a malformed list.
 *
 * - A DEK version still carrying `wrappedIndexKey` is the pre-#332 shape.
 *   Ignoring the member would leave the scope with no index key and every
 *   lookup `KEY_UNAVAILABLE`, with nothing saying why. Migrating: version 1
 *   is the index key the *active* DEK version carried (the one the provider
 *   served); if the carried keys ever differed across promoted DEK versions,
 *   the stored index values are already mixed and the column needs a reindex.
 * - An index-key version listed twice would be served by whichever unwrap
 *   ran last; it is refused, as the Java and Python cores refuse it.
 */
function checkWrappedKeySetShape(set: WrappedKeySet): void {
  for (const v of set.versions) {
    if ((v as { wrappedIndexKey?: unknown }).wrappedIndexKey !== undefined) {
      throw new KeyUnavailableError(
        null,
        `the key directory's DEK version ${v.version} carries wrappedIndexKey, the shape before #332, which is no longer read; list the scope's index keys in the set's indexKeys as { version, wrapped }, version 1 being the key the active DEK version carried (spec §5.6, #332)`,
      );
    }
  }
  const indexKeys: unknown = set.indexKeys ?? [];
  if (!Array.isArray(indexKeys)) {
    throw new KeyUnavailableError(null, "the key directory's indexKeys is not a list of { version, wrapped } (spec §5.6)");
  }
  const seen = new Set<number>();
  for (const ik of indexKeys as readonly (WrappedIndexKey | undefined)[]) {
    if (!isIndexKeyVersion(ik?.version) || !(ik.wrapped instanceof Uint8Array)) {
      throw new KeyUnavailableError(
        null,
        `the key directory returned a malformed wrapped index key: a version must be an integer in 1..${MAX_INDEX_KEY_VERSION}, with a wrapped key (spec §5.6)`,
      );
    }
    if (seen.has(ik.version)) {
      throw new KeyUnavailableError(null, `the key directory listed index-key version ${ik.version} twice for one scope (spec §5.6)`);
    }
    seen.add(ik.version);
  }
}

function sameBytes(a: unknown, b: unknown): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Whether two directory answers are the same key set, compared by value: a
 * directory may return a fresh copy on every call (#498). Anything that does
 * not compare cleanly counts as different, so the caller starts its own warm.
 */
function sameKeySet(a: WrappedKeySet | undefined, b: WrappedKeySet | undefined): boolean {
  if (a === b) return true;
  if (a === undefined || b === undefined) return false;
  try {
    if (!sameBytes(a.scope, b.scope) || a.activeVersion !== b.activeVersion) return false;
    if (!Array.isArray(a.versions) || !Array.isArray(b.versions) || a.versions.length !== b.versions.length) return false;
    for (let i = 0; i < a.versions.length; i++) {
      const x = a.versions[i];
      const y = b.versions[i];
      if (x.version !== y.version || !sameBytes(x.keyId, y.keyId) || !sameBytes(x.wrappedDek, y.wrappedDek)) return false;
    }
    const ai = a.indexKeys ?? [];
    const bi = b.indexKeys ?? [];
    if (!Array.isArray(ai) || !Array.isArray(bi) || ai.length !== bi.length) return false;
    for (let i = 0; i < ai.length; i++) {
      if (ai[i].version !== bi[i].version || !sameBytes(ai[i].wrapped, bi[i].wrapped)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function cacheKey(scope: Uint8Array, version: number, role: "dek" | "index"): string {
  return `${Buffer.from(scope).toString("hex")}/${version}/${role}`;
}

/**
 * The production path: KMS-wrapped DEKs, unwrapped only in `warm()` (or a
 * caller-driven refresh), served from the §5.5 cache on the value path.
 */
export class EnvelopeKeyProvider implements KeyProvider {
  readonly cache: DekCache;
  readonly degradation: "fail-closed" | "serve-cached";
  readonly #wrapper: Wrapper;
  readonly #directory: KeyDirectory;
  // Single-flight per scope, with the key set the in-flight warm read. A warm
  // joins only a refresh that read the set the directory returns now; after a
  // rotation it starts its own, so it never returns without the new key (#498).
  readonly #inflight = new Map<string, { set: WrappedKeySet | undefined; promise: Promise<void> }>();

  constructor(opts: EnvelopeKeyProviderOptions) {
    if (typeof opts.wrapper?.unwrap !== "function") throw new ConfigurationError("EnvelopeKeyProvider: wrapper.unwrap is required");
    // Both lookups, at construction (#484): `byKeyId` is first called by
    // `decryptionKeys`, so for an untyped (plain JavaScript) caller a
    // directory without it built a provider whose first decrypt threw a raw
    // TypeError.
    for (const method of ["byScope", "byKeyId"] as const) {
      if (typeof opts.directory?.[method] !== "function") throw new ConfigurationError(`EnvelopeKeyProvider: directory.${method} is required`);
    }
    this.cache = new DekCache(opts.cache, opts.cacheHooks ?? {});
    this.degradation = opts.degradation ?? "fail-closed";
    this.#wrapper = opts.wrapper;
    this.#directory = opts.directory;
  }

  encryptionKey(ctx: ResolvedContext): EncryptionKey {
    if (isIndexPurpose(ctx)) throw indexPurposeRefused("EnvelopeKeyProvider");
    const scope = scopeOf(ctx);
    const set = this.#directory.byScope(scope);
    if (set === undefined) throw new KeyUnavailableError(null, "no key set is registered for this tenant scope");
    const active = set.versions.find((v) => v.version === set.activeVersion) as WrappedKeyVersion;
    // The budget was decided at `put` (docs/09 §8.3: `maxUses` counts
    // DEK-role returns), so there is nothing to pass here and nothing to forget.
    const key = this.cache.get(cacheKey(scope, active.version, "dek"));
    if (key === undefined) {
      throw new KeyUnavailableError(
        active.keyId,
        `dek key for version ${active.version} is not in the cache (call warm() first; the value path never unwraps)`,
      );
    }
    return { key, keyId: new Uint8Array(active.keyId) };
  }

  /**
   * The scope's tenant index key in exactly `version` (spec §5.6, §8; #332),
   * from the cache. `activeVersion` is not read on this path: index-key
   * versions are independent of DEK versions, so promoting or retiring a DEK
   * version leaves every index key where it was.
   */
  indexKey(ctx: ResolvedContext, version: number): Uint8Array {
    if (!isIndexKeyVersion(version)) throw noSuchVersion("EnvelopeKeyProvider", version);
    const scope = scopeOf(ctx);
    const set = this.#directory.byScope(scope);
    if (set === undefined) throw new KeyUnavailableError(null, "no key set is registered for this tenant scope");
    if (!(set.indexKeys ?? []).some((ik) => ik.version === version)) {
      throw new KeyUnavailableError(null, `no index key version ${version} is registered for this scope (spec §5.6)`);
    }
    // An uncounted slot (docs/09 §8.3: the index role has no use budget), so
    // `get` spends nothing; max-age and the capacity LRU still apply.
    const key = this.cache.get(cacheKey(scope, version, "index"));
    if (key === undefined) {
      throw new KeyUnavailableError(
        null,
        `index key version ${version} is not in the cache (call warm() first; the value path never unwraps)`,
      );
    }
    return key;
  }

  decryptionKeys(header: EnvelopeHeader): Uint8Array[] {
    const hit = this.#directory.byKeyId(header.keyId);
    if (hit === undefined) return [];
    const set = this.#directory.byScope(hit.scope);
    if (set === undefined) return [];
    // Named version first, then the active version, then the rest -- all
    // from cache; what is not cached is simply not a candidate ("serve only
    // what the cache can decrypt").
    //
    // `peek`, not `get`: docs/09 §8.3 increments the §5.5 use count per
    // **DEK-role** `encryptionKey` return. Charging every offered candidate
    // here would advance every version's counter with the scope's total decrypt
    // traffic -- a per-provider count wearing a per-key-version name -- and
    // evict old-but-valid versions at a rate unrelated to their actual use.
    const order = [hit.version, set.activeVersion, ...set.versions.map((v) => v.version)].filter((v, i, a) => a.indexOf(v) === i);
    const out: Uint8Array[] = [];
    for (const v of order) {
      const k = this.cache.peek(cacheKey(hit.scope, v, "dek"));
      if (k !== undefined) out.push(k);
    }
    return out;
  }

  /**
   * Unwraps every DEK version and every index-key version for every scope in
   * `contexts` and loads the cache. Failures are reported, never cached.
   */
  async warm(contexts: Iterable<FieldContext>): Promise<void> {
    const scopes = new Map<string, Uint8Array>();
    for (const ctx of contexts) {
      const s = scopeOf(ctx);
      scopes.set(Buffer.from(s).toString("hex"), s);
    }
    const errors: unknown[] = [];
    await Promise.all(
      [...scopes.values()].map((scope) =>
        this.#warmScope(scope).catch((e: unknown) => {
          errors.push(e);
        }),
      ),
    );
    if (errors.length > 0) {
      const first = errors[0];
      throw first instanceof Error ? first : new Error(String(first));
    }
  }

  /**
   * Whether the directory, read now, still lists `entry` for `scope`. Read
   * just before the put, with no await between, so a warm that read the set
   * before a rotation puts nothing the rotation removed (#498 review).
   */
  #stillListed(scope: Uint8Array, entry: WrappedKeyVersion | WrappedIndexKey): boolean {
    const now = this.#directory.byScope(scope);
    if (now === undefined) return false;
    if ("wrappedDek" in entry) {
      return now.versions.some((v) => v.version === entry.version && sameBytes(v.keyId, entry.keyId) && sameBytes(v.wrappedDek, entry.wrappedDek));
    }
    return (now.indexKeys ?? []).some((ik) => ik.version === entry.version && sameBytes(ik.wrapped, entry.wrapped));
  }

  #warmScope(scope: Uint8Array): Promise<void> {
    const k = Buffer.from(scope).toString("hex");
    // Read the directory first: whether an in-flight warm can be joined
    // depends on whether it read the same key set (#498).
    let set: WrappedKeySet | undefined;
    try {
      set = this.#directory.byScope(scope);
    } catch (e) {
      return Promise.reject(e);
    }
    const existing = this.#inflight.get(k);
    if (existing !== undefined && sameKeySet(existing.set, set)) return existing.promise;
    const p = (async () => {
      if (set === undefined) throw new KeyUnavailableError(null, "no key set is registered for this tenant scope");
      checkWrappedKeySetShape(set);
      for (const v of set.versions) {
        const dek = await this.#wrapper.unwrap(v.wrappedDek, scope);
        // A warm that read the set before a rotation may finish after it: a
        // version the rotation removed would hold a cache slot and, in a full
        // cache, evict a current one, so it is not put (#498 review).
        if (this.#stillListed(scope, v)) this.cache.put(cacheKey(scope, v.version, "dek"), dek);
        dek.fill(0);
      }
      // Index-key versions are numbered on their own (spec §5.6, #332); the
      // role in the cache key keeps index version 1 apart from DEK version 1.
      for (const ik of set.indexKeys ?? []) {
        const key = await this.#wrapper.unwrap(ik.wrapped, scope);
        // docs/09 §8.3: the index role is cached with no §5.5 use budget.
        // Decided here, where the role is known, so the value path cannot
        // reintroduce #212 by leaving a flag off.
        if (this.#stillListed(scope, ik)) this.cache.put(cacheKey(scope, ik.version, "index"), key, { counted: false });
        key.fill(0);
      }
    })();
    // A newer warm may have taken the slot from a stale one (#498); only the
    // warm that still holds it removes it.
    this.#inflight.set(k, { set, promise: p });
    return p.finally(() => {
      if (this.#inflight.get(k)?.promise === p) this.#inflight.delete(k);
    });
  }
}
