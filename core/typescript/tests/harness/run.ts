/**
 * The conformance harness (docs/08 §5) for the TypeScript core, emitting the
 * docs/14 §4 report. Both `tests/vectors.test.ts` (vitest) and
 * `tests/run_vectors.ts` (the CI report script) run exactly this code, so the
 * report and the test suite cannot disagree.
 *
 * Order of work (docs/17 §3): every expected value below is compared, never
 * consulted. The core was written from the specification; a mismatch here is
 * recorded in the M2 divergence report, not tuned away.
 */

import { spawn } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Fieldseal, MAX_PLAINTEXT_LEN } from "../../src/api.ts";
import type { ReadMode } from "../../src/config.ts";
import { ARGON2_OUTPUT_LEN, ARGON2_P, ARGON2_VERSION, argon2Salt, idf, idfAsync, truncateBits, UNINDEXABLE_PREIMAGE, type Argon2Params, type IdfId, type IndexDeclaration } from "../../src/blindindex.ts";
import { COMMIT_INFO, computeCommitment } from "../../src/commitment.ts";
import { aad as buildAad, canonicalContext, type FieldContext, type ResolvedContext } from "../../src/context.ts";
import { INDEX_KEY_SALT, deriveIndexKey, deriveRecordKey } from "../../src/kdf.ts";
import { StaticKeyProvider } from "../../src/keyprovider.ts";
import { UNICODE_VERSION, normalize, type NormalizerId } from "../../src/normalize.ts";
import { FMT_VER, SUITE_FF01, getSuite, isProvisionalId } from "../../src/registry.ts";
import { encrypt_with_materials } from "../../src/testing/index.ts";
import { hex, hexOrNull, loadSuite, parseSuiteId, type LoadedSuite } from "./suite.ts";
import { codeOfError } from "../errcode.ts";
import { ConfigurationError } from "../../src/errors.ts";

export type Status = "pass" | "fail" | "skipped";

export interface Result {
  id: string;
  status: Status;
  reason?: string;
  /** Free-form, non-normative diagnostics (e.g. intermediates agreement, reproducibility flags). */
  details?: Record<string, unknown>;
}

export interface OutOfBand {
  id: string;
  // docs/14 §4 (G26): `not-run` is the only non-verdict. This union carried
  // `not-verified` until suite 0.8.0, a status docs/14 never defined.
  status: "pass" | "fail" | "not-run";
  // How the entry was established (docs/14 §4). This harness verifies every
  // entry directly, so it only ever writes "direct".
  basis: "direct" | "seam" | "representability";
  method: string;
  reason?: string;
}

export interface Report {
  schema: "fieldseal-conformance/v1";
  implementation: { name: string; version: string; commit: string; language: string };
  vector_suite_version: string;
  spec_version: string;
  claimed_levels: Record<string, boolean>;
  suites_supported: string[];
  provisional_suites: boolean;
  environment: Record<string, string>;
  /** Spec §9 [PROVISIONAL G5]: the decrypt-path error precedence this implementation pins. */
  pinned_decisions: Record<string, string>;
  harness_notes: string[];
  results: Result[];
  held_out: { path: string; status: "not-run"; reason: string }[];
  out_of_band: OutOfBand[];
  async_companions: boolean;
  summary: { pass: number; fail: number; skipped: number; held_out: number };
}

const TEST_MODE_ENV = "FIELDSEAL_TEST_MODE";

function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && (a.length === 0 || timingSafeEqual(a, b));
}

function toHex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

function ctxFromVector(c: Record<string, unknown>): FieldContext {
  return {
    tableUuid: hex(c.table_uuid as string),
    columnUuid: hex(c.column_uuid as string),
    tenantId: hexOrNull(c.tenant_id as string | null),
    rowId: hexOrNull(c.row_id as string | null),
    purpose: c.purpose as string,
  };
}

/** Re-exported name for `codeOfError`; the harness has called it this since suite 0.2.0. */
const errCode = codeOfError;

/** The shipped normalizer set (docs/09 §7). Suite 0.2.0 uses these identifiers verbatim (D-07 resolved). */
const NORMALIZERS: Record<string, NormalizerId> = {
  "nfc-casefold-v1": "nfc-casefold-v1",
  identity: "identity",
  "digits-only-v1": "digits-only-v1",
};

function mismatch(what: string, got: Uint8Array | string | number | undefined, want: Uint8Array | string | number | undefined): string {
  const g = got instanceof Uint8Array ? toHex(got) : String(got);
  const w = want instanceof Uint8Array ? toHex(want) : String(want);
  return `${what}: computed ${g} but the vector expects ${w}`;
}

// ---------------------------------------------------------------------------
// Family runners

/**
 * docs/08 §4.4: the Argon2id cost comes from the vector, never from this
 * core's defaults. Spec §7.3 states `t` and `m` as minima a deployment may
 * raise, so a vector at a raised cost is authorable (a G2 obligation), and
 * only a harness that passes the stated cost through lets such a vector test
 * the core rather than the harness — dropping it fails a correct core and
 * points the failure at the primitive (#62).
 */
/**
 * The cost an Argon2id vector declares (docs/08 §4.4), never this core's
 * default: a vector at a raised cost tests the core only if the harness
 * derives at the declared cost (issue #62). A missing cost is a malformed
 * vector; the throw lands in the caller's per-vector boundary as a recorded
 * failure. The fields spec §7.3 pins outright are checked rather than read:
 * a vector declaring another `version`, `parallelism` or `output_len` is one
 * this core cannot derive at, and deriving at the constant regardless would
 * be the silent assumption #62 exists to catch (#108 review).
 */
function argon2Of(v: Record<string, unknown>): Argon2Params | undefined {
  if (v.idf !== "argon2id") return undefined;
  const p = v.idf_params as Record<string, number> | undefined;
  if (p?.time_cost === undefined || p.memory_kib === undefined) {
    throw new Error("argon2id vector without idf_params.time_cost / .memory_kib");
  }
  const fixed: [string, number | undefined, number][] = [
    ["version", p.version, ARGON2_VERSION],
    ["parallelism", p.parallelism, ARGON2_P],
    ["output_len", p.output_len, ARGON2_OUTPUT_LEN],
  ];
  for (const [name, declared, pinned] of fixed) {
    if (declared !== undefined && declared !== pinned) {
      throw new Error(`argon2id vector declares idf_params.${name}=${declared}; spec §7.3 pins ${pinned} and this core cannot derive at anything else`);
    }
  }
  return { timeCost: p.time_cost, memoryKib: p.memory_kib };
}

function runAssertion(v: Record<string, unknown>): Result {
  // Suite 0.2.0: assertion vectors carry the inputs of both sides (D-08
  // resolved), so each side is reproduced and then the relation is checked.
  const id = v.id as string;
  const ex = v.expected as Record<string, unknown>;
  const inp = v.inputs as Record<string, unknown>;
  const want = ex.must_be_equal as boolean;
  const suiteId = parseSuiteId(v.suite_id as string);
  const problems: string[] = [];
  try {
    let a: Uint8Array;
    let b: Uint8Array;
    let wantA: string;
    let wantB: string;
    if (id.startsWith("context/")) {
      a = canonicalContext({ ...ctxFromVector(inp.context_a as Record<string, unknown>), suiteId });
      b = canonicalContext({ ...ctxFromVector(inp.context_b as Record<string, unknown>), suiteId });
      [wantA, wantB] = [ex.tenant_absent as string, ex.tenant_zero_length as string];
    } else if (id.startsWith("kdf/record-key/")) {
      const suite = getSuite(suiteId)!;
      const keyId = hex(inp.key_id as string);
      const cc = canonicalContext({ ...ctxFromVector(inp.context as Record<string, unknown>), suiteId });
      a = deriveRecordKey(suite, hex(inp.tenant_dek as string), keyId, hex(inp.msg_seed_a as string), cc);
      b = deriveRecordKey(suite, hex(inp.tenant_dek as string), keyId, hex(inp.msg_seed_b as string), cc);
      [wantA, wantB] = [ex.key_a as string, ex.key_b as string];
    } else if (id.startsWith("kdf/index-key/")) {
      const tik = hex(inp.tenant_index_key as string);
      a = deriveIndexKey(tik, { ...ctxFromVector(inp.context_a as Record<string, unknown>), suiteId });
      b = deriveIndexKey(tik, { ...ctxFromVector(inp.context_b as Record<string, unknown>), suiteId });
      [wantA, wantB] = [ex.key_a as string, ex.key_b as string];
    } else if (id.startsWith("commitment/")) {
      a = computeCommitment(hex(inp.record_key_a as string));
      b = computeCommitment(hex(inp.record_key_b as string));
      [wantA, wantB] = [ex.commitment_a as string, ex.commitment_b as string];
    } else if (id.startsWith("blind-index/")) {
      const which = inp.idf as IdfId;
      const normId = NORMALIZERS[inp.normalize as string];
      if (normId === undefined) throw new Error(`unknown normalizer ${String(inp.normalize)}`);
      const ik = hex(inp.index_key as string);
      const bits = inp.truncate_bits as number;
      const cost = argon2Of(inp);
      a = truncateBits(idf(which, ik, normalize(normId, new TextEncoder().encode(inp.plaintext_preimage_a as string)), cost), bits);
      b = truncateBits(idf(which, ik, normalize(normId, new TextEncoder().encode(inp.plaintext_preimage_b as string)), cost), bits);
      [wantA, wantB] = [ex.index_a as string, ex.index_b as string];
    } else {
      throw new Error("no assertion runner for this family");
    }
    problems.push(...judgeSides(a, b, wantA, wantB, want));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(id, problems);
}

/** Both sides against their expected bytes, then the relation between them. */
function judgeSides(a: Uint8Array, b: Uint8Array, wantA: string, wantB: string, want: boolean): string[] {
  const problems: string[] = [];
  if (!eq(a, hex(wantA))) problems.push(mismatch("side a", a, hex(wantA)));
  if (!eq(b, hex(wantB))) problems.push(mismatch("side b", b, hex(wantB)));
  if (eq(a, b) !== want) problems.push(`sides ${eq(a, b) ? "are" : "are not"} equal; must_be_equal=${want}`);
  return problems;
}

/**
 * `runAssertion` for the async pass. Only `blind-index/` assertions have an
 * operation with a §11.1 companion; every other family re-runs the
 * synchronous check, which is what makes the second pass the entire suite —
 * but that routing happens in the dispatch, not here. This function is
 * reached only from `runBlindIndex` on the async pass, and `suite.ts` refuses
 * to load a document whose vector ids do not start with its own `group/`, so
 * `id` is always `blind-index/…`. An earlier `if (!id.startsWith("blind-index/"))
 * return runAssertion(v)` guard was unreachable and is gone (#111 review).
 */
async function runAssertionAsync(v: Record<string, unknown>): Promise<Result> {
  const id = v.id as string;
  const ex = v.expected as Record<string, unknown>;
  const inp = v.inputs as Record<string, unknown>;
  const want = ex.must_be_equal as boolean;
  const problems: string[] = [];
  try {
    const which = inp.idf as IdfId;
    const normId = NORMALIZERS[inp.normalize as string];
    if (normId === undefined) throw new Error(`unknown normalizer ${String(inp.normalize)}`);
    const ik = hex(inp.index_key as string);
    const bits = inp.truncate_bits as number;
    const cost = argon2Of(inp);
    const side = async (preimage: string): Promise<Uint8Array> =>
      truncateBits(await idfAsync(which, ik, normalize(normId, new TextEncoder().encode(preimage)), cost), bits);
    const a = await side(inp.plaintext_preimage_a as string);
    const b = await side(inp.plaintext_preimage_b as string);
    problems.push(...judgeSides(a, b, ex.index_a as string, ex.index_b as string, want));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(id, problems);
}

function client(dek: Uint8Array, keyId: Uint8Array, extra: Partial<ConstructorParameters<typeof Fieldseal>[0]> = {}): Fieldseal {
  return new Fieldseal(
    {
      keyProvider: new StaticKeyProvider({ dek, keyId }),
      allowedSuites: [SUITE_FF01],
      writeSuite: SUITE_FF01,
      readMode: "strict",
      ...extra,
    },
    { armProvisionalSuites: true },
  );
}

function runEnvelope(v: Record<string, unknown>): Result[] {
  const id = v.id as string;
  const suiteId = parseSuiteId(v.suite_id as string);
  const ex = v.expected as Record<string, string | number>;
  const inter = (v.intermediates ?? {}) as Record<string, string>;
  if (suiteId !== SUITE_FF01) {
    const reason = `suite ${v.suite_id as string} not implemented`;
    return [
      { id, status: "skipped", reason },
      { id: `${id}#decrypt`, status: "skipped", reason },
    ];
  }
  const dek = hex(v.tenant_dek as string);
  const keyId = hex(v.key_id as string);
  const msgSeed = hex(v.msg_seed as string);
  const nonce = hex(v.nonce as string);
  const plaintext = hex(v.plaintext as string);
  const ctx = ctxFromVector(v.context as Record<string, unknown>);
  const fs = client(dek, keyId);
  const wantEnv = hex(ex.envelope as string);

  // Encrypt direction (normative: envelope, canonical_context, aad; envelope_bytes).
  const enc: Result = { id, status: "pass", details: {} };
  try {
    const resolved: ResolvedContext = { ...ctx, suiteId };
    const cc = canonicalContext(resolved);
    const aad = buildAad(FMT_VER, keyId, msgSeed, cc);
    const problems: string[] = [];
    if (!eq(cc, hex(ex.canonical_context as string))) problems.push(mismatch("canonical_context", cc, hex(ex.canonical_context as string)));
    if (!eq(aad, hex(ex.aad as string))) problems.push(mismatch("aad", aad, hex(ex.aad as string)));
    const env = encrypt_with_materials(fs, plaintext, ctx, msgSeed, nonce);
    if (!eq(env, wantEnv)) problems.push(mismatch("envelope", env, wantEnv));
    if (env.length !== ex.envelope_bytes) problems.push(mismatch("envelope_bytes", env.length, ex.envelope_bytes));
    if (problems.length > 0) {
      enc.status = "fail";
      enc.reason = problems.join("; ");
    }
    // Non-normative intermediates (docs/08 §4.1): checked, never failed on alone.
    const suite = getSuite(suiteId)!;
    const rk = deriveRecordKey(suite, dek, keyId, msgSeed, cc);
    const cm = computeCommitment(rk);
    enc.details = {
      intermediates: {
        record_key: inter.record_key === undefined ? "absent" : eq(rk, hex(inter.record_key)) ? "agree" : "DISAGREE",
        commitment: inter.commitment === undefined ? "absent" : eq(cm, hex(inter.commitment)) ? "agree" : "DISAGREE",
      },
    };
  } catch (e) {
    enc.status = "fail";
    enc.reason = `encrypt raised ${errCode(e)}`;
  }

  // Decrypt direction.
  const dec: Result = { id: `${id}#decrypt`, status: "pass" };
  try {
    const pt = fs.decrypt(wantEnv, ctx);
    if (!eq(pt, plaintext)) {
      dec.status = "fail";
      dec.reason = mismatch("plaintext", pt, plaintext);
    }
  } catch (e) {
    dec.status = "fail";
    dec.reason = `decrypt raised ${errCode(e)}`;
  }
  return [enc, dec];
}

function runKdf(v: Record<string, unknown>): Result {
  const id = v.id as string;
  if (v.assertion !== undefined) return runAssertion(v);
  const suiteId = parseSuiteId(v.suite_id as string);
  const ex = v.expected as Record<string, string>;
  const ctx = ctxFromVector(v.context as Record<string, unknown>);
  const problems: string[] = [];
  try {
    if (id.startsWith("kdf/record-key/")) {
      const suite = getSuite(suiteId)!;
      const keyId = hex(v.key_id as string);
      const msgSeed = hex(v.msg_seed as string);
      const cc = canonicalContext({ ...ctx, suiteId });
      const salt = new Uint8Array([...keyId, ...msgSeed]);
      if (!eq(salt, hex(ex.salt!))) problems.push(mismatch("salt", salt, hex(ex.salt!)));
      if (!eq(cc, hex(ex.info!))) problems.push(mismatch("info", cc, hex(ex.info!)));
      const rk = deriveRecordKey(suite, hex(v.tenant_dek as string), keyId, msgSeed, cc);
      if (!eq(rk, hex(ex.record_key!))) problems.push(mismatch("record_key", rk, hex(ex.record_key!)));
    } else {
      // kdf/index-key: since suite 0.2.0 the vector's context carries the
      // index purpose itself (D-06 resolved). It is the caller's context, so
      // it may carry a row_id; expected.info is the spec §7.2 derivation
      // context, with row_id dropped (suite 0.9.0, #191).
      const resolved: ResolvedContext = { ...ctx, suiteId };
      const cc = canonicalContext({ ...resolved, rowId: null });
      if (!eq(INDEX_KEY_SALT, hex(ex.salt!))) problems.push(mismatch("salt", INDEX_KEY_SALT, hex(ex.salt!)));
      if (!eq(cc, hex(ex.info!))) problems.push(mismatch("info", cc, hex(ex.info!)));
      const ik = deriveIndexKey(hex(v.tenant_index_key as string), resolved);
      if (!eq(ik, hex(ex.index_key!))) problems.push(mismatch("index_key", ik, hex(ex.index_key!)));
    }
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(id, problems);
}

/**
 * `assertion: "declaration"` (suite 0.10.0; #210 in context/, #211 in
 * blind-index/): declare the vector's index to a client at construction.
 * A refusal is configuration-level and has no §9 code (docs/08 §4.3), so the
 * check is the error's class, never a code: `ConfigurationError` passes, and
 * anything else — a §9 `FieldsealError` included — fails, since the
 * declaration was then refused for the wrong reason. An accepted declaration
 * must construct cleanly. There is no asynchronous companion to construction,
 * so the `#async` pass re-runs this unchanged.
 */
function runDeclaration(v: Record<string, unknown>): Result {
  const id = v.id as string;
  const d = (v.inputs as Record<string, unknown>).declaration as Record<string, unknown>;
  const want = (v.expected as Record<string, unknown>).declaration;
  const o = d.cardinality_override as { reason: string; approved_by: string; date: string } | null;
  // `suite_id` is a required declaration member with no default (spec §7.2, #213), and a
  // vector that omits it must reach the client without one: an absent member stays
  // absent (declared-suite-missing-refused), never completed from the client's suite.
  const declared: { suiteId?: number } = "suite_id" in d ? { suiteId: parseSuiteId(d.suite_id as string) } : {};
  if (d.idf !== "hmac-sha512" || Object.keys(d.idf_params as object).length !== 0) {
    return { id, status: "fail", reason: "declaration vector with an IDF this runner does not build" };
  }
  try {
    new Fieldseal(
      {
        keyProvider: new StaticKeyProvider({ dek: new Uint8Array(32).fill(0xaa), keyId: new Uint8Array(16), indexKey: new Uint8Array(32).fill(0xbb) }),
        // Suite 0.11.0 (docs/08 §3): every declaration vector runs on a client whose write
        // suite and allow-list are 0xFF01 only; the declared suite travels inside the
        // declaration and is never the client's.
        allowedSuites: [SUITE_FF01],
        writeSuite: SUITE_FF01,
        indexes: [
          {
            tableUuid: hex(d.table_uuid as string),
            columnUuid: hex(d.column_uuid as string),
            indexId: d.index_id as string,
            idf: d.idf as IdfId,
            normalize: d.normalize as NormalizerId,
            truncateBits: d.truncate_bits as number,
            projectedPopulation: d.projected_population as number,
            skewed: d.skewed as boolean,
            ...(o === null ? {} : { cardinalityOverride: { reason: o.reason, approvedBy: o.approved_by, date: o.date } }),
            onUnindexable: d.on_unindexable as "refuse" | "bucket",
            ...declared,
          } as IndexDeclaration,
        ],
      },
      { armProvisionalSuites: true },
    );
  } catch (e) {
    if (e instanceof ConfigurationError) {
      return want === "refused" ? { id, status: "pass" } : { id, status: "fail", reason: `declaration refused (${e.message}), want accepted` };
    }
    return { id, status: "fail", reason: `declaration raised ${errCode(e)}, not a configuration refusal` };
  }
  return want === "accepted" ? { id, status: "pass" } : { id, status: "fail", reason: "declaration accepted, want refused at declaration time" };
}

function runContext(v: Record<string, unknown>): Result {
  const id = v.id as string;
  if (v.assertion === "declaration") return runDeclaration(v);
  if (v.assertion !== undefined) return runAssertion(v);
  const ex = v.expected as Record<string, string | number>;
  const ctx = ctxFromVector(v.context as Record<string, unknown>);
  const problems: string[] = [];
  try {
    const cc = canonicalContext({ ...ctx, suiteId: parseSuiteId(v.suite_id as string) });
    const presence = (ctx.tenantId != null ? 1 : 0) | (ctx.rowId != null ? 2 : 0);
    if (presence !== ex.presence) problems.push(mismatch("presence", presence, ex.presence));
    if (!eq(cc, hex(ex.canonical_context as string))) problems.push(mismatch("canonical_context", cc, hex(ex.canonical_context as string)));
    if (cc.length !== ex.length) problems.push(mismatch("length", cc.length, ex.length));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(id, problems);
}

function runCommitment(v: Record<string, unknown>): Result {
  const id = v.id as string;
  if (v.assertion !== undefined) return runAssertion(v);
  const ex = v.expected as Record<string, string | number>;
  const problems: string[] = [];
  try {
    if (!eq(COMMIT_INFO, hex(ex.info as string))) problems.push(mismatch("info", COMMIT_INFO, hex(ex.info as string)));
    const cm = computeCommitment(hex(v.record_key as string));
    if (!eq(cm, hex(ex.commitment as string))) problems.push(mismatch("commitment", cm, hex(ex.commitment as string)));
    if (cm.length !== ex.length) problems.push(mismatch("length", cm.length, ex.length));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(id, problems);
}

/**
 * docs/09 §7.2, the `on_unindexable` shapes. Kept out of `runAssertion`
 * because these are not two-sided relations: one pins the reserved marker's
 * bytes, the other pins that a refused value lands on them while the default
 * still refuses.
 *
 * The marker's bytes matter as much as its behaviour. Two cores that derived
 * different markers would put their unindexable rows in two different
 * buckets, and a lookup across them would silently return nothing — the exact
 * failure `on_unindexable` exists to prevent, reintroduced by the fix.
 */
/**
 * The three operations that differ between the two passes, and nothing else.
 *
 * Before this seam existed, four runners had `*Async` twins that differed
 * from their originals only by `await` and by which method name they called
 * — `runUnindexable`, `runBlindIndex`, `runIndexBoundary` and the
 * `judgeUnindexable` helper. Two copies of a check is two places for a
 * family to be silently dropped from one pass, which is the failure this
 * whole second pass exists to prevent.
 *
 * Everything is typed `Promise` so one body serves both passes. That does
 * *not* make the synchronous pass asynchronous where it matters: `SYNC_OPS`
 * calls the synchronous core methods, and `sync()` below refuses a result
 * that arrives as a promise, so a `blindIndex` that started returning one
 * fails the sync pass loudly instead of being quietly awaited. Spec §11.1's
 * "the sync form MUST NOT block on the async one" is asserted against the
 * core in `tests/async-companions.test.ts`, not here.
 */
interface IndexOps {
  readonly pass: "sync" | "async";
  readonly blindIndexName: "blindIndex" | "blindIndexAsync";
  readonly markerName: "unindexableMarker" | "unindexableMarkerAsync";
  idf(which: IdfId, key: Uint8Array, normalized: Uint8Array, params?: Argon2Params): Promise<Uint8Array>;
  blindIndex(fs: Fieldseal, value: string | Uint8Array, ctx: FieldContext): Promise<Uint8Array>;
  unindexableMarker(fs: Fieldseal, ctx: FieldContext): Promise<Uint8Array>;
}

/**
 * Wraps a synchronous call for the shared body while keeping the assertion
 * that it *was* synchronous. `await` on a plain value is indistinguishable
 * from `await` on a resolved promise, so without this the sync pass would
 * accept a core whose "synchronous" method had become async.
 */
async function sync<T>(what: string, produce: () => T): Promise<T> {
  const out = produce();
  if (out instanceof Promise) throw new Error(`${what} returned a Promise on the synchronous pass; spec §11.1 requires a synchronous result`);
  return out;
}

const SYNC_OPS: IndexOps = {
  pass: "sync",
  blindIndexName: "blindIndex",
  markerName: "unindexableMarker",
  idf: (which, key, normalized, params) => sync("idf()", () => idf(which, key, normalized, params)),
  blindIndex: (fs, value, ctx) => sync("blindIndex()", () => fs.blindIndex(value, ctx)),
  unindexableMarker: (fs, ctx) => sync("unindexableMarker()", () => fs.unindexableMarker(ctx)),
};

/**
 * The mirror of `sync()` for the async table: the raw return of the companion
 * must be a `Promise` before it is awaited. `await` accepts a plain value just
 * as happily, so without this a table entry that read `fs.blindIndex` instead
 * of `fs.blindIndexAsync` would run the whole second pass through the
 * synchronous form, label every result "companion" and report
 * `async_companions: true` -- verified by making exactly that mistake before
 * this guard existed: 356/356, flag `true`, 65 labelled companion.
 *
 * What it does not catch, stated so nobody reads more into it: an entry that
 * wrapped the synchronous method in an `async` arrow returns a `Promise` too.
 * The only check that sees through that is the backend-seam spy in
 * `tests/async-companions.test.ts`, which holds the property for the core's
 * methods; this guard holds the table to those methods.
 */
function mustBePromise<T>(what: string, out: Promise<T>): Promise<T> {
  if (!(out instanceof Promise)) throw new Error(`${what} did not return a Promise on the asynchronous pass; the table is not calling a spec §11.1 companion`);
  return out;
}

const ASYNC_OPS: IndexOps = {
  pass: "async",
  blindIndexName: "blindIndexAsync",
  markerName: "unindexableMarkerAsync",
  idf: (which, key, normalized, params) => mustBePromise("idfAsync()", idfAsync(which, key, normalized, params)),
  blindIndex: (fs, value, ctx) => mustBePromise("blindIndexAsync()", fs.blindIndexAsync(value, ctx)),
  unindexableMarker: (fs, ctx) => mustBePromise("unindexableMarkerAsync()", fs.unindexableMarkerAsync(ctx)),
};

/**
 * On the async pass the refusal half below, with `runRefuse` (suite 0.8.0),
 * is one place a companion is required to produce an *error*; since suite
 * 0.12.0 (G14) `errors/`'s two CONTEXT_LENGTH_EXCEEDED blind_index vectors
 * are the other (its two older blind_index vectors are positive controls). `await`
 * inside the `try` is what makes the rejection land in `errCode` rather than
 * escaping as an unhandled rejection.
 */
async function runUnindexable(v: Record<string, unknown>, ops: IndexOps): Promise<Result> {
  const inp = v.inputs as Record<string, unknown>;
  return judgeUnindexable(
    v,
    async () => {
      const marker = truncateBits(
        await ops.idf(inp.idf as IdfId, hex(inp.index_key as string), UNINDEXABLE_PREIMAGE, argon2Of(inp)),
        inp.truncate_bits as number,
      );
      const api = await ops.unindexableMarker(unindexableClient(inp, "bucket"), indexCtx(inp));
      return { marker, api };
    },
    async (value) => {
      const bucketed = await ops.blindIndex(unindexableClient(inp, "bucket"), value, indexCtx(inp));
      let refused = "NONE";
      try {
        await ops.blindIndex(unindexableClient(inp, "refuse"), value, indexCtx(inp));
      } catch (e) {
        refused = errCode(e);
      }
      return { bucketed, refused };
    },
  );
}

/**
 * Suite 0.8.0 (G26): a bytes preimage the index path must refuse. The operand
 * is passed as bytes, never decoded here, so it reaches docs/09 §7.1 clause 5's
 * strict decode in the core; a decode with replacement would index it and the
 * vector would fail on "NONE".
 */
async function runRefuse(v: Record<string, unknown>, ops: IndexOps): Promise<Result> {
  const inp = v.inputs as Record<string, unknown>;
  const want = (v.expected as Record<string, unknown>).refuse as string;
  let got = "NONE";
  try {
    await ops.blindIndex(unindexableClient(inp, "refuse"), hex(inp.preimage as string), indexCtx(inp));
  } catch (e) {
    got = errCode(e);
  }
  return verdict(v.id as string, got === want ? [] : [`on_unindexable="refuse" gave ${got}, want ${want}`]);
}

interface MarkerSides {
  marker: Uint8Array;
  api: Uint8Array;
}
interface BucketSides {
  bucketed: Uint8Array;
  refused: string;
}

/** The checks both unindexable shapes make, given the derived values. */
function unindexableProblems(v: Record<string, unknown>, sides: MarkerSides | BucketSides): string[] {
  const ex = v.expected as Record<string, unknown>;
  const inp = v.inputs as Record<string, unknown>;
  const want = hex(ex.index as string);
  const problems: string[] = [];
  if ("marker" in sides) {
    if (!eq(hex(inp.reserved_preimage as string), UNINDEXABLE_PREIMAGE)) {
      problems.push(mismatch("reserved preimage", UNINDEXABLE_PREIMAGE, hex(inp.reserved_preimage as string)));
    }
    if (!eq(sides.marker, want)) problems.push(mismatch("marker", sides.marker, want));
    // ...and that the public API agrees with the primitive.
    if (!eq(sides.api, want)) problems.push(mismatch("unindexableMarker()", sides.api, want));
  } else {
    if (!eq(sides.bucketed, want)) problems.push(mismatch("bucketed index", sides.bucketed, want));
    // Both halves matter: a `bucket` that never fires is useless, and a
    // `refuse` that stopped refusing would be a silent policy change.
    const wantRefused = ex.on_unindexable_refuse as string;
    if (sides.refused !== wantRefused) problems.push(`on_unindexable="refuse" gave ${sides.refused}, want ${wantRefused}`);
  }
  return problems;
}

/**
 * The one place a list of problems becomes a `Result`. Seven inline copies of
 * this expression used to sit beside it; a `fail` that forgot to join its
 * problems, or a `pass` that ignored a non-empty list, is exactly the kind of
 * defect a green report hides.
 */
function verdict(id: string, problems: string[]): Result {
  return problems.length === 0 ? { id, status: "pass" } : { id, status: "fail", reason: problems.join("; ") };
}

async function judgeUnindexable(
  v: Record<string, unknown>,
  // At the vector's declared cost, like every other derivation here. Until
  // the #108 review the marker call omitted the cost and derived at this
  // core's default -- invisible while every vector sat at the minima, and
  // the reason unindexable-marker-t4-b15 now exists.
  marker: () => Promise<MarkerSides>,
  bucket: (value: string) => Promise<BucketSides>,
): Promise<Result> {
  const problems: string[] = [];
  try {
    const inp = v.inputs as Record<string, unknown>;
    problems.push(...unindexableProblems(v, v.assertion === "unindexable-marker" ? await marker() : await bucket(inp.plaintext_preimage as string)));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  return verdict(v.id as string, problems);
}

function indexCtx(inp: Record<string, unknown>): FieldContext {
  const c = ctxFromVector(inp.context as Record<string, unknown>);
  return { ...c, purpose: `index:${inp.index_id as string}` };
}

function unindexableClient(inp: Record<string, unknown>, onUnindexable: "refuse" | "bucket"): Fieldseal {
  const c = ctxFromVector(inp.context as Record<string, unknown>);
  return new Fieldseal(
    {
      keyProvider: new StaticKeyProvider({
        dek: new Uint8Array(32).fill(0xaa),
        keyId: new Uint8Array(16),
        indexKey: hex(inp.tenant_index_key as string),
      }),
      allowedSuites: [SUITE_FF01],
      writeSuite: SUITE_FF01,
      readMode: "strict",
      indexes: [
        {
          tableUuid: c.tableUuid,
          columnUuid: c.columnUuid,
          indexId: inp.index_id as string,
          // The declared suite is the vector's `inputs.suite_id`; the client's write suite
          // and allow-list stay 0xFF01 only (suite 0.11.0, docs/08 §3).
          suiteId: parseSuiteId(inp.suite_id as string),
          idf: inp.idf as IdfId,
          ...(argon2Of(inp) ? { argon2: argon2Of(inp) as Argon2Params } : {}),
          normalize: inp.normalize as NormalizerId,
          truncateBits: inp.truncate_bits as number,
          projectedPopulation: 65536,
          onUnindexable,
          ...(onUnindexable === "bucket"
            ? { unindexableOverride: { reason: "vector harness", approvedBy: "vectors", date: "2026-08-25" } }
            : {}),
        },
      ],
    },
    { armProvisionalSuites: true },
  );
}

interface BlindIndexInputs {
  which: IdfId;
  indexKey: Uint8Array;
  b: number;
  normId: NormalizerId | undefined;
  params: Record<string, number>;
  argon2: Argon2Params | undefined;
  costError: unknown;
}

function blindIndexInputs(v: Record<string, unknown>): BlindIndexInputs {
  // The cost is read inside a boundary like everything else in the vector: a
  // malformed cost is this vector's recorded failure (both results), not the
  // run's abort.
  let argon2: Argon2Params | undefined;
  let costError: unknown;
  try {
    argon2 = argon2Of(v);
  } catch (e) {
    costError = e;
  }
  return {
    which: v.idf as IdfId,
    indexKey: hex(v.index_key as string),
    b: v.truncate_bits as number,
    normId: NORMALIZERS[v.normalize as string],
    params: v.idf_params as Record<string, number>,
    argon2,
    costError,
  };
}

/**
 * The normalized value the primitive derives from, and the normalizer check
 * that comes with it. docs/08 §4.4: `plaintext` (already normalized) is the
 * normative input; the preimage checks the shipped normalizer against it.
 */
function blindIndexNormalized(v: Record<string, unknown>, i: BlindIndexInputs, problems: string[]): Uint8Array {
  if (i.normId === undefined) throw new Error(`unknown normalizer ${String(v.normalize)}`);
  if (i.costError !== undefined) throw i.costError;
  const wantNormalized = hex(v.plaintext as string);
  const normalized = normalize(i.normId, new TextEncoder().encode(v.plaintext_preimage as string));
  if (!eq(normalized, wantNormalized)) problems.push(mismatch("normalizer", normalized, wantNormalized));
  return wantNormalized;
}

/** Everything the primitive result asserts once `raw` is in hand. */
function blindIndexProblems(v: Record<string, unknown>, i: BlindIndexInputs, raw: Uint8Array): string[] {
  const ex = v.expected as Record<string, unknown>;
  const stored = ex.stored as Record<string, string | number>;
  const problems: string[] = [];
  if (!eq(raw, hex(ex.raw as string))) problems.push(mismatch("raw", raw, hex(ex.raw as string)));
  if (i.which === "argon2id" && typeof i.params.salt === "string") {
    const salt = argon2Salt(i.indexKey);
    if (!eq(salt, hex(i.params.salt as unknown as string))) problems.push(mismatch("salt", salt, hex(i.params.salt as unknown as string)));
  }
  const bi = truncateBits(raw, i.b);
  if (!eq(bi, hex(ex.index as string))) problems.push(mismatch("index", bi, hex(ex.index as string)));
  // Spec §7.11 stored form: the raw truncated bytes, exactly ⌈b/8⌉ of them;
  // lowercase hex is the declared-per-column alternative.
  if (!eq(bi, hex(stored.binary as string))) problems.push(mismatch("stored.binary", bi, hex(stored.binary as string)));
  if (toHex(bi) !== stored.hex) problems.push(mismatch("stored.hex", toHex(bi), stored.hex));
  if (bi.length !== stored.octets || bi.length !== Math.ceil(i.b / 8)) problems.push(mismatch("stored.octets", bi.length, stored.octets));
  return problems;
}

/**
 * The client the `#pipeline` result derives through: the tenant index key
 * and context the vector carries (suite 0.2.0), declared as a column.
 */
function pipelineClient(v: Record<string, unknown>, i: BlindIndexInputs, ctx: FieldContext): Fieldseal {
  const P = 2 ** (i.b + 1); // inside the §7.4 band for any b ≥ 2: P·2^−b = 2, √P > 2
  // Suite 0.11.0 (docs/08 §3, spec §7.2): the primitive shape's top-level `suite_id` is
  // the index's DECLARED suite. The client's write suite and allow-list stay 0xFF01
  // only, so a vector declared under 0xFF02 is derived by a client that is not
  // configured for it -- which is the case the vector exists to pin.
  const declaredSuite = parseSuiteId(v.suite_id as string);
  return new Fieldseal(
    {
      keyProvider: new StaticKeyProvider({ dek: new Uint8Array(32).fill(0xaa), keyId: new Uint8Array(16), indexKey: hex(v.tenant_index_key as string) }),
      allowedSuites: [SUITE_FF01],
      writeSuite: SUITE_FF01,
      indexes: [
        {
          tableUuid: ctx.tableUuid,
          columnUuid: ctx.columnUuid,
          indexId: v.index_id as string,
          suiteId: declaredSuite,
          idf: i.which,
          ...(i.argon2 ? { argon2: i.argon2 } : {}),
          normalize: i.normId as NormalizerId,
          truncateBits: i.b,
          projectedPopulation: P,
        },
      ],
    },
    { armProvisionalSuites: true },
  );
}

/** The context the pipeline call passes, row_id included deliberately. */
function pipelineCtx(v: Record<string, unknown>): FieldContext {
  return {
    ...ctxFromVector(v.context as Record<string, unknown>),
    rowId: hex("deadbeef"), // must be ignored by index derivation (spec §7.2 row_id = null)
  };
}

/**
 * Takes the method name rather than a prose `via` string so a failure names
 * the method that actually produced it: with `"blindIndex()"` hard-coded here
 * an async-only divergence was reported as `<id>#pipeline#async` with a reason
 * naming the synchronous method, which is the one place a reader would look
 * first and the wrong one.
 */
function pipelineVerdict(pid: string, out: Uint8Array, v: Record<string, unknown>, method: "blindIndex" | "blindIndexAsync"): Result {
  const stored = (v.expected as Record<string, unknown>).stored as Record<string, string | number>;
  return eq(out, hex(stored.binary as string))
    ? { id: pid, status: "pass", details: { via: `Fieldseal.${method} with the vector's tenant index key` } }
    : { id: pid, status: "fail", reason: mismatch(`${method}()`, out, hex(stored.binary as string)) };
}

/**
 * On the async pass the primitive goes through the real asynchronous
 * primitive rather than comparing a copy, so `<id>#async` is a genuine check
 * of `crypto.argon2` against the vectors at both cost points.
 */
async function runBlindIndex(v: Record<string, unknown>, ops: IndexOps): Promise<Result[]> {
  const id = v.id as string;
  if (v.assertion === "unindexable-marker" || v.assertion === "unindexable-bucket") return [await runUnindexable(v, ops)];
  if (v.assertion === "refuse") return [await runRefuse(v, ops)];
  if (v.assertion === "declaration") return [runDeclaration(v)];
  if (v.assertion !== undefined) return [ops.pass === "async" ? await runAssertionAsync(v) : runAssertion(v)];
  const i = blindIndexInputs(v);
  const results: Result[] = [];
  const problems: string[] = [];
  try {
    const normalized = blindIndexNormalized(v, i, problems);
    problems.push(...blindIndexProblems(v, i, await ops.idf(i.which, i.indexKey, normalized, i.argon2)));
  } catch (e) {
    problems.push(`raised ${errCode(e)}`);
  }
  results.push(verdict(id, problems));

  // Full client pipeline through the public blind-index operation.
  if (i.normId !== undefined) {
    const pid = `${id}#pipeline`;
    try {
      if (i.costError !== undefined) throw i.costError;
      const out = await ops.blindIndex(
        pipelineClient(v, i, ctxFromVector(v.context as Record<string, unknown>)),
        new TextEncoder().encode(v.plaintext_preimage as string),
        pipelineCtx(v),
      );
      results.push(pipelineVerdict(pid, out, v, ops.blindIndexName));
    } catch (e) {
      results.push({ id: pid, status: "fail", reason: `${ops.blindIndexName} raised ${errCode(e)}` });
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// errors/ (docs/08 §4.6): one operation per vector against a client built
// from the vector's config. `input` is literal; `expected` is one of
// {error}, {value} (pass-through), {plaintext}, {is_ciphertext}, {index}.

function errorsClient(v: Record<string, unknown>, ctx: FieldContext | undefined): Fieldseal {
  const cfg = v.config as Record<string, unknown>;
  const decl = v.index_declaration as Record<string, unknown> | undefined;
  return new Fieldseal(
    {
      keyProvider: new StaticKeyProvider({
        dek: hex(v.tenant_dek as string),
        keyId: hex(v.key_id as string),
        ...(v.tenant_index_key !== undefined ? { indexKey: hex(v.tenant_index_key as string) } : {}),
      }),
      allowedSuites: (cfg.allowed_suites as string[]).map(parseSuiteId),
      writeSuite: parseSuiteId(cfg.write_suite as string),
      readMode: cfg.read_mode as ReadMode,
      ...(decl && ctx
        ? {
            indexes: [
              {
                tableUuid: ctx.tableUuid,
                columnUuid: ctx.columnUuid,
                indexId: decl.index_id as string,
                // errors/ declarations carry no `suite_id` member (docs/08 §4.6 lists
                // index_id, idf, normalize, truncate_bits). The vector's own top-level
                // `suite_id` stands in, and a declared one wins if a vector ever adds it.
                suiteId: parseSuiteId((decl.suite_id ?? v.suite_id) as string),
                idf: decl.idf as IdfId,
                normalize: NORMALIZERS[decl.normalize as string]!,
                truncateBits: decl.truncate_bits as number,
                projectedPopulation: 2 ** ((decl.truncate_bits as number) + 1),
              },
            ],
          }
        : {}),
    },
    { armProvisionalSuites: cfg.arm_provisional_suites as boolean },
  );
}

/** The verdict when the operation (or the client's construction) raised. */
function judgeErrorsRaised(id: string, ex: Record<string, unknown>, want: string, e: unknown): Result {
  const code = errCode(e);
  const ok = "error" in ex && ex.error === code;
  return ok ? { id, status: "pass", details: { raised: code } } : { id, status: "fail", reason: `expected ${want}, raised ${code}`, details: { raised: code } };
}

/** The verdict when it returned. */
function judgeErrorsReturned(id: string, ex: Record<string, unknown>, want: string, op: string, got: Uint8Array | boolean): Result {
  if ("error" in ex) return { id, status: "fail", reason: `expected ${want}, no error raised` };
  if ("is_ciphertext" in ex) return got === ex.is_ciphertext ? { id, status: "pass" } : { id, status: "fail", reason: `is_ciphertext returned ${String(got)}, expected ${String(ex.is_ciphertext)}` };
  const wantBytes = hex(((ex.value ?? ex.plaintext ?? ex.index) as string) ?? "");
  const gotBytes = got as Uint8Array;
  return eq(gotBytes, wantBytes) ? { id, status: "pass" } : { id, status: "fail", reason: mismatch(op, gotBytes, wantBytes) };
}

function runErrors(v: Record<string, unknown>): Result {
  const id = v.id as string;
  const ex = v.expected as Record<string, unknown>;
  const op = (v.operation ?? "decrypt") as string;
  const ctx = v.context !== undefined ? ctxFromVector(v.context as Record<string, unknown>) : undefined;
  const input = hex(v.input as string);
  const decl = v.index_declaration as Record<string, unknown> | undefined;
  const want = "error" in ex ? `error ${String(ex.error)}` : JSON.stringify(ex);
  let got: Uint8Array | boolean;
  try {
    const fs = errorsClient(v, ctx);
    switch (op) {
      case "decrypt":
        got = fs.decrypt(input, ctx!);
        break;
      case "rotate":
        got = fs.rotate(input, ctx!);
        break;
      case "encrypt":
        got = fs.encrypt(input, ctx!);
        break;
      case "is_ciphertext":
        got = fs.isCiphertext(input);
        break;
      case "blind_index":
        got = fs.blindIndex(input, { ...ctx!, purpose: `index:${decl!.index_id as string}` });
        break;
      default:
        return { id, status: "fail", reason: `unknown operation ${op}` };
    }
  } catch (e) {
    return judgeErrorsRaised(id, ex, want, e);
  }
  return judgeErrorsReturned(id, ex, want, op, got);
}

/**
 * `runErrors` for the async pass. Only `blind_index` has a companion; the
 * other four operations re-run their synchronous form, which is what the
 * `#async` twin of an `envelope`-family error vector means.
 *
 * Two of the four `blind_index` error vectors are positive controls -- they
 * expect an index value, not an error. Since suite 0.12.0 (G14) the other two
 * expect CONTEXT_LENGTH_EXCEEDED (a 4,097-byte tenant_id, and row_id), so this
 * swap proves the companion's error-code parity for that one condition. The
 * rest of that obligation is carried by the `unindexable-bucket` vectors'
 * refusal half, the `refuse` vectors (suite 0.8.0), the `#async` out-of-band
 * entry, and `tests/async-companions.test.ts`.
 */
/**
 * Whether the async pass routes this vector through a spec §11.1 companion or
 * merely re-runs the synchronous operation. One predicate, because two would
 * drift: `runPass` labels each `#async` result with it and `runErrorsAsync`
 * branches on it, and a report that labelled a result "companion" while the
 * runner took the synchronous path would be worse than no label at all.
 *
 * This core ships companions for `blind_index` and `unindexable_marker` only,
 * so the whole `blind-index/` family qualifies and `errors/` qualifies for its
 * `blind_index` operation. `envelope/`, `kdf/`, `context/`, `commitment/` and
 * every other `errors/` operation have no companion to route through.
 */
function routesThroughCompanion(group: string, v: Record<string, unknown>): boolean {
  if (group === "blind-index") return v.assertion !== "declaration";
  return group === "errors" && ((v.operation ?? "decrypt") as string) === "blind_index";
}

async function runErrorsAsync(v: Record<string, unknown>): Promise<Result> {
  const op = (v.operation ?? "decrypt") as string;
  if (!routesThroughCompanion("errors", v)) return runErrors(v);
  const id = v.id as string;
  const ex = v.expected as Record<string, unknown>;
  const ctx = v.context !== undefined ? ctxFromVector(v.context as Record<string, unknown>) : undefined;
  const input = hex(v.input as string);
  const decl = v.index_declaration as Record<string, unknown> | undefined;
  const want = "error" in ex ? `error ${String(ex.error)}` : JSON.stringify(ex);
  let got: Uint8Array;
  try {
    got = await errorsClient(v, ctx).blindIndexAsync(input, { ...ctx!, purpose: `index:${decl!.index_id as string}` });
  } catch (e) {
    return judgeErrorsRaised(id, ex, want, e);
  }
  return judgeErrorsReturned(id, ex, want, op, got);
}

// ---------------------------------------------------------------------------
// Out-of-band: spec §3.5 length bound (docs/08 §5 item 8)

/**
 * docs/09 §7.1: the index boundary takes text, and refuses an unpaired
 * surrogate *distinguishably* (G16 part A).
 *
 * This has no vector and cannot have one. The `blind-index/` family keys its
 * input as hex bytes, and an unpaired surrogate has no UTF-8 encoding, so the
 * case is inexpressible in the family's own shape. Widening the field to text
 * would not fix it either: Go string literals may not hold a surrogate value
 * and rune conversion substitutes U+FFFD, and Rust's `String` is UTF-8 by
 * invariant — so two of the five target languages cannot carry the operand at
 * all. A core in either records this entry with `basis: "representability"`,
 * and `pass` only under docs/08 §5 item 9's conditions, which rest on the
 * `blind-index/` `refuse` vectors carrying the operand's bytes form (suite
 * 0.8.0, G26); `not-run` until then. This harness holds the operand in a
 * string, so its entries are `basis: "direct"`.
 *
 * That is exactly what `out_of_band` is for (docs/14 §4, the G10 precedent):
 * a normative requirement verified by a test the report would otherwise never
 * mention is indistinguishable from one nobody checked.
 */
const INDEX_BOUNDARY_ID = "docs/09/7.1/lone-surrogate-refusal";
const INDEX_BOUNDARY_METHOD =
  "unit test: two distinct unpaired surrogates passed as text to blindIndex are both refused, with messages that name different code points";

interface Refusal {
  code: string;
  message: string;
}

function indexBoundaryClient(): { fs: Fieldseal; ctx: FieldContext } {
  const fs = new Fieldseal(
    {
      // An index key is required here: without one, key acquisition fails
      // before normalization runs and this check would pass or fail for
      // reasons that have nothing to do with what it is asserting.
      keyProvider: new StaticKeyProvider({
        dek: new Uint8Array(32).fill(0xaa),
        keyId: new Uint8Array(16),
        indexKey: new Uint8Array(32).fill(0xbb),
      }),
      allowedSuites: [SUITE_FF01],
      writeSuite: SUITE_FF01,
      readMode: "strict",
      indexes: [
        {
          tableUuid: new Uint8Array(16),
          columnUuid: new Uint8Array(16),
          suiteId: SUITE_FF01,
          idf: "hmac-sha512",
          normalize: "nfc-casefold-v1",
          truncateBits: 15,
          projectedPopulation: 65536,
        },
      ],
    },
    { armProvisionalSuites: true },
  );
  const ctx: FieldContext = {
    tableUuid: new Uint8Array(16),
    columnUuid: new Uint8Array(16),
    tenantId: null,
    rowId: null,
    purpose: "index:exact",
  };
  return { fs, ctx };
}

function judgeIndexBoundary(id: string, method: string, high: Refusal, low: Refusal): OutOfBand[] {
  let status: OutOfBand["status"] = "pass";
  let reason: string | undefined;
  if (high.code !== "INVALID_ARGUMENT" || low.code !== "INVALID_ARGUMENT") {
    status = "fail";
    reason = `expected INVALID_ARGUMENT for both, got ${high.code} and ${low.code}`;
  } else if (high.message === low.message) {
    // Same outcome is not enough. If the diagnosis is identical the two values
    // are indistinguishable to the caller, which is the property the refusal
    // exists to deny them.
    status = "fail";
    reason = "both surrogates produced the same message; the refusal does not distinguish them";
  }
  return [{ id, status, basis: "direct", method, ...(reason ? { reason } : {}) }];
}

/**
 * On the async pass this is the pass's only *error* obligation that a vector
 * cannot carry: spec §11.1 requires the companion to raise the same §9 error
 * for the same condition, and no vector carries the lone-surrogate condition
 * (the errors/ blind_index vectors are positive controls apart from suite
 * 0.12.0's two CONTEXT_LENGTH_EXCEEDED ones).
 *
 * The two refusals are awaited in series rather than with `Promise.all`, and
 * that is deliberate: they share one `Fieldseal`, and the property under test
 * is that the two messages *differ*, so interleaving two concurrent refusals
 * through one client is a risk the check has nothing to gain from.
 */
async function runIndexBoundary(ops: IndexOps): Promise<OutOfBand[]> {
  const { fs, ctx } = indexBoundaryClient();
  const refuse = async (s: string): Promise<Refusal> => {
    try {
      await ops.blindIndex(fs, s, ctx);
      return { code: "NONE", message: "" };
    } catch (e) {
      return { code: errCode(e), message: (e as Error).message };
    }
  };
  const async = ops.pass === "async";
  return judgeIndexBoundary(
    async ? `${INDEX_BOUNDARY_ID}#async` : INDEX_BOUNDARY_ID,
    async ? `${INDEX_BOUNDARY_METHOD}, through blindIndexAsync (both refusals arrive as rejections)` : INDEX_BOUNDARY_METHOD,
    await refuse("a\uD800b"),
    await refuse("a\uDC00b"),
  );
}

const LB_ENCRYPT = "unit test: a 2^31-byte plaintext is refused with LENGTH_EXCEEDED before key acquisition";
const LB_DECRYPT = "unit test: an envelope whose implied plaintext length is 2^31 bytes is refused with LENGTH_EXCEEDED before allocation";

function runLengthBound(): OutOfBand[] {
  const out: OutOfBand[] = [];
  const fs = client(new Uint8Array(32), new Uint8Array(16));
  const ctx: FieldContext = { tableUuid: new Uint8Array(16), columnUuid: new Uint8Array(16), tenantId: null, rowId: null, purpose: "encrypt" };
  // encrypt side
  try {
    const big = new Uint8Array(MAX_PLAINTEXT_LEN + 1); // 2^31 bytes; lazily committed by the allocator
    let status: OutOfBand["status"] = "fail";
    let reason: string | undefined;
    try {
      fs.encrypt(big, ctx);
      reason = "encrypt accepted a 2^31-byte plaintext";
    } catch (e) {
      if (errCode(e) === "LENGTH_EXCEEDED") status = "pass";
      else reason = `encrypt raised ${errCode(e)} instead of LENGTH_EXCEEDED`;
    }
    out.push({ id: "spec/3.5/length-bound", status, basis: "direct", method: LB_ENCRYPT, ...(reason ? { reason } : {}) });
  } catch (e) {
    out.push({ id: "spec/3.5/length-bound", status: "not-run", basis: "direct", method: LB_ENCRYPT, reason: `could not allocate the input on this runtime: ${errCode(e)}` });
  }
  // decrypt side: an envelope implying a 2^31-byte plaintext.
  try {
    const suite = getSuite(SUITE_FF01)!;
    const overhead = 51 + suite.nonceLen + suite.tagLen + suite.commitLen;
    const env = Buffer.allocUnsafe(overhead + MAX_PLAINTEXT_LEN + 1);
    env[0] = FMT_VER;
    env[1] = 0xff;
    env[2] = 0x01;
    let status: OutOfBand["status"] = "fail";
    let reason: string | undefined;
    try {
      fs.decrypt(env, ctx);
      reason = "decrypt accepted an envelope implying a 2^31-byte plaintext";
    } catch (e) {
      if (errCode(e) === "LENGTH_EXCEEDED") status = "pass";
      else reason = `decrypt raised ${errCode(e)} instead of LENGTH_EXCEEDED`;
    }
    out.push({ id: "spec/3.5/length-bound#decrypt", status, basis: "direct", method: LB_DECRYPT, ...(reason ? { reason } : {}) });
  } catch (e) {
    out.push({ id: "spec/3.5/length-bound#decrypt", status: "not-run", basis: "direct", method: LB_DECRYPT, reason: `could not allocate the input on this runtime: ${errCode(e)}` });
  }
  return out;
}

// ---------------------------------------------------------------------------

export interface RunOptions {
  vectorsDir?: string;
  commit?: string;
}

/**
 * One pass over the whole suite. `"async"` routes every operation that has a
 * spec §11.1 companion through it; the families that have none re-run the
 * synchronous operation, so that docs/08 §5 item 10's "the entire suite"
 * stays the entire suite rather than a selection of it (the twins that
 * cannot differ are identical by construction, and the harness note says so).
 *
 * One loop for both passes: a second copy could gain a family the first has
 * and nobody would notice.
 */
async function runPass(suite: LoadedSuite, ops: IndexOps): Promise<Result[]> {
  const pass = ops.pass;
  const results: Result[] = [];
  for (const [, doc] of suite.files) {
    for (const v of doc.vectors) {
      const first = results.length;
      switch (doc.group) {
        case "envelope":
          results.push(...runEnvelope(v));
          break;
        case "kdf":
          results.push(runKdf(v));
          break;
        case "context":
          results.push(runContext(v));
          break;
        case "commitment":
          results.push(runCommitment(v));
          break;
        case "blind-index":
          results.push(...(await runBlindIndex(v, ops)));
          break;
        case "errors":
          results.push(pass === "async" ? await runErrorsAsync(v) : runErrors(v));
          break;
        default:
          results.push({ id: v.id as string, status: "fail", reason: `no runner for family ${doc.group}` });
      }
      // Every `#async` result says which of the two it is. Without this the
      // report offers 193 `#async` ids and no way to see that only 69 of them
      // went through a companion at all, which reads as far more coverage
      // than the second pass actually buys (#111 review).
      if (pass === "async") {
        const route = routesThroughCompanion(doc.group, v) ? "companion" : "sync-rerun";
        for (let i = first; i < results.length; i++) {
          const r = results[i] as Result;
          results[i] = { ...r, details: { ...r.details, async_route: route } };
        }
      }
    }
  }
  return results;
}

export async function runSuite(opts: RunOptions = {}): Promise<Report> {
  const prevTestMode = process.env[TEST_MODE_ENV];
  process.env[TEST_MODE_ENV] = "1";
  // The arming window must span both passes: `encrypt_with_materials` reads
  // this variable at call time, so de-arming between them would turn every
  // envelope twin into a failure.
  try {
    const suite = loadSuite(opts.vectorsDir);
    const results = await runPass(suite, SYNC_OPS);
    // docs/08 §5 item 10: the entire suite, a second time, through the
    // companions. The suffix is applied to the synchronous *result* id at the
    // pass boundary, so it lands last: `<id>#decrypt#async`, `<id>#pipeline#async`.
    const firstPassCount = results.length;
    const second = await runPass(suite, ASYNC_OPS);
    results.push(...second.map((r) => ({ ...r, id: `${r.id}#async` })));
    // The split as a number, so the note below is checkable against the
    // report it appears in rather than asserted in prose.
    const routed = second.filter((r) => r.details?.async_route === "companion").length;
    // docs/14 §4 defines this flag as an `iff` over two halves -- the
    // implementation exposes the spec §11.1 companions, and this report
    // carries the second pass with every first-pass result twinned. It is
    // computed rather than written as a literal: a hardcoded `true` was
    // correct for this core and still the wrong thing to emit, because the
    // invariant in `vectors.test.ts` that would have caught it drifting is not
    // run by `npm run vectors`, the command that produces the report CI
    // publishes (#111 review, Reviewer 2 obs 5 / Reviewer 5 §2).
    //
    // What the computation can and cannot see, exactly. The second half is
    // observed: `second.length === firstPassCount` is the pass. The first
    // half is a proxy: `routed > 0` counts results whose `async_route` label
    // is "companion", and that label comes from `routesThroughCompanion`,
    // which is a function of the vector's family and operation -- it never
    // looks at what `ASYNC_OPS` actually called. So this emitter cannot claim
    // a second pass it did not run or did not label; it *can* still say
    // `true` over a pass that was labelled correctly and routed wrongly.
    // `mustBePromise` above closes the plain-typo case of that; the seam spy
    // in `tests/async-companions.test.ts` holds the rest, for the core.
    const asyncCompanions = firstPassCount > 0 && second.length === firstPassCount && routed > 0;
    const asyncSplit = `Of the ${second.length} '#async' results, ${routed} went through a spec §11.1 companion and ${second.length - routed} re-ran the synchronous operation because this core ships no companion for them; each result carries the distinction as details.async_route.`;
    const outOfBand = [...runLengthBound(), ...(await runIndexBoundary(SYNC_OPS)), ...(await runIndexBoundary(ASYNC_OPS))];
    const heldOut = suite.manifest.held_out.map((h) => ({ path: h.path, status: "not-run" as const, reason: h.reason }));
    const summary = {
      pass: results.filter((r) => r.status === "pass").length,
      fail: results.filter((r) => r.status === "fail").length + outOfBand.filter((o) => o.status !== "pass").length,
      skipped: results.filter((r) => r.status === "skipped").length,
      held_out: heldOut.length,
    };
    // docs/14 §4: a test-backed pinned decision whose tests did not run or did
    // not pass withholds the level on the same terms as a failed result. It is
    // not folded into `summary`, which keeps counting results and out-of-band
    // entries; `run_vectors.ts` exits 1 on L0 false as well.
    const pins = await runPinnedTests();
    const backed = Object.values(pins).every((p) => p.status === "pass");
    const pinNotes = Object.entries(pins).map(([key, p]) => pinnedNote(key, p));
    const suitesSupported = ["0xFF01"];
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf-8")) as { version: string };
    return {
      schema: "fieldseal-conformance/v1",
      implementation: { name: "typescript-core", version: pkg.version, commit: opts.commit ?? process.env.GITHUB_SHA ?? "unknown", language: "typescript" },
      vector_suite_version: suite.manifest.vector_suite_version,
      spec_version: suite.manifest.spec_version,
      // L0 requires every family the supported suite reaches, with fail = 0.
      // A green run against a provisional suite is L0 conformance to the
      // PROVISIONAL suite 0xFF01 -- not to any frozen format (PRD §8, Gate 0b).
      claimed_levels: { L0: summary.fail === 0 && backed, L1: false, L2: false, L3: false, L4: false },
      suites_supported: suitesSupported,
      provisional_suites: suitesSupported.some((s) => isProvisionalId(parseSuiteId(s))),
      environment: {
        runtime: `Node ${process.versions.node}`,
        os: `${process.platform} ${process.arch}`,
        crypto_backend: `OpenSSL ${process.versions.openssl}`,
        // The platform's Unicode is reported for information only: since the
        // G15 closure `nfc-casefold-v1` reads vendored tables for both
        // normalization and folding, so this core's index values do not
        // depend on the runtime's ICU (docs/09 §7).
        unicode_platform: `ICU ${process.versions.icu} / Unicode ${process.versions.unicode} (not used for nfc-casefold-v1)`,
        unicode_tables: `vendored UCD ${UNICODE_VERSION} (NFC + CaseFolding C+F)`,
      },
      pinned_decisions: PINNED_DECISIONS,
      harness_notes: [...HARNESS_NOTES, asyncSplit, ...pinNotes],
      results,
      held_out: heldOut,
      out_of_band: outOfBand,
      async_companions: asyncCompanions,
      summary,
    };
  } finally {
    if (prevTestMode === undefined) delete process.env[TEST_MODE_ENV];
    else process.env[TEST_MODE_ENV] = prevTestMode;
  }
}

/** Spec §9 [PROVISIONAL G5] obliges a Gate 0a implementation to pin an order and declare it here. */
export const PINNED_DECISIONS: Record<string, string> = {
  "decrypt-order":
    "the context (malformed, or an index purpose: INVALID_ARGUMENT, non-§9, in every read mode, before the operand is looked at; its §6.1 length bound is a later step) → " +
    "the operand (not a Uint8Array, Buffer included: INVALID_ARGUMENT in every read mode, never coerced and never passed through) → " +
    "recognition by spec §3.4's outcomes (envelope: fmt_ver 0x01, a registered suite, length ≥ that suite's minimum envelope length, proceeds; " +
    "reserved-version input: fmt_ver 0x02 at or above the §3.1 reserved-version floor of 111 bytes, UNKNOWN_FORMAT_VERSION in every mode, after the bound below; " +
    "anything else is non-envelope → NOT_CIPHERTEXT in strict, returned as-is in permissive/readonly whatever the context holds, an over-bound tenant_id or row_id included, as spec §6.1 requires) → " +
    "the context's spec §6.1 bound (a tenant_id or row_id over 4,096 bytes → CONTEXT_LENGTH_EXCEEDED, G14; reached only by input recognition did not pass through, and counted in metrics.decryptErrors) → " +
    "UNKNOWN_FORMAT_VERSION for reserved-version input → LENGTH_EXCEEDED (§3.5 decrypt side) → SUITE_NOT_ALLOWED → KEY_UNAVAILABLE (provider returned no candidate) → " +
    "per candidate: HKDF record key, constant-time commitment verify, then AEAD open; open failure after a verified commitment → TAG_INVALID; " +
    "no candidate's commitment verifies → COMMITMENT_INVALID. " +
    "The context step's position is measured, not chosen (#279; docs/09 §3.2 leaves it open): a malformed context is refused before a wrong-typed operand, before non-envelope bytes (in every read mode, so permissive does not pass them through), " +
    "before UNKNOWN_FORMAT_VERSION, the decrypt-side LENGTH_EXCEEDED and SUITE_NOT_ALLOWED. " +
    "The §6.1 bound is not part of that step: spec §6.1 pins that decrypt passes non-envelope input through in permissive and readonly whatever the context holds, so this core checks the bound once recognition has found an envelope or reserved-version input, and still before key acquisition " +
    "(errors/policy/decrypt-pass-through-row-id-4097b-permissive; spec §9 leaves its position among the remaining refusals open, so its place before UNKNOWN_FORMAT_VERSION is stated, not chosen). " +
    "Test-backed since 2026-11-30 (docs/14 §4; the owner's decision that each core's generator re-runs the tests measuring its context step rather than citing them): this harness runs " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > (a) a valid envelope with a malformed context (bad UUID length, bad purpose) is INVALID_ARGUMENT for the context, in every read mode, " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > (b) a valid envelope with an index-purpose context is INVALID_ARGUMENT for the context, not COMMITMENT_INVALID, in every read mode, " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > (c) a wrong-typed operand or non-envelope bytes with a bad context: the context is refused first, in strict, permissive and readonly " +
    "(before the operand check and before recognition), " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > (d) a not-allowed suite's envelope with a bad context: the context is refused before SUITE_NOT_ALLOWED and " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > an envelope implying a 2^31-byte plaintext with a bad context: the context is refused before the decrypt-side LENGTH_EXCEEDED, " +
    "tests/boundary-order.test.ts > decrypt-order: where decrypt refuses a bad field context (#279, measured) > (e) an over-bound tenant_id or row_id is refused after recognition, so non-envelope input is passed through or NOT_CIPHERTEXT, and before UNKNOWN_FORMAT_VERSION, the decrypt-side LENGTH_EXCEEDED and SUITE_NOT_ALLOWED, " +
    "and claims no level if any did not run or did not pass [#279]",
  "aad-mismatch": "AAD_MISMATCH is never raised on the 0xFF01 decrypt path: under §6.3 dual binding a context mismatch changes the record key and is indistinguishable from key confusion at the commitment check (G5). The optional diagnostic re-derivation docs/09 §3.2 describes is not implemented.",
  "api-boundary-order":
    "encrypt: MODE_VIOLATION → SUITE_PROVISIONAL → the operand (not a Uint8Array, Buffer included: INVALID_ARGUMENT, never coerced; an object whose length exceeds 2^31−1 is still INVALID_ARGUMENT) → " +
    "LENGTH_EXCEEDED → the context (malformed: INVALID_ARGUMENT, non-§9; then a tenant_id or row_id over the spec §6.1 bound of 4,096 bytes: CONTEXT_LENGTH_EXCEEDED) → key acquisition. " +
    "rotate: MODE_VIOLATION → SUITE_PROVISIONAL → the operand as decrypt reads it (not a Uint8Array: INVALID_ARGUMENT) → recognition, where non-envelope input is NOT_CIPHERTEXT in every read mode, before the context → " +
    "then decrypt-order from the context on (so rotate's LENGTH_EXCEEDED is the §3.5 decrypt-side bound, after the context) → encrypt under writeSuite. " +
    "readonly answers MODE_VIOLATION, and an unarmed provisional write suite SUITE_PROVISIONAL, for any operand and context; every refusal here precedes key acquisition (#254 to-do 3, docs/09 §3.1, §3.5). " +
    "CONTEXT_LENGTH_EXCEEDED (spec §6.1, §9; G14) is raised by every value operation before key acquisition: at the context step of encrypt, blind_index and the async index companions, after the context's shape checks; " +
    "in decrypt (and so in rotate, whose decrypt runs first) after recognition instead, because spec §6.1 requires decrypt to pass non-envelope input through in permissive and readonly whatever the context holds (decrypt-order states the step). " +
    "Spec §9 does not otherwise pin its position among the other boundary refusals, so this states where it is, not a choice. Measured by " +
    "tests/boundary-order.test.ts > api-boundary-order (docs/14 §4; docs/09 §3.1, §3.5; #254 to-do 3) and tests/boundary-order.test.ts > context-length: CONTEXT_LENGTH_EXCEEDED before key acquisition (spec §6.1, §9; G14), which npm test runs; this key is not test-backed (docs/14 §4)",
  "wrong-typed-operand":
    "bytes are a Uint8Array, Buffer included as its subclass: a value with a typed array's internal slots (ArrayBuffer.isView) that is an instance of Uint8Array and whose length is its own element count, so a Proxy around one, or a subclass whose length throws or misreports, is not bytes; text, for blindIndex only, is a string. " +
    "encrypt, decrypt and rotate refuse anything else, and blindIndex and blindIndexAsync anything that is neither, with INVALID_ARGUMENT (non-§9) in every read mode, never coerced: not an ArrayBuffer, DataView, Int8Array, Uint8ClampedArray, array, array-like, hex string or object with valueOf; " +
    "decrypt never passes one through as non-envelope input in permissive or readonly, and blindIndex never files one under on_unindexable = bucket. " +
    "Where the step sits: encrypt and rotate after MODE_VIOLATION and SUITE_PROVISIONAL (so readonly answers MODE_VIOLATION for any operand); decrypt after the context, which this core checks first (#279), and before recognition; " +
    "blindIndex and blindIndexAsync on the value first, before the context and the declaration lookup (docs/09 §3.3 leaves this position to each core); every refusal precedes key acquisition. " +
    "isCiphertext answers false for such an operand and never raises. " +
    "rotate's non-Uint8Array operand is read as outside spec §11.1's bytes signature (INVALID_ARGUMENT), not as non-envelope input; bytes that are not an envelope stay NOT_CIPHERTEXT (docs/09 §3.5; a reading, revisitable at Gate 0b). " +
    "Test-backed (docs/14 §4; mandatory for every core since #254 to-do 3): no vector can carry a typed operand, so this harness runs " +
    "tests/wrong-typed-operand.test.ts > wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3) > encrypt, decrypt and rotate refuse a non-Uint8Array operand with INVALID_ARGUMENT, never coerced and never passed through, before key acquisition, " +
    "tests/wrong-typed-operand.test.ts > wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3) > rotate reads a non-Uint8Array as outside spec §11.1's domain: INVALID_ARGUMENT, while bytes that are not an envelope stay NOT_CIPHERTEXT, " +
    "tests/wrong-typed-operand.test.ts > wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3) > blindIndex and blindIndexAsync refuse what is neither a string nor a Uint8Array with INVALID_ARGUMENT in every read mode, on the value first, never into the bucket and " +
    "tests/wrong-typed-operand.test.ts > wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3) > isCiphertext answers false for a wrong-typed operand, and never raises, " +
    "and claims no level if any did not run or did not pass [#254]",
  "unimplemented-registered-suite": "0xFF02 is registered (isCiphertext → true) but refused at construction if allow-listed or set as writeSuite (CONFIGURATION_ERROR naming G7); no §9 code is reachable for it because no client can be built that accepts it",
  "commitment-construction": 'HKDF-SHA-512(ikm = record_key, salt = "", info = "fieldseal-commit-v1", 32) -- as spec §4.6 states under its [PROVISIONAL — G1] marker (since 2026-08-23); provisional until G1 closes',
  "key-material-ownership":
    "provider-owned (docs/09 §8.1): the core never mutates or erases what `encryptionKey`, `indexKey` or `decryptionKeys` returned. `#encryptionKey` and `#tenantIndexKey` (api.ts) validate and copy, so the encrypt and blind-index paths erase their own copy; the decrypt candidate loop borrows and erases nothing. Erasure steps performed: docs/09 §3.1 step 13 and §3.2 record_key (both, Uint8Array), the intermediate plaintext buffer, the untruncated IDF output, the Argon2id salt (spec §7.3 makes it key-equivalent for the column), and §8.3 cache eviction. None skipped. Candidate reads do not count against max_uses. " +
    "In the §11.1 asynchronous companions both index keys are erased as soon as `idfAsync` returns -- the Argon2id salt is derived from them synchronously, so nothing the in-flight derivation holds reads them; the threadpool job is already queued by then, and captured the salt and the copy rather than the key -- and the normalized value is copied rather than borrowed across the await, because under `identity` it is the caller's own array and on the marker path it is the process-wide reserved preimage; neither original is ever zeroed. The copy is what makes erasing the buffer handed to the backend safe: on the shipped backend node copies it synchronously, so the caller is not relying on the copy for that.",
  "index-role-use-budget":
    "none (docs/09 §8.3): the index role has no use budget. maxUses is spent only by DEK-role `encryptionKey` returns, never by `indexKey` returns; an index key is never AEAD key material and draws no nonce, so the SP 800-38D ceiling spec §5.5 sets maxUses for does not reach it. Max-age and the capacity LRU still apply to both roles. " +
    "This core decides it once, where the role is known: `EnvelopeKeyProvider` puts its index-role cache slots with `{ counted: false }` (keyprovider.ts), and `DekCache.get` spends no budget on an uncounted slot (cache.ts). " +
    "Test-backed (docs/14 §4): docs/08 §8 keeps provider behaviour out of the vector suite, so this harness runs " +
    "tests/index-role-budget.test.ts > index-role use budget (docs/09 §8.3, #225) > index-role slot lookups never spend maxUses; a DEK slot in the same cache still does " +
    "(an index-role slot read past maxUses 1, with a counted DEK slot as the control) and " +
    "tests/providers.test.ts > EnvelopeKeyProvider (docs/09 §8.2) > index-role returns do not deplete max-uses; the index role has no use budget (docs/09 §8.3) " +
    "(the same end to end through blindIndex), and claims no level if either did not run or did not pass [#212, #225]",
};

/** One test a test-backed pinned decision cites: its file (relative to core/typescript), its `describe` chain, and its title. */
export interface PinnedTest {
  readonly file: string;
  readonly ancestors: readonly string[];
  readonly title: string;
}

export type PinnedTestStatus = "pass" | "fail" | "missing";

export interface PinnedOutcome {
  status: PinnedTestStatus;
  tests: { name: string; status: PinnedTestStatus }[];
  reason: string;
}

/** `file > describe > … > title`, the form the pinned decision's text quotes. */
export function pinnedTestName(t: PinnedTest): string {
  return [t.file, ...t.ancestors, t.title].join(" > ");
}

/**
 * docs/14 §4: a **test-backed pinned decision** cites the tests that prove it,
 * and the report generator runs them; if any did not run or did not pass, the
 * report claims no level (the key's text still states the decision). Every
 * entry's `pinnedTestName` is quoted verbatim in the key's text --
 * `vectors.test.ts` asserts that, so the text and the run cannot drift.
 */
export const PINNED_TESTS: Record<string, readonly PinnedTest[]> = {
  // Test-backed since 2026-11-30: the tests that measure where `decrypt`
  // refuses a malformed or index-purpose context (#279), each in every read
  // mode; and, since the spec §6.1 pass-through pin (G14), (e), where it
  // refuses an over-bound one.
  "decrypt-order": [
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "(a) a valid envelope with a malformed context (bad UUID length, bad purpose) is INVALID_ARGUMENT for the context, in every read mode",
    },
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "(b) a valid envelope with an index-purpose context is INVALID_ARGUMENT for the context, not COMMITMENT_INVALID, in every read mode",
    },
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "(c) a wrong-typed operand or non-envelope bytes with a bad context: the context is refused first, in strict, permissive and readonly",
    },
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "(d) a not-allowed suite's envelope with a bad context: the context is refused before SUITE_NOT_ALLOWED",
    },
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "an envelope implying a 2^31-byte plaintext with a bad context: the context is refused before the decrypt-side LENGTH_EXCEEDED",
    },
    {
      file: "tests/boundary-order.test.ts",
      ancestors: ["decrypt-order: where decrypt refuses a bad field context (#279, measured)"],
      title: "(e) an over-bound tenant_id or row_id is refused after recognition, so non-envelope input is passed through or NOT_CIPHERTEXT, and before UNKNOWN_FORMAT_VERSION, the decrypt-side LENGTH_EXCEEDED and SUITE_NOT_ALLOWED",
    },
  ],
  // Test-backed since #254 to-do 3 (docs/14 §4, mandatory for every core).
  "wrong-typed-operand": [
    {
      file: "tests/wrong-typed-operand.test.ts",
      ancestors: ["wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3)"],
      title: "encrypt, decrypt and rotate refuse a non-Uint8Array operand with INVALID_ARGUMENT, never coerced and never passed through, before key acquisition",
    },
    {
      file: "tests/wrong-typed-operand.test.ts",
      ancestors: ["wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3)"],
      title: "rotate reads a non-Uint8Array as outside spec §11.1's domain: INVALID_ARGUMENT, while bytes that are not an envelope stay NOT_CIPHERTEXT",
    },
    {
      file: "tests/wrong-typed-operand.test.ts",
      ancestors: ["wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3)"],
      title: "blindIndex and blindIndexAsync refuse what is neither a string nor a Uint8Array with INVALID_ARGUMENT in every read mode, on the value first, never into the bucket",
    },
    {
      file: "tests/wrong-typed-operand.test.ts",
      ancestors: ["wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3)"],
      title: "isCiphertext answers false for a wrong-typed operand, and never raises",
    },
  ],
  "index-role-use-budget": [
    {
      file: "tests/index-role-budget.test.ts",
      ancestors: ["index-role use budget (docs/09 §8.3, #225)"],
      title: "index-role slot lookups never spend maxUses; a DEK slot in the same cache still does",
    },
    {
      file: "tests/providers.test.ts",
      ancestors: ["EnvelopeKeyProvider (docs/09 §8.2)"],
      title: "index-role returns do not deplete max-uses; the index role has no use budget (docs/09 §8.3)",
    },
  ],
};

const CORE_ROOT = fileURLToPath(new URL("../../", import.meta.url));

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

interface VitestJson {
  testResults?: { name?: string; assertionResults?: { ancestorTitles?: string[]; title?: string; status?: string }[] }[];
}

function runVitest(args: string[], env: NodeJS.ProcessEnv): Promise<{ code: number | null; output: string; error?: string }> {
  return new Promise((resolve) => {
    let output = "";
    const child = spawn(process.execPath, args, { cwd: CORE_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    const timer = setTimeout(() => child.kill(), 600_000);
    child.stdout.on("data", (d: Buffer) => (output = (output + d.toString()).slice(-4096)));
    child.stderr.on("data", (d: Buffer) => (output = (output + d.toString()).slice(-4096)));
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ code: null, output, error: e.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, output });
    });
  });
}

/**
 * Runs the tests behind each test-backed pinned decision (docs/14 §4) and
 * classifies each as `pass`, `fail` or `missing`.
 *
 * Only the cited tests run, in a child vitest filtered by file and title --
 * never the whole suite, which includes `vectors.test.ts` and would recurse
 * into this harness. Fail closed: no vitest, no JSON, or a cited test the run
 * did not report is `missing`, never a pass; a skipped one is `fail`.
 */
export async function runPinnedTests(pinned: Record<string, readonly PinnedTest[]> = PINNED_TESTS): Promise<Record<string, PinnedOutcome>> {
  const out: Record<string, PinnedOutcome> = {};
  const entry = join(CORE_ROOT, "node_modules", "vitest", "vitest.mjs");
  // The child must not think it is a vitest worker, and needs no arming: the
  // cited tests do not use the testing seam.
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.startsWith("VITEST") && k !== TEST_MODE_ENV) env[k] = v;
  }
  for (const [key, tests] of Object.entries(pinned)) {
    const statuses = tests.map((t) => ({ name: pinnedTestName(t), status: "missing" as PinnedTestStatus }));
    let reason = "";
    if (!existsSync(entry)) {
      reason = `vitest is not installed at ${entry}`;
    } else {
      const dir = mkdtempSync(join(tmpdir(), "fieldseal-pinned-"));
      try {
        const file = join(dir, "pinned.json");
        const files = [...new Set(tests.map((t) => t.file))];
        const pattern = tests.map((t) => escapeRegExp(t.title)).join("|");
        const run = await runVitest([entry, "run", ...files, "-t", pattern, "--reporter=json", `--outputFile=${file}`], env);
        if (run.error !== undefined) reason = `vitest could not be run: ${run.error}`;
        else if (existsSync(file)) {
          const json = JSON.parse(readFileSync(file, "utf-8")) as VitestJson;
          tests.forEach((t, i) => {
            for (const fr of json.testResults ?? []) {
              if (!(fr.name ?? "").replaceAll("\\", "/").endsWith(t.file)) continue;
              for (const a of fr.assertionResults ?? []) {
                const anc = a.ancestorTitles ?? [];
                if (a.title === t.title && anc.length === t.ancestors.length && anc.every((x, j) => x === t.ancestors[j])) {
                  (statuses[i] as { status: PinnedTestStatus }).status = a.status === "passed" ? "pass" : "fail";
                }
              }
            }
          });
        }
        if (reason === "" && statuses.some((s) => s.status !== "pass")) {
          reason = `vitest exit ${run.code}: ${run.output.trim().split("\n").slice(-3).join(" | ")}`;
        }
      } catch (e) {
        reason = `vitest output could not be read: ${(e as Error).message}`;
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    const status: PinnedTestStatus = statuses.every((s) => s.status === "pass") ? "pass" : statuses.some((s) => s.status === "fail") ? "fail" : "missing";
    out[key] = { status, tests: statuses, reason };
  }
  return out;
}

function pinnedNote(key: string, p: PinnedOutcome): string {
  const listed = p.tests.map((t) => `${t.name}: ${t.status}`).join("; ");
  const verdict = p.status === "pass" ? "backed" : "NOT backed, so no level is claimed";
  let note = `pinned_decisions.${key} is test-backed (docs/14 §4); this run: ${listed}. ${verdict}`;
  if (p.status !== "pass" && p.reason !== "") note += ` (${p.reason})`;
  return note;
}
// Retired 2026-08-24 when issue #48 (G15) closed and the specification took
// these over: `unknown-format-version-set` -> spec §3.1/§3.4/§9/§10.3,
// `rotate-in-permissive` -> §11.1, `provisional-arming` -> §4.8,
// `normalizer-text-over-bytes` -> docs/09 §7. A pinned decision records where
// a core had to choose without text behind it; once the text exists there is
// nothing left to declare.

export const HARNESS_NOTES: string[] = [
  "docs/08 §5 item 2 (JSON-Schema validation) could not be performed: vectors/schema/ is empty in the checkout this harness ran against. The harness performs its own structural validation of every vector object before running it.",
  "Envelope vectors are reported twice: '<id>' is the encrypt direction (envelope, canonical_context, aad, envelope_bytes) and '<id>#decrypt' is the decrypt direction.",
  "'<id>#pipeline' results run blind-index vectors through Fieldseal.blindIndex() end to end, using the tenant index key and context the vector carries (suite 0.2.0).",
  "blind-index/ 'refuse' vectors (suite 0.8.0, G26) pass their hex preimage to Fieldseal.blindIndex() as bytes under on_unindexable=\"refuse\" and match the raised code against expected.refuse; the bytes are never decoded by the harness.",
  "Every out_of_band entry carries basis \"direct\" (docs/14 §4): this harness allocates the length-bound operands and holds the lone-surrogate operand in a string, so it uses neither the seam route nor the representability route.",
  "'declaration' vectors (suite 0.10.0, #210 context/ and #211 blind-index/) build the vector's index declaration into a Fieldseal client at construction. 'refused' passes only on a ConfigurationError -- no §9 code is matched, because none exists for a configuration refusal (docs/08 §4.3); anything else is a failure. 'accepted' passes only if construction succeeds. Construction has no asynchronous companion, so their #async twins are sync re-runs.",
  "Suite 0.11.0-provisional (#213, spec §7.2): a blind-index declaration names its own suite, and the index context's suite_id is that declared suite, never the client's write suite. Every blind-index vector is run through a client whose write suite and decrypt allow-list are 0xFF01 only; the declaration takes the vector's declared suite (top-level suite_id for the primitive shape, inputs.suite_id for the shapes that carry inputs, inputs.declaration.suite_id for 'declaration' vectors), so the 0xFF02-declared vectors are derived by a client that is not configured for 0xFF02. A declaration vector with no suite_id member reaches the client without one and is passed only if refused (declared-suite-missing-refused); nothing completes it. errors/ vectors' index_declaration carries no suite_id member, so the harness declares the vector's own top-level suite_id (0xFF01 in every such vector) and would prefer a declared one.",
  "Assertion vectors (assertion: distinct|equal) carry their inputs since suite 0.2.0; both sides are reproduced and the relation checked.",
  "errors/ vectors run each operation against a client built from the vector's config; a raised FieldsealError is matched by code, anything else is a failure. blind_index cases pass the preimage bytes under the vector's index_declaration.",
  "'<result-id>#async' is the docs/08 §5 item 10 pass: the entire suite run a second time with every operation that has a spec §11.1 asynchronous companion routed through it, asserting identical bytes and identical error codes. The suffix is applied to the synchronous result id, so it comes last ('<id>#decrypt#async', '<id>#pipeline#async'). This core ships companions for blind_index and unindexable_marker only: blind-index/ primitives and their #pipeline results derive through idfAsync / Fieldseal.blindIndexAsync / Fieldseal.unindexableMarkerAsync, and errors/ blind_index cases through blindIndexAsync (two positive controls, and since suite 0.12.0 two CONTEXT_LENGTH_EXCEEDED refusals, a 4,097-byte tenant_id and row_id (G14), which are the only errors/ vectors that test the companion's error-code parity; for every other condition that parity rests on the unindexable refusal check, the blind-index/ refuse vectors, the '#async' out-of-band entry and tests/async-companions.test.ts). envelope/, kdf/, context/, commitment/ and the other errors/ operations have no companion, and their '#async' twins re-run the synchronous operation.",
  "blind-index/argon2id.json is pinned as of suite 0.6.0-provisional (docs/07 §7) and is iterated like any other family; Argon2id contributes to this report's summary. Each vector derives at the cost it declares in idf_params, not at this core's default (docs/08 §4.4), and the declared salt is asserted on its own. A vector this core cannot derive at (a missing or non-§7.3 idf_params) is a recorded failure, not an abort.",
];
