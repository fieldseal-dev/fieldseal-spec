/**
 * Envelope codec: parse, serialize, recognize (spec §3.1, §3.4; docs/09 §4).
 *
 * Layout (suite 0xFF01 sizes):
 *   fmt_ver(1) ‖ suite_id(2, BE) ‖ key_id(16) ‖ msg_seed(32) ‖ nonce(12) ‖ ciphertext(var) ‖ tag(16) ‖ commitment(32)
 *
 * Recognition is a pure function of the registry and never of the allow-list
 * (§3.4): an envelope under a registered-but-retired suite is ciphertext, and
 * misclassifying it as plaintext is the double-encryption failure §3.4
 * describes.
 */

import {
  FMT_VER,
  HEADER_FIXED_LEN,
  KEY_ID_LEN,
  MSG_SEED_LEN,
  fixedOverhead,
  getSuite,
  minRegisteredEnvelopeLen,
  type Suite,
} from "./registry.ts";

/** Exactly what `KeyProvider.decryptionKeys` receives (spec §8, docs/09 §4). */
export interface EnvelopeHeader {
  readonly fmtVer: number;
  readonly suiteId: number;
  readonly keyId: Uint8Array;
  readonly msgSeed: Uint8Array;
  readonly nonce: Uint8Array;
}

export interface ParsedEnvelope {
  readonly header: EnvelopeHeader;
  readonly suite: Suite;
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
  readonly commitment: Uint8Array;
}

export type Recognition =
  | { readonly kind: "envelope"; readonly parsed: ParsedEnvelope }
  | { readonly kind: "not-ciphertext"; readonly detail: string }
  | { readonly kind: "unknown-format-version"; readonly fmtVer: number };

/**
 * Format-version values this core treats as "reserved, known future" for the
 * purpose of raising UNKNOWN_FORMAT_VERSION rather than NOT_CIPHERTEXT.
 *
 * PINNED UNDER G5 (declared in the conformance report). The spec does not
 * define such a set; docs/09 §3.2's footnote and docs/08 §4.6 propose that
 * only a reserved-known-future byte with a plausible length earns the code
 * (their example: 0x02), while 0x00 and 0xFF are NOT_CIPHERTEXT. This core
 * pins the set to exactly {0x02} -- the one value any document names -- on
 * the reasoning that "data written by a newer implementation" (§9) is
 * overwhelmingly the *next* version, and that a first byte of 0x37 is far
 * more likely to be unmigrated plaintext than format version 55. A wider
 * range is defensible and would change which code 0x03..0x7F produce; the
 * divergence report flags this as a specification gap.
 */
export const RESERVED_FUTURE_FMT_VERS: ReadonlySet<number> = new Set([0x02]);

/**
 * Whether `value` is this binding's byte type (docs/09 §12, "Wrong-typed
 * operand"): a `Uint8Array`, `Buffer` included because it is a subclass.
 * Nothing else is bytes -- not a string, an array of numbers, an
 * `ArrayBuffer`, a `DataView`, an `Int8Array` or a `Uint8ClampedArray`, and
 * never an object that merely has a `length` -- and nothing is coerced.
 *
 * `ArrayBuffer.isView` comes first and is what makes this a test of the value
 * rather than of its prototype chain: it reads the typed array's internal
 * slot, which a `Proxy` does not have. So a `Proxy` around a real
 * `Uint8Array` -- which passes `instanceof` and then fails every typed-array
 * method with a `TypeError` -- is not bytes, and a `Proxy` whose
 * `getPrototypeOf` trap throws never reaches `instanceof` at all.
 *
 * The last test is the length. Every operation reads `value.length`, which a
 * genuine `Uint8Array` subclass may override; one whose `length` throws, or
 * answers anything but the typed array's own element count, is refused as
 * not bytes rather than read, so no operation lets a raw `Error` escape from
 * that accessor or slices by a length the array does not have. The count is
 * read through the intrinsic `%TypedArray%.prototype.length` getter, which
 * reads the internal slot and no override.
 */
export function isBytes(value: unknown): value is Uint8Array {
  if (!(ArrayBuffer.isView(value) && value instanceof Uint8Array)) return false;
  try {
    return value.length === intrinsicLength.call(value);
  } catch {
    return false;
  }
}

/** `%TypedArray%.prototype.length`'s getter, captured before any caller code runs. */
const intrinsicLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype) as object, "length")?.get as (
  this: Uint8Array,
) => number;

/**
 * Recognition (spec §3.4) over bytes. It carries no type guard: a wrong-typed
 * operand is refused at each operation's boundary (`decrypt`, `rotate` and
 * `encrypt` in api.ts, docs/09 §3.1-3.5), not here, because the predicate and
 * the accessor built on recognition must answer `false` and `null` for it
 * rather than throw (docs/09 §3.4, §4; #254 to-do 3). A non-`Uint8Array`
 * reaching this function is therefore not an envelope, which is the only
 * answer recognition can give without inventing bytes.
 */
export function recognize(input: Uint8Array): Recognition {
  if (!isBytes(input)) {
    return { kind: "not-ciphertext", detail: "not a Uint8Array" };
  }
  if (input.length < 3) {
    return { kind: "not-ciphertext", detail: `${input.length} byte(s) is too short to carry fmt_ver and suite_id` };
  }
  const fmtVer = input[0] as number;
  if (fmtVer !== FMT_VER) {
    if (RESERVED_FUTURE_FMT_VERS.has(fmtVer) && input.length >= minRegisteredEnvelopeLen()) {
      return { kind: "unknown-format-version", fmtVer };
    }
    return { kind: "not-ciphertext", detail: `fmt_ver 0x${fmtVer.toString(16).padStart(2, "0")} is not a recognized version` };
  }
  const suiteId = ((input[1] as number) << 8) | (input[2] as number);
  const suite = getSuite(suiteId);
  if (suite === undefined) {
    return { kind: "not-ciphertext", detail: `suite_id 0x${suiteId.toString(16).padStart(4, "0")} is not a registered suite` };
  }
  const min = fixedOverhead(suite);
  if (input.length < min) {
    return {
      kind: "not-ciphertext",
      detail: `${input.length} bytes is shorter than the ${min}-byte minimum envelope for suite 0x${suiteId.toString(16)}`,
    };
  }
  let o = 3;
  const keyId = input.subarray(o, o + KEY_ID_LEN);
  o += KEY_ID_LEN;
  const msgSeed = input.subarray(o, o + MSG_SEED_LEN);
  o += MSG_SEED_LEN;
  const nonce = input.subarray(o, o + suite.nonceLen);
  o += suite.nonceLen;
  const ctLen = input.length - min;
  const ciphertext = input.subarray(o, o + ctLen);
  o += ctLen;
  const tag = input.subarray(o, o + suite.tagLen);
  o += suite.tagLen;
  const commitment = input.subarray(o, o + suite.commitLen);
  return {
    kind: "envelope",
    parsed: {
      header: { fmtVer, suiteId, keyId, msgSeed, nonce },
      suite,
      ciphertext,
      tag,
      commitment,
    },
  };
}

/**
 * Spec §3.4 / docs/09 §3.4: registry-only, never decrypts, never trial-decrypts.
 *
 * Total (docs/09 §3.4, #254 to-do 3): it never raises, for any operand. A
 * non-`Uint8Array` (`isBytes`), `null` and `undefined` included, answers
 * `false`, which is what the operations refuse, so it never answers `true`
 * for an operand they refuse. The `catch` is for what `isBytes` cannot see: a
 * genuine `Uint8Array` subclass whose own accessors throw.
 */
export function isCiphertext(input: Uint8Array): boolean {
  try {
    return recognize(input).kind === "envelope";
  } catch {
    return false;
  }
}

/**
 * The header fields `isCiphertext` vouches for (docs/09 §4, [#241]).
 * Unauthenticated: a `decrypt` of the same bytes that succeeds is what
 * verifies them, and nothing before it does.
 */
export interface HeaderFields {
  /** The big-endian u16 at bytes 1-2 (spec §3.1). */
  readonly suiteId: number;
  /** The 16 bytes at 3-18 (spec §3.1): a fresh copy on every call, never a view of the operand. */
  readonly keyId: Uint8Array;
}

/**
 * docs/09 §4 header accessor ([#241]): `HeaderFields` exactly when
 * `isCiphertext(value)` is true, and `null` otherwise, for every operand.
 *
 * - Total: never raises, on the same terms as `isCiphertext` (a wrong-typed
 *   operand and the language's `null` give `null`).
 * - Reserved-version input (`fmt_ver 0x02`, 111 bytes or more) is `null`, not
 *   `UNKNOWN_FORMAT_VERSION`: a future format may move `suite_id`, so there is
 *   none to return (spec §3.4).
 * - Registry-only: no client, no key, no provider, no read mode, no
 *   allow-list. A `0xFF02` envelope is reported though no client here can be
 *   configured for `0xFF02`.
 * - No aliasing (docs/09 §2, docs/11 §5): the object is frozen, and `keyId` is
 *   an unpooled copy whose `ArrayBuffer` is exactly those 16 bytes.
 * - No `writeKeyId(ctx)` exists, deliberately (`tools/backfill/PROCEDURE.md`
 *   §11, D-5): the key id a write would carry comes from an empty `encrypt`.
 */
export function readHeader(value: Uint8Array): HeaderFields | null {
  let rec: Recognition;
  try {
    rec = recognize(value);
  } catch {
    return null;
  }
  if (rec.kind !== "envelope") return null;
  const keyId = new Uint8Array(KEY_ID_LEN);
  keyId.set(rec.parsed.header.keyId);
  return Object.freeze({ suiteId: rec.parsed.header.suiteId, keyId });
}

export function serialize(
  suite: Suite,
  keyId: Uint8Array,
  msgSeed: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  commitment: Uint8Array,
): Buffer {
  if (keyId.length !== KEY_ID_LEN) throw new Error("internal: key_id length");
  if (msgSeed.length !== MSG_SEED_LEN) throw new Error("internal: msg_seed length");
  if (nonce.length !== suite.nonceLen) throw new Error("internal: nonce length");
  if (tag.length !== suite.tagLen) throw new Error("internal: tag length");
  if (commitment.length !== suite.commitLen) throw new Error("internal: commitment length");
  // Buffer.alloc, never allocUnsafe/from: this Buffer is returned to the
  // caller by encrypt(), and a pool-backed allocation would hand out a view
  // whose `.buffer` is Node's shared pool -- unrelated allocations, visible
  // (docs/11 §5 aliasing rule).
  const out = Buffer.alloc(fixedOverhead(suite) + ciphertext.length);
  let o = 0;
  out[o++] = FMT_VER;
  out[o++] = (suite.id >>> 8) & 0xff;
  out[o++] = suite.id & 0xff;
  out.set(keyId, o);
  o += KEY_ID_LEN;
  out.set(msgSeed, o);
  o += MSG_SEED_LEN;
  if (o !== HEADER_FIXED_LEN) throw new Error("internal: header length");
  out.set(nonce, o);
  o += nonce.length;
  out.set(ciphertext, o);
  o += ciphertext.length;
  out.set(tag, o);
  o += tag.length;
  out.set(commitment, o);
  return out;
}
