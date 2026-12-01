/**
 * The refusal order this core reports under `pinned_decisions.api-boundary-order`
 * and `pinned_decisions.decrypt-order` (docs/14 §4), measured rather than read
 * off the code.
 *
 *   api-boundary-order   docs/09 §3.1 steps 1–1b and §3.5, as #254 to-do 3
 *                        decided them: configuration first (MODE_VIOLATION,
 *                        SUITE_PROVISIONAL), then the operand, then
 *                        LENGTH_EXCEEDED, then the context, all before key
 *                        acquisition. `rotate` is measured too, because its
 *                        operand is read as `decrypt` reads it.
 *   decrypt-order        where `decrypt` refuses a bad field context, and with
 *                        which code (#279, declare-only part 1). docs/09 §3.2
 *                        deliberately leaves that position open (it is a Gate 0b
 *                        question), so these tests pin what this core does today
 *                        and do not choose. A change that moves the context step
 *                        turns them red, and the report text must move with it.
 *                        Since 2026-11-30 the key is test-backed: the report
 *                        generator (tests/harness/run.ts, PINNED_TESTS) re-runs
 *                        every test in that describe and claims no level if one
 *                        is missing or red, so renaming one needs the key's
 *                        text and PINNED_TESTS renamed with it.
 *
 * Several refusals here share one code, INVALID_ARGUMENT (implementation-local,
 * docs/09 §9), so the step that refused is told apart by the message: the
 * context's refusals name `context`, the operand's say it "must be a
 * Uint8Array". Every refusal is also checked to come before key acquisition.
 *
 *   context-length       spec §6.1 / §9 (G14): CONTEXT_LENGTH_EXCEEDED for a
 *                        4,097-byte tenant_id or row_id, on every value
 *                        operation and its async companion, before key
 *                        acquisition; 4,096 accepted. Its position among the
 *                        other boundary refusals is not pinned (§9), with one
 *                        exception §6.1 makes: `decrypt` in permissive and
 *                        readonly passes non-envelope input through whatever
 *                        the context holds. So "before the KeyProvider" and
 *                        that pass-through are what is asserted here; where
 *                        this core puts the bound inside `decrypt` (after
 *                        recognition) is measured under decrypt-order (e).
 *
 * Nothing here exercises `isCiphertext`: its answer for a wrong-typed operand
 * (`false`, never a throw) is pinned in tests/wrong-typed-operand.test.ts, the
 * tests behind `pinned_decisions.wrong-typed-operand`.
 */

import { describe, expect, it } from "vitest";
import { ARM_PROVISIONAL_ENV, MAX_PLAINTEXT_LEN, type FieldContext, type Fieldseal, type ReadMode, type Warning } from "../src/index.ts";
import { FMT_VER, SUITE_FF01, fixedOverhead, getSuite } from "../src/registry.ts";
import { StaticKeyProvider } from "../src/keyprovider.ts";
import type { EnvelopeHeader } from "../src/envelope.ts";
import type { ResolvedContext } from "../src/context.ts";
import { codeOfError } from "./errcode.ts";
import { bytes, codeOfAsync, CTX, DEK, INDEX_BASE, INDEX_KEY, KEY_ID, makeClient, withEnv } from "./helpers.ts";

/** A provider that counts every call, so "before key acquisition" is measured, not assumed. */
class CountingProvider {
  calls = 0;
  readonly #inner = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY });
  encryptionKey(ctx: ResolvedContext) {
    this.calls++;
    return this.#inner.encryptionKey(ctx);
  }
  indexKey(ctx: ResolvedContext, version: number) {
    this.calls++;
    return this.#inner.indexKey(ctx, version);
  }
  decryptionKeys(header: EnvelopeHeader) {
    this.calls++;
    return this.#inner.decryptionKeys(header);
  }
}

interface Client {
  readonly fs: Fieldseal;
  readonly provider: CountingProvider;
}

function client(readMode: ReadMode, armed = true): Client {
  const provider = new CountingProvider();
  const warnings: Warning[] = [];
  const fs = withEnv(ARM_PROVISIONAL_ENV, undefined, () =>
    makeClient({ readMode, keyProvider: provider }, armed ? { armProvisionalSuites: true } : {}, warnings),
  );
  return { fs, provider };
}

/** The refusal a call raises: its code and message, or NO_ERROR. */
function refusal(fn: () => unknown): { code: string; message: string } {
  try {
    fn();
  } catch (e) {
    return { code: codeOfError(e), message: e instanceof Error ? e.message : String(e) };
  }
  return { code: "NO_ERROR", message: "" };
}

/** The step that refused, for the INVALID_ARGUMENT cases: `context`, `operand`, or the bare code. */
function step(fn: () => unknown): string {
  const r = refusal(fn);
  if (r.code !== "INVALID_ARGUMENT") return r.code;
  if (/must be a Uint8Array/.test(r.message)) return "INVALID_ARGUMENT(operand)";
  if (/context/.test(r.message)) return "INVALID_ARGUMENT(context)";
  return `INVALID_ARGUMENT(unclassified: ${r.message})`;
}

const MODES: readonly ReadMode[] = ["strict", "permissive", "readonly"];
const WRITE_MODES: readonly ReadMode[] = ["strict", "permissive"];

// Wrong-typed operands: not a Uint8Array (Buffer is one and is accepted). The
// last is an object whose `length` is over the spec §3.5 bound, so a core that
// read the length before the type would answer LENGTH_EXCEEDED for it.
const WRONG_TYPED: readonly [string, unknown][] = [
  ["a number", 42],
  ["null", null],
  ["undefined", undefined],
  ["a string", "123456789"],
  ["an array", [1, 2, 3]],
  ["an object with length 2^31", { length: MAX_PLAINTEXT_LEN + 1 }],
];

// Malformed contexts. The first two are #279's (a): a bad UUID length and a
// bad purpose; the third is (b), a well-formed context of the wrong purpose.
const BAD_CONTEXTS: readonly [string, FieldContext][] = [
  ["a 15-byte tableUuid", { ...CTX, tableUuid: new Uint8Array(15) }],
  ["a 17-byte columnUuid", { ...CTX, columnUuid: new Uint8Array(17) }],
  ["a purpose outside the §6.1 grammar", { ...CTX, purpose: "Encrypt!" }],
  ["an index-purpose context", { ...CTX, purpose: "index:exact" }],
];

const PT = bytes("123456789");
const ENVELOPE = makeClient().encrypt(PT, CTX);
const NON_ENVELOPE = bytes("an unmigrated plaintext value");
const RESERVED_VERSION = (() => {
  const v = new Uint8Array(ENVELOPE);
  v[0] = 0x02; // spec §3.1 reserved version, ≥ 111 bytes: UNKNOWN_FORMAT_VERSION in every mode
  return v;
})();
const NOT_ALLOWED = (() => {
  // A structurally valid 0xFF02 envelope (registered, so recognized; never
  // allow-listable in this core, docs/18 D-12): 0xFF02 carries a 12-byte
  // longer nonce than 0xFF01.
  const w = new Uint8Array(ENVELOPE.length + 12);
  w.set(ENVELOPE);
  w[2] = 0x02;
  return w;
})();

// The two over-the-bound inputs. Both are lazily committed: a fresh
// Uint8Array is zero-filled by mapping zero pages, and the envelope touches
// three bytes of its header. Built on first use, shared within this file.
let bigPlaintext: Uint8Array | undefined;
let bigEnvelope: Uint8Array | undefined;
const oversizePlaintext = (): Uint8Array => (bigPlaintext ??= new Uint8Array(MAX_PLAINTEXT_LEN + 1));
const oversizeEnvelope = (): Uint8Array => {
  if (bigEnvelope === undefined) {
    const suite = getSuite(SUITE_FF01);
    if (suite === undefined) throw new Error("0xFF01 is not registered");
    const env = Buffer.allocUnsafe(fixedOverhead(suite) + MAX_PLAINTEXT_LEN + 1); // implies a 2^31-byte plaintext
    env[0] = FMT_VER;
    env[1] = 0xff;
    env[2] = 0x01;
    bigEnvelope = env;
  }
  return bigEnvelope;
};

describe("api-boundary-order (docs/14 §4; docs/09 §3.1, §3.5; #254 to-do 3)", () => {
  it("readonly: MODE_VIOLATION first on encrypt and rotate, whatever the operand, the arming or the context", () => {
    for (const armed of [true, false]) {
      const { fs, provider } = client("readonly", armed);
      const operands: unknown[] = [...WRONG_TYPED.map(([, v]) => v), PT, ENVELOPE, NON_ENVELOPE, oversizePlaintext()];
      for (const op of operands) {
        for (const ctx of [CTX, ...BAD_CONTEXTS.map(([, c]) => c)]) {
          expect(step(() => fs.encrypt(op as Uint8Array, ctx)), `encrypt, armed=${armed}`).toBe("MODE_VIOLATION");
          expect(step(() => fs.rotate(op as Uint8Array, ctx)), `rotate, armed=${armed}`).toBe("MODE_VIOLATION");
        }
      }
      expect(provider.calls).toBe(0);
    }
  });

  it("unarmed: SUITE_PROVISIONAL before the operand, in strict and permissive", () => {
    for (const mode of WRITE_MODES) {
      const { fs, provider } = client(mode, false);
      const operands: unknown[] = [...WRONG_TYPED.map(([, v]) => v), PT, ENVELOPE, NON_ENVELOPE, oversizePlaintext()];
      for (const op of operands) {
        for (const ctx of [CTX, ...BAD_CONTEXTS.map(([, c]) => c)]) {
          expect(step(() => fs.encrypt(op as Uint8Array, ctx)), `encrypt, ${mode}`).toBe("SUITE_PROVISIONAL");
          expect(step(() => fs.rotate(op as Uint8Array, ctx)), `rotate, ${mode}`).toBe("SUITE_PROVISIONAL");
        }
      }
      expect(provider.calls).toBe(0);
    }
  });

  it("encrypt: a wrong-typed operand is INVALID_ARGUMENT before LENGTH_EXCEEDED, which comes before the context", () => {
    for (const mode of WRITE_MODES) {
      const { fs, provider } = client(mode);
      for (const [name, op] of WRONG_TYPED) {
        for (const ctx of [CTX, ...BAD_CONTEXTS.map(([, c]) => c)]) {
          expect(step(() => fs.encrypt(op as Uint8Array, ctx)), `${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        }
      }
      for (const [name, ctx] of BAD_CONTEXTS) {
        expect(step(() => fs.encrypt(oversizePlaintext(), ctx)), `2^31 bytes with ${name}, ${mode}`).toBe("LENGTH_EXCEEDED");
        expect(step(() => fs.encrypt(PT, ctx)), `${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      expect(step(() => fs.encrypt(oversizePlaintext(), CTX))).toBe("LENGTH_EXCEEDED");
      expect(provider.calls).toBe(0);
      // The positive control: the same client acquires a key for a good call.
      expect(step(() => fs.encrypt(PT, CTX))).toBe("NO_ERROR");
      expect(provider.calls).toBe(1);
    }
  });

  it("rotate: the operand, then recognition (a non-envelope is NOT_CIPHERTEXT in every mode) before the context; then decrypt's order", () => {
    for (const mode of WRITE_MODES) {
      const { fs, provider } = client(mode);
      for (const [name, op] of WRONG_TYPED) {
        for (const ctx of [CTX, ...BAD_CONTEXTS.map(([, c]) => c)]) {
          expect(step(() => fs.rotate(op as Uint8Array, ctx)), `${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        }
      }
      for (const [name, ctx] of BAD_CONTEXTS) {
        // rotate's own recognition runs before the context is looked at ...
        expect(step(() => fs.rotate(NON_ENVELOPE, ctx)), `non-envelope with ${name}, ${mode}`).toBe("NOT_CIPHERTEXT");
        // ... and everything recognition lets through meets decrypt's context step first.
        expect(step(() => fs.rotate(ENVELOPE, ctx)), `envelope with ${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        expect(step(() => fs.rotate(RESERVED_VERSION, ctx)), `reserved version with ${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        expect(step(() => fs.rotate(NOT_ALLOWED, ctx)), `0xFF02 with ${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        expect(step(() => fs.rotate(oversizeEnvelope(), ctx)), `oversize envelope with ${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      // With a good context, the decrypt-side codes in decrypt's order.
      expect(step(() => fs.rotate(NON_ENVELOPE, CTX))).toBe("NOT_CIPHERTEXT");
      expect(step(() => fs.rotate(RESERVED_VERSION, CTX))).toBe("UNKNOWN_FORMAT_VERSION");
      expect(step(() => fs.rotate(oversizeEnvelope(), CTX))).toBe("LENGTH_EXCEEDED");
      expect(step(() => fs.rotate(NOT_ALLOWED, CTX))).toBe("SUITE_NOT_ALLOWED");
      expect(provider.calls).toBe(0);
    }
  });
});

describe("decrypt-order: where decrypt refuses a bad field context (#279, measured)", () => {
  it("(a) a valid envelope with a malformed context (bad UUID length, bad purpose) is INVALID_ARGUMENT for the context, in every read mode", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      for (const [name, ctx] of BAD_CONTEXTS.slice(0, 3)) {
        expect(step(() => fs.decrypt(ENVELOPE, ctx)), `${name}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      expect(provider.calls).toBe(0);
      expect(step(() => fs.decrypt(ENVELOPE, CTX))).toBe("NO_ERROR"); // the control
    }
  });

  it("(b) a valid envelope with an index-purpose context is INVALID_ARGUMENT for the context, not COMMITMENT_INVALID, in every read mode", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      const r = refusal(() => fs.decrypt(ENVELOPE, { ...CTX, purpose: "index:exact" }));
      expect(r.code, mode).toBe("INVALID_ARGUMENT");
      expect(r.message, mode).toMatch(/requires context\.purpose = "encrypt"/);
      expect(provider.calls).toBe(0);
    }
  });

  it("(c) a wrong-typed operand or non-envelope bytes with a bad context: the context is refused first, in strict, permissive and readonly", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      for (const [cname, ctx] of BAD_CONTEXTS) {
        for (const [oname, op] of WRONG_TYPED) {
          expect(step(() => fs.decrypt(op as Uint8Array, ctx)), `${oname} with ${cname}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        }
        // Non-envelope bytes are not passed through, and not NOT_CIPHERTEXT, under a bad context.
        expect(step(() => fs.decrypt(NON_ENVELOPE, ctx)), `non-envelope with ${cname}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        expect(step(() => fs.decrypt(RESERVED_VERSION, ctx)), `reserved version with ${cname}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      // With a good context, the operand step and then recognition answer.
      for (const [oname, op] of WRONG_TYPED) {
        expect(step(() => fs.decrypt(op as Uint8Array, CTX)), `${oname}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
      }
      expect(step(() => fs.decrypt(NON_ENVELOPE, CTX)), mode).toBe(mode === "strict" ? "NOT_CIPHERTEXT" : "NO_ERROR");
      expect(step(() => fs.decrypt(RESERVED_VERSION, CTX)), mode).toBe("UNKNOWN_FORMAT_VERSION");
      expect(provider.calls).toBe(0);
    }
  });

  it("(d) a not-allowed suite's envelope with a bad context: the context is refused before SUITE_NOT_ALLOWED", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      for (const [cname, ctx] of BAD_CONTEXTS) {
        expect(step(() => fs.decrypt(NOT_ALLOWED, ctx)), `${cname}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      expect(step(() => fs.decrypt(NOT_ALLOWED, CTX)), mode).toBe("SUITE_NOT_ALLOWED");
      expect(provider.calls).toBe(0);
    }
  });

  it("an envelope implying a 2^31-byte plaintext with a bad context: the context is refused before the decrypt-side LENGTH_EXCEEDED", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      for (const [cname, ctx] of BAD_CONTEXTS) {
        expect(step(() => fs.decrypt(oversizeEnvelope(), ctx)), `${cname}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
      }
      expect(step(() => fs.decrypt(oversizeEnvelope(), CTX)), mode).toBe("LENGTH_EXCEEDED");
      expect(provider.calls).toBe(0);
    }
  });

  it("(e) an over-bound tenant_id or row_id is refused after recognition, so non-envelope input is passed through or NOT_CIPHERTEXT, and before UNKNOWN_FORMAT_VERSION, the decrypt-side LENGTH_EXCEEDED and SUITE_NOT_ALLOWED", () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      for (const field of ["tenantId", "rowId"] as const) {
        const over: FieldContext = { ...CTX, [field]: new Uint8Array(4097) };
        // The shape and the operand still come first.
        expect(step(() => fs.decrypt(ENVELOPE, { ...over, purpose: "Encrypt!" })), `${field}, ${mode}`).toBe("INVALID_ARGUMENT(context)");
        expect(step(() => fs.decrypt(42 as unknown as Uint8Array, over)), `${field}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        // Recognition decides non-envelope input before the bound is looked at (spec §6.1).
        expect(step(() => fs.decrypt(NON_ENVELOPE, over)), `non-envelope, ${field}, ${mode}`).toBe(mode === "strict" ? "NOT_CIPHERTEXT" : "NO_ERROR");
        // Everything recognition does not pass through meets the bound first.
        for (const [oname, op] of [
          ["a valid envelope", ENVELOPE],
          ["a reserved-version envelope", RESERVED_VERSION],
          ["an envelope implying a 2^31-byte plaintext", oversizeEnvelope()],
          ["a 0xFF02 envelope", NOT_ALLOWED],
        ] as const) {
          expect(step(() => fs.decrypt(op, over)), `${oname}, ${field}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        }
      }
      expect(provider.calls).toBe(0);
    }
  });
});

describe("context-length: CONTEXT_LENGTH_EXCEEDED before key acquisition (spec §6.1, §9; G14)", () => {
  const BOUND = 4096;
  const FIELDS = [
    ["tenant_id", "tenantId"],
    ["row_id", "rowId"],
  ] as const;
  const IDX = { ...INDEX_BASE, idf: "hmac-sha512" as const };
  const ctxWith = (field: "tenantId" | "rowId", len: number, purpose = "encrypt"): FieldContext => ({
    ...CTX,
    [field]: new Uint8Array(len).fill(0x41),
    purpose,
  });

  function indexedClient(readMode: ReadMode): Client {
    const provider = new CountingProvider();
    const fs = withEnv(ARM_PROVISIONAL_ENV, undefined, () =>
      makeClient({ readMode, keyProvider: provider, indexes: [IDX] }, { armProvisionalSuites: true }),
    );
    return { fs, provider };
  }

  it("encrypt, decrypt, rotate and blindIndex refuse a 4,097-byte tenant_id or row_id before the KeyProvider is called", () => {
    for (const mode of WRITE_MODES) {
      for (const [name, field] of FIELDS) {
        const { fs, provider } = indexedClient(mode);
        const over = ctxWith(field, BOUND + 1);
        // A valid envelope under a good context: the refusal does not depend on what is stored.
        const env = makeClient().encrypt(PT, CTX);
        expect(step(() => fs.encrypt(PT, over)), `encrypt ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(step(() => fs.decrypt(env, over)), `decrypt ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(step(() => fs.rotate(env, over)), `rotate ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        // blind_index refuses an over-bound row_id too, though spec §7.2 drops row_id from the derivation.
        expect(step(() => fs.blindIndex(PT, ctxWith(field, BOUND + 1, "index:exact"))), `blindIndex ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(step(() => fs.unindexableMarker(ctxWith(field, BOUND + 1, "index:exact"))), `unindexableMarker ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(provider.calls, `${name}, ${mode}`).toBe(0);
      }
    }
  });

  it("the async companions refuse the same inputs with the same code, as a rejection, before the KeyProvider is called", async () => {
    for (const [name, field] of FIELDS) {
      const { fs, provider } = indexedClient("strict");
      const over = ctxWith(field, BOUND + 1, "index:exact");
      const p = fs.blindIndexAsync(PT, over);
      expect(p).toBeInstanceOf(Promise);
      expect(await codeOfAsync(() => p), name).toBe("CONTEXT_LENGTH_EXCEEDED");
      expect(await codeOfAsync(() => fs.unindexableMarkerAsync(over)), name).toBe("CONTEXT_LENGTH_EXCEEDED");
      expect(provider.calls, name).toBe(0);
    }
  });

  it("decrypt refuses an over-bound field for every envelope, in every read mode, and passes non-envelope input through in permissive and readonly (spec §6.1), never calling the KeyProvider", () => {
    for (const mode of MODES) {
      for (const [name, field] of FIELDS) {
        const { fs, provider } = indexedClient(mode);
        const atBound = ctxWith(field, BOUND);
        const env = makeClient().encrypt(PT, atBound);
        const over = ctxWith(field, BOUND + 1);
        for (const [oname, op] of [
          ["an envelope written under the 4,096-byte context", env],
          ["a reserved-version envelope", RESERVED_VERSION],
          ["a 0xFF02 envelope", NOT_ALLOWED],
        ] as const) {
          expect(step(() => fs.decrypt(op, over)), `${oname}, ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        }
        // Non-envelope input derives nothing, so the bound never turns a
        // pass-through into a refusal (spec §6.1, §10.3; the vector
        // errors/policy/decrypt-pass-through-row-id-4097b-permissive). strict
        // refuses it for what it is, NOT_CIPHERTEXT.
        if (mode === "strict") {
          expect(step(() => fs.decrypt(NON_ENVELOPE, over)), `non-envelope, ${name}, ${mode}`).toBe("NOT_CIPHERTEXT");
        } else {
          const out = fs.decrypt(NON_ENVELOPE, over);
          expect(Buffer.from(out).equals(Buffer.from(NON_ENVELOPE)), `non-envelope, ${name}, ${mode}`).toBe(true);
          expect(out, `${name}, ${mode}`).not.toBe(NON_ENVELOPE); // a copy, never the caller's array
        }
        // A wrong-typed operand is the operand step's, which comes before recognition.
        expect(step(() => fs.decrypt(42 as unknown as Uint8Array, over)), `a number, ${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        expect(provider.calls, `${name}, ${mode}`).toBe(0);
        // readonly answers MODE_VIOLATION for rotate before anything else; blind_index is permitted in every mode.
        expect(step(() => fs.rotate(env, over)), `rotate ${name}, ${mode}`).toBe(mode === "readonly" ? "MODE_VIOLATION" : "CONTEXT_LENGTH_EXCEEDED");
        // rotate is ciphertext-to-ciphertext in every mode: non-envelope input is never passed through.
        expect(step(() => fs.rotate(NON_ENVELOPE, over)), `rotate non-envelope ${name}, ${mode}`).toBe(mode === "readonly" ? "MODE_VIOLATION" : "NOT_CIPHERTEXT");
        expect(step(() => fs.blindIndex(PT, ctxWith(field, BOUND + 1, "index:exact"))), `blindIndex ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(provider.calls, `${name}, ${mode}`).toBe(0);
        // The control: the same client decrypts that envelope under the 4,096-byte context.
        expect(Buffer.from(fs.decrypt(env, atBound)).equals(Buffer.from(PT)), `${name}, ${mode}`).toBe(true);
        expect(provider.calls, `${name}, ${mode}`).toBe(1);
      }
    }
  });

  it("decrypt counts CONTEXT_LENGTH_EXCEEDED in metrics.decryptErrors like its other §9 codes; a pass-through counts as a plaintext read, not an error", () => {
    for (const mode of MODES) {
      const errors: string[] = [];
      let plaintextReads = 0;
      const fs = makeClient({
        readMode: mode,
        metrics: { decryptErrors: (code) => errors.push(code), plaintextReads: () => plaintextReads++ },
      });
      for (const [name, field] of FIELDS) {
        const over = ctxWith(field, BOUND + 1);
        errors.length = 0;
        expect(step(() => fs.decrypt(ENVELOPE, over)), `${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
        expect(errors, `${name}, ${mode}`).toEqual(["CONTEXT_LENGTH_EXCEEDED"]);
        // Counted on the same terms as a neighbouring §9 code, with a good context.
        errors.length = 0;
        expect(step(() => fs.decrypt(RESERVED_VERSION, CTX)), `${name}, ${mode}`).toBe("UNKNOWN_FORMAT_VERSION");
        expect(errors, `${name}, ${mode}`).toEqual(["UNKNOWN_FORMAT_VERSION"]);
        // rotate's inner decrypt counts it too, where rotate is permitted.
        if (mode !== "readonly") {
          errors.length = 0;
          expect(step(() => fs.rotate(ENVELOPE, over)), `rotate ${name}, ${mode}`).toBe("CONTEXT_LENGTH_EXCEEDED");
          expect(errors, `rotate ${name}, ${mode}`).toEqual(["CONTEXT_LENGTH_EXCEEDED"]);
        }
        if (mode !== "strict") {
          errors.length = 0;
          const before = plaintextReads;
          fs.decrypt(NON_ENVELOPE, over);
          expect(errors, `pass-through ${name}, ${mode}`).toEqual([]);
          expect(plaintextReads, `pass-through ${name}, ${mode}`).toBe(before + 1);
        }
      }
    }
  });

  it("exactly 4,096 bytes is accepted on every operation and round-trips; the KeyProvider is reached", async () => {
    for (const [name, field] of FIELDS) {
      const { fs, provider } = indexedClient("strict");
      const ctx = ctxWith(field, BOUND);
      const env = fs.encrypt(PT, ctx);
      expect(Buffer.from(fs.decrypt(env, ctx)).equals(Buffer.from(PT)), name).toBe(true);
      const rotated = fs.rotate(env, ctx);
      expect(Buffer.from(fs.decrypt(rotated, ctx)).equals(Buffer.from(PT)), name).toBe(true);
      const idxCtx = ctxWith(field, BOUND, "index:exact");
      const idx = fs.blindIndex(PT, idxCtx);
      expect(Buffer.from(await fs.blindIndexAsync(PT, idxCtx)).equals(idx), name).toBe(true);
      expect(Buffer.from(await fs.unindexableMarkerAsync(idxCtx)).equals(fs.unindexableMarker(idxCtx)), name).toBe(true);
      expect(provider.calls, name).toBeGreaterThan(0);
      // Both fields at the bound together: the largest record-path context, an 8,282-byte KDF info.
      const both: FieldContext = { ...CTX, tenantId: new Uint8Array(BOUND).fill(1), rowId: new Uint8Array(BOUND).fill(2) };
      expect(Buffer.from(fs.decrypt(fs.encrypt(PT, both), both)).equals(Buffer.from(PT)), name).toBe(true);
    }
  });

  it("blind_index: row_id is dropped from the derivation (spec §7.2), so every row_id up to the bound gives the same index; one more is refused", () => {
    const { fs } = indexedClient("strict");
    const none = fs.blindIndex(PT, { ...CTX, rowId: null, purpose: "index:exact" });
    for (const len of [0, 1, 2000, BOUND]) {
      expect(Buffer.from(fs.blindIndex(PT, ctxWith("rowId", len, "index:exact"))).equals(none), `row_id ${len}`).toBe(true);
    }
    expect(step(() => fs.blindIndex(PT, ctxWith("rowId", BOUND + 1, "index:exact")))).toBe("CONTEXT_LENGTH_EXCEEDED");
  });

  it("a malformed context keeps its INVALID_ARGUMENT: the shape is checked before the bound", () => {
    const { fs, provider } = indexedClient("strict");
    for (const [cname, bad] of BAD_CONTEXTS.slice(0, 3)) {
      const ctx = { ...bad, tenantId: new Uint8Array(BOUND + 1) };
      expect(step(() => fs.encrypt(PT, ctx)), cname).toBe("INVALID_ARGUMENT(context)");
      expect(step(() => fs.decrypt(ENVELOPE, ctx)), cname).toBe("INVALID_ARGUMENT(context)");
    }
    expect(provider.calls).toBe(0);
  });
});
