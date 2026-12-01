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
import { bytes, CTX, DEK, INDEX_KEY, KEY_ID, makeClient, withEnv } from "./helpers.ts";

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
});
