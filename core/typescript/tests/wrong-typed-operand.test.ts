/**
 * The tests behind `pinned_decisions.wrong-typed-operand` (docs/14 §4;
 * docs/09 §3.1–3.5, §12; #254 to-do 3).
 *
 * The key is test-backed: tests/harness/run.ts re-runs every test in the
 * describe below in a child vitest (PINNED_TESTS) and claims no level if one is
 * missing or red, and the key's text quotes each title, so renaming one needs
 * the key's text and PINNED_TESTS renamed with it.
 *
 * Bytes, in this binding, means a `Uint8Array`, `Buffer` included because it is
 * a subclass (docs/09 §12); `blindIndex` also takes a string. Every wrong-typed
 * operand below that carries a valid envelope's bytes in some other form (a
 * `Uint8ClampedArray`, a `DataView`, the `ArrayBuffer`, a plain array, a hex
 * string) is there because a core that coerced it would decrypt it: the
 * refusal, not a decryption failure, is what shows no coercion happened.
 *
 * Where the operand step sits relative to the other refusals is measured in
 * tests/boundary-order.test.ts (`api-boundary-order`, `decrypt-order`); here
 * the configuration-first rule shows only as readonly's MODE_VIOLATION on the
 * two writing operations, which no operand changes.
 */

import { describe, expect, it } from "vitest";
import { Fieldseal, isCiphertext, readHeader, type FieldContext, type ReadMode, type Warning } from "../src/index.ts";
import { StaticKeyProvider } from "../src/keyprovider.ts";
import type { EnvelopeHeader } from "../src/envelope.ts";
import type { ResolvedContext } from "../src/context.ts";
import { codeOfError } from "./errcode.ts";
import { CTX, DEK, INDEX_BASE, INDEX_KEY, KEY_ID, OVERRIDE, UNPINNED, bytes, makeClient } from "./helpers.ts";

/** A provider that counts every call, so "before key acquisition" is measured. */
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

const BUCKET_INDEX = { ...INDEX_BASE, idf: "hmac-sha512" as const, onUnindexable: "bucket" as const, unindexableOverride: OVERRIDE };
const IDX_CTX: FieldContext = { ...CTX, purpose: "index:exact" };

function client(readMode: ReadMode): { fs: Fieldseal; provider: CountingProvider; warnings: Warning[] } {
  const provider = new CountingProvider();
  const warnings: Warning[] = [];
  const fs = makeClient({ readMode, keyProvider: provider, indexes: [BUCKET_INDEX] }, { armProvisionalSuites: true }, warnings);
  return { fs, provider, warnings };
}

/** The refusal a call raises, classified: the operand's INVALID_ARGUMENT says the operand "must be a …". */
function step(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    const code = codeOfError(e);
    const message = e instanceof Error ? e.message : String(e);
    if (code !== "INVALID_ARGUMENT") return code;
    if (/must be a (string or a )?Uint8Array/.test(message)) return "INVALID_ARGUMENT(operand)";
    return `INVALID_ARGUMENT(other: ${message})`;
  }
  return "NO_ERROR";
}

async function stepAsync(fn: () => Promise<unknown>): Promise<string> {
  let settled: Promise<unknown>;
  try {
    settled = fn();
  } catch (e) {
    return `SYNC_THROW(${codeOfError(e)})`; // a companion must reject, never throw (spec §11.1)
  }
  return settled.then(
    () => "NO_ERROR",
    (e: unknown) =>
      step(() => {
        throw e;
      }),
  );
}

const MODES: readonly ReadMode[] = ["strict", "permissive", "readonly"];
const WRITE_MODES: readonly ReadMode[] = ["strict", "permissive"];

const PT = bytes("123456789");
const ENVELOPE = makeClient().encrypt(PT, CTX);
const ENVELOPE_HEX = Buffer.from(ENVELOPE).toString("hex");
const NON_ENVELOPE = bytes("an unmigrated plaintext value");

/** A Proxy whose `getPrototypeOf` trap throws: `instanceof` itself raises on it. */
const HOSTILE_PROTO = new Proxy(
  {},
  {
    getPrototypeOf() {
      throw new Error("hostile getPrototypeOf");
    },
  },
);
/** A Proxy over a real envelope: it passes `instanceof Uint8Array` and fails every typed-array method's receiver check. */
const PROXIED_ENVELOPE = new Proxy(new Uint8Array(ENVELOPE), {});

// Not a Uint8Array. The ones built from ENVELOPE would decrypt if coerced.
const WRONG_TYPED: readonly [string, unknown][] = [
  ["a number", 42],
  ["null", null],
  ["undefined", undefined],
  ["a boolean", true],
  ["a bigint", 1n],
  ["a symbol", Symbol("x")],
  ["a string (the envelope's hex)", ENVELOPE_HEX],
  ["a plain array of the envelope's bytes", Array.from(ENVELOPE)],
  ["the envelope's ArrayBuffer", new Uint8Array(ENVELOPE).buffer],
  ["a DataView over the envelope", new DataView(new Uint8Array(ENVELOPE).buffer)],
  ["a Uint8ClampedArray of the envelope", Uint8ClampedArray.from(ENVELOPE)],
  ["an Int8Array of the envelope", Int8Array.from(ENVELOPE, (b) => (b << 24) >> 24)],
  ["a Uint16Array", new Uint16Array(8)],
  ["an array-like with the envelope's bytes", Object.assign({ length: ENVELOPE.length }, Array.from(ENVELOPE))],
  ["an object whose valueOf is the envelope", { valueOf: () => ENVELOPE, toString: () => ENVELOPE_HEX }],
  ["an object with length 2^31", { length: 2 ** 31 }],
  ["a function", () => ENVELOPE],
  // Not values with a typed array's internal slots: before #254 the second
  // passed `instanceof` and then raised a TypeError from inside recognition.
  ["a Proxy whose prototype trap throws", HOSTILE_PROTO],
  ["a Proxy over a real envelope", PROXIED_ENVELOPE],
];

/** A genuine Uint8Array subclass whose own `length` accessor throws: bytes by type, hostile by behaviour. */
class ThrowingLength extends Uint8Array {
  override get length(): number {
    throw new Error("hostile length");
  }
}
/** A genuine Uint8Array subclass whose `length` misreports its element count. */
class LyingLength extends Uint8Array {
  override get length(): number {
    return super.length + 1;
  }
}
/** Bytes by type, not by behaviour: `isBytes` refuses both, so no operation reads their `length`. */
const HOSTILE_SUBCLASSES: readonly [string, unknown][] = [
  ["a Uint8Array subclass whose length throws", new ThrowingLength(ENVELOPE)],
  ["a Uint8Array subclass whose length misreports", new LyingLength(ENVELOPE)],
];
const NEVER_BYTES: readonly [string, unknown][] = [...WRONG_TYPED, ...HOSTILE_SUBCLASSES];

class SubclassedBytes extends Uint8Array {}

describe("wrong-typed-operand (docs/14 §4; docs/09 §3.1–3.5, §12; #254 to-do 3)", () => {
  it("encrypt, decrypt and rotate refuse a non-Uint8Array operand with INVALID_ARGUMENT, never coerced and never passed through, before key acquisition", () => {
    for (const mode of MODES) {
      const { fs, provider, warnings } = client(mode);
      for (const [name, op] of WRONG_TYPED) {
        // decrypt has no mode gate: the operand step answers in every read mode,
        // and permissive and readonly do not pass the operand through.
        expect(step(() => fs.decrypt(op as Uint8Array, CTX)), `decrypt ${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        // encrypt and rotate: configuration first (docs/09 §3.1 steps 1–1b), so
        // readonly is MODE_VIOLATION whatever the operand.
        const write = mode === "readonly" ? "MODE_VIOLATION" : "INVALID_ARGUMENT(operand)";
        expect(step(() => fs.encrypt(op as Uint8Array, CTX)), `encrypt ${name}, ${mode}`).toBe(write);
        expect(step(() => fs.rotate(op as Uint8Array, CTX)), `rotate ${name}, ${mode}`).toBe(write);
      }
      expect(provider.calls, mode).toBe(0);
      expect(warnings.filter((w) => w.kind === "plaintext-read"), mode).toEqual([]);

      // The controls: a Buffer and a Uint8Array subclass are bytes, and are
      // accepted by every operation the mode allows.
      expect(Buffer.from(fs.decrypt(Buffer.from(ENVELOPE), CTX)).equals(Buffer.from(PT)), mode).toBe(true);
      expect(Buffer.from(fs.decrypt(new SubclassedBytes(ENVELOPE), CTX)).equals(Buffer.from(PT)), mode).toBe(true);
      if (mode !== "readonly") {
        const fresh = fs.encrypt(Buffer.from(PT), CTX);
        expect(Buffer.from(fs.decrypt(fs.rotate(new SubclassedBytes(fresh), CTX), CTX)).equals(Buffer.from(PT)), mode).toBe(true);
      }
    }
  });

  it("rotate reads a non-Uint8Array as outside spec §11.1's domain: INVALID_ARGUMENT, while bytes that are not an envelope stay NOT_CIPHERTEXT", () => {
    for (const mode of WRITE_MODES) {
      const { fs, provider } = client(mode);
      for (const [name, op] of WRONG_TYPED) {
        expect(step(() => fs.rotate(op as Uint8Array, CTX)), `${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
      }
      expect(step(() => fs.rotate(NON_ENVELOPE, CTX)), mode).toBe("NOT_CIPHERTEXT");
      expect(step(() => fs.rotate(new Uint8Array(0), CTX)), mode).toBe("NOT_CIPHERTEXT");
      expect(provider.calls, mode).toBe(0);
    }
  });

  it("blindIndex and blindIndexAsync refuse what is neither a string nor a Uint8Array with INVALID_ARGUMENT in every read mode, on the value first, never into the bucket", async () => {
    // The position is this core's (docs/09 §3.3 leaves it to each core): the
    // value is checked before the context and before the declaration lookup,
    // so a bad context or an undeclared index does not change the answer.
    const contexts: readonly [string, FieldContext][] = [
      ["the declared index", IDX_CTX],
      ["an undeclared index", { ...CTX, purpose: "index:undeclared" }],
      ["an encrypt-purpose context", CTX],
      ["a 15-byte tableUuid", { ...IDX_CTX, tableUuid: new Uint8Array(15) }],
    ];
    const operands = WRONG_TYPED.filter(([name]) => !name.startsWith("a string"));
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      const marker = Buffer.from(fs.unindexableMarker(IDX_CTX)).toString("hex");
      provider.calls = 0;
      for (const [name, op] of operands) {
        for (const [cname, ctx] of contexts) {
          expect(step(() => fs.blindIndex(op as Uint8Array, ctx)), `${name}, ${cname}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
          expect(await stepAsync(() => fs.blindIndexAsync(op as Uint8Array, ctx)), `async ${name}, ${cname}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        }
      }
      expect(provider.calls, mode).toBe(0);
      // The control: this column does bucket, so a value the Unicode pin
      // cannot define lands in it. A wrong-typed operand never did.
      expect(Buffer.from(fs.blindIndex(UNPINNED, IDX_CTX)).toString("hex"), mode).toBe(marker);
      expect(Buffer.from(await fs.blindIndexAsync(UNPINNED, IDX_CTX)).toString("hex"), mode).toBe(marker);
      // And text and bytes are both values here (docs/09 §7.1).
      expect(step(() => fs.blindIndex("alice@example.com", IDX_CTX)), mode).toBe("NO_ERROR");
      expect(step(() => fs.blindIndex(bytes("alice@example.com"), IDX_CTX)), mode).toBe("NO_ERROR");
    }
  });

  it("isCiphertext answers false for a wrong-typed operand, and never raises", () => {
    const clients = MODES.map((m) => client(m));
    for (const [name, op] of NEVER_BYTES) {
      expect(() => isCiphertext(op as Uint8Array), name).not.toThrow();
      expect(isCiphertext(op as Uint8Array), name).toBe(false);
      for (const { fs } of clients) {
        expect(() => fs.isCiphertext(op as Uint8Array), `${name}, ${fs.readMode}`).not.toThrow();
        expect(fs.isCiphertext(op as Uint8Array), `${name}, ${fs.readMode}`).toBe(false);
      }
    }
    // The predicate never answers true for an operand the operations refuse:
    // decrypt refuses every wrong-typed operand above, and the same bytes as a
    // Uint8Array are an envelope.
    expect(isCiphertext(ENVELOPE)).toBe(true);
    for (const { fs, provider } of clients) {
      expect(fs.isCiphertext(Buffer.from(ENVELOPE)), fs.readMode).toBe(true);
      expect(provider.calls, fs.readMode).toBe(0);
    }
  });

  // Not one of the key's backing tests: the key states the rule for values
  // that are not a Uint8Array, and docs/09 §4 gives the accessor no key (the
  // G18 pattern). This pins what this core does with the two remaining edges.
  it("a Uint8Array subclass whose length throws or misreports is not bytes: the operations refuse it with INVALID_ARGUMENT, and readHeader answers null for every operand that is not bytes", async () => {
    for (const mode of MODES) {
      const { fs, provider } = client(mode);
      provider.calls = 0;
      for (const [name, op] of HOSTILE_SUBCLASSES) {
        expect(step(() => fs.decrypt(op as Uint8Array, CTX)), `decrypt ${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        const write = mode === "readonly" ? "MODE_VIOLATION" : "INVALID_ARGUMENT(operand)";
        expect(step(() => fs.encrypt(op as Uint8Array, CTX)), `encrypt ${name}, ${mode}`).toBe(write);
        expect(step(() => fs.rotate(op as Uint8Array, CTX)), `rotate ${name}, ${mode}`).toBe(write);
        expect(step(() => fs.blindIndex(op as Uint8Array, IDX_CTX)), `blindIndex ${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
        expect(await stepAsync(() => fs.blindIndexAsync(op as Uint8Array, IDX_CTX)), `blindIndexAsync ${name}, ${mode}`).toBe("INVALID_ARGUMENT(operand)");
      }
      expect(provider.calls, mode).toBe(0);
    }
    for (const [name, op] of NEVER_BYTES) {
      expect(() => readHeader(op as Uint8Array), name).not.toThrow();
      expect(readHeader(op as Uint8Array), name).toBeNull();
    }
    // The control: a subclass that does not override length is bytes.
    expect(readHeader(new SubclassedBytes(ENVELOPE))?.suiteId).toBe(0xff01);
  });
});
