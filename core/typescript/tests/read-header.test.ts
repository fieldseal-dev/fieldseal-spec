/**
 * The header accessor, `readHeader` (docs/09 §4, #241): the per-core tests
 * docs/11 §6 lists, numbered as it numbers them. No vector can observe an
 * accessor, so these are its whole executable obligation (the G18 pattern: no
 * `pinned_decisions` key, no `out_of_band` entry).
 *
 * Expected values come from the pinned vectors and from the spec §3.1 offsets
 * read straight off the operand, never from the code under test.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { Fieldseal, isCiphertext, readHeader, type HeaderFields, type ReadMode, type Warning } from "../src/index.ts";
import { KeyUnavailableError } from "../src/errors.ts";
import { SUITE_FF01, SUITE_FF02, fixedOverhead, getSuite } from "../src/registry.ts";
import { CTX, hex, makeClient } from "./helpers.ts";

const CORE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VECTORS = resolve(CORE_ROOT, "../../vectors");

interface EnvelopeVector {
  id: string;
  suite_id: string;
  key_id: string;
  expected: { envelope: string };
}
interface ErrorVector {
  id: string;
  input?: string;
  expected: { is_ciphertext?: boolean };
}

const envelopeVectors = (JSON.parse(readFileSync(join(VECTORS, "envelope/ff01.json"), "utf-8")) as { vectors: EnvelopeVector[] }).vectors;
const formatVectors = (JSON.parse(readFileSync(join(VECTORS, "errors/format.json"), "utf-8")) as { vectors: ErrorVector[] }).vectors;
const formatVector = (id: string): ErrorVector => {
  const v = formatVectors.find((x) => x.id === id);
  if (v === undefined || v.input === undefined) throw new Error(`pinned vector ${id} is missing or has no input`);
  return v;
};

/** The two header fields by spec §3.1's offsets, computed here and not by the core. */
function fieldsByOffset(b: Uint8Array): { suiteId: number; keyId: string } {
  return { suiteId: ((b[1] as number) << 8) | (b[2] as number), keyId: Buffer.from(b.subarray(3, 19)).toString("hex") };
}
const plain = (h: HeaderFields | null) => (h === null ? null : { suiteId: h.suiteId, keyId: Buffer.from(h.keyId).toString("hex") });

const FF01_ENVELOPE = hex(envelopeVectors.find((v) => v.id === "envelope/ff01/basic-roundtrip")!.expected.envelope);
const FF02_ENVELOPE = hex(formatVector("errors/format/is-ciphertext-suite-ff02-plausible").input!);
const FF01_MIN = fixedOverhead(getSuite(SUITE_FF01)!);
const FF02_MIN = fixedOverhead(getSuite(SUITE_FF02)!);

/** The first `n` bytes of `src`, zero-extended when `n` is longer. */
function sized(src: Uint8Array, n: number, first?: number): Uint8Array {
  const out = new Uint8Array(n);
  out.set(src.subarray(0, Math.min(n, src.length)));
  if (first !== undefined && n > 0) out[0] = first;
  return out;
}

/** A provider that fails the test if anything touches it. */
const untouchable = () => {
  const calls: string[] = [];
  const fail = (name: string) => () => {
    calls.push(name);
    throw new KeyUnavailableError(null, `readHeader must not call ${name}`);
  };
  return { calls, provider: { encryptionKey: fail("encryptionKey"), indexKey: fail("indexKey"), decryptionKeys: fail("decryptionKeys") } };
};

describe("readHeader (docs/09 §4, #241; docs/11 §6)", () => {
  it("1. a valid envelope gives its suite id and key id, from the pinned vectors (0xFF01, and 0xFF02, which no client here can configure)", () => {
    expect(envelopeVectors.length).toBeGreaterThan(0);
    for (const v of envelopeVectors) {
      const env = hex(v.expected.envelope);
      expect(plain(readHeader(env)), v.id).toEqual({ suiteId: Number(v.suite_id), keyId: v.key_id });
      expect(plain(readHeader(env)), v.id).toEqual(fieldsByOffset(env));
    }
    expect(plain(readHeader(FF02_ENVELOPE))).toEqual({ suiteId: 0xff02, keyId: "0123456789abcdef0123456789abcdef" });
    expect(plain(readHeader(FF02_ENVELOPE))).toEqual(fieldsByOffset(FF02_ENVELOPE));
    // Recognition is registry-only: a client cannot even be built for 0xFF02.
    expect(() => makeClient({ allowedSuites: [SUITE_FF02] })).toThrow();
  });

  it("2. non-envelopes give null: short input, one byte under each suite's minimum, an unregistered suite, an unrecognized fmt_ver", () => {
    for (const n of [0, 1, 2]) expect(readHeader(sized(FF01_ENVELOPE, n)), `${n} bytes`).toBeNull();
    expect(readHeader(sized(FF01_ENVELOPE, FF01_MIN - 1))).toBeNull();
    expect(plain(readHeader(sized(FF01_ENVELOPE, FF01_MIN)))).toEqual(fieldsByOffset(FF01_ENVELOPE)); // the contrast
    expect(readHeader(sized(FF02_ENVELOPE, FF02_MIN - 1))).toBeNull();
    expect(plain(readHeader(sized(FF02_ENVELOPE, FF02_MIN)))).toEqual(fieldsByOffset(FF02_ENVELOPE));
    expect(readHeader(hex(formatVector("errors/format/is-ciphertext-suite-unregistered").input!))).toBeNull();
    expect(readHeader(hex(formatVector("errors/format/is-ciphertext-under-minimum").input!))).toBeNull();
    expect(readHeader(hex(formatVector("errors/format/is-ciphertext-fmt-ver-03").input!))).toBeNull();
    for (const v of [0x00, 0x03, 0xff]) expect(readHeader(sized(FF01_ENVELOPE, FF01_ENVELOPE.length, v)), `fmt_ver ${v}`).toBeNull();
    const unregistered = new Uint8Array(FF01_ENVELOPE);
    unregistered[2] = 0x03; // 0xFF03
    expect(readHeader(unregistered)).toBeNull();
  });

  it("3. reserved-version input (fmt_ver 0x02) is null at 110, 111 and 120 bytes and longer, and does not raise", () => {
    for (const n of [110, 111, 120, FF01_ENVELOPE.length, 4096]) {
      const v = sized(FF01_ENVELOPE, n, 0x02);
      expect(() => readHeader(v), `${n} bytes`).not.toThrow();
      expect(readHeader(v), `${n} bytes`).toBeNull();
    }
    expect(readHeader(hex(formatVector("errors/format/is-ciphertext-fmt-ver-02").input!))).toBeNull();
    // decrypt answers the same bytes with UNKNOWN_FORMAT_VERSION; the accessor borrows no code from it.
    expect(() => makeClient().decrypt(sized(FF01_ENVELOPE, 111, 0x02), CTX)).toThrow(/format version/);
  });

  it("4. returns a value if and only if isCiphertext is true, over every fixture and arbitrary bytes", () => {
    const fixtures = [
      FF01_ENVELOPE,
      FF02_ENVELOPE,
      ...envelopeVectors.map((v) => hex(v.expected.envelope)),
      ...formatVectors.filter((v) => typeof v.input === "string").map((v) => hex(v.input!)),
      ...[0, 1, 2, 3, 110, 111, 112, 122, 123, 124].flatMap((n) => [0x00, 0x01, 0x02, 0x03, 0xff].map((f) => sized(FF02_ENVELOPE, n, f))),
    ];
    for (const f of fixtures) {
      const h = readHeader(f);
      expect(h !== null, Buffer.from(f.subarray(0, 4)).toString("hex")).toBe(isCiphertext(f));
      if (h !== null) expect(plain(h)).toEqual(fieldsByOffset(f));
    }
    const len = fc.oneof(fc.integer({ min: 0, max: 3 }), fc.integer({ min: 110, max: 112 }), fc.integer({ min: 122, max: 124 }), fc.integer({ min: 0, max: 300 }));
    fc.assert(
      fc.property(len, fc.constantFrom(0x00, 0x01, 0x02, 0x03, 0xff), fc.constantFrom(0x01, 0x02, 0x03, 0x00), fc.uint8Array({ minLength: 300, maxLength: 300 }), (n, first, low, body) => {
        const b = body.subarray(0, n);
        if (n > 0) b[0] = first;
        if (n > 2) {
          b[1] = 0xff;
          b[2] = low;
        }
        const h = readHeader(b);
        expect(h !== null).toBe(isCiphertext(b));
        if (h !== null) expect(plain(h)).toEqual(fieldsByOffset(b));
      }),
      { numRuns: 3000 },
    );
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 200 }), (b) => {
        expect(readHeader(b) !== null).toBe(isCiphertext(b));
      }),
      { numRuns: 2000 },
    );
  });

  it("5. never raises on arbitrary bytes or wrong-typed operands, and agrees with isCiphertext on them", () => {
    const operands: unknown[] = [null, undefined, "", "01ff01", 0, 42, true, 1n, Symbol("s"), {}, [], [1, 255, 1], { length: 200 }, new ArrayBuffer(120), new DataView(new ArrayBuffer(120)), Uint8ClampedArray.from(FF01_ENVELOPE), new Uint16Array(64), new Proxy(new Uint8Array(FF01_ENVELOPE), {}), () => FF01_ENVELOPE];
    for (const op of operands) {
      expect(() => readHeader(op as Uint8Array)).not.toThrow();
      expect(() => isCiphertext(op as Uint8Array)).not.toThrow();
      expect(readHeader(op as Uint8Array)).toBeNull();
      expect(isCiphertext(op as Uint8Array)).toBe(false);
    }
    fc.assert(
      fc.property(fc.anything(), (op) => {
        expect(() => readHeader(op as Uint8Array)).not.toThrow();
        expect(readHeader(op as Uint8Array) !== null).toBe(isCiphertext(op as Uint8Array));
      }),
      { numRuns: 1000 },
    );
  });

  it("6. needs no client and no key, and answers the same whatever read mode a coexisting client has", () => {
    // Called before this test builds a client, then beside clients whose provider fails if touched.
    // Not isolation: earlier tests in this worker have already built clients. The
    // isolated check is item 10's, whose child process imports readHeader and
    // calls it with no client ever constructed in that process.
    expect(plain(readHeader(FF01_ENVELOPE))).toEqual(fieldsByOffset(FF01_ENVELOPE));
    const { calls, provider } = untouchable();
    const warnings: Warning[] = [];
    for (const readMode of ["strict", "permissive", "readonly"] as ReadMode[]) {
      const fs = new Fieldseal({ keyProvider: provider, allowedSuites: [SUITE_FF01], writeSuite: SUITE_FF01, readMode, onWarning: (w) => warnings.push(w) }, { armProvisionalSuites: true });
      expect(fs.readMode).toBe(readMode);
      const constructed = warnings.length; // permissive and readonly announce themselves at construction
      expect(plain(readHeader(FF01_ENVELOPE)), readMode).toEqual(fieldsByOffset(FF01_ENVELOPE));
      expect(readHeader(sized(FF01_ENVELOPE, 40)), readMode).toBeNull();
      expect(warnings.length, readMode).toBe(constructed); // no plaintext-read warning: the accessor is not a read
    }
    expect(calls).toEqual([]);
  });

  it("7. reports an envelope under a registered suite that no client allows", () => {
    const fs = makeClient(); // allow-list 0xFF01 only
    expect(fs.allowedSuites.has(SUITE_FF02)).toBe(false);
    expect(readHeader(FF02_ENVELOPE)?.suiteId).toBe(SUITE_FF02);
    expect(() => fs.decrypt(FF02_ENVELOPE, CTX)).toThrow(/not allowed|allow/i);
  });

  it("8. no aliasing: the result is frozen, its key id an unpooled copy that neither follows nor changes the operand", () => {
    const operand = new Uint8Array(FF01_ENVELOPE);
    const before = fieldsByOffset(operand);
    const h = readHeader(operand)!;
    expect(Object.isFrozen(h)).toBe(true);
    expect(h.keyId.buffer).not.toBe(operand.buffer);
    expect(h.keyId.byteOffset).toBe(0);
    expect(h.keyId.buffer.byteLength).toBe(16); // its own ArrayBuffer, not Node's shared pool
    // Mutating the result changes neither the operand nor a second call's answer.
    h.keyId.fill(0xaa);
    expect(fieldsByOffset(operand)).toEqual(before);
    expect(plain(readHeader(operand))).toEqual(before);
    // Mutating the operand after the call does not change a result already returned.
    const h2 = readHeader(operand)!;
    operand.fill(0x55, 3, 19);
    expect(Buffer.from(h2.keyId).toString("hex")).toBe(before.keyId);
    expect(() => {
      (h2 as { suiteId: number }).suiteId = 1;
    }).toThrow(TypeError);
  });

  it("9. leaks nothing: a hostile operand produces no output, log or warning carrying its bytes", () => {
    const secret = new TextEncoder().encode("a-secret-value-that-must-not-appear-anywhere-0123456789");
    const hostile = [secret, sized(secret, 130, 0x01), sized(secret, 130, 0x02), new Proxy(secret, {})];
    const seen: string[] = [];
    const original = { log: console.log, warn: console.warn, error: console.error, info: console.info, debug: console.debug };
    const emitWarning = process.emitWarning;
    for (const k of Object.keys(original) as (keyof typeof original)[]) console[k] = (...a: unknown[]) => void seen.push(a.map(String).join(" "));
    process.emitWarning = ((w: string | Error) => void seen.push(String(w))) as typeof process.emitWarning;
    try {
      for (const op of hostile) expect(readHeader(op)).toBeNull();
    } finally {
      Object.assign(console, original);
      process.emitWarning = emitWarning;
    }
    expect(seen).toEqual([]);
  });

  it("10. is reachable from the package root: src/index.ts exports it, and the built package resolves it by name", () => {
    const entry = readFileSync(join(CORE_ROOT, "src/index.ts"), "utf-8");
    expect(entry).toMatch(/export \{[^}]*\breadHeader\b[^}]*\} from "\.\/envelope\.ts"/);
    expect(entry).toMatch(/export type \{[^}]*\bHeaderFields\b[^}]*\} from "\.\/envelope\.ts"/);
    const pkg = JSON.parse(readFileSync(join(CORE_ROOT, "package.json"), "utf-8")) as { name: string; exports: Record<string, { default: string; types: string }> };
    const dist = join(CORE_ROOT, pkg.exports["."]!.default);
    if (!existsSync(dist)) {
      // CI builds before it tests (conformance.yml), so there the built check must run.
      expect(process.env.CI, `${dist} is missing; run npm run build`).toBeFalsy();
      return;
    }
    // Self-reference by package name goes through the `exports` map, the only
    // route a consumer has (the G22 lesson).
    const script = `import { readHeader, isCiphertext } from ${JSON.stringify(pkg.name)};
const env = Buffer.from(${JSON.stringify(Buffer.from(FF01_ENVELOPE).toString("hex"))}, "hex");
const h = readHeader(env);
process.stdout.write(JSON.stringify({ suiteId: h.suiteId, keyId: Buffer.from(h.keyId).toString("hex"), ok: isCiphertext(env), none: readHeader(42) }));`;
    const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], { cwd: CORE_ROOT, encoding: "utf-8" });
    expect(JSON.parse(out)).toEqual({ ...fieldsByOffset(FF01_ENVELOPE), ok: true, none: null });
    expect(readFileSync(join(CORE_ROOT, pkg.exports["."]!.types), "utf-8")).toMatch(/\bHeaderFields\b/);
  });
});
