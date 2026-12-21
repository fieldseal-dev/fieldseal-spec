/**
 * #542: hooks on the value path cannot change an outcome.
 *
 * `metrics.plaintextReads()`, `metrics.decryptErrors(code)` and `onWarning` on
 * the per-read `"plaintext-read"` warning run after the outcome is fixed. A
 * throw (of any value) or the rejection of an `async` hook is contained: the
 * value is still returned, the §9 error is still raised, and no rejection is
 * left unhandled. A failing metrics method is reported once per client through
 * `onWarning` as "metrics-hook-failed"; a failing `onWarning` once per client
 * through `console.error`. Neither report carries the error's message.
 * The construction-time warnings stay uncontained.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Fieldseal, type Metrics, type Warning } from "../src/index.ts";
import { StaticKeyProvider, type KeyProvider } from "../src/keyprovider.ts";
import { SUITE_FF01 } from "../src/registry.ts";
import { CTX, DEK, INDEX_KEY, KEY_ID, codeOf, makeClient } from "./helpers.ts";

const PT = new TextEncoder().encode("hello");
const LEGACY = new TextEncoder().encode("legacy plaintext");
const SECRET = "secret-detail-in-message";

/** Let promise reactions and Node's unhandled-rejection check run. */
async function settle(): Promise<void> {
  for (let i = 0; i < 3; i++) await new Promise<void>((r) => setImmediate(r));
}

let unhandled: unknown[];
const onUnhandled = (reason: unknown): void => {
  unhandled.push(reason);
};
let consoleError: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  unhandled = [];
  process.on("unhandledRejection", onUnhandled);
  consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(async () => {
  await settle();
  process.off("unhandledRejection", onUnhandled);
  consoleError.mockRestore();
  expect(unhandled, "no rejection is left unhandled").toEqual([]);
});

function permissive(metrics: Metrics, onWarning?: (w: Warning) => unknown): Fieldseal {
  return makeClient({
    readMode: "permissive",
    metrics,
    ...(onWarning ? { onWarning: onWarning as (w: Warning) => void } : {}),
  });
}

function failureReports(warnings: Warning[]): Warning[] {
  return warnings.filter((w) => w.kind === "metrics-hook-failed");
}

describe("metrics.plaintextReads", () => {
  it("a throwing callback: the value is returned, the failure reported once per client", () => {
    const warnings: Warning[] = [];
    let calls = 0;
    const c = permissive(
      {
        plaintextReads: () => {
          calls++;
          throw new RangeError(SECRET);
        },
      },
      (w) => warnings.push(w),
    );
    for (let i = 0; i < 3; i++) {
      expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    }
    expect(calls).toBe(3);
    const reports = failureReports(warnings);
    expect(reports).toHaveLength(1);
    expect(reports[0]!.message).toContain("plaintextReads");
    expect(reports[0]!.message).toContain("RangeError");
    expect(reports[0]!.message).not.toContain(SECRET);
    // The per-read warning still went out on every read.
    expect(warnings.filter((w) => w.kind === "plaintext-read")).toHaveLength(3);
  });

  it("an async callback that rejects: the value is returned, the rejection handled and reported once", async () => {
    const warnings: Warning[] = [];
    const c = permissive({ plaintextReads: async () => Promise.reject(new TypeError(SECRET)) }, (w) => warnings.push(w));
    expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    await settle();
    const reports = failureReports(warnings);
    expect(reports).toHaveLength(1);
    expect(reports[0]!.message).toContain("plaintextReads");
    expect(reports[0]!.message).toContain("TypeError");
    expect(reports[0]!.message).not.toContain(SECRET);
  });

  it("a thenable whose then getter throws is contained", () => {
    const warnings: Warning[] = [];
    const bad = Object.defineProperty({}, "then", {
      get() {
        throw new SyntaxError(SECRET);
      },
    });
    const c = permissive({ plaintextReads: () => bad as unknown as void }, (w) => warnings.push(w));
    expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    expect(failureReports(warnings).map((w) => w.message.includes("SyntaxError"))).toEqual([true]);
  });

  it("two clients each report their own first failure", () => {
    const warnings: Warning[] = [];
    const metrics: Metrics = {
      plaintextReads: () => {
        throw new Error("x");
      },
    };
    const a = permissive(metrics, (w) => warnings.push(w));
    const b = permissive(metrics, (w) => warnings.push(w));
    a.decrypt(LEGACY, CTX);
    a.decrypt(LEGACY, CTX);
    b.decrypt(LEGACY, CTX);
    b.decrypt(LEGACY, CTX);
    expect(failureReports(warnings)).toHaveLength(2);
  });

  it("non-Error throws are reported by type without throwing", () => {
    const cases: [unknown, string][] = [
      ["x", "string"],
      [null, "object"],
      [undefined, "undefined"],
      [42, "number"],
      [Object.create(null), "object"],
      [{ constructor: { name: "NotAFunction" } }, "object"],
      [new (class extends Error {})(), "object"],
      [
        new Proxy(
          {},
          {
            get() {
              throw new Error("trap");
            },
          },
        ),
        "object",
      ],
    ];
    for (const [thrown, type] of cases) {
      const warnings: Warning[] = [];
      const c = permissive(
        {
          plaintextReads: () => {
            throw thrown;
          },
        },
        (w) => warnings.push(w),
      );
      expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
      const reports = failureReports(warnings);
      expect(reports, String(type)).toHaveLength(1);
      expect(reports[0]!.message, String(type)).toContain(`(${type})`);
    }
  });
});

describe("metrics.decryptErrors", () => {
  const throwing = (): Metrics & { seen: string[] } => {
    const seen: string[] = [];
    return {
      seen,
      decryptErrors: (code: string) => {
        seen.push(code);
        throw new Error(SECRET);
      },
    };
  };

  it("a throwing callback leaves the §9 code, through checkContextLength's catch and the key-provider wrap", () => {
    const warnings: Warning[] = [];
    const m = throwing();
    const envelope = makeClient().encrypt(PT, CTX);

    const c = makeClient({ metrics: m, onWarning: (w) => warnings.push(w) });
    // checkContextLength's catch.
    const over = { ...CTX, rowId: new Uint8Array(4097) };
    expect(codeOf(() => c.decrypt(envelope, over))).toBe("CONTEXT_LENGTH_EXCEEDED");
    // A plain §9 refusal: the envelope's last byte flipped.
    const tampered = new Uint8Array(envelope);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
    expect(codeOf(() => c.decrypt(tampered, CTX))).toBe("COMMITMENT_INVALID");

    // The key-provider wrap: a provider that throws a non-Fieldseal error.
    const sp = new StaticKeyProvider({ dek: DEK, keyId: KEY_ID, indexKey: INDEX_KEY });
    const failing: KeyProvider = {
      encryptionKey: (ctx) => sp.encryptionKey(ctx),
      decryptionKeys: () => {
        throw new Error("provider down");
      },
      indexKey: (ctx, v) => sp.indexKey(ctx, v),
    };
    const k = new Fieldseal(
      { keyProvider: failing, allowedSuites: [SUITE_FF01], writeSuite: SUITE_FF01, metrics: m, onWarning: (w) => warnings.push(w) },
      { armProvisionalSuites: true },
    );
    expect(codeOf(() => k.decrypt(envelope, CTX))).toBe("KEY_UNAVAILABLE");
    expect(codeOf(() => k.decrypt(envelope, CTX))).toBe("KEY_UNAVAILABLE");

    expect(m.seen).toEqual(["CONTEXT_LENGTH_EXCEEDED", "COMMITMENT_INVALID", "KEY_UNAVAILABLE", "KEY_UNAVAILABLE"]);
    // One report per method per client: c and k each report once.
    const reports = failureReports(warnings);
    expect(reports).toHaveLength(2);
    for (const r of reports) {
      expect(r.message).toContain("decryptErrors");
      expect(r.message).not.toContain(SECRET);
    }
  });

  it("an async callback that rejects leaves the §9 code and is handled", async () => {
    const warnings: Warning[] = [];
    const envelope = makeClient().encrypt(PT, CTX);
    const tampered = new Uint8Array(envelope);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
    const c = makeClient({ metrics: { decryptErrors: async () => Promise.reject(new Error(SECRET)) }, onWarning: (w) => warnings.push(w) });
    expect(codeOf(() => c.decrypt(tampered, CTX))).toBe("COMMITMENT_INVALID");
    await settle();
    expect(failureReports(warnings)).toHaveLength(1);
  });

  it("each method is reported on its own, once", () => {
    const warnings: Warning[] = [];
    const c = permissive(
      {
        plaintextReads: () => {
          throw new Error("a");
        },
        decryptErrors: () => {
          throw new Error("b");
        },
      },
      (w) => warnings.push(w),
    );
    // Spec §3.1 reserved version, ≥ 111 bytes: UNKNOWN_FORMAT_VERSION in every mode.
    const reserved = new Uint8Array(makeClient().encrypt(PT, CTX));
    reserved[0] = 0x02;
    for (let i = 0; i < 2; i++) {
      c.decrypt(LEGACY, CTX);
      expect(codeOf(() => c.decrypt(reserved, CTX))).toBe("UNKNOWN_FORMAT_VERSION");
    }
    const methods = failureReports(warnings).map((w) => (w.message.includes("plaintextReads") ? "plaintextReads" : "decryptErrors"));
    expect(methods.sort()).toEqual(["decryptErrors", "plaintextReads"]);
  });
});

describe("onWarning on the read path", () => {
  it("a throwing onWarning on plaintext-read: the value is returned, plaintextReads still runs, one console.error per client", () => {
    let reads = 0;
    const onWarning = (w: Warning): void => {
      if (w.kind === "plaintext-read") throw new TypeError(SECRET);
    };
    const a = permissive({ plaintextReads: () => reads++ }, onWarning);
    const b = permissive({ plaintextReads: () => reads++ }, onWarning);
    for (const c of [a, a, b, b]) {
      expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    }
    expect(reads).toBe(4);
    expect(consoleError).toHaveBeenCalledTimes(2);
    for (const call of consoleError.mock.calls) {
      const line = call.map(String).join(" ");
      expect(line).toContain('"plaintext-read"');
      expect(line).toContain("TypeError");
      expect(line).not.toContain(SECRET);
    }
  });

  it("an async onWarning that rejects: the value is returned, the rejection handled, one console.error", async () => {
    let reads = 0;
    const c = permissive({ plaintextReads: () => reads++ }, async (w) => {
      if (w.kind === "plaintext-read") throw new Error(SECRET);
    });
    expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
    await settle();
    expect(reads).toBe(2);
    expect(consoleError).toHaveBeenCalledTimes(1);
    expect(consoleError.mock.calls[0]!.map(String).join(" ")).not.toContain(SECRET);
  });

  it("an onWarning that throws on the metrics-hook-failed report is contained", async () => {
    for (const asyncHook of [false, true]) {
      consoleError.mockClear();
      const onWarning = (w: Warning): unknown => {
        if (w.kind !== "metrics-hook-failed") return undefined;
        if (asyncHook) return Promise.reject(new Error(SECRET));
        throw new Error(SECRET);
      };
      const c = permissive(
        {
          plaintextReads: () => {
            throw new Error("hook");
          },
        },
        onWarning,
      );
      expect(Buffer.from(c.decrypt(LEGACY, CTX)).equals(Buffer.from(LEGACY))).toBe(true);
      await settle();
      expect(consoleError, `async: ${asyncHook}`).toHaveBeenCalledTimes(1);
      expect(consoleError.mock.calls[0]!.map(String).join(" ")).toContain('"metrics-hook-failed"');
    }
  });

  it("the construction-time warnings are not contained: a throwing onWarning fails construction", () => {
    expect(() =>
      makeClient({
        readMode: "permissive",
        onWarning: () => {
          throw new Error("loud");
        },
      }),
    ).toThrow("loud");
  });
});

describe("metrics validation at construction", () => {
  it("a non-object metrics, null included, is refused", () => {
    for (const metrics of [null, 1, "x", () => {}]) {
      expect(codeOf(() => makeClient({ metrics: metrics as unknown as Metrics })), String(metrics)).toBe("CONFIGURATION_ERROR");
    }
  });

  it("a member that is neither undefined nor a function is refused", () => {
    for (const member of ["plaintextReads", "decryptErrors"]) {
      for (const value of [1, "x", null, {}]) {
        expect(codeOf(() => makeClient({ metrics: { [member]: value } as unknown as Metrics })), `${member}: ${String(value)}`).toBe(
          "CONFIGURATION_ERROR",
        );
      }
    }
  });

  it("an empty object and function members are accepted", () => {
    expect(() => makeClient({ metrics: {} })).not.toThrow();
    expect(() => makeClient({ metrics: { plaintextReads: () => {}, decryptErrors: async () => {} } })).not.toThrow();
  });
});
