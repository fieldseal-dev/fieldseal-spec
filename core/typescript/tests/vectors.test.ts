/**
 * The pinned vector suite, one vitest case per harness result, plus the
 * suite-level invariants the report must satisfy (docs/14 §4).
 */

import { describe, expect, it } from "vitest";
import { PINNED_TESTS, pinnedTestName, runPinnedTests, runSuite, type Report } from "./harness/run.ts";

// Top-level await: vitest awaits the test module during collection, so the
// `it` cases below are registered once both passes have run.
const report: Report = await runSuite();

describe("vector suite (MANIFEST.files only)", () => {
  for (const r of report.results) {
    it(r.id, () => {
      if (r.status === "skipped") return;
      expect(r.reason ?? "", r.id).toBe("");
      expect(r.status).toBe("pass");
    });
  }
});

describe("out-of-band assertions (docs/08 §5 item 8)", () => {
  for (const o of report.out_of_band) {
    it(o.id, () => {
      expect(o.reason ?? "", o.id).toBe("");
      expect(o.status).toBe("pass");
    });
  }
  it("uses only docs/14 §4's statuses and bases (G26)", () => {
    // `not-verified` was this harness's own status until suite 0.8.0 and
    // docs/14 never defined it; `basis` says how each entry was established.
    for (const o of report.out_of_band) {
      expect(["pass", "fail", "not-run"], o.id).toContain(o.status);
      expect(["direct", "seam", "representability"], o.id).toContain(o.basis);
    }
  });
});

describe("report invariants (docs/14 §4)", () => {
  it("iterates every pinned file and no held-out file", () => {
    const ids = new Set(report.results.map((r) => r.id.split("/")[0]));
    for (const fam of ["envelope", "kdf", "context", "commitment", "blind-index"]) expect(ids.has(fam), fam).toBe(true);
    // Nothing is held out as of suite 0.6.0-provisional, so the rule is what
    // is asserted here; the case it used to name is the next test.
    for (const h of report.held_out) expect(h.status).toBe("not-run");
    expect(report.summary.held_out).toBe(report.held_out.length);
  });
  it("runs the Argon2id family rather than merely listing it", () => {
    // Until 2026-08-31 this asserted the opposite: argon2id was held out and
    // MUST NOT appear in results (docs/07 §7 records the promotion). Assert on
    // derived results, not on the manifest -- a harness that counted the file
    // without running it, or fell back to HMAC, would satisfy a manifest check.
    const argon2 = report.results.filter((r) => r.id.startsWith("blind-index/argon2id/"));
    expect(argon2.length).toBeGreaterThan(0);
    expect(argon2.every((r) => r.status === "pass")).toBe(true);
    // The assertion shapes are the ones the hold-out hid: they carried no
    // idf_params until promotion, and this harness rejects a missing cost
    // rather than assuming the minimum (docs/08 §4.4).
    expect(argon2.some((r) => r.id.endsWith("/unindexable-marker-b15"))).toBe(true);
    expect(argon2.some((r) => r.id.endsWith("/unindexable-bucketed-b15"))).toBe(true);
    // A vector off the minima is the only one that can tell a harness that
    // derives at the declared cost from one that derives at its default and
    // happens to agree (docs/08 §4.4) -- the #108 review caught this harness's
    // marker check doing exactly that. Both raised-cost shapes, and the
    // primitive's #pipeline companion, must be present and passing.
    expect(argon2.some((r) => r.id.endsWith("/raised-cost-t4-b15"))).toBe(true);
    expect(argon2.some((r) => r.id.endsWith("/raised-cost-t4-b15#pipeline"))).toBe(true);
    expect(argon2.some((r) => r.id.endsWith("/unindexable-marker-t4-b15"))).toBe(true);
    expect(report.held_out).toEqual([]);
  });
  it("runs the invalid-UTF-8 refusal vectors in both IDF families (G26)", () => {
    // docs/09 §7.1 clause 5 on the bytes path, and the premise docs/14 §4's
    // representability route rests on. Each id, and its #async twin, passing.
    for (const idf of ["hmac-sha512", "argon2id"]) {
      for (const which of ["high", "low"]) {
        for (const suffix of ["", "#async"]) {
          const id = `blind-index/${idf}/invalid-utf8-${which}-surrogate-b15${suffix}`;
          const r = report.results.find((x) => x.id === id);
          expect(r, id).toBeDefined();
          expect(r?.status, id).toBe("pass");
        }
      }
    }
  });
  it("runs the declared-suite vectors (suite 0.11.0, spec §7.2, #213), each with its #async twin and the primitive's #pipeline", () => {
    // The index context's suite_id is the DECLARED suite. These are the vectors
    // that fail a core filling it from the write suite: the harness's client has
    // write suite and allow-list 0xFF01 only, so a 0xFF02-declared vector is
    // derived by a client not configured for 0xFF02.
    const ids = [
      "kdf/index-key/email-eq-suite-ff02",
      "blind-index/hmac-sha512/ascii-email-suite-ff02-b15",
      "blind-index/hmac-sha512/ascii-email-suite-ff02-b15#pipeline",
      "blind-index/hmac-sha512/declared-suite-missing-refused",
      "blind-index/hmac-sha512/declared-suite-unregistered-refused",
      "blind-index/hmac-sha512/declared-suite-ff02-accepted",
    ];
    for (const base of ids) {
      for (const suffix of ["", "#async"]) {
        const r = report.results.find((x) => x.id === `${base}${suffix}`);
        expect(r, `${base}${suffix}`).toBeDefined();
        expect(r?.status, `${base}${suffix}`).toBe("pass");
      }
    }
  });
  it("carries no harness note that contradicts the results", () => {
    // The #108 review found this report describing blind-index/argon2id.json
    // as held out and not iterated while listing 30 of its results as passing:
    // HARNESS_NOTES is emitted verbatim (docs/14 §4) and nothing asserted on
    // it. A note that names a file whose vectors appear in `results` may not
    // say the file was held out or not run.
    const ran = new Set(report.results.map((r) => r.id.split("/").slice(0, 2).join("/")));
    const file = /([\w-]+\/[\w-]+)\.json/g;
    for (const note of report.harness_notes) {
      let m: RegExpExecArray | null;
      while ((m = file.exec(note)) !== null) {
        const fam = m[1];
        if (fam !== undefined && ran.has(fam)) expect(/held out|held-out|not-run|not iterated/i.test(note), note).toBe(false);
      }
    }
  });
  it("declares the provisional status honestly", () => {
    expect(report.provisional_suites).toBe(true);
    expect(report.suites_supported).toEqual(["0xFF01"]);
    expect(report.vector_suite_version.endsWith("-provisional")).toBe(true);
    expect(report.pinned_decisions["decrypt-order"]).toBeTruthy();
  });
  it("carries every pinned_decisions key docs/14 §4 requires", () => {
    for (const key of [
      "decrypt-order",
      "aad-mismatch",
      "api-boundary-order",
      "unimplemented-registered-suite",
      "commitment-construction",
      "key-material-ownership",
      "index-role-use-budget",
      "wrong-typed-operand",
    ]) {
      expect(report.pinned_decisions[key], key).toBeTruthy();
    }
  });
  it("words decrypt-order and api-boundary-order as docs/14 §4 asks, in the order tests/boundary-order.test.ts measures", () => {
    // The order itself is measured in tests/boundary-order.test.ts; this
    // keeps the report text from drifting away from it. decrypt-order states
    // recognition by spec §3.4's outcomes, never by an internal length
    // threshold (docs/14 §4's decrypt-order row; #254 to-do 3), and names the
    // steps this core takes before recognition, the context first (#279).
    const dec = report.pinned_decisions["decrypt-order"] ?? "";
    expect(dec).not.toMatch(/len\s*[<>≤≥]/);
    expect(dec).toContain("§3.4");
    const order = (text: string, steps: string[]) => steps.map((s) => text.indexOf(s));
    const d = order(dec, ["the context (", "the operand (", "recognition by spec §3.4", "LENGTH_EXCEEDED", "SUITE_NOT_ALLOWED", "KEY_UNAVAILABLE"]);
    expect(d.every((i) => i >= 0), dec).toBe(true);
    expect([...d].sort((a, b) => a - b)).toEqual(d);
    // api-boundary-order: the operand step sits between SUITE_PROVISIONAL and
    // LENGTH_EXCEEDED on encrypt (docs/09 §3.1 steps 1-1b).
    const api = report.pinned_decisions["api-boundary-order"] ?? "";
    const enc = api.slice(0, api.indexOf("rotate:"));
    const a = order(enc, ["MODE_VIOLATION", "SUITE_PROVISIONAL", "the operand (", "LENGTH_EXCEEDED", "the context (", "key acquisition"]);
    expect(a.every((i) => i >= 0), api).toBe(true);
    expect([...a].sort((x, y) => x - y)).toEqual(a);
    for (const text of [dec, api]) expect(text).toContain("tests/boundary-order.test.ts > ");
  });
  // docs/14 §4's test-backed keys in this core: index-role-use-budget (#225),
  // since 2026-11-30 (the owner's decision that every core's generator re-runs
  // its context tests rather than citing them) decrypt-order (#279), and
  // wrong-typed-operand (#254 to-do 3), which shipped with the #241 accessor.
  const TEST_BACKED = ["index-role-use-budget", "decrypt-order", "wrong-typed-operand"];
  it("runs exactly the test-backed keys docs/14 §4 names for this core", () => {
    expect(Object.keys(PINNED_TESTS).sort()).toEqual([...TEST_BACKED].sort());
  });
  it.each(TEST_BACKED)("backs %s with the tests its text cites (docs/14 §4)", (key) => {
    // The text must quote every test the harness runs for the key, so the two
    // cannot drift apart; on this green run every one of them must have run
    // and passed, which is what lets L0 stand.
    const text = report.pinned_decisions[key] ?? "";
    const cited = PINNED_TESTS[key] ?? [];
    expect(cited.length).toBeGreaterThan(0);
    for (const t of cited) expect(text, pinnedTestName(t)).toContain(pinnedTestName(t));
    expect(text).toContain("Test-backed");
    expect(text).not.toContain("not test-backed");
    const notes = report.harness_notes.filter((n) => n.startsWith(`pinned_decisions.${key} `));
    expect(notes).toHaveLength(1);
    expect(notes[0]?.endsWith(". backed"), notes[0]).toBe(true);
    for (const t of cited) expect(notes[0], pinnedTestName(t)).toContain(`${pinnedTestName(t)}: pass`);
    expect(report.claimed_levels.L0).toBe(true);
  });
  it("withholds the level when a backing test is missing (docs/14 §4)", async () => {
    // The "did not run" branch, without mutating source: a cited test that
    // does not exist is `missing`, never a pass, and `runSuite` turns any
    // non-pass into L0 false.
    const pins = await runPinnedTests({
      "index-role-use-budget": [{ file: "tests/index-role-budget.test.ts", ancestors: ["index-role use budget (docs/09 §8.3, #225)"], title: "does not exist" }],
    });
    expect(pins["index-role-use-budget"]?.status).toBe("missing");
    expect(pins["index-role-use-budget"]?.tests.map((t) => t.status)).toEqual(["missing"]);
  });
  it("does not declare decisions the specification has since taken over", () => {
    // Issue #48 (G15) closed these four into the text: a pinned decision
    // records where a core had to choose with nothing behind it, so once the
    // clause exists, continuing to declare it would misreport the core as
    // having made a choice it no longer makes.
    for (const key of [
      "unknown-format-version-set", // → spec §3.1, §3.4, §9, §10.3
      "provisional-arming", // → spec §4.8
      "rotate-in-permissive", // → spec §11.1
      "normalizer-text-over-bytes", // → docs/09 §7
    ]) {
      expect(report.pinned_decisions[key], key).toBeUndefined();
    }
  });
  it("carries the docs/08 §5 item 10 second pass, and declares it", () => {
    const async = report.results.filter((r) => r.id.endsWith("#async"));
    const sync = report.results.filter((r) => !r.id.endsWith("#async"));
    // The flag and the pass are one claim: a report that said `true` while
    // carrying one pass, or carried two while saying `false`, would misstate
    // what was actually run (docs/14 §4).
    expect(report.async_companions).toBe(async.length > 0);
    expect(async.length).toBe(sync.length);

    // docs/14 line 126 defines the flag as an `iff` over two halves, and the
    // emitter computes it rather than emitting a literal. Assert the
    // computation here rather than only the flag's agreement with one of its
    // own inputs: a `true` over a second pass that carried no "companion"
    // label would satisfy the line above and still tell a reader the
    // companions were exercised when none was.
    //
    // Same caveat as in the emitter: the "companion" label is assigned by
    // family, not observed from the call, so this asserts that the harness
    // *intended* to route 65 results through a companion, not that it did.
    // The latter is held for the core by the seam spy in
    // `async-companions.test.ts`, and for the harness table by
    // `mustBePromise` in `harness/run.ts`.
    const routed = async.filter((r) => r.details?.async_route === "companion");
    expect(report.async_companions).toBe(sync.length > 0 && async.length === sync.length && routed.length > 0);
    expect(routed.length).toBeGreaterThan(0);
    // Every async result is one or the other, and no synchronous result is
    // marked at all -- the marker names the pass it belongs to.
    for (const r of async) expect(["companion", "sync-rerun"], r.id).toContain(r.details?.async_route);
    for (const r of sync) expect(r.details?.async_route, r.id).toBeUndefined();

    const bySync = new Map(sync.map((r) => [r.id, r]));
    for (const r of async) {
      const original = bySync.get(r.id.slice(0, -"#async".length));
      // An async runner that invented an id -- or dropped one -- would
      // otherwise look like a pass.
      expect(original, r.id).toBeDefined();
      expect(r.status, r.id).toBe(original?.status);
    }
    const byAsync = new Set(async.map((r) => r.id.slice(0, -"#async".length)));
    for (const r of sync) expect(byAsync.has(r.id), r.id).toBe(true);
  });

  it("runs the raised-cost Argon2id vectors through the companion too", () => {
    // The three shapes that can tell a companion deriving at the declared
    // cost from one deriving at this core's default (#108 review), each
    // through blindIndexAsync / idfAsync / unindexableMarkerAsync.
    for (const suffix of ["/raised-cost-t4-b15#async", "/raised-cost-t4-b15#pipeline#async", "/unindexable-marker-t4-b15#async"]) {
      const r = report.results.find((x) => x.id.endsWith(suffix));
      expect(r, suffix).toBeDefined();
      expect(r?.status, suffix).toBe("pass");
    }
  });

  it("runs the context-length vectors (suite 0.12.0, spec §6.1, §9; G14), each with its #async twin", () => {
    // 4,096 bytes per field is accepted and derives (the 8,313-byte maximum
    // canonical_context encoding among them); 4,097 is CONTEXT_LENGTH_EXCEEDED on every
    // operation, the blind_index ones through blindIndexAsync on the second pass.
    const accepted = [
      "context/canonical/max-context-4096b",
      "kdf/record-key/max-context-4096b",
      "kdf/index-key/max-context-4096b",
      "envelope/ff01/max-context-4096b",
      "envelope/ff01/max-context-4096b#decrypt",
    ];
    const refused = ["encrypt", "decrypt", "rotate", "blind-index"].flatMap((op) =>
      ["tenant-id", "row-id"].map((f) => `errors/policy/${op}-${f}-4097b`),
    );
    refused.push("errors/policy/decrypt-sealed-under-over-bound-context");
    for (const base of [...accepted, ...refused]) {
      for (const suffix of ["", "#async"]) {
        const r = report.results.find((x) => x.id === `${base}${suffix}`);
        expect(r, `${base}${suffix}`).toBeDefined();
        expect(r?.status, `${base}${suffix}`).toBe("pass");
        if (refused.includes(base)) expect(r?.details?.raised, `${base}${suffix}`).toBe("CONTEXT_LENGTH_EXCEEDED");
      }
    }
    for (const f of ["tenant-id", "row-id"]) {
      expect(report.results.find((x) => x.id === `errors/policy/blind-index-${f}-4097b#async`)?.details?.async_route).toBe("companion");
    }
    // Spec §6.1's one exception (suite 0.12.0, 180 vectors): non-envelope input
    // under a 4,097-byte row_id is passed through by decrypt in permissive.
    for (const suffix of ["", "#async"]) {
      const id = `errors/policy/decrypt-pass-through-row-id-4097b-permissive${suffix}`;
      const r = report.results.find((x) => x.id === id);
      expect(r, id).toBeDefined();
      expect(r?.status, id).toBe("pass");
      expect(r?.details?.raised, id).toBeUndefined();
    }
  });

  it("verifies the lone-surrogate refusal on both paths out of band", () => {
    // The errors/ blind_index vectors were all positive controls until suite
    // 0.12.0 added the two CONTEXT_LENGTH_EXCEEDED ones (G14). Until suite
    // 0.8.0 that left the companion's *error* parity with no vector at all;
    // the blind-index/ refuse vectors now carry one condition of it (invalid
    // UTF-8), and this entry and tests/async-companions.test.ts hold the rest
    // of spec §11.1's "the same §9 error for the same condition".
    const ids = report.out_of_band.map((o) => o.id);
    expect(ids).toContain("docs/09/7.1/lone-surrogate-refusal");
    expect(ids).toContain("docs/09/7.1/lone-surrogate-refusal#async");
  });

  it("has no failures and no silent skips", () => {
    expect(report.summary.fail).toBe(0);
    for (const r of report.results) if (r.status === "skipped") expect(r.reason).toBeTruthy();
  });
  it("intermediates agree wherever they were checked", () => {
    for (const r of report.results) {
      const inter = (r.details as { intermediates?: Record<string, string> } | undefined)?.intermediates;
      if (inter) for (const [k, v] of Object.entries(inter)) expect(v, `${r.id} ${k}`).not.toBe("DISAGREE");
    }
  });
});
