/**
 * The final report's per-process batch figures (PROCEDURE §9 item 4): the smallest and largest batch and the longest
 * hold. The runner kept every batch's size in a list and spread it into `Math.min`, which throws a `RangeError` past
 * the engine's argument limit (about 125,000 on V8), after the last batch had committed the run `complete` (#479).
 * `BatchStats` keeps running values instead, so its memory and its cost at the end do not grow with the run.
 */

import { describe, expect, it } from "vitest";

import { BatchStats } from "../src/backfill/runner.ts";

describe("BatchStats (#479)", () => {
  it("reports nothing when no batch committed", () => {
    const stats = new BatchStats();
    expect(stats.count).toBe(0);
    expect(stats.min).toBeNull();
    expect(stats.max).toBeNull();
    expect(stats.maxHold).toBeNull();
  });

  it("keeps the smallest and largest batch and the longest hold", () => {
    const stats = new BatchStats();
    stats.add(16, 0.25);
    stats.add(3, 1.5);
    stats.add(200, 0.75);
    stats.add(1, 0.5);
    expect(stats.count).toBe(4);
    expect(stats.min).toBe(1);
    expect(stats.max).toBe(200);
    expect(stats.maxHold).toBe(1.5);
  });

  it("reports one batch as both the smallest and the largest", () => {
    const stats = new BatchStats();
    stats.add(7, 0);
    expect(stats.min).toBe(7);
    expect(stats.max).toBe(7);
    expect(stats.maxHold).toBe(0);
  });

  it("handles a million one-row batches, far past the engine's argument limit", () => {
    // The run in #479 crashed at 130,000 one-row batches. A million is well past any V8 argument limit, so a
    // `Math.min(...sizes)` anywhere on this path would throw here.
    const batches = 1_000_000;
    const stats = new BatchStats();
    for (let i = 0; i < batches; i++) stats.add(i === 500_000 ? 2 : 1, i === 999_999 ? 0.9 : 0.001);
    expect(stats.count).toBe(batches);
    expect(stats.min).toBe(1);
    expect(stats.max).toBe(2);
    expect(stats.maxHold).toBe(0.9);
  });
});
