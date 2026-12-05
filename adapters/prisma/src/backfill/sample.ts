/**
 * The sample check of a `reindex` target (PROCEDURE §13.5).
 *
 * Reads only: no run row, no lock, no write, under any read mode. One keyset
 * pass over the table, rate-limited as a run is (§5.3), keeps for each target a
 * uniform random sample of `N` rows among those whose value is an envelope and
 * whose target index value is not NULL (reservoir sampling, Algorithm R). Each
 * sampled row is then read again, in a read-only transaction of its own: its
 * stored value and stored index value as the pass reads them, and its value
 * through the adapter under the row's tenant. The target index is derived by
 * the adapter's own derivation and compared with the stored index value. Only
 * counts leave this module: never a value, an envelope or an index value (§9
 * item 5).
 *
 * The second read is the way §13.5 allows a frontend that cannot derive from
 * the bytes its pass selected (#411): the adapter's read path is a query, so
 * the value, the stored index value and the tenant are read again together,
 * by key, in one snapshot, never the value now beside an index value read
 * earlier. A sampled row that changed in between so that it is no longer
 * eligible, or that was deleted, is counted as `gone` and not compared.
 *
 * The pass also counts the envelopes, whatever their target index value, so a
 * column whose envelopes have no target index value yet, which fails the
 * check, reads apart from one with no envelope, which passes it (#411).
 *
 * These transactions write nothing, so they are the exception to docs/13
 * §10.4's "every transaction begins with a write": that rule is about a
 * transaction that writes later, which on SQLite must hold the write lock from
 * its first statement.
 */

import { tenantScope } from "../context.ts";
import { type Row, selectBatch, selectRow, tenantBytes } from "./cursor.ts";
import type { FrontendClient, TxClient } from "./define.ts";
import { errorCode, isDatabaseError } from "./encrypt.ts";
import type { Limits } from "./limits.ts";
import type { Plan, TargetPlan } from "./plan.ts";
import { BackfillError } from "./procedure.ts";
import { type Clock, monotonicClock, realSleep, type Sleep, TokenBucket } from "./ratelimit.ts";
import { classifyIndex, derive, indexBytes, sampleEligible } from "./reindex.ts";
import { sortedJson } from "./report.ts";
import { delegateName, prismaKey } from "./runner.ts";

/** PROCEDURE §13.5's default `N`. */
export const DEFAULT_N = 1000;

export const METHOD =
  "reservoir sampling (Algorithm R) over one keyset pass of the table, uniform among the rows whose value is an " +
  "envelope and whose target index value is not NULL";

/** One target's counts (§13.5). */
export interface TargetResult {
  readonly column: string;
  readonly index_id: string;
  /** Rows whose value is an envelope, seen in the pass, whatever their target index value. */
  envelopes: number;
  /** Rows the sample could be drawn from, seen in the pass. */
  eligible: number;
  sampled: number;
  matched: number;
  mismatched: number;
  failed: Record<string, number>;
  /** Sampled rows no longer eligible, or deleted, when read again: not compared. */
  gone: number;
}

export interface SampleResult {
  readonly n: number;
  readonly method: string;
  readonly rows_scanned: number;
  readonly targets: readonly TargetResult[];
}

export interface SampleOptions {
  /** A uniform number in [0, 1). Default `Math.random`: the sample needs uniformity, not secrecy. */
  readonly rng?: () => number;
  readonly clock?: Clock;
  readonly sleep?: Sleep;
  /** Called once, after the pass and before the second reads: a test changes rows there (BF-66). */
  readonly afterPass?: () => Promise<void>;
}

/**
 * Algorithm R: after `offer` has seen `seen` items, `items` holds `min(n, seen)` of them, each item seen being in it
 * with probability `n / seen` (§13.5's "chosen uniformly at random").
 */
export class Reservoir<T> {
  readonly items: T[] = [];
  seen = 0;
  readonly n: number;
  readonly rng: () => number;
  constructor(n: number, rng: () => number) {
    this.n = n;
    this.rng = rng;
  }

  offer(item: T): void {
    this.seen += 1;
    if (this.items.length < this.n) {
      this.items.push(item);
      return;
    }
    const j = Math.floor(this.rng() * this.seen);
    if (j < this.n) this.items[j] = item;
  }
}

/** §13.5 over `plan`, a `reindex` plan built with `check`. */
export async function runSample(
  client: FrontendClient,
  plan: Plan,
  n: number,
  limits: Limits,
  options: SampleOptions = {},
): Promise<SampleResult> {
  if (plan.job !== "reindex") throw new BackfillError("the sample check is a check of a reindex target.");
  if (!Number.isInteger(n) || n < 1) throw new BackfillError("--sample must be at least 1 (PROCEDURE §13.5).");
  const rng = options.rng ?? Math.random;
  const bucket = new TokenBucket(
    limits.rowsPerSecond,
    limits.batchSize,
    options.clock ?? monotonicClock,
    options.sleep ?? realSleep,
  );
  const isCiphertext = (b: Uint8Array): boolean => client.internals.client.isCiphertext(b);
  const results: TargetResult[] = plan.targets.map((t) => ({
    column: t.decl.field,
    index_id: t.target!.decl.indexId,
    envelopes: 0,
    eligible: 0,
    sampled: 0,
    matched: 0,
    mismatched: 0,
    failed: {},
    gone: 0,
  }));
  const reservoirs = plan.targets.map(() => new Reservoir<Row>(n, rng));
  let scanned = 0;
  let after: string | null = null;
  for (;;) {
    await bucket.take(limits.batchSize);
    const rows = await selectBatch(client.db, plan.spec, { after, limit: limits.batchSize, lock: false });
    for (const row of rows) {
      plan.targets.forEach((target, i) => {
        const cls = classifyIndex(row, i, target, isCiphertext);
        if (cls !== "current" && cls !== "pending") return;
        results[i]!.envelopes += 1;
        if (cls !== "current") return;
        results[i]!.eligible += 1;
        reservoirs[i]!.offer(row);
      });
    }
    scanned += rows.length;
    if (rows.length < limits.batchSize) break;
    after = rows[rows.length - 1]!.key;
  }
  await options.afterPass?.();

  for (const [i, target] of plan.targets.entries()) {
    const result = results[i]!;
    for (const row of reservoirs[i]!.items) {
      await bucket.take(1);
      const outcome = await compare(client, plan, row.key, i, target, isCiphertext);
      if (outcome === "gone") {
        result.gone += 1;
        continue;
      }
      result.sampled += 1;
      if (outcome === "matched") result.matched += 1;
      else if (outcome === "mismatched") result.mismatched += 1;
      else result.failed[outcome] = (result.failed[outcome] ?? 0) + 1;
    }
  }
  return { n, method: METHOD, rows_scanned: scanned, targets: results };
}

/** `matched`, `mismatched`, `gone`, or the failure's error code (§7.4). A database error ends the check. */
async function compare(
  client: FrontendClient,
  plan: Plan,
  key: string,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): Promise<string> {
  const postgres = client.db.dialect === "postgres";
  return await client.prisma.$transaction(
    async (tx: TxClient) => {
      const row = await selectRow(client.db.over(tx), plan.spec, key);
      if (row === null || !sampleEligible(row, i, target, isCiphertext)) return "gone";
      try {
        if (!target.decl.tenantBound) return await deriveAndCompare(client, plan, tx, row, i, target);
        const tenant = plan.tenant === null ? null : tenantBytes(plan.tenant.kind, row.tenant);
        if (tenant === null) return "CONTEXT_UNAVAILABLE";
        let outcome = "INTERNAL";
        await tenantScope(tenant, async () => {
          outcome = await deriveAndCompare(client, plan, tx, row, i, target);
        });
        return outcome;
      } catch (e) {
        if (isDatabaseError(e)) throw e;
        return errorCode(e);
      }
    },
    {
      maxWait: 2000,
      timeout: 30_000,
      // One snapshot for both reads on Postgres; SQLite's deferred transaction reads one snapshot already.
      ...(postgres ? { isolationLevel: "RepeatableRead" } : {}),
    },
  );
}

async function deriveAndCompare(
  client: FrontendClient,
  plan: Plan,
  tx: TxClient,
  row: Row,
  i: number,
  target: TargetPlan,
): Promise<string> {
  const delegate = tx[delegateName(plan.modelName)] as {
    findUnique(args: unknown): Promise<Record<string, unknown> | null>;
  };
  const found = await delegate.findUnique({
    where: { [plan.key.field]: prismaKey(plan.key.prismaType, row.key) },
    select: { [plan.key.field]: true, [target.decl.field]: true },
  });
  if (found === null) return "gone";
  const value = found[target.decl.field];
  if (value === null || value === undefined) return "INTERNAL";
  const derived = derive(client.internals, plan, target, value);
  const stored = indexBytes(row.index[i] ?? null);
  return stored !== null && Buffer.from(stored).equals(Buffer.from(derived)) ? "matched" : "mismatched";
}

/**
 * Whether a target's column holds envelopes and the check compared none of its rows: none has a value in the
 * target index, or every sampled row was gone. It proves nothing, and is not a pass (§13.5).
 */
export function comparedNothing(t: TargetResult): boolean {
  return t.envelopes > 0 && t.sampled === 0;
}

/**
 * §13.5's exit status: the refusal a script gating §13.4's switch stops on, or
 * null for a pass. A mismatch, a failure, or a target whose column holds
 * envelopes and that compared none, is not a pass; a target whose column holds
 * no envelope is one, since switching it loses no lookup.
 */
export function sampleVerdict(result: SampleResult): string | null {
  const mismatched = result.targets.reduce((a, t) => a + t.mismatched, 0);
  const failed = result.targets.reduce((a, t) => a + Object.values(t.failed).reduce((x, y) => x + y, 0), 0);
  if (mismatched > 0 || failed > 0) {
    return `the sample check found ${String(mismatched)} mismatch(es) and ${String(failed)} failure(s); do not switch to the index.`;
  }
  const nothing = result.targets.filter(comparedNothing);
  if (nothing.some((t) => t.eligible === 0)) {
    return (
      "the sample check found envelopes with no value in the target index, so it compared nothing and proves " +
      "nothing; run reindex first, and do not switch to the index on it."
    );
  }
  if (nothing.length > 0) {
    return (
      "the sample check compared no row of a target that has eligible rows, every sampled row being gone, so it " +
      "proves nothing; run the check again, and do not switch to the index on it."
    );
  }
  return null;
}

/** §13.5's report: per target, counts only, with the method and N. */
export function sampleLines(result: SampleResult): string[] {
  const lines = [`sample check: N=${String(result.n)}, method: ${result.method}`, `rows scanned ${String(result.rows_scanned)}`];
  const targets: Record<string, unknown>[] = [];
  for (const t of result.targets) {
    const failed = Object.values(t.failed).reduce((a, b) => a + b, 0);
    lines.push(
      `  ${t.column} -> ${t.index_id}: sampled ${String(t.sampled)} of ${String(t.eligible)} eligible, over ` +
        `${String(t.envelopes)} envelope(s); matched ${String(t.matched)}, mismatched ${String(t.mismatched)}, ` +
        `failed ${String(failed)}, gone ${String(t.gone)}`,
    );
    for (const code of Object.keys(t.failed).sort()) lines.push(`    failed with ${code}: ${String(t.failed[code])}`);
    if (t.gone > 0) {
      lines.push(
        `    ${String(t.gone)} sampled row(s) changed or were deleted after the pass, so they were not compared.`,
      );
    }
    if (t.envelopes === 0) {
      lines.push("    the column holds no envelope, so there is nothing to compare: switching it to the index loses no lookup.");
    } else if (t.eligible === 0) {
      lines.push(
        `    the column holds envelopes and none has a value in ${t.index_id}, so nothing was sampled: this proves ` +
          "nothing about the index. Run reindex first.",
      );
    } else if (comparedNothing(t)) {
      lines.push(
        `    every sampled row changed or was deleted after the pass, so nothing was compared: this proves nothing ` +
          "about the index. Run the check again.",
      );
    }
    targets.push({
      column: t.column,
      index_id: t.index_id,
      envelopes: t.envelopes,
      eligible: t.eligible,
      sampled: t.sampled,
      matched: t.matched,
      mismatched: t.mismatched,
      failed_by_code: t.failed,
      gone: t.gone,
    });
  }
  if (result.targets.some((t) => t.mismatched > 0)) {
    lines.push(
      "A mismatch is a row whose stored index value is not what the adapter derives now. Find the cause before " +
        "the switch, then clear the target index column outside the tool and run reindex again, or declare the " +
        "index again under another index_id (PROCEDURE §13.5).",
    );
  }
  lines.push(sortedJson({ n: result.n, method: result.method, rows_scanned: result.rows_scanned, targets }));
  return lines;
}
