/**
 * `verify` (PROCEDURE §8): a census of every row and a sampled decrypt, as
 * Django's `verify.py` does it.
 *
 * Reads only, under a `readonly` client (PROCEDURE §2 item 4): no run row, no
 * lock, no write.
 *
 * - **The shape.** The operator states each covered column's shape: two
 *   columns, naming the legacy column (`--source`), or in place
 *   (`--in-place`). A column whose shape is not stated is verified in place,
 *   and its strict gate is not determinable: nothing read here tells a
 *   two-column table no run has reached from an in-place table of NULLs.
 *   Where the state tables exist, each column verified in place is compared
 *   with the `encrypt` runs whose `config` covers it, those with the latest
 *   `started_at` (all of them, where several share it): if any names a legacy
 *   column, the report warns and that column's strict gate is not
 *   determinable, whatever was stated. With none of the state tables, nothing
 *   is compared, refused or created, and the report says so (§14.6's
 *   precedent).
 * - **The census.** One keyset pass over the table, rate-limited as a run is
 *   (§5.3), classifies every value of every covered column from its stored
 *   bytes, without a key, by §6.2's table: the same `classify` a run's batch
 *   calls, so `verify` and `encrypt` cannot classify a row differently. Each
 *   `current` value is also counted under its `(suite_id, key_id)` from the
 *   core's header accessor (`readHeader`, D-1 in PROCEDURE §11). A
 *   reserved-version value is not an envelope to `isCiphertext`, so it is
 *   `pending` in place, `anomalous` in two columns, and under no key (§8).
 * - **The sample.** `N` rows chosen uniformly at random among the rows the
 *   pass scanned (reservoir sampling, Algorithm R). After the pass, each
 *   sampled row in one read-only transaction of its own: its stored target
 *   values and tenant are read again by key, then its legacy values by the
 *   ordinary read a run takes them with (§6.3 step 1), and each `current`
 *   value is decrypted through the adapter's read path, under the row's
 *   tenant for a tenant-bound column (§5.5). In the two-column shape,
 *   the plaintext is compared with the legacy value as the adapter's write
 *   path converts it (`codec.toBytes`, which the extension's write visitor
 *   encrypts): the value an `encrypt` run would have sealed. The two
 *   renderings are compared byte for byte, not as values (§8).
 *
 * The adapter's read path is a query, so the decrypt reads the value again by
 * key (`findUnique`), as the sample check of §13.5 does (#411). The three
 * reads of a row are one transaction: on Postgres `REPEATABLE READ`, one
 * snapshot; on SQLite a deferred transaction, which reads one snapshot from
 * its first statement. So a value decrypted, the stored bytes it is
 * classified by, and the legacy value it is compared with are the same
 * moment's, which Django's separate statements do not promise. One row per
 * transaction, not a chunk: the comparison is per row, so the snapshot need
 * cover no more, and on SQLite in rollback-journal mode a read transaction
 * holds a SHARED lock that stops every other connection's commit until it
 * ends, so it is kept to one row's reads. These transactions write nothing,
 * so they are the exception to docs/13 §10.4's "every transaction begins
 * with a write".
 *
 * Only counts, codes and header identifiers leave this module: never a value,
 * an envelope or an index value (§9 item 5). A `key_id` is the header's key
 * identifier, which §8 asks the census to report; it is not key material.
 *
 * **Not a snapshot.** The pass runs while the application writes, so its
 * counts are exact only for rows no one wrote during it (§8).
 */

import { readHeader } from "@fieldseal/core";

import { toBytes } from "../codec.ts";
import { tenantScope } from "../context.ts";
import { physicalModel } from "../fieldmap.ts";
import { type Row, selectBatch, selectRows, storedBytes, tenantBytes } from "./cursor.ts";
import type { FrontendClient, TxClient } from "./define.ts";
import { classify, errorCode, isDatabaseError } from "./encrypt.ts";
import { readLegacy, Unreadable } from "./legacy.ts";
import { legacyFieldsToRead, legacyValue, REFUSED } from "./legacytypes.ts";
import type { Limits } from "./limits.ts";
import type { Plan, TargetPlan } from "./plan.ts";
import { BackfillError } from "./procedure.ts";
import { type Clock, monotonicClock, realSleep, type Sleep, TokenBucket } from "./ratelimit.ts";
import { sortedJson } from "./report.ts";
import { delegateName, prismaKey } from "./runner.ts";
import { Reservoir } from "./sample.ts";
import * as state from "./state.ts";

/** PROCEDURE §8's default `N`. */
export const DEFAULT_N = 1000;

export const METHOD =
  "reservoir sampling (Algorithm R) over one keyset pass of the table, uniform among every row the pass scanned";

/** §8: what verify cannot see, said with every report. */
export const VERIFY_LIMITS =
  "verify is not a snapshot: it ran while the application could write, so its counts are exact only for rows no " +
  "one wrote during the pass, and the sample reads each row as it is after the pass (PROCEDURE §8). It reads this " +
  "table only: retiring a key version or a suite needs the census at zero in every " +
  "table and column that key or suite covers, and nothing here sees backups.";

/** §8: the third input of the strict-switch row, said with every report. */
export const VERIFY_PLAINTEXT_READS =
  "The plaintext-read count is the strict switch's third input: the adapter's count, summed over every process " +
  "that reads these columns, at zero over a window you choose. It is per process, and verify cannot see it " +
  "(PROCEDURE §8).";

/** §8, where none of the state tables exists (after §14.6). */
export const VERIFY_NO_STATE_TABLES =
  "No backfill state table exists in this database, so no run was ever recorded here and the shape was compared " +
  "with none: verify refused nothing and created no table (PROCEDURE §8). Tables it cannot see look the same.";

/** One covered column's shape, census and sample (§8). */
export interface ColumnResult {
  readonly column: string;
  readonly column_uuid: string;
  /** The legacy field the operator named, which makes the column's shape two columns, or null: in place. */
  readonly legacy: string | null;
  /**
   * Whether the operator stated the shape: a legacy field named, or the column declared in place. An unstated
   * shape is verified in place and its strict gate is not determinable (§8).
   */
  readonly stated: boolean;
  /**
   * The legacy column the most recent `encrypt` runs covering this column recorded for it (one of them, where
   * several share the latest `started_at`), when it is verified in place: the shape verified may not be the
   * column's, so its strict gate is not determinable (§8).
   */
  recorded_source: string | null;
  // The census, over every row scanned: §6.2's four classes.
  current: number;
  null: number;
  pending: number;
  anomalous: number;
  /** `current` values per `suite_id` and `key_id`, both lowercase hex, keyed `suite_id/key_id`. */
  readonly by_key: Map<string, number>;
  // The sample, over the sampled rows still there when it read them.
  sampled: number;
  sampled_null: number;
  /** Sampled values that are not `current`: not decrypted, and not a mismatch; the census counts them (§8). */
  sampled_not_current: number;
  decrypted: number;
  /** Of `decrypted`, those compared with the legacy value, and those that differed from it. */
  compared: number;
  mismatched: number;
  readonly failed: Record<string, number>;
}

export interface VerifyResult {
  readonly table: string;
  readonly n: number;
  readonly method: string;
  readonly rows_scanned: number;
  readonly rows_sampled: number;
  /** Sampled rows gone by the time the sample read them again: nothing was decrypted or compared for them. */
  readonly rows_gone: number;
  readonly columns: readonly ColumnResult[];
  /** False when none of the state tables exists, so the shape was compared with no earlier run (§8, after §14.6). */
  readonly state_tables: boolean;
}

export interface VerifyOptions {
  /** The covered fields the operator declared in place (§8): with the ones `--source` names, those whose shape is stated. */
  readonly inPlace: readonly string[];
  readonly n: number;
  readonly limits: Limits;
  /** A uniform number in [0, 1). Default `Math.random`: the sample needs uniformity, not secrecy. */
  readonly rng?: () => number;
  readonly clock?: Clock;
  readonly sleep?: Sleep;
  /** Called once, after the pass and before the sample's reads: a test writes rows there (BF-61). */
  readonly afterPass?: () => Promise<void>;
}

export function shapeKnown(c: ColumnResult): boolean {
  return c.stated && c.recorded_source === null;
}

/** The census half of §8's strict-switch row. */
export function censusClean(c: ColumnResult): boolean {
  return c.pending === 0 && c.anomalous === 0;
}

function failedCount(c: ColumnResult): number {
  return Object.values(c.failed).reduce((a, b) => a + b, 0);
}

/** No failure and no mismatch in the sample: the default exit. */
export function sampleClean(result: VerifyResult): boolean {
  return result.columns.every((c) => c.mismatched === 0 && failedCount(c) === 0);
}

/**
 * Every requirement of §8's strict-switch row this command can see, in every covered column: zero `pending` and
 * zero `anomalous`, a clean sample, and a shape stated and not contradicted. The third input, the plaintext-read
 * count, is per process and not visible here.
 */
export function strictGate(result: VerifyResult): boolean {
  return sampleClean(result) && result.columns.every((c) => censusClean(c) && shapeKnown(c));
}

/** §8 over `plan`, a `verify` plan: the shape, the census in one pass, then the sample. */
export async function runVerify(client: FrontendClient, plan: Plan, options: VerifyOptions): Promise<VerifyResult> {
  if (plan.job !== "verify") throw new BackfillError("verify takes a verify plan.");
  const { n, limits } = options;
  if (!Number.isInteger(n) || n < 1) throw new BackfillError("--sample must be at least 1 (PROCEDURE §8).");
  if (client.internals.client.readMode !== "readonly") {
    // Checked again here: the plan's check is of the client it was built with.
    throw new BackfillError("verify runs under a `readonly` client (PROCEDURE §2 item 4).");
  }
  const isCiphertext = (b: Uint8Array): boolean => client.internals.client.isCiphertext(b);
  const results: ColumnResult[] = plan.targets.map((t) => ({
    column: t.decl.field,
    column_uuid: t.columnUuid,
    legacy: t.source?.field ?? null,
    stated: t.source !== null || options.inPlace.includes(t.decl.field),
    recorded_source: null,
    current: 0,
    null: 0,
    pending: 0,
    anomalous: 0,
    by_key: new Map(),
    sampled: 0,
    sampled_null: 0,
    sampled_not_current: 0,
    decrypted: 0,
    compared: 0,
    mismatched: 0,
    failed: {},
  }));
  const tables = await checkShape(client, plan, results);
  const bucket = new TokenBucket(
    limits.rowsPerSecond,
    limits.batchSize,
    options.clock ?? monotonicClock,
    options.sleep ?? realSleep,
  );
  // Only the key is kept: the sample reads the row again (§8).
  const reservoir = new Reservoir<string>(n, options.rng ?? Math.random);
  let scanned = 0;
  let after: string | null = null;
  for (;;) {
    await bucket.take(limits.batchSize);
    const rows = await selectBatch(client.db, plan.spec, { after, limit: limits.batchSize, lock: false });
    for (const row of rows) {
      plan.targets.forEach((target, i) => tally(results[i]!, row, i, target, isCiphertext));
      scanned += 1;
      reservoir.offer(row.key);
    }
    if (rows.length < limits.batchSize) break;
    after = rows[rows.length - 1]!.key;
  }
  await options.afterPass?.();

  let gone = 0;
  const keys = reservoir.items;
  for (const key of keys) {
    await bucket.take(1);
    if (await sampleRow(client, plan, key, results, isCiphertext)) gone += 1;
  }
  return {
    table: plan.modelName,
    n,
    method: METHOD,
    rows_scanned: scanned,
    rows_sampled: keys.length,
    rows_gone: gone,
    columns: results,
    state_tables: tables,
  };
}

/**
 * §8's shape check. Returns false when none of the state tables exists, which is said and not refused (§14.6's
 * precedent); refuses as §3 does when only some exist. Reads only.
 *
 * Per column verified in place: the `encrypt` runs whose `config` covers it, those with the latest `started_at`.
 * `started_at` has one-second resolution, so several runs can share it; §8 takes them all rather than choosing among
 * them, and any that recorded a legacy column makes the shape not determinable. A run that does not cover a column
 * says nothing about it.
 */
async function checkShape(client: FrontendClient, plan: Plan, results: ColumnResult[]): Promise<boolean> {
  const db = client.db;
  if (await state.hasNoTables(db)) return false;
  await state.requireTables(db);
  const runs = await db.query(`SELECT started_at, config FROM ${state.RUNS} WHERE table_uuid = ? AND job = 'encrypt'`, [
    plan.tableUuid,
  ]);
  // Per column_uuid: the latest started_at covering it, and the sources every run at that started_at recorded.
  const latest = new Map<string, { at: string; sources: Set<string> }>();
  for (const run of runs) {
    const at = String(run["started_at"]);
    const config = JSON.parse(String(run["config"])) as { columns?: { column_uuid?: unknown; source?: unknown }[] };
    for (const entry of config.columns ?? []) {
      const uuid = String(entry.column_uuid);
      let seen = latest.get(uuid);
      if (seen === undefined || at > seen.at) {
        seen = { at, sources: new Set() };
        latest.set(uuid, seen);
      } else if (at < seen.at) {
        continue;
      }
      if (entry.source !== null && entry.source !== undefined) seen.sources.add(String(entry.source));
    }
  }
  // `config` names a column by its database name (§4); the report names the model field where one still has it.
  const fields = new Map((physicalModel(plan.model)?.columns ?? []).map((c) => [c.column, c.field]));
  for (const result of results) {
    const seen = latest.get(result.column_uuid);
    if (result.legacy !== null || seen === undefined) continue;
    const recorded = [...seen.sources].sort();
    if (recorded.length > 0) result.recorded_source = fields.get(recorded[0]!) ?? recorded[0]!;
  }
  return true;
}

/** The census of one stored value (§8): its §6.2 class, by the classifier a run uses, and a `current` value's key. */
function tally(
  result: ColumnResult,
  row: Row,
  i: number,
  target: TargetPlan,
  isCiphertext: (bytes: Uint8Array) => boolean,
): void {
  const kind = classify(row, i, target, isCiphertext);
  result[kind] += 1;
  if (kind !== "current") return;
  const blob = storedBytes(row.stored[i]!, target.decl.storage);
  const header = blob === null ? null : readHeader(blob);
  if (header === null) return; // isCiphertext said it is one: not reached
  const key = `${header.suiteId.toString(16).padStart(4, "0")}/${Buffer.from(header.keyId).toString("hex")}`;
  result.by_key.set(key, (result.by_key.get(key) ?? 0) + 1);
}

type Delegate = {
  findMany(args: unknown): Promise<Record<string, unknown>[]>;
  findUnique(args: unknown): Promise<Record<string, unknown> | null>;
};

/** One sampled row, in a read-only transaction of its own (§8). Returns whether it was gone. */
async function sampleRow(
  client: FrontendClient,
  plan: Plan,
  key: string,
  results: ColumnResult[],
  isCiphertext: (bytes: Uint8Array) => boolean,
): Promise<boolean> {
  const postgres = client.db.dialect === "postgres";
  // A legacy column of another type than its field's is not read: its values are failures (#456).
  const names = legacyFieldsToRead(plan.targets);
  return await client.prisma.$transaction(
    async (tx: TxClient) => {
      const delegate = tx[delegateName(plan.modelName)] as Delegate;
      // The stored target values and tenant again, then the legacy values: the value decrypted and the value it is
      // compared with are read together, not hours apart (§8).
      const [row] = await selectRows(client.db.over(tx), plan.spec, [key]);
      if (row === undefined) return true;
      let record: Record<string, unknown> | null = null;
      if (names.length > 0) {
        // The ordinary read a run takes legacy values with (§6.3 step 1), keyed as the run keys them, and the same
        // reader: a legacy value the client cannot convert is a failure in its own column, not the end of the sample.
        const read = await readLegacy(delegate, plan.key.field, [{ text: key, value: prismaKey(plan.key.prismaType, key) }], names);
        record = read.get(key) ?? null;
        if (record === null) return true;
      }
      for (const [i, target] of plan.targets.entries()) {
        await sampleValue(plan, delegate, row, i, target, results[i]!, record, isCiphertext);
      }
      return false;
    },
    {
      // The adapter's own floor, as the sample check of §13.5 takes: one row's reads stay far under it.
      maxWait: 2000,
      timeout: 30_000,
      // One snapshot for the three reads on Postgres; SQLite's deferred transaction reads one snapshot already.
      ...(postgres ? { isolationLevel: "RepeatableRead" } : {}),
    },
  );
}

/** One sampled value: decrypt it if it is `current`, and compare it with its legacy value where one was named. */
async function sampleValue(
  plan: Plan,
  delegate: Delegate,
  row: Row,
  i: number,
  target: TargetPlan,
  result: ColumnResult,
  record: Record<string, unknown> | null,
  isCiphertext: (bytes: Uint8Array) => boolean,
): Promise<void> {
  result.sampled += 1;
  const stored = row.stored[i]!;
  if (stored.cls === "null") {
    result.sampled_null += 1;
    return;
  }
  const blob = storedBytes(stored, target.decl.storage);
  if (blob === null || !isCiphertext(blob)) {
    // The census counts it: a `pending` two-column row is not a mismatch, and there is nothing here to decrypt (§8).
    result.sampled_not_current += 1;
    return;
  }
  const label = `${plan.modelName}.${target.decl.field}`;
  let value: unknown;
  try {
    const read = async (): Promise<unknown> => {
      const found = await delegate.findUnique({
        where: { [plan.key.field]: prismaKey(plan.key.prismaType, row.key) },
        select: { [plan.key.field]: true, [target.decl.field]: true },
      });
      // The same snapshot as the stored bytes just classified, which held an envelope.
      return found?.[target.decl.field] ?? null;
    };
    if (target.decl.tenantBound) {
      const tenant = plan.tenant === null ? null : tenantBytes(plan.tenant.kind, row.tenant);
      if (tenant === null) {
        fail(result, "CONTEXT_UNAVAILABLE");
        return;
      }
      value = await tenantScope(tenant, read);
    } else {
      value = await read();
    }
  } catch (e) {
    if (isDatabaseError(e)) throw e;
    fail(result, errorCode(e));
    return;
  }
  if (value === null) {
    fail(result, "INTERNAL");
    return;
  }
  result.decrypted += 1;
  if (target.source === null) return;
  // §8: a legacy value the read would take as another value is a failure, as `encrypt` records it, and not compared
  // (#435, #456): the comparison would be against the same wrong read the run sealed.
  if (row.legacyRefused[i] === true) {
    fail(result, "RENDERING_REFUSED");
    return;
  }
  if (record === null) {
    // No legacy field was read: every source of this sample is a column of another type than its field's (#456).
    // Its NULL is the select's, which is always read, so a value over a NULL legacy column is the mismatch it is
    // when a well-typed source in the same run reads the record.
    if (row.sourceNull[i] === true) {
      result.compared += 1;
      result.mismatched += 1;
    }
    return;
  }
  let legacy = record[target.source.field];
  // §8: a legacy value the conversion refuses is a failure with its code, not a mismatch (#420).
  if (legacy instanceof Unreadable) {
    fail(result, legacy.code);
    return;
  }
  if (legacy === null || legacy === undefined) {
    // The legacy column is NULL and the target holds a value: they disagree, and there is nothing to convert.
    result.compared += 1;
    result.mismatched += 1;
    return;
  }
  // The strict conversion `encrypt` makes of a `String` legacy value (#456): a text it refuses is a failure, never a
  // comparison.
  legacy = legacyValue(target.source, target.decl.valueType, legacy);
  if (legacy === REFUSED) {
    fail(result, "RENDERING_REFUSED");
    return;
  }
  let same: boolean;
  try {
    // What the extension's write visitor encrypts: the legacy value as the adapter's write path converts it
    // (§6.3 step 2). A refusal is a failure with its code, never a mismatch, and carries no value.
    same = rendersAlike(target, legacy, value, label);
  } catch (e) {
    fail(result, errorCode(e));
    return;
  }
  result.compared += 1;
  if (!same) result.mismatched += 1;
}

/**
 * §8's comparison: the spec §3.6 rendering of the legacy value as the write path converts it, byte for byte against
 * the decrypted value's. Bytes, not values, so that every frontend finds the same mismatches: `-0` and `0` are equal
 * as values and render differently.
 */
export function rendersAlike(target: TargetPlan, legacy: unknown, value: unknown, label: string): boolean {
  return Buffer.from(toBytes(legacy, target.decl, label)).equals(Buffer.from(toBytes(value, target.decl, label)));
}

function fail(result: ColumnResult, code: string): void {
  result.failed[code] = (result.failed[code] ?? 0) + 1;
}

/** §8's exit status: the refusal to exit non-zero with, or null for zero. */
export function verifyVerdict(result: VerifyResult, gate: "strict" | null): string | null {
  if (gate === "strict") {
    // §8's strict-gate mode: non-zero unless every requirement of the strict-switch row verify can see holds. The
    // plaintext-read count, the third input, is not among them, and the report says so. There is no gate for
    // retiring a key or a suite: that needs every table the key covers, which one run cannot see.
    return strictGate(result)
      ? null
      : "verify --gate strict: the strict switch's requirements that verify can see do not hold (PROCEDURE §8).";
  }
  // The default exit (§8): non-zero when the sample has a failure or a mismatch. The census never sets it: which of
  // its counts matter depends on the decision (§8's table), and the report prints them all.
  if (sampleClean(result)) return null;
  const mismatched = result.columns.reduce((a, c) => a + c.mismatched, 0);
  const failed = result.columns.reduce((a, c) => a + failedCount(c), 0);
  return `verify's sample found ${String(mismatched)} mismatch(es) and ${String(failed)} failure(s).`;
}

function byKey(c: ColumnResult): [string, string, number][] {
  return [...c.by_key.entries()]
    .map(([k, n]): [string, string, number] => {
      const [suite = "", key = ""] = k.split("/");
      return [suite, key, n];
    })
    .sort((a, b) => (a[0] + a[1] < b[0] + b[1] ? -1 : a[0] + a[1] > b[0] + b[1] ? 1 : 0));
}

/**
 * §8's report: shape, census and sample, per column, counts only, with Django's wording and JSON members.
 *
 * A `key_id` is the envelope header's key identifier, which §8 asks the census to report by; it is not key material
 * (§9 item 5).
 */
export function verifyLines(result: VerifyResult): string[] {
  const lines = [`verify of ${result.table}: rows scanned ${String(result.rows_scanned)}`];
  const columns: Record<string, unknown>[] = [];
  if (!result.state_tables) lines.push(VERIFY_NO_STATE_TABLES);
  lines.push("shape (per column):");
  for (const c of result.columns) {
    const how =
      c.legacy !== null
        ? `two columns, legacy column ${c.legacy}`
        : c.stated
          ? "in place, as declared with --in-place"
          : "in place, shape not stated";
    lines.push(`  column ${c.column}: verified ${how}`);
    if (!c.stated) {
      lines.push(
        `The shape of column ${c.column} was not stated, so it was verified in place. In the two-column shape a row ` +
          "no run has reached has a NULL target, which counts here as null, and nothing verify reads tells the two " +
          `apart: the strict switch is NOT DETERMINABLE for ${c.column}. State the shape with --source ` +
          `${c.column}=LEGACY_FIELD or --in-place ${c.column} (PROCEDURE §8).`,
      );
    }
    if (c.recorded_source !== null) {
      lines.push(
        `WARNING: column ${c.column} was verified in place, and the most recent encrypt run covering it on this ` +
          `table recorded the legacy column ${c.recorded_source} for it. In the two-column shape a row no run has ` +
          "reached has a NULL target, which counts here as null: the strict switch is NOT DETERMINABLE for " +
          `${c.column}. Run verify again naming the legacy column with --source (PROCEDURE §8).`,
      );
    }
  }
  lines.push("census (every row, from stored bytes, no decrypt; PROCEDURE §6.2's classes, as encrypt classifies):");
  for (const c of result.columns) {
    lines.push(
      `  column ${c.column} (${c.column_uuid}): current ${String(c.current)}, null ${String(c.null)}, pending ` +
        `${String(c.pending)}, anomalous ${String(c.anomalous)}`,
    );
    for (const [suite, key, n] of byKey(c)) lines.push(`    current under suite_id ${suite} key_id ${key}: ${String(n)}`);
  }
  lines.push(
    `sample: N=${String(result.n)}, method: ${result.method}; ${String(result.rows_sampled)} row(s) sampled of ` +
      `${String(result.rows_scanned)}`,
  );
  for (const c of result.columns) {
    let line =
      `  column ${c.column}: ${String(c.sampled)} value(s) sampled; null ${String(c.sampled_null)}, not current ` +
      `${String(c.sampled_not_current)}, decrypted ${String(c.decrypted)}, failed ${String(failedCount(c))}`;
    line +=
      c.legacy === null
        ? "; not compared (no legacy column named)"
        : `; compared with ${c.legacy} ${String(c.compared)}, mismatched ${String(c.mismatched)}`;
    lines.push(line);
    for (const code of Object.keys(c.failed).sort()) lines.push(`    failed with ${code}: ${String(c.failed[code])}`);
    columns.push({
      column: c.column,
      column_uuid: c.column_uuid,
      shape: {
        verified: c.legacy === null ? "in place" : "two columns",
        legacy: c.legacy,
        stated: c.stated,
        recorded_source: c.recorded_source,
        determinable: shapeKnown(c),
      },
      census: {
        current: c.current,
        null: c.null,
        pending: c.pending,
        anomalous: c.anomalous,
        by_key: byKey(c).map(([suite_id, key_id, current]) => ({ suite_id, key_id, current })),
      },
      sample: {
        legacy: c.legacy,
        sampled: c.sampled,
        null: c.sampled_null,
        not_current: c.sampled_not_current,
        decrypted: c.decrypted,
        compared: c.compared,
        mismatched: c.mismatched,
        failed_by_code: c.failed,
      },
    });
  }
  if (result.rows_gone > 0) {
    lines.push(
      `${String(result.rows_gone)} sampled row(s) were deleted before the sample read them again; nothing was ` +
        "decrypted or compared for them.",
    );
  }
  if (result.columns.some((c) => c.mismatched > 0)) {
    lines.push(
      "A mismatch is a value that decrypts to something other than its row's legacy value as the write path " +
        "converts it. The two were read together, in one read-only transaction per sampled row; an application " +
        "that writes the two columns in separate transactions can still leave them apart for a moment: run verify " +
        "again before acting on one.",
    );
  }
  const covered = result.columns.map((c) => c.column).join(", ");
  if (strictGate(result)) {
    lines.push(
      `The strict switch's requirements verify can see hold for ${result.table} (${covered}): no pending or ` +
        "anomalous value in the census, and no failure or mismatch in the sample (PROCEDURE §8). Switching to " +
        "strict (docs/04 §11 step 4) also needs the same result for every encrypted column the client reads, in " +
        "every table, and the plaintext-read count at zero: the read mode is the client's, not a table's or a " +
        "column's.",
    );
  } else {
    const unknown = result.columns.filter((c) => !shapeKnown(c)).map((c) => c.column);
    let why = "pending or anomalous values in the census, or failures or mismatches in the sample";
    if (unknown.length > 0) why += `, or a shape not determinable (${unknown.join(", ")})`;
    lines.push(`NOT ready to switch to strict: ${why}, in the columns above (PROCEDURE §8).`);
  }
  lines.push(VERIFY_PLAINTEXT_READS);
  lines.push(VERIFY_LIMITS);
  lines.push(
    sortedJson({
      table: result.table,
      rows_scanned: result.rows_scanned,
      state_tables: result.state_tables,
      sample: { n: result.n, method: result.method, rows_sampled: result.rows_sampled, rows_gone: result.rows_gone },
      sample_clean: sampleClean(result),
      strict_gate: strictGate(result),
      columns,
    }),
  );
  return lines;
}
