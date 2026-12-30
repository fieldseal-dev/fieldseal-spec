/**
 * Fixtures for the backfill frontend's tests (docs/13 §10.5): a configuration
 * the way a user writes one, the state tables, rows planted as a legacy
 * deployment left them, and a fake clock.
 *
 * The frontend builds its own client from `definition()`; the tests read back
 * through an application client (`makeClient`, with its own tenant binding) and
 * plant state through the base client, bypassing the extension.
 */

import { defineBackfill } from "../src/backfill/index.ts";
import { digest, serialize, type Doc } from "../src/backfill/config.ts";
import { Db } from "../src/backfill/db.ts";
import { buildClient } from "../src/backfill/define.ts";
import { buildPlan, type PlanInput } from "../src/backfill/plan.ts";
import { PROCEDURE_VERSION } from "../src/backfill/procedure.ts";
import * as state from "../src/backfill/state.ts";
import { PrismaClient } from "./fixture/generated/prisma/client.ts";
import { fieldsealFieldMap } from "./fixture/generated/fieldseal-map.ts";
import type { FieldMap } from "../src/fieldmap.ts";
import type { FieldsealExtensionOptions } from "../src/index.ts";
import type { RunEnv } from "../src/backfill/cli.ts";
import { BACKEND, driverAdapter, keyProvider, ph, SUITE } from "./helpers.ts";

export const STATE_TABLES = [
  "fieldseal_backfill_columns",
  "fieldseal_backfill_failures",
  "fieldseal_backfill_runs",
] as const;

/** The options a user passes to `fieldsealExtension`, as the fixture's other tests build them. */
export function extensionOptions(
  overrides: Partial<FieldsealExtensionOptions> = {},
): FieldsealExtensionOptions {
  return {
    fieldMap: fieldsealFieldMap,
    keyProvider: keyProvider(),
    allowedSuites: [SUITE],
    writeSuite: SUITE,
    armProvisionalSuites: true,
    readMode: "permissive",
    unindexableOverride: [
      {
        model: "Person",
        field: "legalName",
        reason: "Fixture: exercises the bucket path.",
        approvedBy: "adapters/prisma test fixture",
        date: "2026-08-27",
      },
    ],
    onWarning: () => {},
    ...overrides,
  };
}

/** A fresh base client with its driver adapter: what a user's configuration returns. */
export function baseClient(): PrismaClient {
  return new PrismaClient({ adapter: driverAdapter() } as never) as unknown as PrismaClient;
}

/**
 * A configuration module's default export. `tenant` and `strictRaw` are given as a
 * user might give them, so a test can see the frontend override both.
 */
export function definition(overrides: Partial<FieldsealExtensionOptions> = {}, map?: FieldMap) {
  return defineBackfill(() => ({
    prisma: baseClient(),
    extension: extensionOptions({ ...(map === undefined ? {} : { fieldMap: map }), ...overrides }),
  }));
}

export interface Output {
  readonly out: string[];
  readonly err: string[];
  /** Everything, in order. */
  readonly all: () => string;
}

export function capture(): Output & Pick<RunEnv, "stdout" | "stderr"> {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    stdout: (l) => void out.push(l),
    stderr: (l) => void err.push(l),
    all: () => [...out, ...err].join("\n"),
  };
}

/** The JSON report line a run prints last. */
export function reportOf(out: readonly string[]): Record<string, any> {
  const line = [...out].reverse().find((l) => l.startsWith("{"));
  if (line === undefined) throw new Error(`no JSON report in:\n${out.join("\n")}`);
  return JSON.parse(line) as Record<string, any>;
}

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g;

/**
 * `text` with every UUID replaced by `<uuid>`, for a BF-16 search (#534). A run id is a random UUID the tool makes up,
 * and so is the key of a fixture row made with `@default(uuid())`; neither carries a value. A 15-bit index value is two
 * bytes, and its four hex digits turn up inside a random UUID by chance (seen: `0a0b` inside a run id), so a search
 * over text that still holds UUIDs fails at random. Django's `assert_no_leak` takes run ids out the same way.
 */
export function withoutUuids(text: string): string {
  return text.replace(UUID, "<uuid>");
}

/**
 * `text` with every time and rate a run measured taken out, in the lines and in the JSON report. They differ on every
 * run, so a search for a short number (`12.5`) can meet one by chance: three rows in 0.24 s are 12.5 rows a second.
 */
export function withoutMeasured(text: string): string {
  return text
    .replace(/"(\w*seconds|rows_per_second)": \d[\d.e+-]*/g, '"$1": <measured>')
    .replace(/\b\d[\d.e+-]* (s|rows\/s)\b/g, "<measured> $1");
}

export function runIdOf(out: readonly string[]): string {
  const m = /^run ([0-9a-f-]{36}): job /.exec(out.find((l) => l.startsWith("run ") && l.includes(": job ")) ?? "");
  if (m?.[1] === undefined) throw new Error(`no run id in:\n${out.join("\n")}`);
  return m[1];
}

/** A fake clock that only moves when told to, and whose sleep advances it. */
export class FakeTime {
  now = 0;
  clock = (): number => this.now;
  sleep = async (seconds: number): Promise<void> => {
    this.now += Math.max(0, seconds);
  };
  readonly sleeps: number[] = [];
  /** A sleep that is also recorded. */
  recordingSleep = async (seconds: number): Promise<void> => {
    this.sleeps.push(seconds);
    await this.sleep(seconds);
  };
}

/** The error a killed process stands for: not a database error, and not the frontend's. */
export class Kill extends Error {
  constructor() {
    super("killed");
    this.name = "Kill";
  }
}

/** A database error as Prisma raises one: what the frontend retries (docs/13 §10.4). */
export function databaseError(code = "P2028"): Error {
  return Object.assign(new Error("Transaction API error"), { name: "PrismaClientKnownRequestError", code });
}

export async function dropStateTables(base: PrismaClient): Promise<void> {
  for (const t of STATE_TABLES) await base.$executeRawUnsafe(`DROP TABLE IF EXISTS "${t}"`);
}

/** The tables the backfill tests plant rows in on the shared fixture database. */
const PLANTED_TABLES = ["ledger_rows", "text_keyed", "bin_tenant", "uuid_keyed", "pair_rows", "Rebuild", "reindex_rows", "verified_rows", "priced_rows", "typed_rows", "mistyped_rows", "texted_rows"] as const;

/**
 * Leave the shared fixture database as the fixture build made it: the state tables dropped and every table a test
 * plants rows in empty. Each test file that plants rows calls it when it ends, so that the next file (and a copy of
 * the database, `freshDatabase`) does not inherit them.
 */
export async function resetFixture(base: PrismaClient): Promise<void> {
  await dropStateTables(base);
  for (const t of PLANTED_TABLES) await base.$executeRawUnsafe(`DELETE FROM "${t}"`);
}

export async function emptyLedger(base: PrismaClient): Promise<void> {
  await base.$executeRawUnsafe(`DELETE FROM "ledger_rows"`);
}

export interface LedgerSeed {
  readonly seq: bigint;
  readonly orgId: number | null;
  /** The legacy plaintext columns. */
  readonly legacyMemo?: string | null;
  readonly legacyTag?: string | null;
  /** The target columns as a legacy in-place deployment left them: plaintext. */
  readonly memo?: string | Uint8Array | null;
  readonly tag?: string | null;
}

/** Plant a Ledger row exactly as given, bypassing the extension. */
export async function plantLedger(base: PrismaClient, rows: readonly LedgerSeed[]): Promise<void> {
  for (const r of rows) {
    await base.$executeRawUnsafe(
      `INSERT INTO "ledger_rows" ("seq", "org_id", "memo", "tag", "legacy_memo", "legacy_tag") ` +
        `VALUES (${ph(1)}, ${ph(2)}, ${ph(3)}, ${ph(4)}, ${ph(5)}, ${ph(6)})`,
      r.seq,
      r.orgId,
      r.memo === undefined || r.memo === null ? null : typeof r.memo === "string" ? Buffer.from(r.memo, "utf8") : Buffer.from(r.memo),
      r.tag ?? null,
      r.legacyMemo ?? null,
      r.legacyTag ?? null,
    );
  }
}

/** Every stored column of the Ledger, as the database holds it, by key. */
export async function rawLedger(base: PrismaClient): Promise<Map<string, Record<string, unknown>>> {
  const rows = await base.$queryRawUnsafe<Record<string, unknown>[]>(
    `SELECT CAST("seq" AS TEXT) AS k, "memo", "memoBidx", "tag" FROM "ledger_rows" ORDER BY "seq"`,
  );
  return new Map(rows.map((r) => [String(r["k"]), r]));
}

/** Two stored rows are the same bytes. */
export function sameStored(a: Record<string, unknown> | undefined, b: Record<string, unknown> | undefined): boolean {
  const norm = (v: unknown): string =>
    v instanceof Uint8Array ? `b:${Buffer.from(v).toString("hex")}` : v === null ? "null" : `s:${String(v)}`;
  if (a === undefined || b === undefined) return false;
  return Object.keys(a).every((k) => norm(a[k]) === norm(b[k]));
}

// -- state planted directly, and maps patched, for the comparisons with earlier runs ---------------------------------


type Model = FieldMap["models"][number];

/** `map` with `model` replaced by `change(model)`. */
export function patchMap(map: FieldMap, model: string, change: (m: Model) => Model): FieldMap {
  return { ...map, models: map.models.map((m) => (m.model === model ? change(m) : m)) } as FieldMap;
}

export function columnHex(map: FieldMap, model: string, field: string): string {
  const e = map.models.find((m) => m.model === model)!.encrypted.find((c) => c.field === field)!;
  return e.columnUuid.replaceAll("-", "");
}

/** A raw-SQL handle on `base`, in the leg's dialect. */
export function dbOf(base: PrismaClient): Db {
  return new Db(base as unknown as ConstructorParameters<typeof Db>[0], BACKEND);
}

/** The configuration document `encrypt` (or `input.job`) would record for `input`, from the live declarations. */
export async function liveConfig(
  def: ReturnType<typeof definition>,
  input: Partial<PlanInput> & { model: string },
): Promise<Doc> {
  const client = await buildClient(await def.build({ job: input.job ?? "encrypt" }));
  try {
    const plan = await buildPlan(client.internals, client.db, {
      columns: null,
      sources: {},
      inPlace: [],
      tenant: null,
      ...input,
    });
    return JSON.parse(plan.configText) as Doc;
  } finally {
    await client.close();
  }
}

/** A terminal run's state, planted: `written` values per column hex. */
export async function plantRun(
  base: PrismaClient,
  document: Doc,
  written: Record<string, number>,
  options: { job?: string; status?: string; failed?: number; version?: number; table?: string; at?: string } = {},
): Promise<string> {
  const text = serialize(document);
  const at = options.at ?? state.now();
  const total = Object.values(written).reduce((a, b) => a + b, 0);
  const status = options.status ?? "complete";
  const run: state.Run = {
    run_id: crypto.randomUUID(),
    procedure_version: options.version ?? PROCEDURE_VERSION,
    job: options.job ?? "encrypt",
    table_uuid: String(document["table_uuid"]),
    running_table_uuid: null,
    table_name: options.table ?? "planted",
    config_hash: digest(text),
    config: text,
    status,
    batch_seq: 1,
    cursor_value: null,
    rows_scanned: total,
    values_written: total,
    values_current: 0,
    values_null: 0,
    values_anomalous: 0,
    values_failed: options.failed ?? 0,
    started_at: at,
    updated_at: at,
    completed_at: status === "complete" ? at : null,
    frontend: "test",
  };
  const db = dbOf(base);
  await state.insertRun(db, run, Object.keys(written));
  for (const [uuidHex, n] of Object.entries(written)) {
    await db.execute(
      `UPDATE ${state.COLUMNS} SET values_written = ?, values_failed = ? WHERE run_id = ? AND column_uuid = ?`,
      [n, options.failed ?? 0, run.run_id, uuidHex],
    );
  }
  return run.run_id;
}

/** The run row and the column rows, for "no run row or column rows remain" and "nothing moved". */
export async function stateCounts(base: PrismaClient): Promise<{ runs: number; columns: number }> {
  const db = dbOf(base);
  const runs = await db.query(`SELECT COUNT(*) AS n FROM ${state.RUNS}`);
  const columns = await db.query(`SELECT COUNT(*) AS n FROM ${state.COLUMNS}`);
  return { runs: Number(runs[0]!["n"]), columns: Number(columns[0]!["n"]) };
}

/** Rewrite a stored run's `config` (and its hash), as an earlier frontend or an earlier declaration would have left it. */
export async function rewriteConfig(base: PrismaClient, runId: string, change: (doc: Doc) => void): Promise<void> {
  const db = dbOf(base);
  const rows = await db.query(`SELECT config FROM ${state.RUNS} WHERE run_id = ?`, [runId]);
  const doc = JSON.parse(String(rows[0]!["config"])) as Doc;
  change(doc);
  const text = serialize(doc);
  await db.execute(`UPDATE ${state.RUNS} SET config = ?, config_hash = ? WHERE run_id = ?`, [text, digest(text), runId]);
}

/**
 * BF-16 over `typed_rows`: which of `plain`, and of the envelopes its encrypted columns hold (as hex, base64 and
 * base64url), appear in `text` or in any state table. Empty when nothing leaked.
 */
export async function typedLeaks(base: PrismaClient, text: string, plain: readonly string[]): Promise<string[]> {
  const needles = [...plain];
  const rows = await base.$queryRawUnsafe<Record<string, unknown>[]>(`SELECT "num", "big", "flag", "ratio", "at" FROM "typed_rows"`);
  for (const row of rows) {
    for (const v of Object.values(row)) {
      if (!(v instanceof Uint8Array)) continue;
      const b = Buffer.from(v);
      needles.push(b.toString("hex"), b.toString("base64"), b.toString("base64url"));
    }
  }
  const tables: unknown[] = [];
  for (const t of STATE_TABLES) tables.push(await base.$queryRawUnsafe(`SELECT * FROM "${t}"`));
  const dump = JSON.stringify(tables, (_k, v: unknown) =>
    typeof v === "bigint" ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v,
  );
  const haystack = withoutUuids(`${text}\n${dump}`);
  return [...new Set(needles.filter((n) => haystack.includes(n)))];
}
