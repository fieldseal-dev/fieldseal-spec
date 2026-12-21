/**
 * The subcommands and flags of `fieldseal-prisma-backfill` (docs/13 §10.1), with
 * Django's spelling and Django's refusals, and the loading of the user's
 * configuration module (§10.2).
 */

import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { atGate, runCheck } from "./clear.ts";
import { buildPlan, planFor, type Plan } from "./plan.ts";
import { tableHasRows } from "./cursor.ts";
import {
  type BackfillDefinition,
  type BackfillJob,
  buildClient,
  type FrontendClient,
  isDefinition,
} from "./define.ts";
import { type Hooks, limits as makeLimits, type Limits } from "./limits.ts";
import { BackfillError } from "./procedure.ts";
import type { Clock, Sleep } from "./ratelimit.ts";
import * as report from "./report.ts";
import { Runner } from "./runner.ts";
import { DEFAULT_N, runSample, sampleLines, sampleVerdict } from "./sample.ts";
import { newRun } from "./start.ts";
import { DEFAULT_N as VERIFY_N, runVerify, verifyLines, verifyVerdict } from "./verify.ts";
import * as state from "./state.ts";

export const DEFAULT_CONFIG = "./fieldseal.backfill.ts";

const COMMANDS = ["init", "encrypt", "rotate", "reindex", "clear", "verify", "resume", "abandon"] as const;
type Command = (typeof COMMANDS)[number];

const LIMIT_OPTIONS = {
  "batch-size": { type: "string" },
  "batch-seconds": { type: "string" },
  "rows-per-second": { type: "string" },
  "max-failures": { type: "string" },
  "sqlite-yield": { type: "string" },
} as const;

const OPTIONS = {
  init: {},
  encrypt: {
    columns: { type: "string" },
    source: { type: "string", multiple: true },
    "in-place": { type: "string", multiple: true },
    tenant: { type: "string" },
    "acknowledge-preexisting-backups": { type: "boolean" },
    "acknowledge-in-place-conversion": { type: "boolean" },
    ...LIMIT_OPTIONS,
  },
  rotate: {
    columns: { type: "string" },
    tenant: { type: "string" },
    ...LIMIT_OPTIONS,
  },
  clear: {
    columns: { type: "string" },
    tenant: { type: "string" },
    scope: { type: "string" },
    "scope-hex": { type: "string" },
    "all-rows": { type: "boolean" },
    "acknowledge-lookups-end": { type: "boolean" },
    check: { type: "boolean" },
    ...LIMIT_OPTIONS,
  },
  reindex: {
    target: { type: "string", multiple: true },
    tenant: { type: "string" },
    check: { type: "boolean" },
    sample: { type: "string" },
    ...LIMIT_OPTIONS,
  },
  verify: {
    columns: { type: "string" },
    source: { type: "string", multiple: true },
    "in-place": { type: "string", multiple: true },
    tenant: { type: "string" },
    sample: { type: "string" },
    gate: { type: "string" },
    // `verify` records nothing, never stops on a value, and reads each sampled row in a read-only transaction of
    // its own (PROCEDURE §8): it has neither --max-failures nor --sqlite-yield, as Django's has not, and no
    // --batch-seconds, which would set nothing but a transaction timeout.
    "batch-size": { type: "string" },
    "rows-per-second": { type: "string" },
  },
  resume: { scope: { type: "string" }, "scope-hex": { type: "string" }, ...LIMIT_OPTIONS },
  abandon: {},
} as const;

export const USAGE = `\
usage: fieldseal-prisma-backfill [--config PATH] SUBCOMMAND ...

  init                         create the state tables that are missing (PROCEDURE §3)
  encrypt MODEL                start a new encrypt run over one model
      [--columns FIELD[,FIELD...]] [--source FIELD=LEGACY_FIELD]... [--in-place FIELD[,FIELD...]]...
      [--tenant FIELD] [--acknowledge-preexisting-backups] [--acknowledge-in-place-conversion]
  rotate MODEL                 start a new rotate run: re-encrypt every envelope not under the write key (PROCEDURE §7)
      [--columns FIELD[,FIELD...]] [--tenant FIELD]
  reindex MODEL                start a new reindex run: fill a building index over envelopes (PROCEDURE §13)
      --target FIELD=INDEX_ID... [--tenant FIELD]
      [--check [--sample N]]   instead, the sample check (§13.5): writes nothing, not even a run row
  clear MODEL                  start a new clear run: set one scope's blind-index values to NULL (PROCEDURE §14)
      [--columns FIELD[,FIELD...]] (--tenant FIELD (--scope VALUE | --scope-hex HEX) | --all-rows)
      --acknowledge-lookups-end
      [--check]                instead, the check (§14.5): counts what the scope's rows still hold; writes nothing,
                               not even a run row, and exits non-zero unless the scope is at the gate
  verify MODEL                 count every value by class and by key, and decrypt a sample (PROCEDURE §8); reads
                               only, under a readonly client, and writes nothing, not even a run row
      [--columns FIELD[,FIELD...]] [--source FIELD=LEGACY_FIELD]... [--in-place FIELD[,FIELD...]]...
      [--tenant FIELD] [--sample N] [--gate strict]
  resume RUN_ID                continue a run from its stored cursor
      [--scope VALUE | --scope-hex HEX]  a clear run's tenant, again; it must be the run's own (§14.2)
  abandon RUN_ID               mark a running run abandoned, releasing its table

  limits (encrypt, rotate, reindex, clear, resume): [--batch-size N] [--batch-seconds S] [--rows-per-second R]
      [--max-failures N] [--sqlite-yield S]
  limits (verify): [--batch-size N] [--rows-per-second R]

  --config PATH                the configuration module (default ${DEFAULT_CONFIG})`;

/** What a caller of `runBackfill` can replace: for a test, or for a user who cannot load a module. */
export interface RunEnv {
  /** Where lines go. Default: the process's stdout and stderr. */
  readonly stdout?: (line: string) => void;
  readonly stderr?: (line: string) => void;
  /** A definition to use instead of importing `--config`. */
  readonly definition?: BackfillDefinition;
  /** The directory a relative `--config` is resolved against. Default: the process's. */
  readonly cwd?: string;
  readonly clock?: Clock;
  readonly sleep?: Sleep;
  readonly hooks?: Hooks;
  /** The sample check's random source (§13.5), for a test. */
  readonly rng?: () => number;
  /** Called between the sample check's pass and its second reads (§13.5), for a test that changes rows there (BF-66). */
  readonly afterSamplePass?: () => Promise<void>;
  /** Called between `verify`'s pass and its sample (§8), for a test that writes rows there (BF-61). */
  readonly afterVerifyPass?: () => Promise<void>;
}

/** A refusal that is the operator's to act on, and not a bug: printed without a stack. */
function isRefusal(e: unknown): e is BackfillError {
  return e instanceof BackfillError;
}

/**
 * Run the frontend over `argv` (the arguments after the program name). Returns
 * the exit status: 0, 1 for a refusal or a stop, 2 for a usage error. This is
 * the library entry the bin calls, and the one a user who cannot load a
 * configuration module runs from a script of their own (docs/13 §10.2).
 */
export async function runBackfill(argv: readonly string[], env: RunEnv = {}): Promise<number> {
  const out = env.stdout ?? ((line: string) => void process.stdout.write(`${line}\n`));
  const err = env.stderr ?? ((line: string) => void process.stderr.write(`${line}\n`));
  let parsed: ReturnType<typeof parseCommandLine>;
  try {
    parsed = parseCommandLine(argv);
  } catch (e) {
    err(`fieldseal-prisma-backfill: ${(e as Error).message}`);
    err(USAGE);
    return 2;
  }
  if (parsed === "help") {
    out(USAGE);
    return 0;
  }
  try {
    return await dispatch(parsed, env, out);
  } catch (e) {
    if (isRefusal(e)) {
      err(`error: ${e.message}`);
      return 1;
    }
    throw e;
  }
}

interface Parsed {
  readonly command: Command;
  readonly config: string;
  readonly positionals: readonly string[];
  readonly values: Record<string, string | boolean | (string | boolean)[] | undefined>;
}

function parseCommandLine(argv: readonly string[]): Parsed | "help" {
  // The subcommand is the first argument that is not part of `--config PATH`.
  const args = [...argv];
  let config = DEFAULT_CONFIG;
  for (let i = 0; i < args.length; ) {
    const a = args[i]!;
    if (a === "--config" || a === "-c") {
      const value = args[i + 1];
      if (value === undefined) throw new Error("--config takes a path");
      config = value;
      args.splice(i, 2);
    } else if (a.startsWith("--config=")) {
      config = a.slice("--config=".length);
      args.splice(i, 1);
    } else {
      i += 1;
    }
  }
  if (args.length === 0 || args[0] === "--help" || args[0] === "-h") return "help";
  const command = args[0] as Command;
  if (!(COMMANDS as readonly string[]).includes(command)) {
    throw new Error(`unknown subcommand ${JSON.stringify(command)}`);
  }
  const options: Record<string, { type: "string" | "boolean"; multiple?: boolean }> = {
    ...((OPTIONS as Record<string, Record<string, { type: "string" | "boolean"; multiple?: boolean }>>)[command] ?? {}),
    help: { type: "boolean" },
  };
  const { values, positionals } = parseArgs({ args: args.slice(1), options, allowPositionals: true, strict: true });
  if (values["help"] === true) return "help";
  const wanted = command === "init" ? 0 : 1;
  if (positionals.length !== wanted) {
    const what = command === "resume" || command === "abandon" ? "a RUN_ID" : "a MODEL";
    throw new Error(wanted === 0 ? `${command} takes no argument` : `${command} takes ${what}`);
  }
  return { command, config, positionals, values };
}

function numberOf(values: Parsed["values"], name: string): number | undefined {
  const v = values[name];
  if (typeof v !== "string") return undefined;
  return Number(v);
}

function limitsOf(values: Parsed["values"]): Limits {
  const given: Partial<{ -readonly [K in keyof Limits]: Limits[K] }> = {};
  const set = (key: keyof Limits, name: string): void => {
    const n = numberOf(values, name);
    if (n !== undefined) given[key] = n;
  };
  set("batchSize", "batch-size");
  set("batchSeconds", "batch-seconds");
  set("rowsPerSecond", "rows-per-second");
  set("maxFailures", "max-failures");
  set("sqliteYield", "sqlite-yield");
  return makeLimits(given);
}

function list(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : typeof value === "string" ? [value] : [];
}

function commaList(value: unknown): string[] {
  return list(value).flatMap((v) => v.split(",")).filter((v) => v !== "");
}

function targetsOf(items: readonly string[]): [string, string][] {
  return items.map((item) => {
    const at = item.indexOf("=");
    const field = at < 0 ? "" : item.slice(0, at);
    const indexId = at < 0 ? "" : item.slice(at + 1);
    if (field === "" || indexId === "") throw new BackfillError(`--target takes FIELD=INDEX_ID, not ${JSON.stringify(item)}.`);
    return [field, indexId];
  });
}

function sourcesOf(items: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const item of items) {
    const at = item.indexOf("=");
    const target = at < 0 ? "" : item.slice(0, at);
    const legacy = at < 0 ? "" : item.slice(at + 1);
    if (target === "" || legacy === "") throw new BackfillError(`--source takes FIELD=LEGACY_FIELD, not ${JSON.stringify(item)}.`);
    out[target] = legacy;
  }
  return out;
}

async function dispatch(parsed: Parsed, env: RunEnv, out: (line: string) => void): Promise<number> {
  const definition = env.definition ?? (await loadDefinition(parsed.config, env.cwd));
  // `init` and `abandon` need a client and no more, and serve as `encrypt`; `resume` starts from that client and
  // builds the run's own job's when it differs (docs/13 §10.8). Every other job is given its own, so that the
  // configuration can return the read mode and the write suite the job needs (PROCEDURE §2 item 4).
  const job: BackfillJob =
    parsed.command === "init" || parsed.command === "abandon" || parsed.command === "resume" ? "encrypt" : parsed.command;
  const config = await definition.build({ job });
  const client = await buildClient(config);
  try {
    switch (parsed.command) {
      case "init":
        return await init(client, out);
      case "abandon":
        return await abandon(client, parsed.positionals[0]!, out);
      case "encrypt":
        return await encrypt(client, parsed, env, out);
      case "rotate":
        return await rotate(client, parsed, env, out);
      case "reindex":
        return await reindex(client, parsed, env, out);
      case "clear":
        return await clear(client, parsed, env, out);
      case "verify":
        return await verify(client, parsed, env, out);
      case "resume":
        return await resume(client, definition, parsed, env, out);
    }
  } finally {
    await client.close();
  }
}

async function init(client: FrontendClient, out: (line: string) => void): Promise<number> {
  const created = await state.init(client.db, async (fn) => {
    // The DDL runs in one transaction that begins with a write (docs/13 §10.4).
    return await client.prisma.$transaction(async (tx) => await fn(client.db.over(tx)), {
      maxWait: 2000,
      timeout: 30_000,
    });
  });
  await state.requireTables(client.db);
  out(created.length > 0 ? `Created ${created.join(", ")}.` : "All three state tables already exist.");
  return 0;
}

async function abandon(client: FrontendClient, runId: string, out: (line: string) => void): Promise<number> {
  await state.requireTables(client.db);
  if (!(await state.abandon(client.db, runId))) {
    throw new BackfillError(`no running run ${runId} in this database.`);
  }
  out(
    `run ${runId} is abandoned. The rows it converted stay converted, and the index values it wrote stay written; ` +
      "a new run skips them and does not re-derive them, so a new run is refused if its index declarations or " +
      "tenant column differ from this run's (PROCEDURE §4).",
  );
  return 0;
}

/** PROCEDURE §6.1, §9 item 6: the in-place columns whose type conversion can rewrite a value without an error. docs/13 names none. */
export function inPlaceConversionColumns(): string[] {
  return [];
}

async function encrypt(
  client: FrontendClient,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const v = parsed.values;
  const columns = typeof v["columns"] === "string" ? commaList(v["columns"]) : null;
  const sources = sourcesOf(list(v["source"]));
  const inPlace = commaList(v["in-place"]);
  const tenant = typeof v["tenant"] === "string" ? v["tenant"] : null;
  const limits = limitsOf(v);
  const plan = await buildPlan(client.internals, client.db, {
    model: parsed.positionals[0]!,
    columns,
    sources,
    inPlace,
    tenant,
  });
  await state.requireTables(client.db);
  if (await tableHasRows(client.db, plan.table)) {
    const missing: string[] = [];
    if (v["acknowledge-preexisting-backups"] !== true) {
      out(report.PREEXISTING_BACKUPS);
      missing.push("--acknowledge-preexisting-backups");
    }
    const concerned = inPlaceConversionColumns();
    if (concerned.length > 0 && v["acknowledge-in-place-conversion"] !== true) {
      out(report.IN_PLACE_CONVERSION);
      for (const name of concerned) out(`  ${plan.modelName}.${name}`);
      missing.push("--acknowledge-in-place-conversion");
    }
    if (missing.length > 0) {
      throw new BackfillError(
        `refused: the table holds rows and ${missing.join(" and ")} ${missing.length === 1 ? "was" : "were"} not ` +
          "given. Nothing was written.",
      );
    }
  }
  for (const line of plan.legacyLines) out(line);
  const run = await newRun(client, plan, out, env.hooks);
  return await drive(client, plan, run, limits, false, env, out);
}

async function rotate(
  client: FrontendClient,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const v = parsed.values;
  const limits = limitsOf(v);
  const plan = await buildPlan(client.internals, client.db, {
    model: parsed.positionals[0]!,
    columns: typeof v["columns"] === "string" ? commaList(v["columns"]) : null,
    sources: {},
    inPlace: [],
    tenant: typeof v["tenant"] === "string" ? v["tenant"] : null,
    job: "rotate",
  });
  await state.requireTables(client.db);
  const run = await newRun(client, plan, out, env.hooks);
  return await drive(client, plan, run, limits, false, env, out);
}

async function clear(
  client: FrontendClient,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const v = parsed.values;
  const check = v["check"] === true;
  if (typeof v["scope"] === "string" && typeof v["scope-hex"] === "string") {
    throw new BackfillError("--scope and --scope-hex name the same tenant two ways: give one.");
  }
  const limits = limitsOf(v);
  const plan = await buildPlan(client.internals, client.db, {
    model: parsed.positionals[0]!,
    columns: typeof v["columns"] === "string" ? commaList(v["columns"]) : null,
    sources: {},
    inPlace: [],
    tenant: typeof v["tenant"] === "string" ? v["tenant"] : null,
    job: "clear",
    check,
    scope: typeof v["scope"] === "string" ? v["scope"] : null,
    scopeHex: typeof v["scope-hex"] === "string" ? v["scope-hex"] : null,
    allRows: v["all-rows"] === true,
  });
  if (check) {
    const result = await runCheck(client, plan, limits, {
      ...(env.clock === undefined ? {} : { clock: env.clock }),
      ...(env.sleep === undefined ? {} : { sleep: env.sleep }),
    });
    for (const line of report.checkLines(result)) out(line);
    // A non-zero exit, so a script gating the shred on this check stops (PROCEDURE §14.5).
    if (!atGate(result)) throw new BackfillError("the clear check found the scope not at the gate.");
    return 0;
  }
  if (v["acknowledge-lookups-end"] !== true) {
    out(report.CLEAR_START);
    throw new BackfillError("refused: --acknowledge-lookups-end was not given. Nothing was written.");
  }
  await state.requireTables(client.db);
  const run = await newRun(client, plan, out, env.hooks);
  return await drive(client, plan, run, limits, false, env, out);
}

async function reindex(
  client: FrontendClient,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const v = parsed.values;
  const targets = targetsOf(list(v["target"]));
  const check = v["check"] === true;
  if (v["sample"] !== undefined && !check) {
    // Without --check this is a writing run: refuse rather than ignore the option and write.
    throw new BackfillError(
      "--sample is an option of the sample check: add --check to run it, or drop --sample to run reindex. Nothing " +
        "was written.",
    );
  }
  const limits = limitsOf(v);
  const plan = await buildPlan(client.internals, client.db, {
    model: parsed.positionals[0]!,
    columns: null,
    sources: {},
    inPlace: [],
    tenant: typeof v["tenant"] === "string" ? v["tenant"] : null,
    job: "reindex",
    targets,
    check,
  });
  if (check) {
    // Decimal digits only: `Number` alone would take "1e3", " 7" and "0x10".
    const given = typeof v["sample"] === "string" ? v["sample"] : null;
    if (given !== null && !/^[0-9]+$/.test(given)) {
      throw new BackfillError(`--sample must be a whole number of rows, at least 1 (PROCEDURE §13.5); got '${given}'.`);
    }
    const n = given === null ? DEFAULT_N : Number(given);
    const result = await runSample(client, plan, n, limits, {
      ...(env.rng === undefined ? {} : { rng: env.rng }),
      ...(env.clock === undefined ? {} : { clock: env.clock }),
      ...(env.sleep === undefined ? {} : { sleep: env.sleep }),
      ...(env.afterSamplePass === undefined ? {} : { afterPass: env.afterSamplePass }),
    });
    for (const line of sampleLines(result)) out(line);
    // A non-zero exit, so a script gating the switch on this check stops (PROCEDURE §13.4's SHOULD, §13.5).
    const verdict = sampleVerdict(result);
    if (verdict !== null) throw new BackfillError(verdict);
    return 0;
  }
  await state.requireTables(client.db);
  const run = await newRun(client, plan, out, env.hooks);
  return await drive(client, plan, run, limits, false, env, out);
}

async function verify(
  client: FrontendClient,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const v = parsed.values;
  const gate = typeof v["gate"] === "string" ? v["gate"] : null;
  if (gate !== null && gate !== "strict") {
    throw new BackfillError(`--gate takes \`strict\`, not '${gate}' (PROCEDURE §8). Nothing was read.`);
  }
  // Decimal digits only: `Number` alone would take "1e3", " 7" and "0x10". An explicit 0 is refused, never replaced
  // with the default (§8).
  const given = typeof v["sample"] === "string" ? v["sample"] : null;
  if (given !== null && !/^[0-9]+$/.test(given)) {
    throw new BackfillError(`--sample must be a whole number of rows, at least 1 (PROCEDURE §8); got '${given}'.`);
  }
  const n = given === null ? VERIFY_N : Number(given);
  if (n < 1) throw new BackfillError("--sample must be at least 1 (PROCEDURE §8).");
  const limits = limitsOf(v);
  const inPlace = commaList(v["in-place"]);
  const plan = await buildPlan(client.internals, client.db, {
    model: parsed.positionals[0]!,
    columns: typeof v["columns"] === "string" ? commaList(v["columns"]) : null,
    sources: sourcesOf(list(v["source"])),
    inPlace,
    tenant: typeof v["tenant"] === "string" ? v["tenant"] : null,
    job: "verify",
  });
  for (const line of plan.legacyLines) out(line);
  const result = await runVerify(client, plan, {
    inPlace,
    n,
    limits,
    ...(env.rng === undefined ? {} : { rng: env.rng }),
    ...(env.clock === undefined ? {} : { clock: env.clock }),
    ...(env.sleep === undefined ? {} : { sleep: env.sleep }),
    ...(env.afterVerifyPass === undefined ? {} : { afterPass: env.afterVerifyPass }),
  });
  for (const line of verifyLines(result)) out(line);
  const verdict = verifyVerdict(result, gate === "strict" ? "strict" : null);
  if (verdict !== null) throw new BackfillError(verdict);
  return 0;
}

const JOBS: readonly BackfillJob[] = ["encrypt", "rotate", "reindex", "clear", "verify"];

async function resume(
  client: FrontendClient,
  definition: BackfillDefinition,
  parsed: Parsed,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const limits = limitsOf(parsed.values);
  const v = parsed.values;
  if (typeof v["scope"] === "string" && typeof v["scope-hex"] === "string") {
    throw new BackfillError("--scope and --scope-hex name the same tenant two ways: give one.");
  }
  const scope = {
    scope: typeof v["scope"] === "string" ? v["scope"] : null,
    scopeHex: typeof v["scope-hex"] === "string" ? v["scope-hex"] : null,
  };
  await state.requireTables(client.db);
  const runId = parsed.positionals[0]!;
  const run = await state.loadRun(client.db, runId);
  if (run === null) throw new BackfillError(`no run ${runId} in this database.`);
  if (run.status !== "running") {
    throw new BackfillError(`run ${run.run_id} is \`${run.status}\`, not \`running\`. Start a new run instead.`);
  }
  // The client the configuration builds for the run's own job (docs/13 §10.2): a run is resumed under the client
  // its job is given, which the comparison then checks against the run's stored `config`.
  const job = JOBS.find((j) => j === run.job);
  if (job === undefined || job === "encrypt") {
    const plan = await planFor(client.internals, client.db, run, scope);
    for (const line of plan.legacyLines) out(line);
    return await drive(client, plan, run, limits, true, env, out);
  }
  const own = await buildClient(await definition.build({ job }));
  try {
    const plan = await planFor(own.internals, own.db, run, scope);
    return await drive(own, plan, run, limits, true, env, out);
  } finally {
    await own.close();
  }
}

async function drive(
  client: FrontendClient,
  plan: Plan,
  run: state.Run,
  limits: Limits,
  resumed: boolean,
  env: RunEnv,
  out: (line: string) => void,
): Promise<number> {
  const runner = new Runner(client, plan, run, limits, {
    resumed,
    ...(env.clock === undefined ? {} : { clock: env.clock }),
    ...(env.sleep === undefined ? {} : { sleep: env.sleep }),
    ...(env.hooks === undefined ? {} : { hooks: env.hooks }),
  });
  for (const line of report.startLines(run, resumed, limits, client.overrides, {
    sqlite: runner.sqliteYield > 0,
    prefilter: plan.prefilterLine,
  })) {
    out(line);
  }
  const outcome = await runner.run();
  for (const line of report.finalLines(outcome)) out(line);
  if (outcome.stoppedByMaxFailures) {
    throw new BackfillError(`run ${run.run_id} stopped at --max-failures and is still \`running\`.`);
  }
  return 0;
}

// -- loading the user's module (docs/13 §10.2) -----------------------------------------------------------------------

const SECOND_CLIENT_RECIPE = `\
The configuration module imports a generated Prisma client whose relative imports do not name their files, so Node
cannot load it. A \`.ts\` module loads through Node's type stripping only if every relative import it reaches names its
\`.ts\` file, the generated client's included. The \`prisma-client\` generator writes those extensions according to the
nearest tsconfig.json (docs/13 §10.2). The route that leaves your application's client alone is a second client, for the
backfill only, beside it:

  generator backfillClient {
    provider            = "prisma-client"
    output              = "./generated/prisma-backfill"
    importFileExtension = "ts"
    moduleFormat        = "esm"
  }

Run \`prisma generate\`, and import the \`PrismaClient\` in your configuration module from there. Otherwise, compile the
module to \`.js\`. Nothing it loads may sit under node_modules, where Node does not strip types.`;

function isGeneratedClientDir(dir: string): boolean {
  const has = (names: readonly string[]): boolean => names.some((n) => existsSync(join(dir, n)));
  return has(["client.ts", "client.js", "client.mjs"]) && has(["enums.ts", "enums.js", "enums.mjs"]);
}

/** Whether `e` is an `ERR_MODULE_NOT_FOUND` raised from a file inside a generated Prisma client's directory. */
export function isGeneratedClientImportFailure(e: unknown): boolean {
  if ((e as { code?: unknown } | null)?.code !== "ERR_MODULE_NOT_FOUND") return false;
  const importer = /imported from (.+?)\s*$/.exec(String((e as Error).message))?.[1];
  if (importer === undefined) return false;
  let dir = dirname(importer.startsWith("file:") ? new URL(importer).pathname : importer);
  for (let i = 0; i < 3; i += 1) {
    if (isGeneratedClientDir(dir)) return true;
    dir = dirname(dir);
  }
  return false;
}

async function loadDefinition(path: string, cwd: string | undefined): Promise<BackfillDefinition> {
  const absolute = resolve(cwd ?? process.cwd(), path);
  if (!existsSync(absolute)) {
    throw new BackfillError(
      `no configuration module at ${absolute}. Write one (its default export is ` +
        "`defineBackfill(({ job }) => ({ prisma, extension }))`, docs/13 §10.2) or name it with --config.",
    );
  }
  let mod: Record<string, unknown>;
  try {
    mod = (await import(pathToFileURL(absolute).href)) as Record<string, unknown>;
  } catch (e) {
    if (isGeneratedClientImportFailure(e)) {
      throw new BackfillError(`${(e as Error).message}\n${SECOND_CLIENT_RECIPE}`);
    }
    if ((e as { code?: unknown } | null)?.code === "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX") {
      throw new BackfillError(
        `${(e as Error).message}\nThe configuration module must use erasable TypeScript syntax only: an enum, a ` +
          "namespace or a parameter property cannot be stripped (docs/13 §10.2).",
      );
    }
    throw e;
  }
  const definition = mod["default"] ?? mod["backfill"];
  if (!isDefinition(definition)) {
    throw new BackfillError(
      `${absolute} does not export a backfill definition: its default export must be ` +
        "`defineBackfill(({ job }) => ({ prisma, extension }))` from @fieldseal/prisma/backfill (docs/13 §10.2).",
    );
  }
  return definition;
}
