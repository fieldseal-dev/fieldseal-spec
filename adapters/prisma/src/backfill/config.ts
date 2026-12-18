/**
 * The configuration document and its comparison (PROCEDURE §4).
 *
 * A resumed run must write what the run it resumes was writing, so a run
 * records what decides its stored bytes and refuses to resume under anything
 * else. Nothing operational is in here: batch size, rate and `max_failures` may
 * change on resume.
 *
 * The hash is a change detector over public configuration, not cryptographic
 * code in AD-1's sense (PROCEDURE §4); it is taken in `confighash.ts`, the one
 * file the CI's AD-1 check excludes by name.
 */

import type { ValidatedIndex } from "@fieldseal/core";

import { sha256Hex } from "./confighash.ts";
import { BackfillError, PROCEDURE_VERSION } from "./procedure.ts";

/** A JSON document, as the state tables hold it. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Doc = Record<string, any>;

/** One tenant-bound column's `tenant` member (§4, §5.5). */
export interface TenantMember {
  readonly column: string;
  readonly type: string;
}

/** One column of a run, as `build` takes it. */
export interface ConfigTarget {
  readonly columnUuid: string; // 32 lowercase hex digits
  readonly logicalType: string;
  readonly storage: string;
  readonly source: string | null;
  readonly tenant: TenantMember | null;
  /** The ids of the indexes the job records for this column, resolved by the caller. */
  readonly indexes: readonly ValidatedIndex[];
}

export interface BuildInput {
  readonly job: string;
  readonly tableUuid: string;
  readonly writeSuite: number | null;
  readonly cursor: readonly { readonly name: string; readonly type: string }[];
  readonly targets: readonly ConfigTarget[];
  readonly scope?: string | null;
}

/** The `config` object for a run (PROCEDURE §4). */
export function build(input: BuildInput): Doc {
  const columns = input.targets.map((t) => ({
    column_uuid: t.columnUuid,
    logical_type: t.logicalType,
    storage: t.storage,
    source: t.source,
    indexes: t.indexes.map(indexEntry).sort((a, b) => cmp(String(a["index_id"]), String(b["index_id"]))),
    tenant: t.tenant === null ? null : { column: t.tenant.column, type: t.tenant.type },
  }));
  return {
    procedure_version: PROCEDURE_VERSION,
    job: input.job,
    table_uuid: input.tableUuid,
    write_suite: input.writeSuite,
    scope: input.scope ?? null,
    cursor: input.cursor.map((c) => ({ name: c.name, type: c.type })),
    columns: columns.sort((a, b) => cmp(a.column_uuid, b.column_uuid)),
  };
}

/** One `indexes` element, from the validated registry (PROCEDURE §4), never the declaration as written. */
function indexEntry(v: ValidatedIndex): Doc {
  return {
    index_id: v.indexId,
    idf: v.idf,
    argon2: v.argon2 === undefined ? null : { memory_kib: v.argon2.memoryKib, time_cost: v.argon2.timeCost },
    normalize: v.normalize,
    truncate_bits: v.truncateBits,
    on_unindexable: v.onUnindexable,
    // A Prisma sibling is `Bytes` (docs/13 §4.1 refuses another), so it is always binary (§10.4).
    storage: "binary",
    // The DECLARED suite, as the core validated it (spec §7.2, #213): independent of `write_suite`.
    suite_id: v.suiteId,
    // The tenant index key's version the index derives under (spec §5.6, #332), as validated: 1 where
    // the declaration names none. A Prisma declaration cannot name one, so it is 1 here (docs/13 §10.4).
    index_key_version: v.indexKeyVersion,
  };
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** PROCEDURE §4's serialization. Refuses what it cannot write unescaped. */
export function serialize(config: unknown): string {
  return write(config);
}

function write(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") throw new BackfillError("a configuration member is a boolean");
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0) {
      throw new BackfillError("a configuration integer is negative or not an integer");
    }
    return String(value);
  }
  if (typeof value === "string") return `"${checked(value)}"`;
  if (Array.isArray(value)) return `[${value.map(write).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort(cmp)
      .map((k) => `"${checked(k)}":${write(record[k])}`)
      .join(",")}}`;
  }
  throw new BackfillError(`a configuration member is a ${typeof value}`);
}

function checked(text: string): string {
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || code > 0x7e || ch === '"' || ch === "\\") {
      throw new BackfillError(
        `the name ${JSON.stringify(text)} cannot be recorded: PROCEDURE §4 takes ASCII 0x20-0x7E ` +
          "without a double quote or a backslash, so that the configuration is hashed with no escape in it.",
      );
    }
  }
  return text;
}

/** SHA-256 of the serialized document, lowercase hex. */
export function digest(text: string): string {
  return sha256Hex(Buffer.from(text, "ascii"));
}

/**
 * Suffixes `differences` puts on what is present on one side only. A member (an
 * object key) the stored document lacks was never recorded: the run predates
 * the member (PROCEDURE §12). A column or an index (a list element) on one side
 * only was added or removed by the declarations.
 */
export const NOT_RECORDED = " (not recorded)";
export const NOT_LIVE = " (not in the live configuration)";
export const ADDED = " (added since the recorded run)";
export const REMOVED = " (removed since the recorded run)";

/** The sentence a refusal adds when a member was not recorded at all. */
export function unrecordedNote(members: readonly string[]): string {
  if (!members.some((m) => m.endsWith(NOT_RECORDED))) return "";
  return (
    " A member marked 'not recorded' is one the recorded configuration does not have, not one " +
    "whose value changed: the run was recorded under a construction of the configuration " +
    "without that member (PROCEDURE §12). The tool cannot tell what the recorded run used for it."
  );
}

function isObject(v: unknown): v is Doc {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * The members at which `live` differs from `stored`, by name. Names and
 * parameters only; there is nothing secret in `config`.
 */
export function differences(stored: unknown, live: unknown, path = ""): string[] {
  if (isObject(stored) && isObject(live)) {
    const out: string[] = [];
    for (const key of [...new Set([...Object.keys(stored), ...Object.keys(live)])].sort(cmp)) {
      const where = path ? `${path}.${key}` : key;
      if (!(key in stored)) out.push(where + NOT_RECORDED);
      else if (!(key in live)) out.push(where + NOT_LIVE);
      else out.push(...differences(stored[key], live[key], where));
    }
    return out;
  }
  if (Array.isArray(stored) && Array.isArray(live)) {
    const label = labelOf(path);
    if (label === null) {
      if (stored.length !== live.length) return [path];
      return stored.flatMap((a, i) => differences(a, live[i], `${path}[${String(i)}]`));
    }
    const aBy = new Map<string, Doc>(stored.map((item: Doc) => [String(item[label]), item]));
    const bBy = new Map<string, Doc>(live.map((item: Doc) => [String(item[label]), item]));
    const out: string[] = [];
    for (const key of [...new Set([...aBy.keys(), ...bBy.keys()])].sort(cmp)) {
      const where = `${path}[${key}]`;
      const a = aBy.get(key);
      const b = bBy.get(key);
      if (a === undefined) out.push(where + ADDED);
      else if (b === undefined) out.push(where + REMOVED);
      else out.push(...differences(a, b, where));
    }
    return out;
  }
  return stored === live ? [] : [path];
}

/** The member that identifies an element of the list at `path`. */
function labelOf(path: string): string | null {
  if (path === "columns") return "column_uuid";
  if (path.endsWith(".indexes")) return "index_id";
  return null;
}
