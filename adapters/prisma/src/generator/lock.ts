/**
 * The declaration lockfile: the baseline `prisma generate` compares against.
 *
 * A `///` annotation changed in `schema.prisma` produces no migration, and
 * `prisma generate` would silently rewrite the field map under the new
 * declaration. For an encrypted column's identity that leaves every stored
 * value undecryptable (spec §6.1); for a blind index's declaration it makes
 * equality lookups silently return nothing (spec §7.8, §10.2). The previously
 * generated field map cannot be the baseline: in most projects it lives in the
 * gitignored Prisma `output` folder. So the attributes that must not change are
 * recorded in a small committed file, and a generate that would change one
 * is refused (issue #317). The Django adapter does the same at `migrate`
 * (#288, #303).
 *
 * Pure logic only -- build, parse, compare, render -- so it is testable
 * without spawning a generator. `bin.ts` does the file IO.
 *
 * Entries are keyed by PHYSICAL names (`@@schema`.`@@map` / `@map`, else the
 * Prisma name), so a Prisma-only rename keeps its entry. A physical rename is
 * followed by the UUIDs the entries hold (`tableNow`, `columnNow`, #578), so
 * that a change made in the same edit is still compared. An index records its
 * source column's `column_uuid` and `tenant_bound`, the parts of the source's
 * context its key is derived under (`indexContext` in `context.ts`), and those
 * are compared rather than the source's name: a renamed source is no change,
 * and an identity change of the source is refused on the index too (PR #318
 * review).
 *
 * Every lookup by a physical name goes through `own()`: a table or column
 * named after an `Object.prototype` member (`constructor`, `toString`) must
 * not find the inherited one.
 */

import type { ModelInput } from "../declarations.ts";
import { FieldsealConfigurationError } from "../errors.ts";
import type { EncryptedFieldDecl, FieldMap, IndexFieldDecl } from "../fieldmap.ts";

export const LOCK_VERSION = 1;
export const DEFAULT_LOCKFILE = "fieldseal.lock.json";

/**
 * Spec §7.3's Argon2id minima, which the core applies where a declaration
 * states no cost (`argon2ParamsOrMinima` in `@fieldseal/core`). The lock
 * records the cost an index is derived under, so unstated and the minima
 * stated are the same entry. The core does not export them.
 */
export const ARGON2_MIN = { timeCost: 3, memoryKib: 32768 } as const;

export interface EncryptedLockEntry {
  readonly kind: "encrypted";
  readonly columnUuid: string;
  readonly valueType: string;
  readonly storage: string;
  readonly tenantBound: boolean;
}

export interface IndexLockEntry {
  readonly kind: "index";
  /** The source column's PHYSICAL name. For reading only: not compared. */
  readonly source: string;
  /** The source's `column_uuid`, in the index key's derivation context. */
  readonly sourceColumnUuid: string;
  /** The source's `tenant_bound`: the tenant is in that context too. */
  readonly sourceTenantBound: boolean;
  readonly indexId: string;
  readonly suiteId: number;
  readonly idf: string;
  readonly normalize: string;
  readonly truncateBits: number;
  /** The cost derived under: present exactly when `idf` is `argon2id`. */
  readonly argon2?: { readonly timeCost: number; readonly memoryKib: number };
}

export type ColumnLockEntry = EncryptedLockEntry | IndexLockEntry;

export interface TableLock {
  readonly tableUuid: string | null;
  readonly columns: Readonly<Record<string, ColumnLockEntry>>;
  /**
   * Indexes removed while their source stayed encrypted, as last declared, by
   * the physical column they were in (#579). No write derives such an index any
   * more, so its values go stale, and declaring it again is refused. Absent when
   * there are none, so a lock that never lost an index reads as before.
   */
  readonly retired?: Readonly<Record<string, IndexLockEntry>>;
}

export interface Lock {
  readonly version: 1;
  /** The schema this lock belongs to, relative to the lock's directory. */
  readonly schema: string;
  readonly tables: Readonly<Record<string, TableLock>>;
}

/**
 * Every model of the schema by physical table, with every scalar field by
 * physical column: names for messages, and which columns still exist, so a
 * declaration removed from a column that is still there can be told from a
 * column removed. Not written to the file.
 */
export interface Origins {
  readonly [table: string]: {
    readonly model: string;
    readonly columns: { readonly [column: string]: string };
  };
}

/** An own property only, never an inherited `Object.prototype` member. */
function own<T>(o: Readonly<Record<string, T>> | undefined, k: string): T | undefined {
  return o !== undefined && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
}

function physicalTable(m: ModelInput): string {
  const table = m.dbName ?? m.name;
  return m.schema !== undefined && m.schema !== null && m.schema !== "" ? `${m.schema}.${table}` : table;
}

/** Build the lock the current schema implies. */
export function buildLock(
  datamodel: { readonly models: readonly ModelInput[] },
  map: FieldMap,
  schema: string,
): { lock: Lock; origins: Origins } {
  const tables: Record<string, TableLock> = Object.create(null) as Record<string, TableLock>;
  const origins = Object.create(null) as Record<string, { model: string; columns: Record<string, string> }>;
  for (const m of datamodel.models) {
    const table = physicalTable(m);
    const seen = own(origins, table);
    if (seen !== undefined) {
      throw new FieldsealConfigurationError(
        `fieldseal: models ${seen.model} and ${m.name} both map to the table ${table}. ` +
          `The declaration lock keys each table by its physical name, so it cannot ` +
          `tell them apart.`,
      );
    }
    const col = (fieldName: string): string =>
      m.fields.find((f) => f.name === fieldName)?.dbName ?? fieldName;
    const fieldOf = Object.create(null) as Record<string, string>;
    for (const f of m.fields) {
      if (f.kind !== "object") fieldOf[col(f.name)] = f.name;
    }
    origins[table] = { model: m.name, columns: fieldOf };

    const resolved = map.models.find((r) => r.model === m.name);
    if (resolved === undefined) continue;
    if (resolved.tableUuid === null && resolved.encrypted.length === 0 && resolved.indexes.length === 0) {
      continue;
    }
    const columns: Record<string, ColumnLockEntry> = {};
    for (const e of resolved.encrypted) columns[col(e.field)] = encryptedEntry(e);
    for (const i of resolved.indexes) {
      const source = resolved.encrypted.find((e) => e.field === i.source);
      if (source === undefined) {
        // `resolveModel` refuses an index over anything but an encrypted
        // field, so a map that gets here was not built by it.
        throw new FieldsealConfigurationError(
          `fieldseal: ${m.name}.${i.field} indexes ${i.source}, which is not an encrypted field.`,
        );
      }
      columns[col(i.field)] = indexEntry(i, col(i.source), source);
    }
    tables[table] = { tableUuid: resolved.tableUuid, columns: sortKeys(columns) };
  }
  return { lock: { version: LOCK_VERSION, schema, tables: sortKeys(tables) }, origins };
}

function encryptedEntry(e: EncryptedFieldDecl): EncryptedLockEntry {
  return {
    kind: "encrypted",
    columnUuid: e.columnUuid,
    valueType: e.valueType,
    storage: e.storage,
    tenantBound: e.tenantBound,
  };
}

function indexEntry(i: IndexFieldDecl, source: string, src: EncryptedFieldDecl): IndexLockEntry {
  const argon2 = i.argon2 ?? ARGON2_MIN;
  return {
    kind: "index",
    source,
    sourceColumnUuid: src.columnUuid,
    sourceTenantBound: src.tenantBound,
    indexId: i.indexId,
    suiteId: i.suiteId,
    idf: i.idf,
    normalize: i.normalize,
    truncateBits: i.truncateBits,
    ...(i.idf === "argon2id"
      ? { argon2: { timeCost: argon2.timeCost, memoryKib: argon2.memoryKib } }
      : {}),
  };
}

function sortKeys<T>(o: Record<string, T>): Record<string, T> {
  const out = Object.create(null) as Record<string, T>;
  for (const k of Object.keys(o).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) out[k] = o[k]!;
  return out;
}

/**
 * The file's text: stable key order (entries are built in a fixed order and
 * tables and columns are sorted), two-space indent, trailing newline, so an
 * unchanged schema regenerates byte-identical.
 */
export function renderLock(lock: Lock): string {
  return `${JSON.stringify(lock, null, 2)}\n`;
}

// ---------------------------------------------------------------------------
// Parsing: fail closed. A lockfile that cannot be read is never "missing".
// ---------------------------------------------------------------------------

const ENCRYPTED_KEYS = ["kind", "columnUuid", "valueType", "storage", "tenantBound"];
const INDEX_KEYS = [
  "kind", "source", "sourceColumnUuid", "sourceTenantBound", "indexId", "suiteId", "idf",
  "normalize", "truncateBits", "argon2",
];

export function parseLock(text: string, where: string): Lock {
  const bad = (why: string): never => {
    throw new FieldsealConfigurationError(
      `fieldseal: the lockfile ${where} is malformed: ${why}. It is the baseline ` +
        `that guards declarations against a silent change, so it is never treated ` +
        `as missing. Restore it from version control; if it is genuinely lost, ` +
        `delete it and run \`prisma generate\` to start a new baseline (which ` +
        `forgoes the guard for what was in it, so review the diff).`,
    );
  };
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    return bad(`not valid JSON (${e instanceof Error ? e.message : String(e)})`);
  }
  if (!isObject(raw)) return bad("the top level is not an object");
  if (raw["version"] !== LOCK_VERSION) {
    return bad(
      `version is ${JSON.stringify(raw["version"])}, and this generator reads version ${String(LOCK_VERSION)} only`,
    );
  }
  const extra = Object.keys(raw).filter((k) => k !== "version" && k !== "schema" && k !== "tables");
  if (extra.length > 0) return bad(`unknown top-level key "${extra[0]!}"`);
  const schema = raw["schema"];
  if (typeof schema !== "string") return bad(`"schema" is not a string`);
  const rawTables = raw["tables"];
  if (!isObject(rawTables)) return bad(`"tables" is not an object`);
  const tables = Object.create(null) as Record<string, TableLock>;
  for (const [t, tv] of Object.entries(rawTables)) {
    const at = `tables[${JSON.stringify(t)}]`;
    if (!isObject(tv)) return bad(`${at} is not an object`);
    for (const k of Object.keys(tv)) {
      if (k !== "tableUuid" && k !== "columns" && k !== "retired") {
        return bad(`${at} has unknown key "${k}"`);
      }
    }
    const tableUuid = tv["tableUuid"];
    if (tableUuid !== null && typeof tableUuid !== "string") {
      return bad(`${at}.tableUuid is not a string or null`);
    }
    const rawCols = tv["columns"];
    if (!isObject(rawCols)) return bad(`${at}.columns is not an object`);
    const columns = Object.create(null) as Record<string, ColumnLockEntry>;
    for (const [c, cv] of Object.entries(rawCols)) {
      const ca = `${at}.columns[${JSON.stringify(c)}]`;
      if (!isObject(cv)) return bad(`${ca} is not an object`);
      columns[c] = parseEntry(cv, ca, bad);
    }
    if (tv["retired"] === undefined) {
      tables[t] = { tableUuid, columns };
      continue;
    }
    if (!isObject(tv["retired"])) return bad(`${at}.retired is not an object`);
    const retired = Object.create(null) as Record<string, IndexLockEntry>;
    for (const [c, cv] of Object.entries(tv["retired"])) {
      const ca = `${at}.retired[${JSON.stringify(c)}]`;
      if (!isObject(cv)) return bad(`${ca} is not an object`);
      const entry = parseEntry(cv, ca, bad);
      if (entry.kind !== "index") return bad(`${ca}.kind is not "index"`);
      retired[c] = entry;
    }
    tables[t] = { tableUuid, columns, retired };
  }
  return { version: LOCK_VERSION, schema, tables };
}

function parseEntry(
  v: Record<string, unknown>,
  at: string,
  bad: (why: string) => never,
): ColumnLockEntry {
  const allowed = v["kind"] === "encrypted" ? ENCRYPTED_KEYS : v["kind"] === "index" ? INDEX_KEYS : null;
  if (allowed === null) return bad(`${at}.kind is not "encrypted" or "index"`);
  for (const k of Object.keys(v)) {
    if (!allowed.includes(k)) return bad(`${at} has unknown key "${k}"`);
  }
  const str = (k: string): string => {
    const x = v[k];
    return typeof x === "string" ? x : bad(`${at}.${k} is not a string`);
  };
  const int = (k: string): number => {
    const x = v[k];
    return typeof x === "number" && Number.isInteger(x) ? x : bad(`${at}.${k} is not an integer`);
  };
  const bool = (k: string): boolean => {
    const x = v[k];
    return typeof x === "boolean" ? x : bad(`${at}.${k} is not a boolean`);
  };
  if (v["kind"] === "encrypted") {
    return {
      kind: "encrypted",
      columnUuid: str("columnUuid"),
      valueType: str("valueType"),
      storage: str("storage"),
      tenantBound: bool("tenantBound"),
    };
  }
  const base = {
    kind: "index" as const,
    source: str("source"),
    sourceColumnUuid: str("sourceColumnUuid"),
    sourceTenantBound: bool("sourceTenantBound"),
    indexId: str("indexId"),
    suiteId: int("suiteId"),
    idf: str("idf"),
    normalize: str("normalize"),
    truncateBits: int("truncateBits"),
  };
  const a = v["argon2"];
  if (base.idf !== "argon2id") {
    return a === undefined ? base : bad(`${at}.argon2 is present, and idf is not argon2id`);
  }
  if (!isObject(a)) return bad(`${at}.argon2 is missing or not an object, and idf is argon2id`);
  for (const k of Object.keys(a)) {
    if (k !== "timeCost" && k !== "memoryKib") return bad(`${at}.argon2 has unknown key "${k}"`);
  }
  const tc = a["timeCost"];
  const mk = a["memoryKib"];
  if (typeof tc !== "number" || !Number.isInteger(tc) || typeof mk !== "number" || !Number.isInteger(mk)) {
    return bad(`${at}.argon2 needs integer timeCost and memoryKib`);
  }
  return { ...base, argon2: { timeCost: tc, memoryKib: mk } };
}

function isObject(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

// ---------------------------------------------------------------------------
// Comparing
// ---------------------------------------------------------------------------

export interface Refusal {
  /** The names the lock holds the entry under, which is where to delete it. */
  readonly table: string;
  /** Absent for a table-level change (`table_uuid`). */
  readonly column?: string;
  /** The physical name now, when the edit renamed the table or the column. */
  readonly renamedTo?: string;
  readonly model: string;
  readonly field?: string;
  /** The attribute as written in the `///` annotation. */
  readonly attribute: string;
  readonly before: string;
  readonly after: string;
  readonly why: string;
  readonly index: boolean;
  /**
   * An index refused because its source column's identity changed under it
   * (`column_uuid` or `tenant_bound`), or because it moved to a source the old
   * lock did not hold under that identity (`movedSource`): the reindex route
   * does not apply, since every stale value is present and the source no
   * longer decrypts under the declaration (#329 review, #342).
   */
  readonly sourceIdentity?: true;
  /**
   * An index refused because it moved to another source (a repoint): that
   * source was already in the old lock under the identity the index now
   * records, so the sibling route applies, and the old index stays the old
   * source's own rather than a sibling to retire (#342).
   */
  readonly repoint?: true;
  /**
   * A `sourceIdentity` refusal whose source has another name than before, and
   * which the old lock did not hold under the identity the index now records:
   * a source renamed in the same edit as an identity change reads this way,
   * and nothing in the lock tells it from a new column (#342).
   */
  readonly movedSource?: true;
  /** An index declared again after it was removed (#579). */
  readonly restored?: true;
}

const WHY = {
  column_uuid:
    "spec §6.1 binds each value's key derivation and context to column_uuid, so every " +
    "stored value, written under the old one, no longer decrypts",
  as:
    "spec §3.6 fixes each type's rendering, and the stored envelopes hold the old " +
    "type's, so a read fails or misreads them",
  storage:
    "spec §3.3 gives the envelope a binary or a base64 text form, and nothing converts " +
    "the stored values into the new one, so reads fail or return the envelope's text",
  tenant_bound:
    "the tenant is part of the key and context a value is encrypted under (spec §6; " +
    "docs/12 §4), so values written under one setting do not decrypt under the other",
  table_uuid:
    "spec §6.1 binds key derivation and context to table_uuid as well, so every stored " +
    "value in the table, and every blind index over it, written under the old one, no " +
    "longer decrypts or matches",
  kind:
    "the column's stored values were written as the old kind, so they are not valid " +
    "as the new one",
  undeclared:
    "the column still exists and still holds envelopes, and without its declaration " +
    "reads return the envelope bytes as the value and writes store plaintext beside " +
    "them",
  restored:
    "no write derived the index while it was gone, so a row written then has no index " +
    "value or the one of its old value, and equality lookups would silently miss it, which " +
    "spec §10.2 forbids an adapter to do",
} as const;

const LOOKUPS =
  "stored index values no longer match, so equality lookups would silently return no " +
  "rows, which spec §10.2 forbids an adapter to do";

/** In the index key's derivation context (spec §7.2). */
const WHY_CONTEXT = `spec §7.2 puts it in the index key's derivation context: ${LOOKUPS}`;
/** Named by spec §7.8, apart from the context. */
const WHY_DERIVATION = `spec §7.8 says it MUST NOT change once an index is written: ${LOOKUPS}`;

/** A suite id as hex, as the Django adapter prints it; tolerant of a non-int. */
export function suiteText(v: unknown): string {
  return typeof v === "number" && Number.isInteger(v)
    ? `0x${v.toString(16).padStart(4, "0")}`
    : JSON.stringify(v);
}

type SourceTags = Pick<Refusal, "sourceIdentity" | "repoint" | "movedSource">;

/**
 * How to read a change to an index's record of its source's identity: a
 * repoint, which the sibling route serves, or a stale index, which it does
 * not (#329 review, #342).
 *
 * It is a repoint only when the index moved to another source and the old
 * lock already held that source, as an encrypted column, under the identity
 * the index now records: its stored values were written under that identity,
 * so a reindex run reads them. Otherwise the index is stale with its source.
 * That covers the same source under a new identity (`sourceIs` is its name
 * now, renamed or not), and an index moved to a source the old lock did not
 * hold so: a source renamed physically in the same edit as its `column_uuid`
 * reads this way, since nothing is left to tell it from a new one (docs/13 §1). The safe reading is the stale one: a reindex run over a
 * renamed source would read the old values under the new identity and fail
 * (tools/backfill/PROCEDURE.md §13.3), and never rewrites an index value that
 * is present (§13.2).
 */
function sourceTags(sourceIs: string, nc: IndexLockEntry, ot: TableLock): SourceTags {
  if (sourceIs === nc.source) return { sourceIdentity: true };
  const was = own(ot.columns, nc.source);
  const recorded =
    was?.kind === "encrypted" &&
    was.columnUuid === nc.sourceColumnUuid &&
    was.tenantBound === nc.sourceTenantBound;
  return recorded ? { repoint: true } : { sourceIdentity: true, movedSource: true };
}

/**
 * The physical name the table of an old entry has now: its own, unless the
 * schema has no such table any more and one the old lock did not hold has its
 * identity (#578): its `table_uuid`, or else the `column_uuid` of one of its
 * encrypted columns. Both name one table or column for the life of its data
 * (spec §6.1). Without this, a table renamed in the
 * same edit as a change to an index reads as one table removed and another
 * added, and the change passes.
 */
function tableNow(table: string, ot: TableLock, old: Lock, next: Lock, origins: Origins): string {
  if (own(origins, table) !== undefined) return table;
  const added = Object.entries(next.tables).filter(([t]) => own(old.tables, t) === undefined);
  const byUuid = added.find(([, nt]) => ot.tableUuid !== null && nt.tableUuid === ot.tableUuid);
  if (byUuid !== undefined) return byUuid[0];
  const uuids = encryptedUuids(ot);
  const byColumn = added.find(([, nt]) => [...encryptedUuids(nt)].some((u) => uuids.has(u)));
  return byColumn === undefined ? table : byColumn[0];
}

function encryptedUuids(t: TableLock): Set<string> {
  return new Set(
    Object.values(t.columns).flatMap((c) => (c.kind === "encrypted" ? [c.columnUuid] : [])),
  );
}

/**
 * The same for a column of a table: `exists` says whether the schema still has
 * a column of the old name. An encrypted column is known by its `column_uuid`,
 * and an index by its source's `column_uuid` and its `index_id`, which names one
 * declaration (spec §7.8). An index renamed in the same edit as a change of its
 * `index_id` is one removed and another added, and nothing can tell otherwise.
 */
function columnNow(
  column: string,
  oc: ColumnLockEntry,
  ot: TableLock,
  nt: TableLock | undefined,
  exists: boolean,
): string {
  if (exists || nt === undefined) return column;
  const now = Object.entries(nt.columns).find(
    ([c, nc]) =>
      own(ot.columns, c) === undefined &&
      (oc.kind === "encrypted"
        ? nc.kind === "encrypted" && nc.columnUuid === oc.columnUuid
        : nc.kind === "index" &&
          nc.sourceColumnUuid === oc.sourceColumnUuid &&
          nc.indexId === oc.indexId),
  );
  return now === undefined ? column : now[0];
}

export function compareLocks(old: Lock, next: Lock, origins: Origins): Refusal[] {
  const out: Refusal[] = [];
  for (const [table, ot] of Object.entries(old.tables)) {
    const tableIs = tableNow(table, ot, old, next, origins);
    const nt = own(next.tables, tableIs);
    const origin = own(origins, tableIs);
    const model = origin?.model ?? table;
    if (nt !== undefined && ot.tableUuid !== null && nt.tableUuid !== null && ot.tableUuid !== nt.tableUuid) {
      out.push({
        table, model, attribute: "table_uuid", before: ot.tableUuid, after: nt.tableUuid,
        why: WHY.table_uuid, index: false,
      });
    }
    for (const [column, oc] of Object.entries(ot.columns)) {
      const columnIs = columnNow(column, oc, ot, nt, own(origin?.columns, column) !== undefined);
      const field = own(origin?.columns, columnIs);
      const renamed =
        tableIs === table && columnIs === column ? {} : { renamedTo: `${tableIs}.${columnIs}` };
      const add = (
        attribute: string,
        before: string,
        after: string,
        why: string,
        index: boolean,
        tags: SourceTags = {},
      ) =>
        out.push({
          table, column, model, field: field ?? column, attribute, before, after, why, index,
          ...renamed, ...tags,
        });
      const nc = own(nt?.columns, columnIs);
      if (nc === undefined) {
        // Gone from the lock. A removed column, or a removed index, passes;
        // an encrypted column still in the schema without its declaration
        // does not.
        if (oc.kind === "encrypted" && field !== undefined) {
          add("encrypted", "declared", "not declared", WHY.undeclared, false);
        }
        continue;
      }
      if (oc.kind !== nc.kind) {
        add("kind", oc.kind, nc.kind, WHY.kind, oc.kind === "index" || nc.kind === "index");
      } else if (oc.kind === "encrypted" && nc.kind === "encrypted") {
        if (oc.columnUuid !== nc.columnUuid) add("column_uuid", oc.columnUuid, nc.columnUuid, WHY.column_uuid, false);
        if (oc.valueType !== nc.valueType) add("as", oc.valueType, nc.valueType, WHY.as, false);
        if (oc.storage !== nc.storage) add("storage", oc.storage, nc.storage, WHY.storage, false);
        if (oc.tenantBound !== nc.tenantBound) {
          add("tenant_bound", String(oc.tenantBound), String(nc.tenantBound), WHY.tenant_bound, false);
        }
      } else if (oc.kind === "index" && nc.kind === "index") {
        const source = own(ot.columns, oc.source);
        const sourceIs =
          source === undefined
            ? oc.source
            : columnNow(oc.source, source, ot, nt, own(origin?.columns, oc.source) !== undefined);
        const tags = sourceTags(sourceIs, nc, ot);
        if (oc.sourceColumnUuid !== nc.sourceColumnUuid) {
          add(
            "index (the source's column_uuid)",
            `${oc.sourceColumnUuid} (${oc.source})`,
            `${nc.sourceColumnUuid} (${nc.source})`,
            WHY_CONTEXT, true, tags,
          );
        }
        if (oc.sourceTenantBound !== nc.sourceTenantBound) {
          add(
            "index (the source's tenant_bound)",
            String(oc.sourceTenantBound), String(nc.sourceTenantBound), WHY_CONTEXT, true, tags,
          );
        }
        const t = (a: string, b: unknown, c: unknown, why: string) => {
          if (b !== c) add(a, String(b), String(c), why, true);
        };
        t("index_id", oc.indexId, nc.indexId, WHY_CONTEXT);
        if (oc.suiteId !== nc.suiteId) {
          add("suite_id", suiteText(oc.suiteId), suiteText(nc.suiteId), WHY_CONTEXT, true);
        }
        t("idf", oc.idf, nc.idf, WHY_DERIVATION);
        t("normalize", oc.normalize, nc.normalize, WHY_DERIVATION);
        t("truncate_bits", oc.truncateBits, nc.truncateBits, WHY_DERIVATION);
        if (oc.argon2 !== undefined && nc.argon2 !== undefined) {
          t("argon2_time_cost", oc.argon2.timeCost, nc.argon2.timeCost, WHY_DERIVATION);
          t("argon2_memory_kib", oc.argon2.memoryKib, nc.argon2.memoryKib, WHY_DERIVATION);
        }
      }
    }
    for (const [column, was] of Object.entries(ot.retired ?? {})) {
      const again = Object.entries(nt?.columns ?? {}).find(
        ([c, nc]) =>
          nc.kind === "index" &&
          own(ot.columns, c) === undefined &&
          (c === column ||
            (nc.sourceColumnUuid === was.sourceColumnUuid && nc.indexId === was.indexId)),
      );
      if (again === undefined) continue;
      out.push({
        table, column, model, field: own(origin?.columns, again[0]) ?? again[0],
        attribute: "index", before: `"${was.indexId}", removed earlier`, after: "declared again",
        why: WHY.restored, index: true, restored: true,
        ...(tableIs === table && again[0] === column ? {} : { renamedTo: `${tableIs}.${again[0]}` }),
      });
    }
  }
  return out;
}

/**
 * `next` with the indexes each table has lost and not yet got back: those the
 * old lock had retired, and those this edit removes. Kept only while the source
 * column is still encrypted under the same `column_uuid`; with it gone there is
 * nothing left for the index to be wrong about.
 */
function withRetired(old: Lock, next: Lock, origins: Origins): Lock {
  const tables: Record<string, TableLock> = { ...next.tables };
  for (const [table, ot] of Object.entries(old.tables)) {
    const tableIs = tableNow(table, ot, old, next, origins);
    const nt = own(next.tables, tableIs);
    if (nt === undefined) continue;
    const uuids = encryptedUuids(nt);
    const columns = own(origins, tableIs)?.columns;
    const retired: Record<string, IndexLockEntry> = { ...ot.retired };
    for (const [column, oc] of Object.entries(ot.columns)) {
      if (oc.kind !== "index") continue;
      const columnIs = columnNow(column, oc, ot, nt, own(columns, column) !== undefined);
      if (own(nt.columns, columnIs) === undefined) retired[column] = oc;
    }
    for (const [column, was] of Object.entries(retired)) {
      if (!uuids.has(was.sourceColumnUuid)) delete retired[column];
    }
    if (Object.keys(retired).length > 0) tables[tableIs] = { ...nt, retired: sortKeys(retired) };
  }
  return { ...next, tables: sortKeys(tables) };
}

const q = (s: string): string => JSON.stringify(s);

/** Where to delete the entry to accept a refusal. */
function lockPath(r: Refusal): string {
  return r.column === undefined
    ? `tables[${q(r.table)}]`
    : `tables[${q(r.table)}].${r.restored === true ? "retired" : "columns"}[${q(r.column)}]`;
}

export function renderRefusals(refusals: readonly Refusal[], lockfile: string): string {
  const items = refusals.map((r) => {
    const where =
      r.column === undefined
        ? `${r.model} (table ${r.table})`
        : `${r.model}.${r.field ?? r.column} (${r.table}.${r.column}` +
          `${r.renamedTo === undefined ? "" : `, now ${r.renamedTo}`})`;
    return (
      `${where}: ${r.attribute} changed ${r.before} → ${r.after}\n` +
      `  Why: ${r.why}.\n` +
      `  To accept it, delete ${lockPath(r)} from ${lockfile}.`
    );
  });
  // An index whose source changed identity takes the note below, not the
  // sibling route, even where the same edit also changed its own declaration:
  // the route would read the source under the new identity and fail (§13.3).
  const stale = new Set(
    refusals.filter((r) => r.index && r.sourceIdentity === true).map(lockPath),
  );
  const routed = new Set(
    refusals.filter((r) => r.index && r.restored !== true && !stale.has(lockPath(r))).map(lockPath),
  );
  // A repointed index takes the route over its new source, and the old index
  // is the old source's own, not a sibling to retire (#342, as Django's #340).
  const repointed = new Set(
    refusals.filter((r) => r.repoint === true && routed.has(lockPath(r))).map(lockPath),
  );
  const hasIndex = routed.size > 0;
  const hasSibling = [...routed].some((p) => !repointed.has(p));
  const hasRepoint = repointed.size > 0;
  const hasSourceIdentity = stale.size > 0;
  const hasMovedSource = refusals.some((r) => r.movedSource === true);
  const hasIdentity = refusals.some((r) => !r.index);
  const routes: string[] = [];
  // The identity route first: the source-identity note below is its index
  // half (#329 review).
  if (hasIdentity) {
    routes.push(
      "For a changed encrypted-column identity, the stored values must be " +
        "re-encrypted by other means, or the data moved to a new column; a blind " +
        "index over the column must be rebuilt as well.",
    );
  }
  if (hasIndex) {
    // #329: the route #315 built. Prisma declares the new index (#330) and its
    // backfill frontend fills it (docs/13 §10.6 step 4); the message says how.
    routes.push(
      "A declaration changed under the same index_id is never the route: the index_id " +
        "names one declaration (spec §7.8) and is part of the index key's derivation " +
        "context (§7.2). " +
        (hasSibling
          ? "The route is a new index sibling beside the old one, under a new index_id " +
            "and declared `building`, which every write derives while the old one keeps " +
            "serving lookups "
          : // A repoint target may have no index of its own to serve meanwhile
            // (#344 review): equality on a building-only column is refused.
            "The route is a new index, under a new index_id and declared `building`, " +
            "which every write derives ") +
        "(tools/backfill/PROCEDURE.md §13; docs/13 §1.1, " +
        "https://github.com/fieldseal-dev/fieldseal-spec/issues/330). Fill it for the " +
        "rows written before with a reindex run: this package's " +
        "`fieldseal-prisma-backfill reindex MODEL --target FIELD=INDEX_ID`, or another " +
        "frontend's over the same database, such as the Django adapter's " +
        "`manage.py fieldseal_backfill reindex`. Only once all four conditions of " +
        "tools/backfill/PROCEDURE.md §13.4 hold, switch: " +
        (hasSibling
          ? "drop `building` from the new sibling, and delete the old one or mark it `building`."
          : "drop `building` from the new index."),
    );
  }
  if (hasRepoint) {
    routes.push(
      "For an index repointed at another source, the new index is declared over that " +
        "source, and the old index is not its sibling: it belongs to the old source, which " +
        "keeps it for as long as it needs equality, and its declaration and column go once " +
        "it does not.",
    );
  }
  if (hasSourceIdentity) {
    // As Django's #288 message says for the same case (#329 review).
    routes.push(
      "An index whose source column's identity changed is derived under the source's " +
        "column_uuid and tenant (spec §7.2), so its stored values go stale with the " +
        "source's, and the reindex route does not repair them: a reindex run fills an " +
        "index value that is missing and never rewrites one that is present " +
        "(tools/backfill/PROCEDURE.md §13.2), and reads each source value under the new " +
        "identity (§13.3), which fails until the values are re-encrypted. Rebuild the " +
        "index values by the same means that re-encrypt the column, or move the data to " +
        "a new column, whose indexes are derived as each value is written.",
    );
  }
  if (hasMovedSource) {
    routes.push(
      "An index moved to a source the lock did not record under that identity reads " +
        "the same way, since the lock is keyed by physical name and cannot tell a column " +
        "renamed or added in this edit from one whose identity changed (docs/13 §1): a " +
        "source renamed in the same edit as its identity change, or an index repointed " +
        "at a column renamed or added in this edit. If that column's identity did not " +
        "change, its values are not stale and nothing needs re-encrypting: the route is " +
        "a new index over it, under a new index_id and declared `building`, filled by a " +
        "reindex run and switched once tools/backfill/PROCEDURE.md §13.4 holds, and the " +
        "old index stays the old source's own. Taken that way, the edit leaves the " +
        "index's recorded entry as it was, so there is no entry to delete.",
    );
  }
  if (refusals.some((r) => r.restored === true)) {
    routes.push(
      "An index that was removed comes back as a new one, over an empty column. Drop " +
        "its column with the declaration, or set it to NULL in every row, because a " +
        "reindex run fills an index value that is missing and never rewrites one that is " +
        "present (tools/backfill/PROCEDURE.md §13.2). Then delete the `retired` entry, " +
        "declare the index `building`, fill it with a reindex run " +
        "(`fieldseal-prisma-backfill reindex MODEL --target FIELD=INDEX_ID`), and drop " +
        "`building` once the four conditions of §13.4 hold. An index under a new index_id " +
        "in a new column takes the same steps and leaves the old column alone.",
    );
  }
  return (
    `fieldseal: ${String(refusals.length)} declaration change(s) refused. \`prisma generate\` ` +
    `compares the schema with ${lockfile}, which records what the stored values were ` +
    `written under, and changed attributes that make them unreadable. Neither the ` +
    `field map nor the lockfile was written.\n\n` +
    items.join("\n\n") +
    `\n\n${routes.join(" ")} Deleting an entry from ${lockfile} and running ` +
    `\`prisma generate\` again is your reviewable statement that the stored values ` +
    `were rebuilt or re-encrypted by other means; the new declaration is then recorded.`
  );
}

export type LockOutcome = "created" | "updated" | "unchanged";

/**
 * Decide what to do with the lockfile: throws on malformation, on a lock that
 * belongs to another schema, or on a refusal; otherwise returns the text to
 * write (or null for no write), what happened, and for an update a summary.
 *
 * A lock that differs only in formatting (a CRLF checkout, a reformatted
 * file) is unchanged: it is compared as parsed, not as text.
 */
export function reconcileLock(
  existing: string | null,
  next: Lock,
  origins: Origins,
  where: string,
): { text: string | null; outcome: LockOutcome; summary?: string } {
  if (existing === null) return { text: renderLock(next), outcome: "created" };
  const old = parseLock(existing, where);
  if (old.schema !== next.schema) {
    throw new FieldsealConfigurationError(
      `fieldseal: the lockfile ${where} belongs to the schema ${old.schema}, and this ` +
        `generate is for ${next.schema}. Two schemas sharing one lockfile would each ` +
        `erase the other's baseline. Give this schema its own with ` +
        `\`lockfile = "..."\` in its generator block; if the schema was moved or ` +
        `renamed, change "schema" in the lockfile to ${q(next.schema)}.`,
    );
  }
  const refusals = compareLocks(old, next, origins);
  if (refusals.length > 0) {
    throw new FieldsealConfigurationError(renderRefusals(refusals, where));
  }
  const now = withRetired(old, next, origins);
  const text = renderLock(now);
  if (renderLock(old) === text) return { text: null, outcome: "unchanged" };
  return { text, outcome: "updated", summary: summarize(old, now) };
}

/** What an update changed, in entries, for the generator's note. */
function summarize(old: Lock, next: Lock): string {
  const entries = (l: Lock): Map<string, string> => {
    const m = new Map<string, string>();
    for (const [t, tv] of Object.entries(l.tables)) {
      m.set(`${t}`, JSON.stringify(tv.tableUuid));
      for (const [c, cv] of Object.entries(tv.columns)) m.set(`${t}.${c}`, JSON.stringify(cv));
    }
    return m;
  };
  const a = entries(old);
  const b = entries(next);
  let added = 0;
  let removed = 0;
  let changed = 0;
  for (const [k, v] of b) {
    const was = a.get(k);
    if (was === undefined) added += 1;
    else if (was !== v) changed += 1;
  }
  for (const k of a.keys()) if (!b.has(k)) removed += 1;
  const retired = (l: Lock): number =>
    Object.values(l.tables).reduce((n, t) => n + Object.keys(t.retired ?? {}).length, 0);
  const gone = retired(next) - retired(old);
  return (
    `${String(added)} added, ${String(removed)} removed, ${String(changed)} rewritten` +
    (gone > 0
      ? `; ${String(gone)} removed index(es) recorded under "retired": from now on their ` +
        `values go stale, so drop their columns, and do not declare them again as they were`
      : "")
  );
}
