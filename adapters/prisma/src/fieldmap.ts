/**
 * The field map: the artifact the generator emits and the extension consumes.
 *
 * `docs/13` §1 called for a "frozen per-model field map" built by parsing `///`
 * annotations "read from the DMMF at runtime". The runtime half of that is not
 * available in Prisma 7: `Prisma.dmmf` no longer exists, and the client's
 * private `_runtimeDataModel` carries the model and relation graph but **no**
 * `documentation` -- the annotations are simply not in it. They survive only in
 * the schema source text (measured against 7.10.0, 2026-08-27).
 *
 * So the map is built where the annotations *are* available and the route is
 * supported: at `prisma generate`, from `options.dmmf`, which Prisma's own
 * parser populates with documentation on every model and field. The generator
 * emits this structure; the extension imports it.
 *
 * Two consequences, both improvements on the original design:
 *
 *  - A malformed declaration fails `prisma generate`, not the first request.
 *    That is the Prisma analogue of Django's startup system checks, and it is
 *    what `docs/13` §1 meant by "never a runtime skip".
 *  - The declarations and the relation graph arrive together, from one source.
 *    §2.1's visitor needs both, and at runtime they live in different places.
 *
 * The map is data, not behaviour: it carries no key material, no client, and
 * nothing derived. It is safe to commit and to read.
 */

import type { Argon2Params, IdfId, NormalizerId, OnUnindexable } from "@fieldseal/core";

import { FieldsealConfigurationError } from "./errors.ts";

/** How the envelope is rendered into the column (spec §3.3). */
export type Storage = "binary" | "base64";

/**
 * The *logical* type of the value, declared with `as:`.
 *
 * This has no counterpart in `docs/13` §1 and it has to exist. In Prisma the
 * schema type is the **storage** type -- the column is `Bytes` because it holds
 * an envelope -- so it cannot also say what the value is. Django never needed
 * this: `Encrypted(models.EmailField())` composes an inner field that carries
 * the logical type, and Prisma has no equivalent.
 *
 * `docs/14` §3 already names this as the adapter decision no core test can see:
 * "an IntegerField is not self-evidently `b\"42\"`". The rendering chosen here
 * is what a consumer in another language must decode, which is why the
 * cross-language producer exercises every one of these.
 */
/** Spec §3.6's closed vocabulary; `decimal` and `date` were added by G25 (#123). */
export type ValueType =
  | "string"
  | "bytes"
  | "int"
  | "decimal"
  | "float"
  | "boolean"
  | "date"
  | "datetime";

export const VALUE_TYPES: readonly ValueType[] = [
  "string",
  "bytes",
  "int",
  "decimal",
  "float",
  "boolean",
  "date",
  "datetime",
];

/** An encrypted value column. */
export interface EncryptedFieldDecl {
  readonly field: string;
  /** Surrogate, immutable, written literally in the schema (spec §6.1). */
  readonly columnUuid: string;
  readonly storage: Storage;
  /** What the value *is*, as opposed to how the envelope is stored. */
  readonly valueType: ValueType;
  /** Whether the tenant must be resolvable before this column may be written. */
  readonly tenantBound: boolean;
  /** The Prisma scalar type, so the codec knows what it is rendering. */
  readonly prismaType: string;
  /** What to call the value in a user-facing refusal (`docs/12` §10.2). */
  readonly noun: string;
}

/** A blind-index sibling column. */
export interface IndexFieldDecl {
  /** The sibling column itself, e.g. `emailBidx`. */
  readonly field: string;
  /** The encrypted field it indexes, e.g. `email`. */
  readonly source: string;
  readonly indexId: string;
  /**
   * The suite this index is DECLARED under (spec §7.2, #213): the `suite_id`
   * inside the index-key context, e.g. `0xFF01`. Required, with no default --
   * never filled from the client's `writeSuite`, because a default taken from
   * the write suite recreates the coupling the spec removed. Fixed for the life
   * of the index (spec §7.8). Whether it names a registered suite is the
   * core's question, asked at client construction.
   */
  readonly suiteId: number;
  readonly idf: IdfId;
  readonly normalize: NormalizerId;
  readonly truncateBits: number;
  readonly projectedPopulation: number;
  readonly argon2?: Argon2Params;
  readonly onUnindexable: OnUnindexable;
  readonly skewed: boolean;
  readonly prismaType: string;
  /**
   * A **building** index (spec §7.8, `tools/backfill/PROCEDURE.md` §13, #330):
   * derived on every write of its source, and never used to answer a lookup.
   * Absent on a serving index, so a map with none carries no new key.
   *
   * It exists for the rebuild: a changed index is a new declaration under a
   * new `index_id`, in its own sibling column, and until the `reindex` job has
   * filled that column for every row that holds an envelope, a lookup through
   * it misses each row not yet reached -- the silent wrong result spec §10.2
   * forbids. The old index keeps serving; moving lookups to the new one (the
   * switch) is dropping this mark, which changes no declaration.
   */
  readonly building?: true;
}

/** A relation edge, so the args-tree visitor can walk nested writes by schema. */
export interface RelationDecl {
  readonly field: string;
  readonly model: string;
  readonly isList: boolean;
}

export interface ModelMap {
  readonly model: string;
  /**
   * `null` on a model with no declarations of its own. Every model is in the
   * map, declared or not, because the relation graph must be walkable from
   * anywhere: a write can reach an encrypted column through a model that
   * declares nothing (`appointment.create({ data: { patient: { create: … } } })`),
   * and a map that omits the undeclared model makes that write a silent
   * plaintext bypass.
   */
  readonly tableUuid: string | null;
  readonly encrypted: readonly EncryptedFieldDecl[];
  readonly indexes: readonly IndexFieldDecl[];
  readonly relations: readonly RelationDecl[];
  /**
   * The model's unique keys -- `@id`, `@unique`, `@@id` and `@@unique` -- each
   * as the columns it spans. A `where` that pins every column of one to a value
   * matches at most one row, which is how the write pass tells an `updateMany`
   * that cannot share an envelope from one that can (#250).
   *
   * None of these columns is encrypted or an index sibling: declarations
   * refuses both inside a uniqueness constraint (spec §7.10).
   *
   * Optional, so a map emitted before it existed still loads without a version
   * bump. Such a map carries no keys, and every `updateMany` on it is then
   * treated as multi-row -- the refusal's side, not plaintext's.
   */
  readonly uniqueKeys?: readonly (readonly string[])[];
  /**
   * The table's SQL name: `@@map` or the model name, and its database schema
   * (`@@schema`, under multiSchema) or `null`. Absent from a map generated
   * before 2026-12-02 (#390). Read through `physicalModel`.
   */
  readonly table?: TableName;
  /**
   * Every stored column, in DMMF order: each scalar field, and each enum field
   * (an enum is a stored column), with its SQL name (`@map` or the field name)
   * and its type. Relation fields are not columns. Absent as `table` is.
   */
  readonly columns?: readonly ColumnInfo[];
  /**
   * The primary key's field names: the one `@id` field, or `@@id`'s fields in
   * the order it lists them. `null` for a model with neither. Apart from
   * `uniqueKeys`, which still lists every unique key together. Absent as
   * `table` is.
   */
  readonly primaryKey?: readonly string[] | null;
}

/** A table's SQL name, and the database schema it is in, if any. */
export interface TableName {
  readonly name: string;
  readonly schema: string | null;
}

/** One stored column of a model. */
export interface ColumnInfo {
  /** The Prisma field name. */
  readonly field: string;
  /** The SQL column name: `@map`, or the field name. */
  readonly column: string;
  /** The DMMF type as given: `String`, `Int`, `BigInt`, `Bytes`, ..., or an enum's name. */
  readonly type: string;
  /** `"enum"` when `type` names an enum; `"scalar"` otherwise. */
  readonly kind: "scalar" | "enum";
}

/**
 * The physical description a map carries for a model, or `null` for one that
 * does not (generated before the fields existed, or written by hand). The
 * backfill refuses a `null`: it cannot name a table or a key without them.
 */
export function physicalModel(model: ModelMap): {
  readonly table: TableName;
  readonly columns: readonly ColumnInfo[];
  readonly primaryKey: readonly string[] | null;
} | null {
  if (model.table === undefined || model.columns === undefined || model.primaryKey === undefined) {
    return null;
  }
  return { table: model.table, columns: model.columns, primaryKey: model.primaryKey };
}

/**
 * The emitted artifact.
 *
 * `version` is checked at extension construction: a map emitted by a different
 * generator version than the runtime expects is refused rather than read
 * optimistically, because the failure of a half-understood map is a column
 * quietly treated as plaintext.
 */
export interface FieldMap {
  readonly version: 2 | 3;
  readonly generator: string;
  readonly models: readonly ModelMap[];
}

// Version 2: every model in the schema is in the map (undeclared ones as
// relation-only entries with `tableUuid: null`), and the extension refuses an
// operation on a model the map does not carry. A version-1 map omitted
// undeclared models, which made any of them a silent bypass around the
// pipeline for the declared models they relate to.
//
// Version 3 (#330): an index may carry `building: true`. A version-2 runtime
// would read such an index as serving -- whichever sibling of a source came
// last would answer its lookups, a building one included -- so a map that can
// hold the mark must be refused by the release before it, and this release
// emits version 3. It still reads version 2: no version-2 map holds a building
// index, and nothing else changed meaning.
//
// `table`, `columns` and `primaryKey` (docs/13 §10.3 item 1, #390) were added
// without a bump, as `uniqueKeys` was: they change the meaning of nothing a
// runtime already reads, so a runtime that predates them reads the map as
// before, and the backfill, which needs them, tells a map that carries them
// from one that does not with `physicalModel`. A bump would have made every
// older runtime, and every tool that pins the version, refuse the new map for
// no gain.
export const FIELD_MAP_VERSION = 3 as const;
/** The versions this release reads. */
export const READABLE_FIELD_MAP_VERSIONS: readonly number[] = [2, 3];

/** Indexed view of the map, built once at extension construction. */
export interface ResolvedMap {
  readonly byModel: ReadonlyMap<string, ResolvedModel>;
  readonly source: FieldMap;
}

export interface ResolvedModel extends ModelMap {
  readonly encryptedByField: ReadonlyMap<string, EncryptedFieldDecl>;
  /**
   * The index that SERVES lookups on a source, keyed by the *source* field,
   * which is how a `where` clause names it. A building index is never here
   * (spec §7.8): a source whose only indexes are building has no entry, and
   * equality on it is refused as on a column with no index.
   */
  readonly indexBySource: ReadonlyMap<string, IndexFieldDecl>;
  /**
   * Every index over a source, serving first, then building in declaration
   * order. A write derives each of them, and a NULL sets each of them NULL.
   */
  readonly indexesBySource: ReadonlyMap<string, readonly IndexFieldDecl[]>;
  /** Keyed by the sibling column, so a filter naming it directly is catchable. */
  readonly indexByField: ReadonlyMap<string, IndexFieldDecl>;
  readonly relationByField: ReadonlyMap<string, RelationDecl>;
}

/**
 * Resolve the model a relation edge points at, refusing a miss.
 *
 * A fresh map cannot miss: the generator emits every model in the schema,
 * declared or not. So a relation naming a model the map does not carry means
 * the map is stale or was edited -- the same verdict the extension reaches for
 * an unmapped *top* model -- and walking past it would reopen that bypass one
 * hop down: a nested write through the edge stores plaintext, a read returns
 * raw envelope bytes, a filter goes unexamined, all silently.
 */
export function relationTarget(
  map: ResolvedMap,
  model: ResolvedModel,
  rel: RelationDecl,
): ResolvedModel {
  const target = map.byModel.get(rel.model);
  if (target === undefined) {
    throw new FieldsealConfigurationError(
      `fieldseal: ${model.model}.${rel.field} relates to "${rel.model}", which ` +
        `is not in the field map (generated by ${map.source.generator}). The ` +
        `generator emits every model in the schema, so a missing one means the ` +
        `map is stale or was edited -- re-run \`prisma generate\`. It is ` +
        `refused rather than skipped because a skipped relation is the ` +
        `unmapped-model bypass one hop down: a nested write through it would ` +
        `store plaintext with nothing raised.`,
    );
  }
  return target;
}

export function resolveMap(map: FieldMap): ResolvedMap {
  const byModel = new Map<string, ResolvedModel>();
  for (const m of map.models) {
    byModel.set(m.model, {
      ...m,
      encryptedByField: new Map(m.encrypted.map((e) => [e.field, e])),
      indexBySource: new Map(
        m.indexes.filter((i) => i.building !== true).map((i) => [i.source, i]),
      ),
      indexesBySource: groupBySource(m.indexes),
      indexByField: new Map(m.indexes.map((i) => [i.field, i])),
      relationByField: new Map(m.relations.map((r) => [r.field, r])),
    });
  }
  return { byModel, source: map };
}

function groupBySource(indexes: readonly IndexFieldDecl[]): Map<string, IndexFieldDecl[]> {
  const out = new Map<string, IndexFieldDecl[]>();
  const ordered = [
    ...indexes.filter((i) => i.building !== true),
    ...indexes.filter((i) => i.building === true),
  ];
  for (const i of ordered) {
    const list = out.get(i.source);
    if (list === undefined) out.set(i.source, [i]);
    else list.push(i);
  }
  return out;
}

/** Whether `field` has an index that is building and none that serves. */
export function onlyBuilding(model: ResolvedModel, field: string): readonly IndexFieldDecl[] | null {
  if (model.indexBySource.has(field)) return null;
  const all = model.indexesBySource.get(field);
  return all !== undefined && all.length > 0 ? all : null;
}
