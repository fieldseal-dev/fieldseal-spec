/**
 * A table, its key, its target columns and the `config` they make (PROCEDURE
 * §4, §5.1, §5.5), resolved from the validated field map and checked against
 * the database's catalog. Writes nothing.
 */

import { indexRegistryKey, type ValidatedIndex } from "@fieldseal/core";

import {
  type ColumnInfo,
  type EncryptedFieldDecl,
  type IndexFieldDecl,
  physicalModel,
  type ResolvedModel,
  type TableName,
} from "../fieldmap.ts";
import type { ExtensionInternals } from "../internals.ts";
import { checkCatalog, readCatalog } from "./catalog.ts";
import {
  build as buildConfig,
  digest,
  differences,
  type Doc,
  REMOVED,
  serialize,
  type TenantMember,
  unrecordedNote,
} from "./config.ts";
import { sha256Hex } from "./confighash.ts";
import { type KeyKind, type Row, scopeValue, type SelectSpec, type TenantKind, tenantBytes } from "./cursor.ts";
import { Db, quote } from "./db.ts";
import { dropsMicroseconds, fits, microsecondsNote, mismatchWarning, paddingNote, padsTextPath } from "./legacytypes.ts";
import { BackfillError, PROCEDURE_VERSION } from "./procedure.ts";
import type * as state from "./state.ts";

export interface TargetPlan {
  readonly decl: EncryptedFieldDecl;
  /** The column's UUID, 32 lowercase hex digits. */
  readonly columnUuid: string;
  /** The SQL name of the encrypted column. */
  readonly column: string;
  /**
   * The legacy plaintext column, for the two-column shape; null in place (§6.1). `type` is its Prisma type, which on
   * SQLite decides which stored values its ordinary read takes exactly (#435). `refusal` is what the Postgres catalog
   * check found (#456): `mismatch`, a column of another type than the field's, whose every non-NULL value is refused
   * without being read; `microseconds`, a `DateTime` over a column finer than the millisecond, whose values with a
   * digit past it are refused; null otherwise, and always on SQLite.
   */
  readonly source: {
    readonly field: string;
    readonly column: string;
    readonly type: string;
    readonly refusal: "mismatch" | "microseconds" | null;
  } | null;
  /** Every index declared on the column, serving and building. */
  readonly indexes: readonly IndexFieldDecl[];
  /** §4's `tenant` member for this column, or null where it is not tenant-bound. */
  readonly tenant: TenantMember | null;
  /** A `reindex` run's target index on this column and its SQL column (PROCEDURE §13.1); null for `encrypt`. */
  readonly target: { readonly decl: IndexFieldDecl; readonly column: string } | null;
  /** A `clear` run's indexes on this column: each declared index, serving and building, and its one SQL column (§14.1). */
  readonly clear: readonly { readonly decl: IndexFieldDecl; readonly column: string }[];
}

/** `verify` writes nothing: its plan is the columns it reads and how (PROCEDURE §8). */
export type PlanJob = "encrypt" | "rotate" | "reindex" | "clear" | "verify";

export interface Plan {
  readonly job: PlanJob;
  readonly modelName: string;
  readonly model: ResolvedModel;
  readonly table: TableName;
  /** The table's name as the run row records it (informational). */
  readonly tableName: string;
  /** 32 lowercase hex digits. */
  readonly tableUuid: string;
  readonly key: {
    readonly field: string;
    readonly column: string;
    readonly kind: KeyKind;
    readonly prismaType: string;
    readonly sqlType: string;
  };
  readonly targets: readonly TargetPlan[];
  /** The run's tenant column (a model field) and its §5.5 type, or null when no target is tenant-bound. */
  readonly tenant: { readonly field: string; readonly column: string; readonly kind: TenantKind } | null;
  readonly config: Doc;
  readonly configText: string;
  readonly configHash: string;
  readonly spec: SelectSpec;
  /** A `clear` run's tenant, as its `tenant_id` bytes (§5.5); null for a run over every row, and for every other job (§14.2). */
  readonly scope: Uint8Array | null;
  /** §14.2: what a `clear` run states at start about its select's prefilter; null for every other job. */
  readonly prefilterLine: string | null;
  /**
   * What the start prints about the legacy columns' types (#456): a warning for each column of another type than its
   * field's, and a note for each `DateTime` over a column finer than the millisecond. Names and types only, no value.
   */
  readonly legacyLines: readonly string[];
}

/**
 * §14.2: whether the row is in a `clear` run's scope. Its tenant column, rendered as §5.5 says, equals the scope's
 * tenant, byte for byte; every row, for a run over every row. The prefilter is a speed-up; membership is this test.
 */
export function inScope(plan: Plan, row: Row): boolean {
  if (plan.scope === null) return true;
  const tenant = plan.tenant === null ? null : tenantBytes(plan.tenant.kind, row.tenant);
  return tenant !== null && Buffer.from(tenant).equals(Buffer.from(plan.scope));
}

export interface PlanInput {
  readonly model: string;
  /**
   * The encrypted fields to cover; null: for `encrypt`, the ones `sources` and `inPlace` name, or all of them; for
   * `verify`, all of them (PROCEDURE §8).
   */
  readonly columns: readonly string[] | null;
  /** `FIELD` to `LEGACY_FIELD`, the two-column shape. */
  readonly sources: Readonly<Record<string, string>>;
  /** Columns named in place; for `verify`, the columns whose in-place shape is stated (PROCEDURE §8). */
  readonly inPlace: readonly string[];
  /** The model field that holds each row's tenant. */
  readonly tenant: string | null;
  /**
   * A resume passes each column's `tenant` member as `planFor` read it from the
   * stored run; the start refusals that say a tenant is missing or unused are
   * then not made, because the comparison names the member.
   */
  readonly members?: Readonly<Record<string, TenantMember | null>> | undefined;
  /** The job; default `encrypt`. */
  readonly job?: PlanJob | undefined;
  /** For `reindex`: `(FIELD, INDEX_ID)` pairs as the operator named them (PROCEDURE §13.1). */
  readonly targets?: readonly (readonly [string, string])[] | undefined;
  /** For `reindex`: the plan is §13.5's sample check's, which writes nothing; for `clear`, §14.5's check's. */
  readonly check?: boolean | undefined;
  /** For `clear`: the tenant whose rows are cleared, as text (`--scope`) or as hex for a binary column (`--scope-hex`). */
  readonly scope?: string | null | undefined;
  readonly scopeHex?: string | null | undefined;
  /** For `clear`: the run clears every row, its columns being none of them tenant-bound (PROCEDURE §14.2). */
  readonly allRows?: boolean | undefined;
}

function hex(uuid: string): string {
  return uuid.replaceAll("-", "").toLowerCase();
}

const KEY_TYPES: Readonly<Record<string, KeyKind>> = { Int: "int", BigInt: "int", String: "text" };

function tenantKindOf(modelName: string, field: string, info: ColumnInfo, sqlType: string): TenantKind {
  if (info.kind === "enum") {
    throw new BackfillError(
      `${modelName}.${field} is an enum. PROCEDURE §5.5 takes a tenant column of type text, binary, int or uuid.`,
    );
  }
  switch (info.type) {
    case "String":
      return sqlType === "uuid" ? "uuid" : "text";
    case "Int":
    case "BigInt":
      return "int";
    case "Bytes":
      return "binary";
    default:
      throw new BackfillError(
        `${modelName}.${field} is a ${info.type}. PROCEDURE §5.5 takes a tenant column of type text, binary, int or uuid.`,
      );
  }
}

export async function buildPlan(internals: ExtensionInternals, db: Db, input: PlanInput): Promise<Plan> {
  const name = input.model;
  const model = internals.map.byModel.get(name);
  if (model === undefined) {
    const declared = [...internals.map.byModel.values()].filter((m) => m.encrypted.length > 0).map((m) => m.model);
    throw new BackfillError(
      `${name} is not a model in the field map. Models with encrypted columns: ${declared.join(", ") || "none"}.`,
    );
  }
  if (model.tableUuid === null || model.encrypted.length === 0) {
    throw new BackfillError(`${name} declares no encrypted column.`);
  }
  const physical = physicalModel(model);
  if (physical === null) {
    throw new BackfillError(
      `The field map has no physical names for ${name}: it was generated before the map recorded each table's SQL ` +
        "name, its columns and its primary key (docs/13 §10.3 item 1). The backfill cannot name a table or a key " +
        "without them. Re-run `prisma generate` with this release's generator.",
    );
  }
  const columnOf = new Map(physical.columns.map((c) => [c.field, c]));
  const encrypted = new Map(model.encrypted.map((e) => [e.field, e]));

  const job: PlanJob = input.job ?? "encrypt";
  const check = input.check === true;
  const verify = job === "verify";
  /** How a message names what is being planned. */
  const what = verify ? "this verify" : "this run";
  // §13.1: a reindex run covers the columns it names a target for, one target each.
  let reindex: Map<string, string> | null = null;
  if ((job === "rotate" || job === "clear") && (Object.keys(input.sources).length > 0 || input.inPlace.length > 0)) {
    throw new BackfillError(`a ${job} run reads no legacy column; it has no --source (PROCEDURE §4).`);
  }
  if (job === "reindex") {
    if (Object.keys(input.sources).length > 0 || input.inPlace.length > 0) {
      throw new BackfillError(
        "a reindex run reads each value from its encrypted column; it has no --source (PROCEDURE §4).",
      );
    }
    reindex = new Map();
    const twice: string[] = [];
    for (const [field, indexId] of input.targets ?? []) {
      const seen = reindex.get(field);
      if (seen !== undefined) twice.push(`${field} ('${seen}' and '${indexId}')`);
      else reindex.set(field, indexId);
    }
    if (twice.length > 0) {
      throw new BackfillError(
        `${twice.join(", ")}: two targets on one column. A reindex run fills one index per column (PROCEDURE ` +
          "§13.1); run them one after the other.",
      );
    }
    if (reindex.size === 0) {
      throw new BackfillError("a reindex run needs a target: --target FIELD=INDEX_ID (PROCEDURE §13.1).");
    }
  }

  // The columns this run covers.
  const sourceNames = Object.keys(input.sources);
  const both = input.inPlace.filter((c) => sourceNames.includes(c));
  if (both.length > 0) {
    throw new BackfillError(
      `${both.join(", ")}: named both with --source and with --in-place. A column is in one shape or the other (PROCEDURE §6.1).`,
    );
  }
  const names =
    reindex !== null
      ? [...reindex.keys()]
      : input.columns !== null
      ? [...input.columns]
      : !verify && sourceNames.length + input.inPlace.length > 0
        ? [...new Set([...sourceNames, ...input.inPlace])]
        : model.encrypted.map((e) => e.field);
  if (names.length === 0) throw new BackfillError(`${name} declares no encrypted column.`);
  const unknown = [...new Set(names)].filter((n) => !encrypted.has(n)).sort();
  if (unknown.length > 0) throw new BackfillError(`${unknown.join(", ")}: not an encrypted column of ${name}.`);
  const repeated = [...new Set(names.filter((c, i) => names.indexOf(c) !== i))].sort();
  if (repeated.length > 0) {
    throw new BackfillError(
      verify
        ? `${repeated.join(", ")}: named more than once in --columns.`
        : `${repeated.join(", ")}: named more than once in the columns of this run. A column is converted once ` +
          "per run (PROCEDURE §3 keys its counts by column).",
    );
  }
  const stray = [...sourceNames, ...input.inPlace].filter((c) => !names.includes(c)).sort();
  if (stray.length > 0) {
    throw new BackfillError(`--source or --in-place names ${stray.join(", ")}, which ${what} does not cover.`);
  }

  // The legacy source columns: plaintext columns of the model, never an encrypted or index column.
  const reserved = new Set([...model.encrypted.map((e) => e.field), ...model.indexes.map((i) => i.field)]);
  const sourceOf = new Map<
    string,
    { field: string; column: string; type: string; kind: "scalar" | "enum"; refusal: "mismatch" | "microseconds" | null }
  >();
  for (const [field, legacy] of Object.entries(input.sources)) {
    const info = columnOf.get(legacy);
    if (info === undefined || reserved.has(legacy)) {
      throw new BackfillError(`--source ${field}=${legacy}: ${legacy} is not a plaintext column of ${name}.`);
    }
    sourceOf.set(field, { field: legacy, column: info.column, type: info.type, kind: info.kind, refusal: null });
  }

  // §13.1: each column's one target index, read from the declarations.
  const targetOf = new Map<string, { decl: IndexFieldDecl; column: string }>();
  if (reindex !== null) {
    for (const [field, indexId] of reindex) {
      const declared = model.indexes.filter((i) => i.source === field);
      const matching = declared.filter((i) => i.indexId === indexId);
      if (matching.length === 0) {
        throw new BackfillError(
          `--target ${field}=${indexId}: ${name}.${field} declares no index '${indexId}' (it declares ` +
            `${declared.map((i) => `'${i.indexId}'`).join(", ") || "none"}). The target is a building index ` +
            "declared beside the serving one: an index column whose @fieldseal annotation names this column and " +
            "carries `building: true` (PROCEDURE §13.1, docs/13 §1.1).",
        );
      }
      if (matching.length !== 1) {
        throw new BackfillError(
          `--target ${field}=${indexId}: ${name} has ${String(matching.length)} index columns storing ` +
            `'${indexId}', and a reindex run writes exactly one. Declare one.`,
        );
      }
      const decl = matching[0]!;
      if (!check && decl.building !== true) {
        throw new BackfillError(
          `--target ${field}=${indexId}: '${indexId}' serves ${name}.${field}'s lookups (its annotation has no ` +
            "`building: true`). A reindex target must not serve lookups: until every row has it, a lookup through " +
            "it misses every row the run has not reached, with nothing raised (PROCEDURE §13.1). Declare the new " +
            "index with `building: true` and switch to it after the run (PROCEDURE §13.4).",
        );
      }
      targetOf.set(field, { decl, column: columnOf.get(decl.field)?.column ?? decl.field });
    }
  }

  // §14.1: a clear run's indexes are every index declared on each column, serving and building, each in its one
  // column. Declared indexes only: an index whose declaration was removed and whose column still exists is not an
  // index of the column to this adapter, and is neither cleared nor counted.
  const clearOf = new Map<string, { decl: IndexFieldDecl; column: string }[]>();
  if (job === "clear") {
    for (const n of names) {
      const declared = model.indexes.filter((i) => i.source === n);
      const group: { decl: IndexFieldDecl; column: string }[] = [];
      for (const indexId of [...new Set(declared.map((i) => i.indexId))]) {
        const columns = declared.filter((i) => i.indexId === indexId);
        if (columns.length !== 1) {
          throw new BackfillError(
            `${name}.${n} declares index '${indexId}', and ${name} has ${String(columns.length)} index columns ` +
              "storing it; a clear run clears exactly one per declared index. Declare one.",
          );
        }
        const decl = columns[0]!;
        group.push({ decl, column: columnOf.get(decl.field)?.column ?? decl.field });
      }
      clearOf.set(n, group);
    }
  }

  // §2 item 4: the read mode fits the job.
  const mode = internals.client.readMode;
  if (verify && mode !== "readonly") {
    throw new BackfillError(
      `the client is \`${mode}\`, and verify runs under a \`readonly\` client, which cannot write (PROCEDURE §2 ` +
        "item 4). Return `readMode: \"readonly\"` from defineBackfill for the `verify` job.",
    );
  }
  if (mode === "readonly" && !check && !verify) {
    throw new BackfillError(
      `the client is \`readonly\`, and \`${job}\` writes (PROCEDURE §2 item 4). Return a \`readMode\` of \`strict\` or ` +
        `\`permissive\` from defineBackfill for the \`${job}\` job.`,
    );
  }
  const inPlace = job === "encrypt" ? names.filter((n) => !sourceOf.has(n)) : [];
  if (inPlace.length > 0 && mode !== "permissive") {
    throw new BackfillError(
      `${inPlace.join(", ")}: encrypting in place reads the legacy value through the adapter, and in \`strict\` that ` +
        "read raises NOT_CIPHERTEXT. Return `readMode: \"permissive\"` from defineBackfill for the `encrypt` job, or " +
        "name a legacy column with --source (PROCEDURE §2 item 4).",
    );
  }

  // The database's own view of the table.
  const catalog = await readCatalog(db, physical.table);

  // The primary key (§5.1).
  const keyFields = physical.primaryKey ?? [];
  const mapKey = keyFields.map((f) => ({ field: f, column: columnOf.get(f)?.column ?? f }));
  const tenantInfo = input.tenant === null ? undefined : columnOf.get(input.tenant);
  if (input.tenant !== null && (tenantInfo === undefined || reserved.has(input.tenant))) {
    throw new BackfillError(
      tenantInfo === undefined
        ? `--tenant ${input.tenant}: ${input.tenant} is not a column of ${name}.`
        : `--tenant ${input.tenant}: ${name}.${input.tenant} is a column the adapter encrypts, so it stores an ` +
          "envelope or an index value and not a tenant (PROCEDURE §5.5).",
    );
  }
  const needed = [
    ...names.map((n) => ({ field: n, column: columnOf.get(n)?.column ?? n })),
    ...[...sourceOf.values()],
    ...(tenantInfo === undefined ? [] : [{ field: input.tenant ?? "", column: tenantInfo.column }]),
    ...[...targetOf.values()].map((t) => ({ field: t.decl.field, column: t.column })),
    ...[...clearOf.values()].flat().map((t) => ({ field: t.decl.field, column: t.column })),
  ];
  checkCatalog(name, physical.table, mapKey, catalog, needed);

  // PROCEDURE §6.3 step 1, BF-68, #456: on Postgres, each legacy column's type against its field's Prisma type. A
  // mismatch refuses the column's values, not the run, so that a run over several columns converts the others.
  const legacyLines: string[] = [];
  for (const [field, source] of sourceOf) {
    const type = catalog.types.get(source.column);
    if (type === undefined) continue;
    if (!fits(source.type, source.kind, type)) {
      source.refusal = "mismatch";
      legacyLines.push(
        mismatchWarning(name, source, { field, valueType: encrypted.get(field)?.valueType ?? "string" }, type),
      );
    } else if (dropsMicroseconds(source.type, type)) {
      source.refusal = "microseconds";
      legacyLines.push(microsecondsNote(name, source, type));
    } else if (padsTextPath(source.type, encrypted.get(field)?.valueType ?? "string", type)) {
      legacyLines.push(paddingNote(name, source, { field, valueType: encrypted.get(field)?.valueType ?? "string" }));
    }
  }
  if (mapKey.length !== 1) {
    throw new BackfillError(
      `${name} has a composite primary key (${mapKey.map((k) => k.column).join(", ")}). PROCEDURE §5.1 allows one, ` +
        "and this frontend takes a single key column, as Django's does.",
    );
  }
  const keyField = mapKey[0]!;
  const keyInfo = columnOf.get(keyField.field);
  const keySql = catalog.columns.get(keyField.column) ?? "";
  const keyBase = keyInfo === undefined ? undefined : KEY_TYPES[keyInfo.type];
  if (keyInfo === undefined || keyInfo.kind === "enum" || keyBase === undefined) {
    throw new BackfillError(
      `${name}'s primary key ${keyField.field} is ${keyInfo === undefined ? "unknown" : `a ${keyInfo.type}`}. ` +
        "PROCEDURE §5.1 supports int, uuid and text key columns.",
    );
  }
  const keyKind: KeyKind = keyBase === "text" && keySql === "uuid" ? "uuid" : keyBase;

  // §5.5: which column is tenant-bound, and where its tenant comes from.
  const tenantKind =
    tenantInfo === undefined || input.tenant === null
      ? null
      : tenantKindOf(name, input.tenant, tenantInfo, catalog.columns.get(tenantInfo.column) ?? "");
  const bound = names.filter((n) => encrypted.get(n)?.tenantBound === true);
  let members: Readonly<Record<string, TenantMember | null>>;
  if (input.members === undefined) {
    if (bound.length > 0 && tenantInfo === undefined) {
      throw new BackfillError(
        verify
          ? `${bound.join(", ")} of ${name} is tenant-bound, and this verify names no tenant column for it. The ` +
            "sample decrypts each value under its row's own tenant, which the procedure takes from a column of the " +
            "row: name it with --tenant FIELD (PROCEDURE §5.5, §8)."
          : `${bound.join(", ")} of ${name} is tenant-bound, and this run names no tenant column for it. A ` +
            "tenant-bound column is written under each row's own tenant, which the procedure takes from a column of " +
            "the row: name it with --tenant FIELD (PROCEDURE §5.5).",
      );
    }
    if (tenantInfo !== undefined && bound.length === 0) {
      throw new BackfillError(
        `--tenant ${input.tenant ?? ""}: no column ${verify ? "this verify covers" : "of this run"} is tenant-bound, and a column that is not ` +
          "tenant-bound has no tenant column (PROCEDURE §5.5).",
      );
    }
    const recorded =
      tenantInfo === undefined || tenantKind === null ? null : { column: tenantInfo.column, type: tenantKind };
    members = Object.fromEntries(
      names.map((n) => [hex(encrypted.get(n)!.columnUuid), encrypted.get(n)!.tenantBound ? recorded : null]),
    );
  } else {
    members = input.members;
  }
  const anyTenant = Object.values(members).some((m) => m !== null);

  // §14.2: one clear run, one kind of scope.
  let scope: Uint8Array | null = null;
  let where: { sql: string; params: unknown[] } | null = null;
  if (job === "clear") {
    const scoped = clearScope(name, names, encrypted, input);
    if (scoped && tenantInfo !== undefined && tenantKind !== null && anyTenant) {
      const value = scopeValue(tenantKind, input.scope ?? null, input.scopeHex ?? null, { refuseOutsideInt64: !check });
      scope = value.bytes;
      where = prefilter(db, tenantInfo.column, tenantKind, value.param);
    }
    // Scoped with no tenant column is a resume whose run recorded none: its comparison names the member.
  }

  const tableUuid = hex(model.tableUuid);
  const tableBytes = Buffer.from(tableUuid, "hex");
  const targets: TargetPlan[] = names.map((n) => {
    const decl = encrypted.get(n)!;
    const columnUuid = hex(decl.columnUuid);
    return {
      decl,
      columnUuid,
      column: columnOf.get(n)?.column ?? n,
      source: ((s) => (s === undefined ? null : { field: s.field, column: s.column, type: s.type, refusal: s.refusal }))(
        sourceOf.get(n),
      ),
      indexes: model.indexes.filter((i) => i.source === n),
      tenant: members[columnUuid] ?? null,
      target: targetOf.get(n) ?? null,
      clear: clearOf.get(n) ?? [],
    };
  });
  const registry = internals.client.indexes;
  const document = buildConfig({
    job,
    tableUuid,
    // `reindex`, `clear` and `verify` write no envelope (PROCEDURE §4, §8).
    writeSuite: job === "encrypt" || job === "rotate" ? internals.client.writeSuite : null,
    // §4, §14.2: a clear run by tenant records the SHA-256 of the tenant's rendering, never the tenant.
    scope: scope === null ? null : sha256Hex(scope),
    cursor: [{ name: keyField.column, type: keyKind }],
    targets: targets.map((t) => ({
      columnUuid: t.columnUuid,
      logicalType: t.decl.valueType,
      storage: t.decl.storage,
      source: t.source === null ? null : t.source.column,
      tenant: t.tenant,
      // `reindex` records its one target (PROCEDURE §4, §13.1), `rotate` none: it writes the envelope column alone
      // (§7.3); `encrypt` and `clear` every declared index (§14.1).
      indexes: (job === "rotate" ? [] : t.target === null ? t.indexes : [t.target.decl]).map((i): ValidatedIndex => {
        const v = registry.get(indexRegistryKey(tableBytes, Buffer.from(t.columnUuid, "hex"), i.indexId));
        if (v === undefined) {
          throw new BackfillError(
            `${name}.${t.decl.field}: index ${i.indexId} is declared but not in the client's validated registry.`,
          );
        }
        return v;
      }),
    })),
  });
  const text = serialize(document);
  const tenant =
    anyTenant && tenantInfo !== undefined && tenantKind !== null && input.tenant !== null
      ? { field: input.tenant, column: tenantInfo.column, kind: tenantKind }
      : null;
  const table = physical.table;
  const plan: Plan = {
    job,
    modelName: name,
    model,
    table,
    tableName: table.schema === null ? table.name : `${table.schema}.${table.name}`,
    tableUuid,
    key: { field: keyField.field, column: keyField.column, kind: keyKind, prismaType: keyInfo.type, sqlType: keySql },
    targets,
    tenant,
    config: document,
    configText: text,
    configHash: digest(text),
    spec: {
      table,
      key: { column: keyField.column, kind: keyKind, sqlType: keySql },
      targets: targets.map((t) => ({
        column: t.column,
        storage: t.decl.storage,
        sourceColumn: t.source?.column ?? null,
        sourceType: t.source?.type ?? null,
        sourceRefusal: t.source?.refusal ?? null,
        indexColumn: t.target?.column ?? null,
        clearColumns: t.clear.map((c) => c.column),
      })),
      tenant: tenant === null ? null : { column: tenant.column, kind: tenant.kind },
      where,
    },
    scope,
    prefilterLine:
      job !== "clear"
        ? null
        : where === null
          ? "prefilter: none (every row is in the scope)"
          : `prefilter: an equality on ${tenant?.column ?? "?"} in the select; each selected row is then compared ` +
            "with the scope byte for byte, and a row outside it is skipped (PROCEDURE §14.2)",
    legacyLines,
  };
  return plan;
}

/**
 * PROCEDURE §14.2: one clear run, one kind of scope. Returns true for one tenant's rows (the caller parses the
 * tenant), false for every row, or refuses, in Django's words.
 */
function clearScope(
  name: string,
  names: readonly string[],
  encrypted: ReadonlyMap<string, EncryptedFieldDecl>,
  input: PlanInput,
): boolean {
  const bound = names.filter((n) => encrypted.get(n)?.tenantBound === true);
  const unbound = names.filter((n) => encrypted.get(n)?.tenantBound !== true);
  const given = (input.scope ?? null) !== null || (input.scopeHex ?? null) !== null;
  if (bound.length > 0 && unbound.length > 0) {
    throw new BackfillError(
      `refused: ${bound.join(", ")} of ${name} is tenant-bound and ${unbound.join(", ")} is not. A clear run clears ` +
        "one kind of scope, one tenant's rows or every row, so its columns are all tenant-bound under one tenant " +
        "column or none is: name them with --columns and run one clear for each (PROCEDURE §14.2). Nothing was " +
        "written.",
    );
  }
  if (bound.length === 0) {
    if (given) {
      throw new BackfillError(
        "refused: no column of this run is tenant-bound, so its scope is every row (spec §5.2: the whole column is " +
          "one DEK scope), and a tenant names nothing. Drop --scope and give --all-rows (PROCEDURE §14.2). Nothing " +
          "was written.",
      );
    }
    if (input.allRows !== true) {
      throw new BackfillError(
        "refused: no column of this run is tenant-bound, so a clear run clears every row of the table. Say so with " +
          "--all-rows (PROCEDURE §14.2). Nothing was written.",
      );
    }
    return false;
  }
  if (input.allRows === true) {
    throw new BackfillError(
      `refused: ${bound.join(", ")} of ${name} is tenant-bound, and --all-rows would clear every tenant's index ` +
        "values. Name the tenant with --scope (or --scope-hex for a binary tenant column) (PROCEDURE §14.2). Nothing " +
        "was written.",
    );
  }
  if (!given) {
    throw new BackfillError(
      `refused: ${bound.join(", ")} of ${name} is tenant-bound, and this run names no tenant to clear. Name it with ` +
        "--scope (or --scope-hex for a binary tenant column) (PROCEDURE §14.2). Nothing was written.",
    );
  }
  return true;
}

/**
 * The condition a `clear` run adds to its select (§14.2): an equality on the tenant column, the parameter cast to the
 * column's type where the binding needs it. A speed-up only: it matches under the database's collation and type
 * rules, so it can let rows of another tenant through (which `inScope` skips) or miss rows (which the check finds).
 */
function prefilter(
  db: Db,
  column: string,
  kind: TenantKind,
  param: string | Buffer,
): { sql: string; params: unknown[] } {
  const q = quote(column);
  if (kind === "int") return { sql: `${q} = CAST(? AS ${db.dialect === "sqlite" ? "INTEGER" : "BIGINT"})`, params: [param] };
  if (kind === "uuid" && db.dialect === "postgres") return { sql: `${q} = CAST(? AS UUID)`, params: [param] };
  return { sql: `${q} = ?`, params: [param] };
}

function refusal(runId: string, members: readonly string[]): string {
  return (
    `run ${runId} cannot be resumed: the configuration it was started with differs from the live one, so the rest ` +
    "of the table would be written differently from the part already done (PROCEDURE §4). " +
    `Differs: ${members.join(", ")}.` +
    unrecordedNote(members)
  );
}

export { refusal as resumeRefusal };

/**
 * The plan a stored run resumes under, rebuilt from the live code. The column
 * set and each column's legacy source are the run's own, read from its stored
 * `config`; everything else is rebuilt from the live client and declarations
 * and compared (PROCEDURE §4, *On resume*).
 */
export async function planFor(
  internals: ExtensionInternals,
  db: Db,
  run: state.Run,
  given: { readonly scope?: string | null; readonly scopeHex?: string | null } = {},
): Promise<Plan> {
  if (run.procedure_version !== PROCEDURE_VERSION) {
    throw new BackfillError(
      `run ${run.run_id} was written under procedure version ${String(run.procedure_version)}. This frontend ` +
        `implements version ${String(PROCEDURE_VERSION)} and will not resume it.`,
    );
  }
  if (run.job !== "encrypt" && run.job !== "rotate" && run.job !== "reindex" && run.job !== "clear") {
    throw new BackfillError(`run ${run.run_id} is a \`${run.job}\` job, which this frontend does not implement.`);
  }
  const job: PlanJob = run.job;
  const stored = JSON.parse(run.config) as Doc;
  // §14.2: a clear run by tenant stores only the digest of its tenant, so the operator names the tenant again, and
  // the comparison refuses one whose digest differs.
  const scope = given.scope ?? null;
  const scopeHex = given.scopeHex ?? null;
  const named = scope !== null || scopeHex !== null;
  let allRows = false;
  if (job === "clear") {
    allRows = stored["scope"] === null || stored["scope"] === undefined;
    if (allRows && named) {
      throw new BackfillError(
        `run ${run.run_id} clears every row of its table; it has no tenant, so --scope names nothing. Resume it ` +
          "without one (PROCEDURE §14.2). Nothing was written.",
      );
    }
    if (!allRows && !named) {
      throw new BackfillError(
        `run ${run.run_id} clears one tenant's rows, and records only a digest of that tenant. Name the tenant again ` +
          "with --scope (or --scope-hex for a binary tenant column); a tenant other than the run's is refused " +
          "(PROCEDURE §14.2). Nothing was written.",
      );
    }
  } else if (named) {
    throw new BackfillError(
      `run ${run.run_id} is a \`${run.job}\` job, which has no scope; --scope is for a \`clear\` run (PROCEDURE §14.2).`,
    );
  }
  const model = [...internals.map.byModel.values()].find(
    (m) => m.tableUuid !== null && hex(m.tableUuid) === run.table_uuid,
  );
  if (model === undefined) {
    throw new BackfillError(`no model in the field map has table_uuid ${run.table_uuid}. Differs: table_uuid.`);
  }
  const physical = physicalModel(model);
  const byUuid = new Map(model.encrypted.map((e) => [hex(e.columnUuid), e]));
  const byColumn = new Map((physical?.columns ?? []).map((c) => [c.column, c]));
  const columns: string[] = [];
  const sources: Record<string, string> = {};
  const gone: string[] = [];
  const entries: { target: EncryptedFieldDecl; own: TenantMember | null }[] = [];
  const reindex: [string, string][] = [];
  let tenantName: string | null = null;
  for (const entry of stored["columns"] as Doc[]) {
    const uuidHex = String(entry["column_uuid"]);
    const target = byUuid.get(uuidHex);
    if (target === undefined) {
      gone.push(`columns[${uuidHex}]`);
      continue;
    }
    if (job === "reindex") {
      // The targets are the run's own, from its stored `config` (PROCEDURE §13.1), checked against the live
      // declarations.
      const ids = ((entry["indexes"] ?? []) as Doc[]).map((i) => String(i["index_id"]));
      if (ids.length !== 1) {
        gone.push(`columns[${uuidHex}].indexes`);
        continue;
      }
      const indexId = ids[0]!;
      const decl = model.indexes.find((i) => i.source === target.field && i.indexId === indexId);
      if (decl === undefined) {
        gone.push(`columns[${uuidHex}].indexes[${indexId}]${REMOVED}`);
        continue;
      }
      if (decl.building !== true) {
        throw new BackfillError(
          `run ${run.run_id} cannot be resumed: its target index '${indexId}' on ${model.model}.${target.field} ` +
            "serves lookups now (its annotation has no `building: true`). A lookup through it misses every row the " +
            "run has not reached, with nothing raised; the switch comes after a complete run (PROCEDURE §13.1, " +
            "§13.4). Declare it `building: true` again and resume, or abandon the run. Nothing was written.",
        );
      }
      reindex.push([target.field, indexId]);
    }
    columns.push(target.field);
    if (entry["source"] !== null && entry["source"] !== undefined) {
      const source = byColumn.get(String(entry["source"]));
      if (source === undefined) {
        gone.push(`columns[${uuidHex}].source`);
        continue;
      }
      sources[target.field] = source.field;
    }
    const recorded = entry["tenant"] as Doc | null | undefined;
    if (recorded === null || recorded === undefined) {
      entries.push({ target, own: null });
      continue;
    }
    // The tenant column is the run's own, as `source` is: never the operator's (§5.5), so a resume cannot rebind it.
    const column = byColumn.get(String(recorded["column"]));
    if (column === undefined || column.kind === "enum" || !["String", "Int", "BigInt", "Bytes"].includes(column.type)) {
      gone.push(`columns[${uuidHex}].tenant`);
      continue;
    }
    tenantName = tenantName ?? column.field;
    // The type is the live column's; a changed type is the member that differs.
    entries.push({ target, own: { column: column.column, type: String(recorded["type"]) } });
  }
  if (gone.length > 0) throw new BackfillError(refusal(run.run_id, gone));
  const shared = entries.find((e) => e.own !== null)?.own ?? null;
  const split = entries
    .filter((e) => e.own !== null && shared !== null && (e.own.column !== shared.column))
    .map((e) => `columns[${hex(e.target.columnUuid)}].tenant`)
    .sort();
  if (split.length > 0) {
    throw new BackfillError(
      `run ${run.run_id} cannot be resumed: its columns record more than one tenant column, and this frontend binds ` +
        "one tenant column per run, so it would write them under the first one's tenant (PROCEDURE §5.5). " +
        `Differs: ${split.join(", ")}.`,
    );
  }
  // The live tenant type for the column the run named, so that a changed type shows as a changed member.
  const tenantColumn = tenantName === null ? undefined : (physical?.columns ?? []).find((c) => c.field === tenantName);
  let liveType: string | null = null;
  if (tenantColumn !== undefined && physical !== null) {
    const catalog = await readCatalog(db, physical.table);
    liveType = tenantKindOf(model.model, tenantColumn.field, tenantColumn, catalog.columns.get(tenantColumn.column) ?? "");
  }
  const members: Record<string, TenantMember | null> = {};
  const unplaced: string[] = [];
  for (const { target, own } of entries) {
    const uuidHex = hex(target.columnUuid);
    if (!target.tenantBound) members[uuidHex] = null;
    else if (own !== null || shared !== null) {
      const column = (own ?? shared)!.column;
      members[uuidHex] = { column, type: liveType ?? (own ?? shared)!.type };
    } else {
      members[uuidHex] = null;
      unplaced.push(`columns[${uuidHex}].tenant`);
    }
  }
  const live = await buildPlan(internals, db, {
    model: model.model,
    columns,
    sources,
    inPlace: [],
    tenant: tenantName,
    members,
    job,
    targets: job === "reindex" ? reindex : undefined,
    scope,
    scopeHex,
    allRows,
  });
  const differing = [...new Set([...differences(stored, live.config), ...unplaced])].sort();
  if (differing.length > 0 || live.configHash !== run.config_hash) {
    throw new BackfillError(refusal(run.run_id, differing.length > 0 ? differing : ["config"]));
  }
  return live;
}
