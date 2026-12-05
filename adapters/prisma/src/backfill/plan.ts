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
import { build as buildConfig, digest, differences, type Doc, serialize, type TenantMember, unrecordedNote } from "./config.ts";
import { type KeyKind, type SelectSpec, type TenantKind } from "./cursor.ts";
import { Db } from "./db.ts";
import { BackfillError, PROCEDURE_VERSION } from "./procedure.ts";
import type * as state from "./state.ts";

export interface TargetPlan {
  readonly decl: EncryptedFieldDecl;
  /** The column's UUID, 32 lowercase hex digits. */
  readonly columnUuid: string;
  /** The SQL name of the encrypted column. */
  readonly column: string;
  /** The legacy plaintext column, for the two-column shape; null in place (§6.1). */
  readonly source: { readonly field: string; readonly column: string } | null;
  /** Every index declared on the column, serving and building. */
  readonly indexes: readonly IndexFieldDecl[];
  /** §4's `tenant` member for this column, or null where it is not tenant-bound. */
  readonly tenant: TenantMember | null;
}

export interface Plan {
  readonly job: "encrypt";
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
}

export interface PlanInput {
  readonly model: string;
  /** The encrypted fields to cover; null: the ones `sources` and `inPlace` name, or all of them. */
  readonly columns: readonly string[] | null;
  /** `FIELD` to `LEGACY_FIELD`, the two-column shape. */
  readonly sources: Readonly<Record<string, string>>;
  /** Columns named in place. */
  readonly inPlace: readonly string[];
  /** The model field that holds each row's tenant. */
  readonly tenant: string | null;
  /**
   * A resume passes each column's `tenant` member as `planFor` read it from the
   * stored run; the start refusals that say a tenant is missing or unused are
   * then not made, because the comparison names the member.
   */
  readonly members?: Readonly<Record<string, TenantMember | null>> | undefined;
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

  // The columns this run covers.
  const sourceNames = Object.keys(input.sources);
  const both = input.inPlace.filter((c) => sourceNames.includes(c));
  if (both.length > 0) {
    throw new BackfillError(
      `${both.join(", ")}: named both with --source and with --in-place. A column is in one shape or the other (PROCEDURE §6.1).`,
    );
  }
  const names =
    input.columns !== null
      ? [...input.columns]
      : sourceNames.length + input.inPlace.length > 0
        ? [...new Set([...sourceNames, ...input.inPlace])]
        : model.encrypted.map((e) => e.field);
  if (names.length === 0) throw new BackfillError(`${name} declares no encrypted column.`);
  const unknown = [...new Set(names)].filter((n) => !encrypted.has(n)).sort();
  if (unknown.length > 0) throw new BackfillError(`${unknown.join(", ")}: not an encrypted column of ${name}.`);
  const repeated = [...new Set(names.filter((c, i) => names.indexOf(c) !== i))].sort();
  if (repeated.length > 0) {
    throw new BackfillError(
      `${repeated.join(", ")}: named more than once in the columns of this run. A column is converted once per ` +
        "run (PROCEDURE §3 keys its counts by column).",
    );
  }
  const stray = [...sourceNames, ...input.inPlace].filter((c) => !names.includes(c)).sort();
  if (stray.length > 0) {
    throw new BackfillError(`--source or --in-place names ${stray.join(", ")}, which this run does not cover.`);
  }

  // The legacy source columns: plaintext columns of the model, never an encrypted or index column.
  const reserved = new Set([...model.encrypted.map((e) => e.field), ...model.indexes.map((i) => i.field)]);
  const sourceOf = new Map<string, { field: string; column: string }>();
  for (const [field, legacy] of Object.entries(input.sources)) {
    const info = columnOf.get(legacy);
    if (info === undefined || reserved.has(legacy)) {
      throw new BackfillError(`--source ${field}=${legacy}: ${legacy} is not a plaintext column of ${name}.`);
    }
    sourceOf.set(field, { field: legacy, column: info.column });
  }

  // §2 item 4: the read mode fits the job.
  const mode = internals.client.readMode;
  if (mode === "readonly") {
    throw new BackfillError(
      "the client is `readonly`, and `encrypt` writes (PROCEDURE §2 item 4). Return a `readMode` of `strict` or " +
        "`permissive` from defineBackfill for the `encrypt` job.",
    );
  }
  const inPlace = names.filter((n) => !sourceOf.has(n));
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
  ];
  checkCatalog(name, physical.table, mapKey, catalog, needed);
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
        `${bound.join(", ")} of ${name} is tenant-bound, and this run names no tenant column for it. A tenant-bound ` +
          "column is written under each row's own tenant, which the procedure takes from a column of the row: name " +
          "it with --tenant FIELD (PROCEDURE §5.5).",
      );
    }
    if (tenantInfo !== undefined && bound.length === 0) {
      throw new BackfillError(
        `--tenant ${input.tenant ?? ""}: no column of this run is tenant-bound, and a column that is not ` +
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

  const tableUuid = hex(model.tableUuid);
  const tableBytes = Buffer.from(tableUuid, "hex");
  const targets: TargetPlan[] = names.map((n) => {
    const decl = encrypted.get(n)!;
    const columnUuid = hex(decl.columnUuid);
    return {
      decl,
      columnUuid,
      column: columnOf.get(n)?.column ?? n,
      source: sourceOf.get(n) ?? null,
      indexes: model.indexes.filter((i) => i.source === n),
      tenant: members[columnUuid] ?? null,
    };
  });
  const registry = internals.client.indexes;
  const document = buildConfig({
    job: "encrypt",
    tableUuid,
    writeSuite: internals.client.writeSuite,
    cursor: [{ name: keyField.column, type: keyKind }],
    targets: targets.map((t) => ({
      columnUuid: t.columnUuid,
      logicalType: t.decl.valueType,
      storage: t.decl.storage,
      source: t.source === null ? null : t.source.column,
      tenant: t.tenant,
      indexes: t.indexes.map((i): ValidatedIndex => {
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
    job: "encrypt",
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
      targets: targets.map((t) => ({ column: t.column, storage: t.decl.storage, sourceColumn: t.source?.column ?? null })),
      tenant: tenant === null ? null : { column: tenant.column, kind: tenant.kind },
    },
  };
  return plan;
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
export async function planFor(internals: ExtensionInternals, db: Db, run: state.Run): Promise<Plan> {
  if (run.procedure_version !== PROCEDURE_VERSION) {
    throw new BackfillError(
      `run ${run.run_id} was written under procedure version ${String(run.procedure_version)}. This frontend ` +
        `implements version ${String(PROCEDURE_VERSION)} and will not resume it.`,
    );
  }
  if (run.job !== "encrypt") {
    throw new BackfillError(`run ${run.run_id} is a \`${run.job}\` job, which this frontend has not built yet.`);
  }
  const stored = JSON.parse(run.config) as Doc;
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
  let tenantName: string | null = null;
  for (const entry of stored["columns"] as Doc[]) {
    const uuidHex = String(entry["column_uuid"]);
    const target = byUuid.get(uuidHex);
    if (target === undefined) {
      gone.push(`columns[${uuidHex}]`);
      continue;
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
  });
  const differing = [...new Set([...differences(stored, live.config), ...unplaced])].sort();
  if (differing.length > 0 || live.configHash !== run.config_hash) {
    throw new BackfillError(refusal(run.run_id, differing.length > 0 ? differing : ["config"]));
  }
  return live;
}
