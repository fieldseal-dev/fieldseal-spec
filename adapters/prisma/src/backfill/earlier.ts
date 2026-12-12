/**
 * PROCEDURE §4, *On a new `encrypt` or `reindex` run*: refuse a new run whose
 * index declarations or tenant columns differ from those of an earlier run that
 * wrote values.
 *
 * A value an earlier `encrypt` run converted is `current` to every later one and
 * is never rewritten (§6.2), and an index value an earlier `reindex` run wrote is
 * `current` to every later one (§13.2). So without this check, abandoning a run
 * that a resume refused, then starting a new one, would walk around the refusal
 * and leave index values under two declarations, or values under two tenants'
 * contexts, in one column.
 *
 * Only terminal runs are compared: `newRun` inserts its own run row first, in the
 * same transaction, so §3's unique constraint has refused the start if any run
 * was `running` on the table, and no run can start until the comparison has
 * ended (§4, #308).
 */

import { type Doc, differences, unrecordedNote } from "./config.ts";
import { Db } from "./db.ts";
import type { Plan } from "./plan.ts";
import { BackfillError, PROCEDURE_VERSION } from "./procedure.ts";
import * as state from "./state.ts";

/** The earlier-run versions this frontend can compare (PROCEDURE §4, §12). */
const COMPARABLE = [1, 2, 3, 4, PROCEDURE_VERSION];
/** The versions whose `reindex` runs lift §4's refusal of an added serving index: every version that has the job. */
const REINDEX_VERSIONS = [4, PROCEDURE_VERSION];

/**
 * An index element of an earlier run, as version 5 records it. Before version 5
 * no run recorded `index_key_version`, and no declaration could derive under any
 * version but 1 (spec §5.6, #332), so it is read as 1 (PROCEDURE §4, §12).
 */
function asVersion5Index(run: state.Run, index: Doc): Doc {
  if (run.procedure_version < 5 && !("index_key_version" in index)) return { ...index, index_key_version: 1 };
  return index;
}

function route(members: readonly string[]): string {
  if (members.some((m) => m.endsWith("serves lookups)"))) {
    return (
      " An index added since a run converted the column has no value in the rows that run converted: declare it " +
      "with `building: true`, fill it with `fieldseal-prisma-backfill reindex`, and switch to it once that run " +
      "completes with no failure in the column (PROCEDURE §13.4)."
    );
  }
  if (members.some((m) => m.includes(".indexes["))) {
    return (
      " A changed declaration under the same index_id is never the way to change an index: declare the new one " +
      "under a new index_id with `building: true` and fill it with `fieldseal-prisma-backfill reindex` " +
      "(spec §7.8; PROCEDURE §13)."
    );
  }
  return "";
}

/**
 * A complete `reindex` run that targeted `index_id` on the column, started after
 * the earlier run ended, with no failure in the column (PROCEDURE §4's exception).
 */
async function filled(
  db: Db,
  reindexes: readonly state.Run[],
  uuidHex: string,
  indexId: string,
  ended: string,
): Promise<boolean> {
  for (const run of reindexes) {
    if (!REINDEX_VERSIONS.includes(run.procedure_version) || run.started_at < ended) continue;
    let columns: Doc[];
    try {
      columns = (JSON.parse(run.config) as Doc)["columns"] as Doc[];
    } catch {
      continue;
    }
    const targeted = columns.some(
      (c) =>
        c["column_uuid"] === uuidHex &&
        JSON.stringify(((c["indexes"] ?? []) as Doc[]).map((i) => i["index_id"])) === JSON.stringify([indexId]),
    );
    if (!targeted) continue;
    const counts = (await state.loadColumnCounts(db, run.run_id))[uuidHex];
    if (counts !== undefined && counts.values_failed === 0) return true;
  }
  return false;
}

/** PROCEDURE §4's warning: an index declared again under the same `index_id` after a window in which it was not. */
function declaredAgain(
  history: ReadonlyMap<string, readonly { run: state.Run; ids: ReadonlySet<string> }[]>,
  live: ReadonlyMap<string, Doc>,
  names: ReadonlyMap<string, string>,
): string[] {
  const out: string[] = [];
  for (const [uuidHex, runs] of history) {
    for (const entry of (live.get(uuidHex)?.["indexes"] ?? []) as Doc[]) {
      const indexId = String(entry["index_id"]);
      const first = runs.find((r) => r.ids.has(indexId));
      if (first === undefined) continue;
      const gap = runs.find(
        (r) =>
          r.run.job === "encrypt" &&
          !r.ids.has(indexId) &&
          (r.run.started_at > first.run.started_at ||
            (r.run.started_at === first.run.started_at && r.run.run_id > first.run.run_id)),
      );
      if (gap === undefined) continue;
      out.push(
        `warning: index '${indexId}' on column ${names.get(uuidHex) ?? uuidHex} (${uuidHex}) was recorded by run ` +
          `${first.run.run_id}, absent from the later run ${gap.run.run_id}, and is declared again now under the ` +
          "same index_id. Its column may hold values that the writers of the window in which it was not declared " +
          "left stale, and nothing re-derives them: run `fieldseal-prisma-backfill reindex --check` over it, or " +
          "declare it under a new index_id (PROCEDURE §4, §13.2).",
      );
    }
  }
  return out;
}

/**
 * Returns the lines to print: a version-3 or 4 run whose per-column counts do
 * not add up to its own is compared per run and named (§4); a version-1 run
 * that converted values cannot say whether it wrote a column that is
 * tenant-bound now without a tenant (§12); a new `encrypt` run notes each index
 * added since an earlier run that wrote the column and that does not serve
 * lookups; and an index present in an earlier run, absent from a later
 * `encrypt` run, and declared again now gets a warning naming both runs (§4).
 * Each is a line, not a refusal: the earlier runs do not change, so a refusal
 * could never be lifted.
 */
export async function checkEarlierRuns(db: Db, p: Plan): Promise<string[]> {
  const lines: string[] = [];
  const bound = p.targets.filter((t) => t.decl.tenantBound);
  const live = new Map<string, Doc>((p.config["columns"] as Doc[]).map((c) => [String(c["column_uuid"]), c]));
  const serving = new Map(p.targets.map((t) => [t.columnUuid, t.indexes.find((i) => i.building !== true)?.indexId ?? null]));
  const names = new Map(p.targets.map((t) => [t.columnUuid, t.decl.field]));
  let reindexes: state.Run[] | null = null;
  // Per column, each earlier run that wrote it, and the `index_id`s it recorded there, oldest first.
  const history = new Map<string, { run: state.Run; ids: Set<string> }[]>();
  for (const run of await state.convertingRuns(db, p.tableUuid)) {
    if (!COMPARABLE.includes(run.procedure_version)) {
      throw new BackfillError(
        `refused: run ${run.run_id} (${run.status}) wrote ${String(run.values_written)} values of this table ` +
          `under procedure version ${String(run.procedure_version)}. This frontend implements version ` +
          `${String(PROCEDURE_VERSION)} and compares earlier runs of versions ${COMPARABLE.join(", ")}, so it ` +
          "cannot tell whether this run would write the index values and the tenant contexts that run did " +
          "(PROCEDURE §4, §12). Nothing was written.",
      );
    }
    const compareTenant = run.procedure_version !== 1;
    let columns: Doc[];
    let covered: Set<unknown>;
    const recorded = new Map<string, Map<string, Doc>>();
    try {
      columns = (JSON.parse(run.config) as Doc)["columns"] as Doc[];
      covered = new Set(columns.map((c) => c["column_uuid"]));
      for (const c of columns) {
        recorded.set(
          String(c["column_uuid"]),
          new Map(((c["indexes"] ?? []) as Doc[]).map((i) => [String(i["index_id"]), asVersion5Index(run, i)])),
        );
      }
    } catch {
      throw new BackfillError(
        `refused: run ${run.run_id} wrote values of this table and its recorded configuration cannot be read, so ` +
          "whether this run would write what it did cannot be checked (PROCEDURE §4). Nothing was written.",
      );
    }
    let written: Map<string, number> | null = null;
    if (run.procedure_version >= 3) {
      const perColumn = await state.loadColumnCounts(db, run.run_id);
      const total = Object.values(perColumn).reduce((a, c) => a + c.values_written, 0);
      if (total !== run.values_written) {
        // Damage (a re-created columns table, a partial restore, a bug): which columns it wrote cannot be told, so
        // it is compared per run, as a version-2 run is (§4).
        lines.push(
          `warning: run ${run.run_id} (${run.status}) recorded ${String(run.values_written)} values written, but ` +
            `its per-column counts add up to ${String(total)}. Which columns it wrote cannot be told, so it was ` +
            "compared per run, as a version 2 run is (PROCEDURE §4).",
        );
      } else {
        written = new Map(Object.entries(perColumn).map(([u, c]) => [u, c.values_written]));
      }
    }
    // Only the tenant-bound columns that run covered: one it never covered, it cannot have written.
    const named = bound.filter((t) => covered.has(t.columnUuid)).map((t) => t.decl.field);
    if (run.procedure_version === 1 && named.length > 0) {
      lines.push(
        `warning: run ${run.run_id} (${run.status}) is a procedure version 1 run that converted ` +
          `${String(run.values_written)} values of this table, and covered the tenant-bound column(s) ` +
          `${named.join(", ")}, which this run covers too. A version 1 run recorded no tenant, so the tool cannot ` +
          "tell whether that run wrote these columns without one. Values it wrote that way cannot be read under " +
          "the application's tenant binding, and this run does not rewrite them (PROCEDURE §12).",
      );
    }
    const members: string[] = [];
    for (const column of columns) {
      const uuidHex = String(column["column_uuid"]);
      if (written !== null && (written.get(uuidHex) ?? 0) === 0) continue; // covered, never written: it fixes nothing (§4)
      const liveColumn = live.get(uuidHex);
      if (liveColumn === undefined) continue;
      const at = `columns[${uuidHex}]`;
      if (compareTenant) {
        members.push(
          ...differences(
            "tenant" in column ? { tenant: column["tenant"] } : {},
            { tenant: liveColumn["tenant"] },
            at,
          ),
        );
      }
      const old = recorded.get(uuidHex) ?? new Map<string, Doc>();
      const now = new Map<string, Doc>(((liveColumn["indexes"] ?? []) as Doc[]).map((i) => [String(i["index_id"]), i]));
      for (const indexId of [...old.keys()].filter((k) => now.has(k)).sort()) {
        members.push(...differences(old.get(indexId), now.get(indexId), `${at}.indexes[${indexId}]`));
      }
      const list = history.get(uuidHex) ?? [];
      list.push({ run, ids: new Set(old.keys()) });
      history.set(uuidHex, list);
      if (run.job !== "encrypt") continue;
      for (const indexId of [...now.keys()].filter((k) => !old.has(k)).sort()) {
        if (indexId === serving.get(uuidHex)) {
          reindexes ??= await state.completedReindexRuns(db, p.tableUuid);
          if (!(await filled(db, reindexes, uuidHex, indexId, state.endedAt(run)))) {
            members.push(`${at}.indexes[${indexId}] (added since the recorded run, and it serves lookups)`);
          }
        } else if (p.job === "encrypt") {
          lines.push(
            `note: index '${indexId}' on column ${names.get(uuidHex) ?? uuidHex} (${uuidHex}) was added since run ` +
              `${run.run_id} (${run.status}) wrote values in it. The rows that run converted have no value in ` +
              `'${indexId}' until a reindex run fills it: \`fieldseal-prisma-backfill reindex --target ` +
              `${names.get(uuidHex) ?? uuidHex}=${indexId}\` (PROCEDURE §4, §13).`,
          );
        }
      }
    }
    if (members.length > 0) {
      throw new BackfillError(
        `refused: run ${run.run_id} (${run.status}), a ${run.job} run, wrote ${String(run.values_written)} values of ` +
          "this table under index declarations or a tenant column that differ from the live ones. A value or an " +
          "index value an earlier run wrote is never rewritten (PROCEDURE §6.2, §13.2), and its tenant is never " +
          "rebound, so a new run would leave index values under two declarations, or values under two tenants' " +
          "contexts, in one column, and reads or lookups would miss one half (PROCEDURE §4). " +
          `Differs: ${members.join(", ")}.` +
          unrecordedNote(members) +
          route(members) +
          " Nothing was written.",
      );
    }
  }
  lines.push(...declaredAgain(history, live, names));
  return lines;
}

/**
 * PROCEDURE §14.6: refuse a `clear` scope read through a tenant column other than the one an earlier `encrypt` or
 * `reindex` run recorded for a column it wrote.
 *
 * The scope is a tenant's rows, so a wrong tenant column names other rows: `--tenant region --scope 7` would clear
 * every row whose region is 7, whatever tenant it belongs to. The earlier runs recorded which column their values were
 * bound to, and that is the scope's column. Index declarations are not compared: `clear` writes no index value. A
 * version-1 run recorded no tenant and is skipped; a version this frontend cannot read refuses, as it does for the
 * other jobs (§4). Called by `newRun`, inside its transaction, and by the check (§14.5), which reads the same scope.
 */
export async function checkClearTenant(db: Db, p: Plan): Promise<void> {
  const live = new Map<string, Doc>((p.config["columns"] as Doc[]).map((c) => [String(c["column_uuid"]), c]));
  for (const run of await state.convertingRuns(db, p.tableUuid)) {
    if (!COMPARABLE.includes(run.procedure_version)) {
      throw new BackfillError(
        `refused: run ${run.run_id} (${run.status}) wrote ${String(run.values_written)} values of this table under ` +
          `procedure version ${String(run.procedure_version)}. This frontend implements version ` +
          `${String(PROCEDURE_VERSION)} and cannot read which tenant column that run bound its values to, so it ` +
          "cannot tell whether the scope names that tenant's rows (PROCEDURE §4, §14.6). Nothing was written.",
      );
    }
    if (run.procedure_version === 1) continue;
    let recorded: Map<string, Doc>;
    try {
      const columns = (JSON.parse(run.config) as Doc)["columns"] as Doc[];
      recorded = new Map(columns.map((c) => [String(c["column_uuid"]), c]));
    } catch {
      throw new BackfillError(
        `refused: run ${run.run_id} wrote values of this table and its recorded configuration cannot be read, so ` +
          "whether the scope's tenant column is the one that run bound its values to cannot be checked (PROCEDURE " +
          "§14.6). Nothing was written.",
      );
    }
    let written: Map<string, number> | null = null;
    if (run.procedure_version >= 3) {
      const perColumn = await state.loadColumnCounts(db, run.run_id);
      if (Object.values(perColumn).reduce((a, c) => a + c.values_written, 0) === run.values_written) {
        written = new Map(Object.entries(perColumn).map(([u, c]) => [u, c.values_written]));
      }
    }
    const members: string[] = [];
    for (const [uuidHex, column] of recorded) {
      const liveColumn = live.get(uuidHex);
      if (liveColumn === undefined) continue;
      if (written !== null && (written.get(uuidHex) ?? 0) === 0) continue; // covered, never written: it bound nothing (§4)
      members.push(
        ...differences(
          "tenant" in column ? { tenant: column["tenant"] } : {},
          { tenant: liveColumn["tenant"] },
          `columns[${uuidHex}]`,
        ),
      );
    }
    if (members.length > 0) {
      throw new BackfillError(
        `refused: run ${run.run_id} (${run.status}), a ${run.job} run, wrote ${String(run.values_written)} values of ` +
          "this table bound to a tenant column other than the one named here. The scope is read through that " +
          "column, so this run would clear the index values of rows that are not the tenant's, and leave the " +
          "tenant's own (PROCEDURE §14.6). Name the tenant column that run recorded. " +
          `Differs: ${members.join(", ")}. Nothing was written.`,
      );
    }
  }
}
