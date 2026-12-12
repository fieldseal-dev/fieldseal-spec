/**
 * Starting a run (PROCEDURE §3, §4): the run row, and the comparison with
 * earlier runs, in one transaction.
 */

import { newRunId } from "./confighash.ts";
import type { FrontendClient } from "./define.ts";
import { checkClearTenant, checkEarlierRuns } from "./earlier.ts";
import type { Hooks } from "./limits.ts";
import type { Plan } from "./plan.ts";
import { PROCEDURE_VERSION, frontendId } from "./procedure.ts";
import * as state from "./state.ts";

/**
 * Insert the run row, then compare, in one transaction. Throws `RunHeld` if the
 * table is taken. Refuses, inserting nothing, if an earlier run converted values
 * of the table under other index declarations or another tenant column
 * (`checkEarlierRuns`). Its warnings, about a version-1 run or damaged
 * per-column counts (§4, §12), go to `warn` once the run row is committed.
 *
 * §4: the run row first. Once it is in, §3's unique constraint holds the table
 * until this transaction ends, so no other run is `running` and none can start:
 * every run the comparison reads is terminal, with frozen counts, and none can
 * start and complete between the comparison and the insert (#308). A refusal
 * raises out of the transaction, which takes the run row and its column rows
 * back, so nothing is inserted.
 *
 * Each statement of the comparison must also see every run committed before that
 * statement began, so on Postgres the transaction is READ COMMITTED whatever the
 * connection's default. On SQLite the transaction's first statement is the
 * insert, a write, which takes the write lock (docs/13 §10.4): nothing else
 * commits during it.
 */
export async function newRun(
  client: FrontendClient,
  plan: Plan,
  warn: (line: string) => void,
  hooks: Hooks = {},
): Promise<state.Run> {
  const at = state.now();
  const run: state.Run = {
    run_id: newRunId(),
    procedure_version: PROCEDURE_VERSION,
    job: plan.job,
    table_uuid: plan.tableUuid,
    running_table_uuid: plan.tableUuid,
    table_name: plan.tableName,
    config_hash: plan.configHash,
    config: plan.configText,
    status: "running",
    batch_seq: 0,
    cursor_value: null,
    rows_scanned: 0,
    values_written: 0,
    values_current: 0,
    values_null: 0,
    values_anomalous: 0,
    values_failed: 0,
    started_at: at,
    updated_at: at,
    completed_at: null,
    frontend: frontendId(),
  };
  const postgres = client.db.dialect === "postgres";
  let lines: string[];
  try {
    lines = await client.prisma.$transaction(
      async (tx) => {
        const db = client.db.over(tx);
        await state.insertRun(
          db,
          run,
          plan.targets.map((t) => t.columnUuid),
        );
        await hooks.afterRunInsert?.();
        // A `clear` run writes no value an earlier run's index declarations bear on, so only its tenant column is
        // compared (PROCEDURE §14.6). A new `rotate` run is compared with none (§4: the comparison is for a new
        // `encrypt` or `reindex` run). It writes no index, and a value it rotates under a tenant other than the one
        // that wrote it fails to decrypt and is recorded, never rewritten (§7.3).
        if (plan.job === "clear") {
          await checkClearTenant(db, plan);
          return [];
        }
        if (plan.job === "rotate") return [];
        return await checkEarlierRuns(db, plan);
      },
      { maxWait: 2000, timeout: 30_000, ...(postgres ? { isolationLevel: "ReadCommitted" } : {}) },
    );
  } catch (e) {
    if (e instanceof state.RunRowRefused) {
      // The refusal is the database's, not a read before the insert: two starts at once cannot both pass (§3). A
      // constraint with no running run to name (the holder finished meanwhile, or another constraint) is reported as
      // Django reports it: held by `(unknown)`.
      throw new state.RunHeld(await state.runningRun(client.db, plan.tableUuid));
    }
    throw e;
  }
  for (const line of lines) warn(line);
  return run;
}
