package dev.fieldseal.hibernate;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Properties;
import java.util.function.Consumer;

/**
 * Starting a run (PROCEDURE.md §3, §4): the run row, and the comparison with earlier runs, in one
 * transaction.
 *
 * <p>§4: the run row first. Once it is in, §3's unique constraint holds the table until this
 * transaction ends, so no other run is {@code running} and none can start: every run the
 * comparison reads is terminal, with frozen counts, and none can start and complete between the
 * comparison and the insert (#308). A refusal raises out of the transaction, which takes the run
 * row and its column rows back, so nothing is inserted. The transaction is {@code READ
 * COMMITTED} ({@link BackfillDb}), so each statement of the comparison sees every run committed
 * before it began.
 */
final class BackfillStart {
    private BackfillStart() {}

    /** The {@code frontend} column of a run row: {@code hibernate/<adapter version>} (docs/29 §11.2). */
    static String frontendId() {
        Properties p = new Properties();
        try (InputStream in = BackfillStart.class.getResourceAsStream("backfill.properties")) {
            if (in != null) {
                p.load(in);
            }
        } catch (IOException e) {
            // Read below as unknown.
        }
        String v = p.getProperty("version");
        return "hibernate/" + (v == null || v.isEmpty() || v.contains("$") ? "unknown" : v);
    }

    /**
     * Inserts the run row, then compares, in one transaction. Throws {@link
     * BackfillState#held} if the table is taken, and the comparison's refusal if there is one,
     * inserting nothing. Its warnings go to {@code warn} once the run row is committed.
     */
    static BackfillState.Run newRun(BackfillDb db, BackfillPlan plan, Consumer<String> warn,
            BackfillLimits.Hooks hooks) {
        String at = BackfillState.now();
        BackfillState.Run run = new BackfillState.Run(BackfillConfigHash.newRunId(),
                BackfillConfig.PROCEDURE_VERSION, plan.job, plan.tableUuid, plan.tableUuid,
                plan.table, plan.configHash, plan.configText, "running", 0, null, 0, 0, 0, 0, 0, 0,
                at, at, null, frontendId());
        List<String> lines;
        try {
            lines = db.inTransaction((c, s) -> {
                BackfillState.insertRun(c, run,
                        plan.targets.stream().map(BackfillPlan.Target::columnUuid).toList());
                hooks.afterRunInsert(c);
                // §4: a new `encrypt` or `reindex` run compares index declarations and tenant
                // columns with the earlier runs; a `clear` run the tenant column alone (§14.6);
                // a `rotate` run nothing, since it writes no index and binds no new tenant.
                return switch (plan.job) {
                    case "rotate" -> List.<String>of();
                    case "clear" -> {
                        BackfillEarlier.checkClearTenant(c, plan);
                        yield List.<String>of();
                    }
                    default -> BackfillEarlier.check(c, plan);
                };
            });
        } catch (BackfillState.RunRowRefused e) {
            // The refusal is the database's, not a read before the insert: two starts at once
            // cannot both pass (§3). A constraint with no running run to name is reported as
            // Django reports it: held by `(unknown)`.
            throw BackfillState.held(db.inTransaction((c, s) -> BackfillState.runningRun(c,
                    plan.tableUuid)));
        }
        lines.forEach(warn);
        return run;
    }
}
