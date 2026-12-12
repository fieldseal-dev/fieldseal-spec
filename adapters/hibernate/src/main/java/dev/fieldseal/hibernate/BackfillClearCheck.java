package dev.fieldseal.hibernate;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * PROCEDURE.md §14.5: the clear check, Django's {@code clear --check} and Prisma's {@code
 * runCheck}, spelled for Hibernate.
 *
 * <p>It reads only: no run row, no lock, no write, under any read mode. One keyset pass over the
 * whole table, with no prefilter, rate-limited as a run is (§5.3), each batch one statement in a
 * transaction of its own. Each row's tenant column is rendered as §5.5 says and compared with the
 * scope byte for byte, as a run's is (§14.2), so a row a run's prefilter missed is counted here.
 * Only counts leave this class: never a value, an envelope, an index value or the tenant (§9
 * item 5).
 */
final class BackfillClearCheck {
    private BackfillClearCheck() {}

    /** One covered column's counts over the scope (§14.5). */
    static final class Column {
        final String column;
        /** The scope's rows: the values of this column the check looked at. */
        long values;
        long nulls;
        long envelopes;
        /** Stored values that are not envelopes: plaintext, or damage (§6.2). */
        long notEnvelopes;
        /** Per declared index, by {@code index_id}, the non-NULL values (§14.1). */
        final Map<String, Long> indexValues = new LinkedHashMap<>();

        Column(String column) {
            this.column = column;
        }

        /** §14.5's gate for a column: no index value and no value that is not an envelope. */
        boolean atGate() {
            return notEnvelopes == 0 && indexValues.values().stream().allMatch(n -> n == 0);
        }
    }

    /**
     * What the check found. {@code scope} is the digest {@code config.scope} records, never the
     * tenant; {@code earlierRunsCompared} is false when no state table was found (§14.6).
     */
    record Result(boolean allRows, String scope, long rowsScanned, long rowsInScope,
            List<Column> columns, boolean earlierRunsCompared) {
        boolean atGate() {
            return columns.stream().allMatch(Column::atGate);
        }
    }

    /** §14.5 over {@code plan}, a {@code clear} plan built with {@code check}. */
    static Result run(BackfillDb db, BackfillPlan plan, BackfillLimits limits,
            BackfillLimits.Clock clock, BackfillLimits.Sleep sleep) {
        if (!plan.clear() || !plan.check) {
            throw new BackfillError("the clear check is a check of a clear scope.");
        }
        // The scope is read through the tenant column: one that differs from the earlier runs'
        // names other rows (§14.6). A database with no state table recorded no run, so there is
        // nothing to compare, and the check stays usable where no backfill ever ran. One with
        // some of the tables gets `init`'s message rather than a database error.
        boolean compared = !BackfillState.hasNoTables(db);
        if (compared) {
            BackfillState.requireTables(db);
            db.inTransaction((c, s) -> {
                BackfillEarlier.checkClearTenant(c, plan);
                return null;
            });
        }
        BackfillLimits.TokenBucket bucket = new BackfillLimits.TokenBucket(limits.rowsPerSecond(),
                limits.batchSize(), clock, sleep);
        List<Column> columns = new ArrayList<>();
        for (BackfillPlan.Target t : plan.targets) {
            Column col = new Column(t.spec().attribute);
            for (IndexSpec i : t.indexes()) {
                col.indexValues.put(i.indexId, 0L);
            }
            columns.add(col);
        }
        long[] scanned = {0};
        long[] inScope = {0};
        List<String> after = null;
        for (;;) {
            bucket.take(limits.batchSize());
            List<String> from = after;
            // No prefilter (§14.5): the check is what catches the rows a run's prefilter missed.
            List<BackfillRunner.Row> rows = db.inTransaction((c, s) -> BackfillRunner.select(plan,
                    from, c, s, limits.batchSize(), false, false));
            for (BackfillRunner.Row row : rows) {
                if (!plan.inScope(row.tenant)) {
                    continue;
                }
                inScope[0]++;
                for (int i = 0; i < plan.targets.size(); i++) {
                    BackfillPlan.Target t = plan.targets.get(i);
                    Column col = columns.get(i);
                    col.values++;
                    for (int j = 0; j < t.indexes().size(); j++) {
                        if (row.held[i][j]) {
                            col.indexValues.merge(t.indexes().get(j).indexId, 1L, Long::sum);
                        }
                    }
                    byte[] stored = row.stored[i];
                    if (stored == null && !row.notBytes[i]) {
                        col.nulls++;
                    } else if (stored != null && plan.client.isCiphertext(stored)) {
                        col.envelopes++;
                    } else {
                        col.notEnvelopes++;
                    }
                }
            }
            scanned[0] += rows.size();
            if (rows.size() < limits.batchSize()) {
                break;
            }
            after = rows.get(rows.size() - 1).key;
        }
        return new Result(plan.scope == null, (String) plan.config.get("scope"), scanned[0],
                inScope[0], columns, compared);
    }

    /** §14.5's report: human-readable, then the same as one JSON line. */
    static List<String> lines(Result r) {
        List<String> lines = new ArrayList<>();
        lines.add("clear check over " + (r.allRows() ? "every row" : "one tenant's rows"));
        // §14.5: the digest `config.scope` holds, never the tenant.
        if (r.scope() != null) {
            lines.add("scope: the tenant whose rendering has SHA-256 " + r.scope());
        }
        lines.add("rows scanned " + r.rowsScanned() + "; rows in the scope " + r.rowsInScope());
        List<Object> columns = new ArrayList<>();
        for (Column c : r.columns()) {
            lines.add("  column " + c.column + ": " + c.values + " value(s) in the scope; null "
                    + c.nulls + ", envelopes " + c.envelopes + ", not envelopes "
                    + c.notEnvelopes);
            c.indexValues.forEach((id, n) -> lines.add("    index " + id + ": " + n + " value(s)"));
            if (c.indexValues.isEmpty()) {
                lines.add("    no declared index");
            }
            Map<String, Object> doc = new TreeMap<>();
            doc.put("column", c.column);
            doc.put("values", c.values);
            doc.put("null", c.nulls);
            doc.put("envelopes", c.envelopes);
            doc.put("not_envelopes", c.notEnvelopes);
            doc.put("index_values", new TreeMap<>(c.indexValues));
            doc.put("at_gate", c.atGate());
            columns.add(doc);
        }
        if (!r.earlierRunsCompared()) {
            lines.add(BackfillReport.NO_STATE_TABLE);
        }
        if (r.rowsInScope() == 0) {
            lines.add(BackfillReport.NO_ROW_IN_SCOPE);
        }
        lines.add(r.atGate()
                ? "At the gate: the scope's rows hold no index value and no value that is not an "
                        + "envelope in these columns. This counts the declared index columns only; "
                        + "the rest of the shred is in PROCEDURE §8 and §14.4."
                : "NOT at the gate: the scope's rows still hold index values, or values that are "
                        + "not envelopes, in the columns above. Run clear for the index values; a "
                        + "value that is not an envelope is plaintext or damage, and a key "
                        + "destruction does not erase it (PROCEDURE §14.5).");
        Map<String, Object> doc = new TreeMap<>();
        doc.put("all_rows", r.allRows());
        doc.put("scope", r.scope());
        doc.put("rows_scanned", r.rowsScanned());
        doc.put("rows_in_scope", r.rowsInScope());
        doc.put("at_gate", r.atGate());
        doc.put("earlier_runs_compared", r.earlierRunsCompared());
        doc.put("columns", columns);
        lines.add(BackfillJson.python(doc));
        return lines;
    }
}
