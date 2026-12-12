package dev.fieldseal.hibernate;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import dev.fieldseal.core.ReadMode;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.LongUnaryOperator;
import org.hibernate.engine.spi.SharedSessionContractImplementor;

/**
 * {@code verify} (PROCEDURE.md §8): a census of every row and a sampled decrypt, Django's {@code
 * verify.py} and Prisma's {@code verify.ts}, spelled for Hibernate.
 *
 * <p>Reads only, under a {@code readonly} client (§2 item 4): no run row, no lock, no write.
 *
 * <ul>
 *   <li><b>The shape.</b> The operator states each covered column's shape: two columns, naming
 *       the legacy attribute ({@code --source}), or in place ({@code --in-place}). A column whose
 *       shape is not stated is verified in place, and its strict gate is not determinable. Where
 *       the state tables exist, each column verified in place is compared with the {@code
 *       encrypt} runs whose {@code config} covers it, those with the latest {@code started_at}
 *       (all of them, where several share it): if any names a legacy column, the report warns and
 *       the column's strict gate is not determinable, whatever was stated. With none of the state
 *       tables, nothing is compared, refused or created, and the report says so (§14.6's
 *       precedent).
 *   <li><b>The census.</b> One keyset pass over the table, rate-limited as a run is (§5.3),
 *       classifies every value of every covered column from its stored bytes, without a key, by
 *       §6.2's table: the select an {@code encrypt} batch classifies with ({@link
 *       BackfillRunner#select}), so the two cannot classify a row differently. Each {@code
 *       current} value is also counted under its {@code (suite_id, key_id)} from the core's
 *       header accessor ({@link Fieldseal#readHeader}). A reserved-version value is not an
 *       envelope to {@code isCiphertext}, so it is {@code pending} in place, {@code anomalous} in
 *       two columns, and under no key.
 *   <li><b>The sample.</b> {@code N} rows chosen uniformly at random among the rows the pass
 *       scanned (reservoir sampling, Algorithm R; only the key is kept). After the pass, each
 *       sampled row is read again by key, in one statement in a transaction of its own: its stored
 *       values, its tenant and its legacy values, the legacy ones through their own mapping, as a
 *       run reads them (docs/29 §11.4 item 1). Each {@code current} value is decrypted through the
 *       adapter's read ({@link ColumnSpec#read}), under the row's tenant for a tenant-bound column
 *       (§5.5), from the bytes that statement read. In the two-column shape it is compared with
 *       the legacy value as the write path converts it ({@link Codec#render}, which {@link
 *       Sealing#seal} encrypts): the two renderings byte for byte, not the values.
 * </ul>
 *
 * <p>The value decrypted and the legacy value it is compared with come from one statement, so
 * they are one snapshot of the row, and the decrypt is from those bytes, with no second query, as
 * Prisma's one transaction per row gives it (BF-61).
 *
 * <p>Only counts, codes and header identifiers leave this class: never a value, an envelope or an
 * index value (§9 item 5). A {@code key_id} is the header's key identifier, which §8 asks the
 * census to report by; it is not key material.
 *
 * <p><b>The third input.</b> The plaintext-read count is the strict switch's third input, and the
 * Java core has no metrics hook to count it yet ({@code docs/27} §4). {@code --gate strict} is
 * kept as §8 specifies it, over what this command can see (the maintainer, 2026-12-12), and every
 * report says that the third input cannot be measured on this core, so a Hibernate deployment
 * has no procedure-sanctioned path to {@code strict} yet (§8's flag).
 */
final class BackfillVerify {
    private BackfillVerify() {}

    /** §8's default {@code N}. */
    static final int DEFAULT_N = 1000;

    static final String METHOD = "reservoir sampling (Algorithm R) over one keyset pass of the "
            + "table, uniform among every row the pass scanned";

    /** §8: what verify cannot see, said with every report. */
    static final String LIMITS = "verify is not a snapshot: it ran while the application could "
            + "write, so its counts are exact only for rows no one wrote during the pass, and the "
            + "sample reads each row as it is after the pass (PROCEDURE §8). It reads this table "
            + "only: retiring a key version or a suite needs the census at zero in every table and "
            + "column that key or suite covers, and nothing here sees backups.";

    /**
     * §8: the third input of the strict-switch row, said with every report, with §8's flag for
     * this core.
     */
    static final String PLAINTEXT_READS = "The plaintext-read count is the strict switch's third "
            + "input: the adapter's count, summed over every process that reads these columns, at "
            + "zero over a window you choose. It is per process, and verify cannot see it "
            + "(PROCEDURE §8). On Hibernate it cannot be measured yet: the Java core has no "
            + "metrics hook (docs/27 §4), so this adapter counts no plaintext read, and until the "
            + "hook lands a Hibernate deployment has no procedure-sanctioned path to strict and "
            + "none to dropping the legacy column, whatever verify reports (PROCEDURE §8's flag).";

    /** §8, where none of the state tables exists (after §14.6). */
    static final String NO_STATE_TABLES = "No backfill state table exists in this database, so no "
            + "run was ever recorded here and the shape was compared with none: verify refused "
            + "nothing and created no table (PROCEDURE §8). Tables it cannot see look the same.";

    /** One covered column's shape, census and sample (§8). */
    static final class Column {
        final String column;
        final String columnUuid;
        /** The legacy attribute named with {@code --source}, which makes the shape two columns, or null. */
        final String legacy;
        /** Whether the operator stated the shape: a legacy attribute named, or {@code --in-place}. */
        final boolean stated;
        /**
         * The legacy column the most recent {@code encrypt} runs covering this column recorded
         * for it, when it is verified in place: the shape verified may not be the column's.
         */
        String recordedSource;
        long current;
        long nulls;
        long pending;
        long anomalous;
        /** {@code current} values per {@code suite_id/key_id}, both lowercase hex. */
        final Map<String, Long> byKey = new TreeMap<>();
        long sampled;
        long sampledNull;
        /** Sampled values that are not {@code current}: not decrypted, and not a mismatch. */
        long sampledNotCurrent;
        long decrypted;
        long compared;
        long mismatched;
        final Map<String, Long> failed = new TreeMap<>();

        Column(String column, String columnUuid, String legacy, boolean stated) {
            this.column = column;
            this.columnUuid = columnUuid;
            this.legacy = legacy;
            this.stated = stated;
        }

        boolean shapeKnown() {
            return stated && recordedSource == null;
        }

        /** The census half of §8's strict-switch row. */
        boolean censusClean() {
            return pending == 0 && anomalous == 0;
        }

        long failedTotal() {
            return failed.values().stream().mapToLong(Long::longValue).sum();
        }

        void fail(String code) {
            failed.merge(code, 1L, Long::sum);
        }
    }

    /** What verify found. {@code stateTables} is false when none of the state tables exists. */
    record Result(String table, int n, String method, long rowsScanned, long rowsSampled,
            long rowsGone, List<Column> columns, boolean stateTables) {

        /** No failure and no mismatch in the sample: the default exit (§8). */
        boolean sampleClean() {
            return columns.stream().allMatch(c -> c.mismatched == 0 && c.failedTotal() == 0);
        }

        /**
         * Every requirement of §8's strict-switch row this command can see, in every covered
         * column: zero {@code pending} and zero {@code anomalous}, a clean sample, and a shape
         * stated and not contradicted. The third input, the plaintext-read count, is not among
         * them, and on this core it cannot be measured at all ({@link #PLAINTEXT_READS}).
         */
        boolean strictGate() {
            return sampleClean() && columns.stream().allMatch(c -> c.censusClean()
                    && c.shapeKnown());
        }
    }

    /**
     * §8 over {@code plan}, a {@code verify} plan: the shape, the census in one pass, then the
     * sample. {@code inPlace} names the columns declared in place; {@code attributeOf} names a
     * recorded legacy column by its attribute; {@code afterPass} runs between the pass and the
     * sample (BF-61).
     */
    static Result run(BackfillDb db, BackfillPlan plan, List<String> inPlace, int n,
            BackfillLimits limits, BackfillLimits.Clock clock, BackfillLimits.Sleep sleep,
            LongUnaryOperator below, Function<String, String> attributeOf, Runnable afterPass) {
        if (!plan.job.equals("verify")) {
            throw new BackfillError("verify takes a verify plan.");
        }
        if (n < 1) {
            throw new BackfillError("--sample must be at least 1 (PROCEDURE §8).");
        }
        if (plan.client.readMode() != ReadMode.READONLY) {
            // Checked again here: the plan's check is of the client it was built with.
            throw new BackfillError("verify runs under a `readonly` client (PROCEDURE §2 item 4).");
        }
        List<Column> columns = new ArrayList<>();
        for (BackfillPlan.Target t : plan.targets) {
            String attribute = t.spec().attribute;
            columns.add(new Column(attribute, t.columnUuid(),
                    t.source() == null ? null : t.source().attribute(),
                    t.source() != null || inPlace.contains(attribute)));
        }
        boolean tables = checkShape(db, plan, columns, attributeOf);
        BackfillLimits.TokenBucket bucket = new BackfillLimits.TokenBucket(limits.rowsPerSecond(),
                limits.batchSize(), clock, sleep);
        // Only the key is kept: the sample reads the row again (§8).
        BackfillSample.Reservoir<List<String>> reservoir = new BackfillSample.Reservoir<>(n, below);
        long scanned = 0;
        List<String> after = null;
        for (;;) {
            bucket.take(limits.batchSize());
            List<String> from = after;
            List<BackfillRunner.Row> rows = db.inTransaction((c, s) -> BackfillRunner.select(plan,
                    from, c, s, limits.batchSize(), false, false));
            for (BackfillRunner.Row row : rows) {
                for (int i = 0; i < plan.targets.size(); i++) {
                    tally(columns.get(i), row, i);
                }
                scanned++;
                reservoir.offer(row.key);
            }
            if (rows.size() < limits.batchSize()) {
                break;
            }
            after = rows.get(rows.size() - 1).key;
        }
        afterPass.run();

        long gone = 0;
        for (List<String> key : reservoir.items) {
            bucket.take(1);
            boolean wasGone = db.inTransaction((c, s) -> sampleRow(c, s, plan, key, columns));
            if (wasGone) {
                gone++;
            }
        }
        return new Result(plan.entityName, n, METHOD, scanned, reservoir.items.size(), gone,
                columns, tables);
    }

    /**
     * §8's shape check. Returns false when none of the state tables exists, which is said and not
     * refused (§14.6's precedent); refuses naming {@code init} when only some exist. Reads only.
     *
     * <p>Per column verified in place: the {@code encrypt} runs whose {@code config} covers it,
     * those with the latest {@code started_at}. Several can share it; §8 takes them all rather
     * than choosing among them, and any that recorded a legacy column makes the shape not
     * determinable. A run that does not cover a column says nothing about it.
     */
    @SuppressWarnings("unchecked")
    private static boolean checkShape(BackfillDb db, BackfillPlan plan, List<Column> columns,
            Function<String, String> attributeOf) {
        if (BackfillState.hasNoTables(db)) {
            return false;
        }
        BackfillState.requireTables(db);
        List<BackfillState.Run> runs = db.inTransaction((c, s) ->
                BackfillState.encryptRuns(c, plan.tableUuid));
        // Per column_uuid: the latest started_at covering it, and the sources every run at that
        // started_at recorded. Newest first, so a column's first run is its latest.
        Map<String, String> latestAt = new LinkedHashMap<>();
        Map<String, List<String>> sources = new LinkedHashMap<>();
        for (BackfillState.Run run : runs) {
            List<Object> entries;
            try {
                entries = (List<Object>) ((Map<String, Object>) BackfillJson.parse(run.config()))
                        .get("columns");
            } catch (RuntimeException e) {
                throw new BackfillError("run " + run.runId() + "'s recorded configuration cannot "
                        + "be read, so the shape cannot be compared with it (PROCEDURE §8). "
                        + "Nothing was written.");
            }
            for (Object o : entries == null ? List.<Object>of() : entries) {
                Map<String, Object> entry = (Map<String, Object>) o;
                String uuid = String.valueOf(entry.get("column_uuid"));
                String seen = latestAt.get(uuid);
                if (seen == null) {
                    latestAt.put(uuid, run.startedAt());
                    sources.put(uuid, new ArrayList<>());
                } else if (!seen.equals(run.startedAt())) {
                    continue;
                }
                Object source = entry.get("source");
                if (source != null) {
                    sources.get(uuid).add(String.valueOf(source));
                }
            }
        }
        for (Column col : columns) {
            List<String> recorded = sources.get(col.columnUuid);
            if (col.legacy != null || recorded == null || recorded.isEmpty()) {
                continue;
            }
            List<String> sorted = new ArrayList<>(recorded);
            sorted.sort(null);
            col.recordedSource = attributeOf.apply(sorted.get(0));
        }
        return true;
    }

    /** The census of one stored value (§8): its §6.2 class, as {@code encrypt} classifies it, and a {@code current} value's key. */
    private static void tally(Column col, BackfillRunner.Row row, int i) {
        switch (row.kinds[i]) {
            case CURRENT -> col.current++;
            case NULL -> col.nulls++;
            case PENDING -> col.pending++;
            default -> col.anomalous++;
        }
        if (row.kinds[i] != BackfillRunner.Kind.CURRENT) {
            return;
        }
        // A verify plan's select keeps a current value's bytes for this.
        byte[] blob = row.stored[i];
        Optional<HeaderFields> header = blob == null ? Optional.empty() : Fieldseal.readHeader(blob);
        if (header.isEmpty()) {
            return; // isCiphertext said it is one: not reached
        }
        String key = String.format("%04x", header.get().suiteId()) + "/"
                + HexFormat.of().formatHex(header.get().keyId());
        col.byKey.merge(key, 1L, Long::sum);
    }

    /**
     * One sampled row, read again by key in one statement (§8). Returns whether it was gone.
     * A database error is thrown and ends verify; any other error is the value's, by code.
     */
    private static boolean sampleRow(Connection c, SharedSessionContractImplementor s,
            BackfillPlan plan, List<String> key, List<Column> columns) throws SQLException {
        List<String> cols = new ArrayList<>();
        int m = plan.targets.size();
        int[] targetAt = new int[m];
        int[] sourceAt = new int[m];
        for (int i = 0; i < m; i++) {
            BackfillPlan.Target t = plan.targets.get(i);
            cols.add(t.column());
            targetAt[i] = cols.size();
            if (t.source() != null) {
                cols.add(t.source().column());
                sourceAt[i] = cols.size();
            }
        }
        int tenantAt = 0;
        if (plan.tenant != null) {
            cols.add(plan.tenant.column());
            tenantAt = cols.size();
        }
        String where = String.join(" AND ", plan.key.stream().map(k -> k.column() + " = ?")
                .toList());
        try (PreparedStatement ps = c.prepareStatement("SELECT " + String.join(", ", cols)
                + " FROM " + plan.table + " WHERE " + where)) {
            for (int i = 0; i < plan.key.size(); i++) {
                BackfillRunner.bindKey(ps, i + 1, plan.key.get(i).kind(), key.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return true;
                }
                Object tenant = tenantAt == 0 ? null
                        : BackfillRunner.tenantArg(plan.tenant.kind(), rs.getObject(tenantAt));
                for (int i = 0; i < m; i++) {
                    sampleValue(plan, rs, s, i, targetAt[i], sourceAt[i], tenant, columns.get(i));
                }
                return false;
            }
        }
    }

    /** One sampled value: decrypt it if it is {@code current}, and compare it with its legacy value where one was named. */
    private static void sampleValue(BackfillPlan plan, ResultSet rs,
            SharedSessionContractImplementor s, int i, int targetAt, int sourceAt, Object tenant,
            Column col) throws SQLException {
        BackfillPlan.Target t = plan.targets.get(i);
        col.sampled++;
        Object stored = rs.getObject(targetAt);
        if (stored == null) {
            col.sampledNull++;
            return;
        }
        if (!(stored instanceof byte[] blob) || !plan.client.isCiphertext(blob)) {
            // The census counts it: a pending row is not a mismatch, and there is nothing here to
            // decrypt (§8).
            col.sampledNotCurrent++;
            return;
        }
        Object own = null;
        if (t.spec().tenantBound) {
            if (tenant == null) {
                col.fail("CONTEXT_UNAVAILABLE");
                return;
            }
            own = tenant;
        }
        Object value;
        try {
            value = t.spec().read(plan.client, blob, t.spec().context(own));
        } catch (RuntimeException e) {
            if (BackfillRunner.isDatabaseError(e)) {
                throw e;
            }
            col.fail(BackfillRunner.errorCode(e));
            return;
        }
        if (value == null) {
            col.fail("INTERNAL");
            return;
        }
        col.decrypted++;
        if (t.source() == null) {
            return;
        }
        rs.getObject(sourceAt);
        if (rs.wasNull()) {
            // The legacy column is NULL and the target holds a value: they disagree, and there
            // is nothing to convert.
            col.compared++;
            col.mismatched++;
            return;
        }
        // The legacy value as a run reads it: its own mapping, a refusal by its code (§7.4).
        BackfillRunner.Row legacy = new BackfillRunner.Row();
        legacy.legacy = new Object[1];
        legacy.readFailure = new String[1];
        BackfillRunner.readLegacy(rs, sourceAt, t.source().mapping(), s, legacy, 0);
        if (legacy.readFailure[0] != null) {
            // §8: a legacy value the conversion refuses is a failure with its code, not a
            // mismatch (#420).
            col.fail(legacy.readFailure[0]);
            return;
        }
        boolean same;
        try {
            // What Sealing.seal encrypts: the legacy value as the write path renders it. A
            // refusal is a failure with its code, never a mismatch, and carries no value.
            same = Arrays.equals(t.spec().codec.render(legacy.legacy[0]),
                    t.spec().codec.render(value));
        } catch (RuntimeException e) {
            col.fail(BackfillRunner.errorCode(e));
            return;
        }
        col.compared++;
        if (!same) {
            col.mismatched++;
        }
    }

    /** §8's exit status: the refusal to exit non-zero with, or null for zero. */
    static String verdict(Result r, boolean strict) {
        if (strict) {
            // §8's strict-gate mode: non-zero unless every requirement of the strict-switch row
            // verify can see holds. The plaintext-read count, the third input, is not among them,
            // and the report says it cannot be measured on this core.
            return r.strictGate() ? null : "verify --gate strict: the strict switch's "
                    + "requirements that verify can see do not hold (PROCEDURE §8).";
        }
        // The default exit (§8): non-zero when the sample has a failure or a mismatch. The census
        // never sets it.
        if (r.sampleClean()) {
            return null;
        }
        long mismatched = r.columns().stream().mapToLong(c -> c.mismatched).sum();
        long failed = r.columns().stream().mapToLong(Column::failedTotal).sum();
        return "verify's sample found " + mismatched + " mismatch(es) and " + failed
                + " failure(s).";
    }

    /** §8's report: shape, census and sample, per column, counts only, with Django's wording and JSON members. */
    static List<String> lines(Result r) {
        List<String> lines = new ArrayList<>();
        lines.add("verify of " + r.table() + ": rows scanned " + r.rowsScanned());
        if (!r.stateTables()) {
            lines.add(NO_STATE_TABLES);
        }
        lines.add("shape (per column):");
        for (Column c : r.columns()) {
            String how = c.legacy != null ? "two columns, legacy column " + c.legacy
                    : c.stated ? "in place, as declared with --in-place"
                    : "in place, shape not stated";
            lines.add("  column " + c.column + ": verified " + how);
            if (!c.stated) {
                lines.add("The shape of column " + c.column + " was not stated, so it was verified "
                        + "in place. In the two-column shape a row no run has reached has a NULL "
                        + "target, which counts here as null, and nothing verify reads tells the two "
                        + "apart: the strict switch is NOT DETERMINABLE for " + c.column + ". State "
                        + "the shape with --source " + c.column + "=LEGACY_ATTRIBUTE or --in-place "
                        + c.column + " (PROCEDURE §8).");
            }
            if (c.recordedSource != null) {
                lines.add("WARNING: column " + c.column + " was verified in place, and the most "
                        + "recent encrypt run covering it on this table recorded the legacy column "
                        + c.recordedSource + " for it. In the two-column shape a row no run has "
                        + "reached has a NULL target, which counts here as null: the strict switch is "
                        + "NOT DETERMINABLE for " + c.column + ". Run verify again naming the legacy "
                        + "column with --source (PROCEDURE §8).");
            }
        }
        lines.add("census (every row, from stored bytes, no decrypt; PROCEDURE §6.2's classes, as "
                + "encrypt classifies):");
        for (Column c : r.columns()) {
            lines.add("  column " + c.column + " (" + c.columnUuid + "): current " + c.current
                    + ", null " + c.nulls + ", pending " + c.pending + ", anomalous "
                    + c.anomalous);
            c.byKey.forEach((k, v) -> {
                String[] parts = k.split("/", 2);
                lines.add("    current under suite_id " + parts[0] + " key_id " + parts[1] + ": "
                        + v);
            });
        }
        lines.add("sample: N=" + r.n() + ", method: " + r.method() + "; " + r.rowsSampled()
                + " row(s) sampled of " + r.rowsScanned());
        List<Object> columns = new ArrayList<>();
        for (Column c : r.columns()) {
            String line = "  column " + c.column + ": " + c.sampled + " value(s) sampled; null "
                    + c.sampledNull + ", not current " + c.sampledNotCurrent + ", decrypted "
                    + c.decrypted + ", failed " + c.failedTotal();
            line += c.legacy == null ? "; not compared (no legacy column named)"
                    : "; compared with " + c.legacy + " " + c.compared + ", mismatched "
                            + c.mismatched;
            lines.add(line);
            c.failed.forEach((code, v) -> lines.add("    failed with " + code + ": " + v));
            columns.add(columnDoc(c));
        }
        if (r.rowsGone() > 0) {
            lines.add(r.rowsGone() + " sampled row(s) were deleted before the sample read them "
                    + "again; nothing was decrypted or compared for them.");
        }
        if (r.columns().stream().anyMatch(c -> c.mismatched > 0)) {
            lines.add("A mismatch is a value that decrypts to something other than its row's "
                    + "legacy value as the write path converts it. The two were read together, in "
                    + "one statement per sampled row; an application that writes the two columns in "
                    + "separate transactions can still leave them apart for a moment: run verify "
                    + "again before acting on one.");
        }
        String covered = String.join(", ", r.columns().stream().map(c -> c.column).toList());
        if (r.strictGate()) {
            lines.add("The strict switch's requirements verify can see hold for " + r.table()
                    + " (" + covered + "): no pending or anomalous value in the census, and no "
                    + "failure or mismatch in the sample (PROCEDURE §8). Switching to strict "
                    + "(docs/04 §11 step 4) also needs the same result for every encrypted column "
                    + "the client reads, in every table, and the plaintext-read count at zero: the "
                    + "read mode is the client's, not a table's or a column's. On Hibernate that "
                    + "count cannot be measured yet (below), so the switch is not sanctioned.");
        } else {
            List<String> unknown = r.columns().stream().filter(c -> !c.shapeKnown())
                    .map(c -> c.column).toList();
            String why = "pending or anomalous values in the census, or failures or mismatches in "
                    + "the sample";
            if (!unknown.isEmpty()) {
                why += ", or a shape not determinable (" + String.join(", ", unknown) + ")";
            }
            lines.add("NOT ready to switch to strict: " + why + ", in the columns above "
                    + "(PROCEDURE §8).");
        }
        lines.add(PLAINTEXT_READS);
        lines.add(LIMITS);
        Map<String, Object> sample = new TreeMap<>();
        sample.put("n", (long) r.n());
        sample.put("method", r.method());
        sample.put("rows_sampled", r.rowsSampled());
        sample.put("rows_gone", r.rowsGone());
        Map<String, Object> doc = new TreeMap<>();
        doc.put("table", r.table());
        doc.put("rows_scanned", r.rowsScanned());
        doc.put("state_tables", r.stateTables());
        doc.put("sample", sample);
        doc.put("sample_clean", r.sampleClean());
        doc.put("strict_gate", r.strictGate());
        // §8's flag, for a script: the third input cannot be measured on the Java core yet.
        doc.put("plaintext_reads_measurable", false);
        doc.put("columns", columns);
        lines.add(BackfillJson.python(doc));
        return lines;
    }

    private static Map<String, Object> columnDoc(Column c) {
        Map<String, Object> shape = new TreeMap<>();
        shape.put("verified", c.legacy == null ? "in place" : "two columns");
        shape.put("legacy", c.legacy);
        shape.put("stated", c.stated);
        shape.put("recorded_source", c.recordedSource);
        shape.put("determinable", c.shapeKnown());
        List<Object> byKey = new ArrayList<>();
        c.byKey.forEach((k, v) -> {
            String[] parts = k.split("/", 2);
            Map<String, Object> e = new TreeMap<>();
            e.put("suite_id", parts[0]);
            e.put("key_id", parts[1]);
            e.put("current", v);
            byKey.add(e);
        });
        Map<String, Object> census = new TreeMap<>();
        census.put("current", c.current);
        census.put("null", c.nulls);
        census.put("pending", c.pending);
        census.put("anomalous", c.anomalous);
        census.put("by_key", byKey);
        Map<String, Object> sample = new TreeMap<>();
        sample.put("legacy", c.legacy);
        sample.put("sampled", c.sampled);
        sample.put("null", c.sampledNull);
        sample.put("not_current", c.sampledNotCurrent);
        sample.put("decrypted", c.decrypted);
        sample.put("compared", c.compared);
        sample.put("mismatched", c.mismatched);
        sample.put("failed_by_code", new TreeMap<>(c.failed));
        Map<String, Object> doc = new TreeMap<>();
        doc.put("column", c.column);
        doc.put("column_uuid", c.columnUuid);
        doc.put("shape", shape);
        doc.put("census", census);
        doc.put("sample", sample);
        return doc;
    }
}
