package dev.fieldseal.hibernate;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import dev.fieldseal.core.errors.FieldsealError;
import jakarta.persistence.PersistenceException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.DateTimeException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Pattern;
import org.hibernate.JDBCException;
import org.hibernate.engine.internal.Versioning;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.metamodel.mapping.JdbcMapping;
import org.hibernate.type.descriptor.java.CoercionException;

/**
 * One process's work on one {@code encrypt}, {@code rotate}, {@code reindex} or {@code clear} run
 * (PROCEDURE.md §5.2, §5.3, §5.4, §6, §7, §13.2, §13.3, §14.2, §14.3): the batch loop, sizing,
 * cutoff, rate limit and retry, and the write: §11.4's for {@code encrypt}, and for the other
 * three §11.6's direct write of the one column or the index columns alone, keyed by the primary
 * key, with no {@code @Version} bump (docs/29).
 *
 * <p>One batch is one JDBC transaction ({@link BackfillDb}). It begins with a write, the claim, and
 * its select ends {@code FOR UPDATE}. A process killed at any point leaves either the whole batch,
 * with its cursor, or none of it. Nothing it prints or records carries a value: a failure is a
 * code (§7.4), and a database error is reported by its SQLState only (§9 item 5).
 */
final class BackfillRunner {

    /** PROCEDURE §5.4: consecutive database errors before the process exits. */
    static final int MAX_DB_ERRORS = 8;

    /** §7.4: the codes a core error may be recorded under. */
    static final Set<String> CORE_CODES = Set.of("KEY_UNAVAILABLE", "SUITE_NOT_ALLOWED",
            "AAD_MISMATCH", "TAG_INVALID", "COMMITMENT_INVALID", "UNKNOWN_FORMAT_VERSION",
            "NOT_CIPHERTEXT", "LENGTH_EXCEEDED", "SUITE_PROVISIONAL", "MODE_VIOLATION",
            "CONTEXT_LENGTH_EXCEEDED", "INVALID_ARGUMENT");

    /** What one process did, for the final report (§9 item 4). */
    record Outcome(BackfillState.Run run, boolean resumed, boolean stoppedByMaxFailures,
            long processRows, double processSeconds, Long batchRowsMin, Long batchRowsMax,
            Double maxBatchSeconds, Map<String, Long> failuresByCode,
            Map<String, BackfillState.Counts> columnCounts) {}

    /**
     * §6.2's classes, and §13.2's for {@code reindex}, whose {@code STALE} (an index value where
     * the column is NULL) is recorded as a failure under {@code STALE_INDEX}.
     */
    enum Kind { CURRENT, NULL, PENDING, ANOMALOUS, STALE }

    private final BackfillDb db;
    private final BackfillPlan plan;
    private final BackfillLimits limits;
    private final boolean resumed;
    private final BackfillLimits.Clock clock;
    private final BackfillLimits.Sleep sleep;
    private final BackfillLimits.Hooks hooks;
    private final String runId;
    private long batchSeq;
    private List<String> after;
    private long failures;
    private long rows;
    private final List<Long> sizes = new ArrayList<>();
    private double maxHold;

    BackfillRunner(BackfillDb db, BackfillPlan plan, BackfillState.Run run, BackfillLimits limits,
            boolean resumed, BackfillLimits.Clock clock, BackfillLimits.Sleep sleep,
            BackfillLimits.Hooks hooks) {
        this.db = db;
        this.plan = plan;
        this.limits = limits;
        this.resumed = resumed;
        this.clock = clock;
        this.sleep = sleep;
        this.hooks = hooks;
        this.runId = run.runId();
        this.batchSeq = run.batchSeq();
        this.after = run.cursorValue() == null ? null : decodeKey(run.cursorValue(), plan.key.size());
    }

    // --- the cursor (§5.1) -----------------------------------------------------------------

    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-"
            + "[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    /** A UUID in §5.1's rendering: lowercase, hyphenated, 36 characters. */
    static String canonicalUuid(String text) {
        String h = text.replace("-", "").toLowerCase(Locale.ROOT);
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-"
                + h.substring(16, 20) + "-" + h.substring(20);
    }

    /** {@code cursor_value} and {@code row_key}: a JSON array of strings, as Django writes it (§5.1). */
    static String encodeKey(List<String> key) {
        return BackfillJson.python(key);
    }

    static List<String> decodeKey(String text, int columns) {
        Object parsed;
        try {
            parsed = BackfillJson.parse(text);
        } catch (RuntimeException e) {
            parsed = null;
        }
        if (parsed instanceof List<?> l && l.size() == columns
                && l.stream().allMatch(x -> x instanceof String)) {
            return l.stream().map(String.class::cast).toList();
        }
        throw new BackfillError("the stored cursor is not a key of " + columns + " column"
                + (columns == 1 ? "" : "s") + " (PROCEDURE §5.1), so the run cannot continue from "
                + "it.");
    }

    static String keyText(BackfillPlan.KeyKind kind, ResultSet rs, int at)
            throws SQLException {
        return switch (kind) {
            case INT -> {
                Object o = rs.getObject(at);
                yield o instanceof BigDecimal d ? d.toBigIntegerExact().toString()
                        : String.valueOf(o);
            }
            case UUID -> {
                Object o = rs.getObject(at);
                yield o instanceof UUID u ? u.toString() : canonicalUuid(String.valueOf(o));
            }
            case TEXT -> rs.getString(at);
        };
    }

    static void bindKey(PreparedStatement ps, int at, BackfillPlan.KeyKind kind,
            String text) throws SQLException {
        switch (kind) {
            case INT -> ps.setLong(at, Long.parseLong(text));
            case UUID -> ps.setObject(at, UUID.fromString(text));
            case TEXT -> ps.setString(at, text);
        }
    }

    // --- §5.5: a row's tenant ---------------------------------------------------------------

    /**
     * The {@code tenant_id} of §5.5's table, from a stored value, as {@link
     * ColumnSpec#context(Object)} takes it: a {@code String} for text, int and uuid, a {@code
     * byte[]} for binary (docs/29 §11.6). Null is {@code CONTEXT_UNAVAILABLE}: a NULL, a value not
     * of the column's type, and an empty text or binary value.
     */
    static Object tenantArg(BackfillPlan.TenantKind kind, Object stored) {
        if (stored == null) {
            return null;
        }
        return switch (kind) {
            case TEXT -> stored instanceof String s && !s.isEmpty() ? s : null;
            case BINARY -> stored instanceof byte[] b && b.length > 0 ? b.clone() : null;
            case INT -> {
                if (stored instanceof Long || stored instanceof Integer || stored instanceof Short
                        || stored instanceof Byte || stored instanceof BigInteger) {
                    yield stored.toString();
                }
                if (stored instanceof BigDecimal d) {
                    try {
                        yield d.toBigIntegerExact().toString();
                    } catch (ArithmeticException e) {
                        yield null;
                    }
                }
                yield null;
            }
            case UUID -> {
                if (stored instanceof UUID u) {
                    yield u.toString();
                }
                yield stored instanceof String s && UUID_TEXT.matcher(s).matches()
                        ? canonicalUuid(s) : null;
            }
        };
    }

    // --- §7.4 -------------------------------------------------------------------------------

    /** §7.4. Only ever a code: a message can carry a value. */
    static String errorCode(RuntimeException e) {
        // A value a blind index refuses (docs/29 §11.4 item 1).
        if (e instanceof FieldsealUnindexableException) {
            return "INVALID_ARGUMENT";
        }
        // The codec's refusal (spec §3.6), on read or on write.
        if (e instanceof FieldsealNotSupportedException) {
            return "RENDERING_REFUSED";
        }
        if (e instanceof FieldsealError f && CORE_CODES.contains(f.code())) {
            return f.code();
        }
        return "INTERNAL";
    }

    /** A database error, which aborts the batch and is retried (§5.4). */
    static boolean isDatabaseError(RuntimeException e) {
        return e instanceof BackfillDbError || e instanceof JDBCException;
    }

    // --- the loop ---------------------------------------------------------------------------

    Outcome run() {
        BackfillLimits.TokenBucket bucket = new BackfillLimits.TokenBucket(limits.rowsPerSecond(),
                limits.batchSize(), clock, sleep);
        double started = clock.seconds();
        int errors = 0;
        boolean stopped = false;
        long n = 1;
        for (;;) {
            bucket.take(n);
            hooks.beforeBatch(n);
            Result result;
            try {
                result = batch(n);
            } catch (RuntimeException e) {
                if (!isDatabaseError(e)) {
                    throw e;
                }
                // §5.4. The rolled-back batch changed nothing, so the retry starts from the same
                // cursor with the same batch_seq.
                errors++;
                if (errors >= MAX_DB_ERRORS) {
                    throw new BackfillError(errors + " consecutive database errors, the last with "
                            + "SQLState " + sqlState(e) + ". The run is still `running`; resume it "
                            + "when the database is healthy.");
                }
                sleep.sleep(Math.min(60, Math.pow(2, errors - 1)));
                // §5.4: half the size, and the failed batch's time is not used.
                n = Math.max(1, n / 2);
                continue;
            }
            errors = 0;
            if (result.processed > 0) {
                // An empty select (the end of the table) processed nothing and sizes nothing.
                sizes.add(result.processed);
                maxHold = Math.max(maxHold, result.hold);
                n = nextSize(n, result.hold, result.processed);
            }
            if (result.done) {
                break;
            }
            // §7.4: tested once per batch, after its commit, so the resume starts beyond the rows
            // that failed.
            if (failures >= limits.maxFailures()) {
                stopped = true;
                break;
            }
            hooks.betweenBatches(batchSeq);
        }
        double seconds = clock.seconds() - started;
        boolean stoppedByMax = stopped;
        return db.inTransaction((c, s) -> {
            BackfillState.Run fin = BackfillState.loadRun(c, runId);
            if (fin == null) {
                throw new BackfillError("run " + runId + " vanished from the state table.");
            }
            return new Outcome(fin, resumed, stoppedByMax, rows, seconds,
                    sizes.isEmpty() ? null : sizes.stream().min(Long::compare).orElseThrow(),
                    sizes.isEmpty() ? null : sizes.stream().max(Long::compare).orElseThrow(),
                    sizes.isEmpty() ? null : maxHold, BackfillState.failuresByCode(c, runId),
                    BackfillState.loadColumnCounts(c, runId));
        });
    }

    private static String sqlState(RuntimeException e) {
        if (e instanceof BackfillDbError d) {
            return String.valueOf(d.sqlState());
        }
        return String.valueOf(((JDBCException) e).getSQLState());
    }

    /** §5.3: the next batch's size, from the batch that committed. */
    private long nextSize(long n, double hold, long processed) {
        long cap = Math.min(limits.batchSize(), 2 * n);
        double cost = hold / processed;
        if (cost <= 0) {
            return cap;
        }
        double fit = Math.floor(limits.batchSeconds() / cost);
        return Math.max(1, fit >= cap ? cap : (long) fit);
    }

    private record Result(boolean done, double hold, long processed) {}

    private record Committed(long seq, boolean done, List<String> last, long processed,
            long failed) {}

    /** One row as the batch selected it. */
    static final class Row {
        List<String> key;
        Kind[] kinds;
        /**
         * The in-place target's stored bytes, a reindex target's envelope, or a verify plan's
         * current envelope; else null.
         */
        byte[][] stored;
        /** True where a pending in-place value's column holds a value that is not bytes. */
        boolean[] notBytes;
        /** The legacy value of a pending two-column target, read by its own mapping. */
        Object[] legacy;
        /** A failure code met reading the legacy value, or null. */
        String[] readFailure;
        /** For {@code clear}: per target, which declared index columns hold a value. */
        boolean[][] held;
        Object tenant;
        Object version;
    }

    /** One batch of at most {@code n} rows (§5.2 steps 2 to 8). */
    private Result batch(long n) {
        // The clock starts before the transaction begins, so it includes any wait (§5.2 step 6).
        double begun = clock.seconds();
        Committed out = db.inTransaction((c, s) -> {
            if (!BackfillState.claim(c, runId, batchSeq)) {
                throw new BackfillError("run " + runId + " is owned by another process, or has "
                        + "ended (PROCEDURE §5.2 step 3). Nothing was written by this batch.");
            }
            long seq = batchSeq + 1;
            List<Row> selected = select(c, s, n);
            hooks.afterSelect(selected.stream().map(r -> r.key).toList());
            BackfillState.Counts counts = new BackfillState.Counts();
            Map<String, BackfillState.Counts> columnCounts = new TreeMap<>();
            for (BackfillPlan.Target t : plan.targets) {
                columnCounts.put(t.columnUuid(), new BackfillState.Counts());
            }
            List<BackfillState.Failure> failed = new ArrayList<>();
            int processed = 0;
            // §7.2: a rotate batch's own probes, never carried over from another batch.
            Map<String, Object> probes = new HashMap<>();
            for (int k = 0; k < selected.size(); k++) {
                // §5.2 step 6, the cutoff: after a row, if batch_seconds has passed since the
                // begin and selected rows remain, no more. A batch always processes one row.
                if (k > 0 && clock.seconds() - begun >= limits.batchSeconds()) {
                    break;
                }
                processed = k + 1;
                Row row = selected.get(k);
                // §14.2: a row outside a clear run's scope is processed, so the cursor passes
                // it, and counts no value.
                if (plan.clear() && !plan.inScope(row.tenant)) {
                    continue;
                }
                String[] codes = switch (plan.job) {
                    case "reindex" -> reindex(c, row);
                    case "rotate" -> rotate(c, row, probes);
                    case "clear" -> clear(c, row);
                    default -> process(c, s, row);
                };
                for (int i = 0; i < plan.targets.size(); i++) {
                    BackfillPlan.Target t = plan.targets.get(i);
                    BackfillState.Counts col = columnCounts.get(t.columnUuid());
                    int slot = switch (row.kinds[i]) {
                        case CURRENT -> BackfillState.Counts.CURRENT;
                        case NULL -> BackfillState.Counts.NULL;
                        case ANOMALOUS -> BackfillState.Counts.ANOMALOUS;
                        case PENDING -> codes[i] == null ? BackfillState.Counts.WRITTEN
                                : BackfillState.Counts.FAILED;
                        case STALE -> BackfillState.Counts.FAILED;
                    };
                    counts.add(slot);
                    col.add(slot);
                    if (slot == BackfillState.Counts.FAILED) {
                        failed.add(new BackfillState.Failure(encodeKey(row.key), t.columnUuid(),
                                codes[i]));
                    }
                }
                hooks.afterRow(row.key);
            }
            // Complete only if the select ran dry and every row it returned was processed.
            boolean done = selected.size() < n && processed == selected.size();
            List<String> last = processed > 0 ? selected.get(processed - 1).key : null;
            BackfillState.record(c, runId, seq, processed, counts, columnCounts,
                    last == null ? null : encodeKey(last), failed, done);
            hooks.beforeCommit(seq, c);
            return new Committed(seq, done, last, processed, failed.size());
        });
        double hold = clock.seconds() - begun;
        // Committed. Nothing above this line may be kept from a batch that rolled back.
        batchSeq = out.seq();
        if (out.last() != null) {
            after = out.last();
        }
        failures += out.failed();
        rows += out.processed();
        return new Result(out.done(), hold, out.processed());
    }

    // --- the select (§5.2 step 4) -----------------------------------------------------------

    private String keyMatch() {
        return String.join(" AND ", plan.key.stream().map(k -> k.column() + " = ?").toList());
    }

    /**
     * Up to {@code n} rows with key greater than the cursor, in key order, locked against
     * concurrent writers until commit; locked rows are waited for, never skipped. The ordering and
     * the comparison are the database's, on the key in its declared order.
     */
    private List<Row> select(Connection c, SharedSessionContractImplementor s, long n)
            throws SQLException {
        return select(plan, after, c, s, n, true, true);
    }

    /**
     * Up to {@code n} rows of {@code plan}'s table with key greater than {@code after} (null for
     * the first), in key order, classified for the plan's job. {@code lock} ends the select
     * {@code FOR UPDATE}; {@code prefilter} adds a clear run's equality on the tenant column
     * (§14.2), which §14.5's check never takes.
     */
    static List<Row> select(BackfillPlan plan, List<String> after, Connection c,
            SharedSessionContractImplementor s, long n, boolean lock, boolean prefilter)
            throws SQLException {
        List<String> cols = new ArrayList<>();
        for (BackfillPlan.KeyColumn k : plan.key) {
            cols.add(k.column());
        }
        int[] targetAt = new int[plan.targets.size()];
        int[] sourceAt = new int[plan.targets.size()];
        int[] indexAt = new int[plan.targets.size()];
        int[][] clearAt = new int[plan.targets.size()][];
        for (int i = 0; i < plan.targets.size(); i++) {
            BackfillPlan.Target t = plan.targets.get(i);
            cols.add(t.column());
            targetAt[i] = cols.size();
            if (plan.reindex()) {
                // §13.2 reads the target index beside the column.
                cols.add(t.indexColumns().get(0));
                indexAt[i] = cols.size();
            }
            if (plan.clear()) {
                // §14.3 reads every declared index column beside the column.
                clearAt[i] = new int[t.indexColumns().size()];
                for (int j = 0; j < t.indexColumns().size(); j++) {
                    cols.add(t.indexColumns().get(j));
                    clearAt[i][j] = cols.size();
                }
            }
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
        int versionAt = 0;
        // Only `encrypt` bumps the @Version (docs/29 §11.4, §11.6), so only it reads one.
        if (plan.version != null && plan.job.equals("encrypt")) {
            cols.add(plan.version.column());
            versionAt = cols.size();
        }
        String keyColumns = String.join(", ",
                plan.key.stream().map(BackfillPlan.KeyColumn::column).toList());
        List<String> where = new ArrayList<>();
        if (after != null) {
            if (plan.key.size() == 1) {
                where.add(plan.key.get(0).column() + " > ?");
            } else {
                where.add("(" + keyColumns + ") > ("
                        + String.join(", ", plan.key.stream().map(k -> "?").toList()) + ")");
            }
        }
        // §14.2: a speed-up only. It matches under the database's collation and type rules, so
        // it can let another tenant's rows through, which inScope skips.
        boolean filtered = prefilter && plan.clear() && plan.prefilter != null;
        if (filtered) {
            where.add(plan.prefilterWhere);
        }
        StringBuilder sql = new StringBuilder("SELECT ").append(String.join(", ", cols))
                .append(" FROM ").append(plan.table);
        if (!where.isEmpty()) {
            sql.append(" WHERE ").append(String.join(" AND ", where));
        }
        sql.append(" ORDER BY ").append(keyColumns).append(" FETCH FIRST ").append(n)
                .append(" ROWS ONLY").append(lock ? " FOR UPDATE" : "");
        List<Row> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(sql.toString())) {
            int at = 1;
            if (after != null) {
                for (int i = 0; i < plan.key.size(); i++) {
                    bindKey(ps, at++, plan.key.get(i).kind(), after.get(i));
                }
            }
            if (filtered) {
                Object v = plan.prefilter;
                switch (plan.tenant.kind()) {
                    case INT -> ps.setLong(at, (Long) v);
                    case BINARY -> ps.setBytes(at, (byte[]) v);
                    case UUID -> ps.setObject(at, v);
                    case TEXT -> ps.setString(at, (String) v);
                }
            }
            try (ResultSet rs = ps.executeQuery()) {
                Fieldseal client = plan.client;
                while (rs.next()) {
                    Row row = new Row();
                    List<String> key = new ArrayList<>();
                    for (int i = 0; i < plan.key.size(); i++) {
                        key.add(keyText(plan.key.get(i).kind(), rs, i + 1));
                    }
                    row.key = List.copyOf(key);
                    int m = plan.targets.size();
                    row.kinds = new Kind[m];
                    row.stored = new byte[m][];
                    row.notBytes = new boolean[m];
                    row.legacy = new Object[m];
                    row.readFailure = new String[m];
                    row.held = new boolean[m][];
                    for (int i = 0; i < m; i++) {
                        BackfillPlan.Target t = plan.targets.get(i);
                        Object stored = rs.getObject(targetAt[i]);
                        if (plan.reindex()) {
                            classifyForIndex(client, stored, rs.getObject(indexAt[i]), row, i);
                            continue;
                        }
                        if (plan.rotate()) {
                            // §7.1's first two rows, from the stored bytes alone. A reserved
                            // version (spec §3.4) is not an envelope to isCiphertext, so it is
                            // anomalous and left as it is. Current or not is decided once the
                            // write key id is known (§7.2).
                            if (stored == null) {
                                row.kinds[i] = Kind.NULL;
                            } else if (stored instanceof byte[] b && client.isCiphertext(b)) {
                                row.kinds[i] = Kind.PENDING;
                                row.stored[i] = b;
                            } else {
                                row.kinds[i] = Kind.ANOMALOUS;
                            }
                            continue;
                        }
                        if (plan.clear()) {
                            classifyForClear(rs, clearAt[i], stored, row, i);
                            continue;
                        }
                        boolean two = t.source() != null;
                        // §6.2, from the stored bytes alone: no decrypt and no key.
                        if (stored != null) {
                            boolean envelope = stored instanceof byte[] b && client.isCiphertext(b);
                            if (envelope) {
                                row.kinds[i] = Kind.CURRENT;
                                if (plan.job.equals("verify")) {
                                    // §8's census counts a current value by its header.
                                    row.stored[i] = (byte[]) stored;
                                }
                            } else if (two) {
                                // The target holds something this tool did not put there.
                                row.kinds[i] = Kind.ANOMALOUS;
                            } else {
                                // In place: the legacy value. A value that is not bytes (the
                                // column's type was not migrated) cannot be read as one.
                                row.kinds[i] = Kind.PENDING;
                                if (stored instanceof byte[] b) {
                                    row.stored[i] = b;
                                } else {
                                    row.notBytes[i] = true;
                                }
                            }
                        } else if (!two) {
                            row.kinds[i] = Kind.NULL;
                        } else {
                            rs.getObject(sourceAt[i]);
                            if (rs.wasNull()) {
                                row.kinds[i] = Kind.NULL;
                            } else {
                                row.kinds[i] = Kind.PENDING;
                                readLegacy(rs, sourceAt[i], t.source(), s, row, i);
                            }
                        }
                    }
                    if (tenantAt > 0) {
                        row.tenant = rs.getObject(tenantAt);
                    }
                    if (versionAt > 0) {
                        JdbcMapping vm = plan.version.mapping().getJdbcMapping();
                        row.version = vm.convertToDomainValue(
                                vm.getJdbcValueExtractor().extract(rs, versionAt, s));
                    }
                    out.add(row);
                }
            }
        }
        return out;
    }

    /**
     * §14.3's classes, from the stored values alone: {@code PENDING} (written once cleared) when
     * a declared index column holds a value; else {@code NULL} where the column is NULL and
     * {@code CURRENT} where it is not. A clear has no anomalous class. The column's bytes are kept
     * for §14.5's census: an envelope, or not.
     */
    private static void classifyForClear(ResultSet rs, int[] at, Object stored, Row row, int i)
            throws SQLException {
        boolean[] held = new boolean[at.length];
        boolean any = false;
        for (int j = 0; j < at.length; j++) {
            held[j] = rs.getObject(at[j]) != null;
            any |= held[j];
        }
        row.held[i] = held;
        if (stored instanceof byte[] b) {
            row.stored[i] = b;
        } else if (stored != null) {
            row.notBytes[i] = true;
        }
        row.kinds[i] = any ? Kind.PENDING : stored == null ? Kind.NULL : Kind.CURRENT;
    }

    /**
     * §13.2, from the stored column {@code t} and target index {@code ix} alone: no decrypt and no
     * key. A NULL column has a NULL index ({@code NULL}) or a value there that no write of it
     * could have derived ({@code STALE}); a column that is not an envelope is {@code ANOMALOUS};
     * an envelope is {@code CURRENT} when its index is filled and {@code PENDING} when not.
     */
    static void classifyForIndex(Fieldseal client, Object t, Object ix, Row row, int i) {
        if (t == null) {
            row.kinds[i] = ix == null ? Kind.NULL : Kind.STALE;
        } else if (!(t instanceof byte[] b) || !client.isCiphertext(b)) {
            row.kinds[i] = Kind.ANOMALOUS;
        } else if (ix != null) {
            row.kinds[i] = Kind.CURRENT;
        } else {
            row.kinds[i] = Kind.PENDING;
            row.stored[i] = b;
        }
    }

    /**
     * The legacy value, converted by the legacy attribute's own mapping in its own call, so it is
     * the value an entity load would hold (docs/29 §11.4 item 1). A value the mapping cannot
     * convert is the one value's failure, {@code RENDERING_REFUSED} (PROCEDURE §7.4): see {@link
     * #isConversionFailure}. A value the mapping converts to null is one too, the conservative
     * choice over treating it as NULL. Any other driver error is the database's, which aborts the
     * batch (§5.4), and any other exception is the row's {@code INTERNAL}: a bug or a
     * misconfiguration, not a bad value.
     *
     * <p>A legacy column whose catalog type is not in the compatibility table is never read: the
     * driver could read it as another value with no error, so each of its non-NULL values is
     * {@code RENDERING_REFUSED} (PROCEDURE §6.3 step 1, BF-68, #454). A {@code String} legacy
     * attribute feeding a non-{@code String} target is converted by {@link LegacyTypes#fromText},
     * whose refusal is the value's {@code RENDERING_REFUSED} (docs/29 §11.6).
     */
    static void readLegacy(ResultSet rs, int at, BackfillPlan.Source source,
            SharedSessionContractImplementor s, Row row, int i) throws SQLException {
        if (source.mismatch() != null) {
            row.readFailure[i] = "RENDERING_REFUSED";
            return;
        }
        JdbcMapping mapping = source.mapping();
        try {
            Object jdbc = mapping.getJdbcValueExtractor().extract(rs, at, s);
            Object value = mapping.convertToDomainValue(jdbc);
            if (value != null && source.fromText() != null) {
                value = LegacyTypes.fromText((String) value, source.fromText());
            }
            if (value == null) {
                row.readFailure[i] = "RENDERING_REFUSED";
            } else {
                row.legacy[i] = value;
            }
        } catch (SQLException e) {
            if (!isConversionFailure(e)) {
                throw e;
            }
            row.readFailure[i] = "RENDERING_REFUSED";
        } catch (RuntimeException e) {
            if (isConversionFailure(e)) {
                row.readFailure[i] = "RENDERING_REFUSED";
            } else if (e instanceof JDBCException) {
                throw e;
            } else {
                row.readFailure[i] = "INTERNAL";
            }
        }
    }

    /** Hibernate's wrapper around whatever an {@code AttributeConverter} throws. */
    private static final String CONVERTER_WRAPPER = "Error attempting to apply AttributeConverter";

    /**
     * A value the read path cannot convert to the attribute's type (PROCEDURE §7.4's {@code
     * RENDERING_REFUSED}): an SQLState class 22 error, Hibernate's {@link CoercionException}, an
     * {@link IllegalArgumentException} ({@link NumberFormatException} included) or a {@link
     * DateTimeException}, thrown by the extractor, the Java type or the attribute's {@code
     * AttributeConverter}, whose exception Hibernate wraps.
     */
    static boolean isConversionFailure(Throwable e) {
        if (e instanceof SQLException q) {
            return q.getSQLState() != null && q.getSQLState().startsWith("22");
        }
        if (e instanceof JDBCException j) {
            return j.getSQLState() != null && j.getSQLState().startsWith("22");
        }
        if (e instanceof CoercionException || e instanceof IllegalArgumentException
                || e instanceof DateTimeException) {
            return true;
        }
        if (e instanceof PersistenceException p && p.getCause() != null
                && p.getMessage() != null && p.getMessage().startsWith(CONVERTER_WRAPPER)) {
            return isConversionFailure(p.getCause());
        }
        return false;
    }

    // --- §6.3, §11.4: one row's write ---------------------------------------------------------

    /**
     * Seals every pending value of the row and writes them in one statement, with the row's
     * {@code @Version} advanced once (docs/29 §11.4). Returns each target's failure code, or null.
     * A database error aborts the batch.
     */
    private String[] process(Connection c, SharedSessionContractImplementor s, Row row)
            throws SQLException {
        int m = plan.targets.size();
        String[] codes = new String[m];
        List<String> sets = new ArrayList<>();
        List<byte[]> values = new ArrayList<>();
        List<Integer> sealedTargets = new ArrayList<>();
        Object tenant = plan.tenant == null ? null : tenantArg(plan.tenant.kind(), row.tenant);
        for (int i = 0; i < m; i++) {
            if (row.kinds[i] != Kind.PENDING) {
                continue;
            }
            BackfillPlan.Target t = plan.targets.get(i);
            // The row's own tenant, from the row's own column (§5.5): never one carried over.
            // Checked before the value, as Django and Prisma do, so a row with no tenant and an
            // unreadable value gets the same code in every frontend.
            Object own = null;
            if (t.spec().tenantBound) {
                if (tenant == null) {
                    codes[i] = "CONTEXT_UNAVAILABLE";
                    continue;
                }
                own = tenant;
            }
            if (row.readFailure[i] != null) {
                codes[i] = row.readFailure[i];
                continue;
            }
            if (row.notBytes[i]) {
                codes[i] = "RENDERING_REFUSED";
                continue;
            }
            try {
                Object value = t.source() != null ? row.legacy[i]
                        // In place: the adapter's own read under the client's permissive mode.
                        : t.spec().read(plan.client, row.stored[i], t.spec().context(own));
                if (value == null) {
                    codes[i] = "INTERNAL";
                    continue;
                }
                Object o = own;
                Sealing.Column sealed = warmOnMiss(t.spec().context(own), () -> Sealing.seal(
                        plan.client, plan.runtimePlan, t.spec(), value, o, Sealing.Reuse.NONE));
                sets.add(t.column() + " = ?");
                values.add(sealed.sealed().envelope());
                for (int x = 0; x < t.indexes().size(); x++) {
                    sets.add(t.indexColumns().get(x) + " = ?");
                    values.add(sealed.indexes().get(x));
                }
                sealedTargets.add(i);
            } catch (RuntimeException e) {
                if (isDatabaseError(e)) {
                    throw e;
                }
                codes[i] = errorCode(e);
            }
        }
        if (sealedTargets.isEmpty()) {
            return codes;
        }
        Object next = null;
        if (plan.version != null) {
            next = row.version == null ? Versioning.seed(plan.version.mapping(), s)
                    : Versioning.increment(row.version, plan.version.mapping(), s);
            sets.add(plan.version.column() + " = ?");
        }
        String sql = "UPDATE " + plan.table + " SET " + String.join(", ", sets) + " WHERE "
                + keyMatch();
        int changed;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int at = 1;
            for (byte[] v : values) {
                ps.setBytes(at++, v);
            }
            if (plan.version != null) {
                bindVersion(ps, at++, next, s);
            }
            for (int i = 0; i < plan.key.size(); i++) {
                bindKey(ps, at++, plan.key.get(i).kind(), row.key.get(i));
            }
            changed = ps.executeUpdate();
        }
        if (changed != 1) {
            for (int i : sealedTargets) {
                codes[i] = "INTERNAL";
            }
        }
        return codes;
    }

    // --- §13.3, docs/29 §11.6: one row's index write ---------------------------------------------

    /**
     * The target index of every pending value of the row (PROCEDURE §13.3): the value read as an
     * entity load reads it, under the row's own tenant, rendered by the column's codec as the
     * listener renders it, and derived by {@link Indexing#derive}. Written in one native {@code
     * UPDATE} of the index columns alone, keyed by the primary key, with no {@code @Version} bump
     * (docs/29 §11.6). Returns each target's failure code, or null. A database error aborts the
     * batch.
     */
    private String[] reindex(Connection c, Row row) throws SQLException {
        int m = plan.targets.size();
        String[] codes = new String[m];
        List<String> sets = new ArrayList<>();
        List<byte[]> values = new ArrayList<>();
        List<Integer> derived = new ArrayList<>();
        Object tenant = plan.tenant == null ? null : tenantArg(plan.tenant.kind(), row.tenant);
        for (int i = 0; i < m; i++) {
            if (row.kinds[i] == Kind.STALE) {
                codes[i] = "STALE_INDEX";
                continue;
            }
            if (row.kinds[i] != Kind.PENDING) {
                continue;
            }
            BackfillPlan.Target t = plan.targets.get(i);
            Object own = null;
            if (t.spec().tenantBound) {
                if (tenant == null) {
                    codes[i] = "CONTEXT_UNAVAILABLE";
                    continue;
                }
                own = tenant;
            }
            try {
                byte[] index = derive(plan.client, t, row.stored[i], own);
                sets.add(t.indexColumns().get(0) + " = ?");
                values.add(index);
                derived.add(i);
            } catch (RuntimeException e) {
                if (isDatabaseError(e)) {
                    throw e;
                }
                codes[i] = errorCode(e);
            }
        }
        if (derived.isEmpty()) {
            return codes;
        }
        String sql = "UPDATE " + plan.table + " SET " + String.join(", ", sets) + " WHERE "
                + keyMatch();
        int changed;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int at = 1;
            for (byte[] v : values) {
                ps.setBytes(at++, v);
            }
            for (int i = 0; i < plan.key.size(); i++) {
                bindKey(ps, at++, plan.key.get(i).kind(), row.key.get(i));
            }
            changed = ps.executeUpdate();
        }
        if (changed != 1) {
            for (int i : derived) {
                codes[i] = "INTERNAL";
            }
        }
        return codes;
    }

    // --- §7, docs/29 §11.6: one row's rotation ----------------------------------------------------

    /** §7.3 step 2's stop: the batch is rolled back, nothing is recorded, the run stays {@code running}. */
    static String keyIdMismatch(String runId) {
        return "run " + runId + " stopped: an envelope this run rotated carries a key id other "
                + "than the one this batch's encryption under the same context carried (PROCEDURE "
                + "§7.2, §7.3 step 2). The batch was rolled back and nothing was recorded for it; "
                + "the run is still `running`. There are two causes. If a key version was "
                + "activated while this batch ran, nothing is wrong: `resume` reads the write key "
                + "id again and carries on. If the stop comes back on `resume` with no new version "
                + "activated, the key provider's key id depends on something the context does not "
                + "carry, and no run could ever find a value current: abandon the run, or resume it "
                + "once the provider's key id depends on the context alone.";
    }

    /**
     * docs/29 §11.6 (*`rotate` and `clear` as built*, item 7): {@code fn}, retried once after an
     * awaited warm of {@code ctx} when it raises {@code KEY_UNAVAILABLE}, as Prisma's
     * {@code warmOnMiss} does (docs/13 §10.8). A provider that does I/O raises it for a key it has
     * not fetched yet, and for one that aged out, used up its budget or was evicted during the
     * run, which a warm before the run cannot prevent. The warm covers the column's DEK and every
     * index key declared on it. A miss after the warm, or a warm that fails, is the value's
     * failure, with the code it raises; any other error is not retried.
     */
    private <T> T warmOnMiss(FieldContext ctx, java.util.function.Supplier<T> fn) {
        try {
            return fn.get();
        } catch (RuntimeException e) {
            if (isDatabaseError(e) || !"KEY_UNAVAILABLE".equals(errorCode(e))) {
                throw e;
            }
        }
        try {
            plan.client.warm(List.of(ctx)).join();
        } catch (java.util.concurrent.CompletionException e) {
            if (e.getCause() instanceof RuntimeException r) {
                throw r;
            }
            throw e;
        }
        return fn.get();
    }

    /**
     * §7.2: the key id a write under {@code ctx} carries, from an encryption of the empty
     * plaintext, discarded: a {@code byte[]}, or the failure's code. A database error is thrown.
     */
    private Object probe(FieldContext ctx) {
        try {
            Optional<HeaderFields> h = Fieldseal.readHeader(warmOnMiss(ctx,
                    () -> plan.client.encrypt(new byte[0], ctx)));
            return h.isPresent() ? h.get().keyId() : "INTERNAL";
        } catch (RuntimeException e) {
            if (isDatabaseError(e)) {
                throw e;
            }
            return errorCode(e);
        }
    }

    /**
     * Rotates every pending envelope of the row (PROCEDURE §7.1 to §7.3): an envelope under the
     * write suite and the write key id the batch's probe found for its context is {@code CURRENT}
     * and never rewritten; any other is passed to the core's own {@link Fieldseal#rotate}, under
     * the row's own context, and its output written to that column alone by a native {@code
     * UPDATE} keyed by the primary key, in the batch's transaction (docs/29 §11.6). The plaintext
     * never leaves the core. The context has no row id, so a probe is per column and tenant, at
     * most once per batch. Returns each target's failure code, or null; a database error aborts
     * the batch, and §7.3 step 2's mismatch stops the process.
     */
    private String[] rotate(Connection c, Row row, Map<String, Object> probes)
            throws SQLException {
        int m = plan.targets.size();
        String[] codes = new String[m];
        Object tenant = plan.tenant == null ? null : tenantArg(plan.tenant.kind(), row.tenant);
        for (int i = 0; i < m; i++) {
            if (row.kinds[i] != Kind.PENDING) {
                continue;
            }
            BackfillPlan.Target t = plan.targets.get(i);
            // The row's own tenant, from the row's own column (§5.5): never one carried over.
            Object own = null;
            if (t.spec().tenantBound) {
                if (tenant == null) {
                    codes[i] = "CONTEXT_UNAVAILABLE";
                    continue;
                }
                own = tenant;
            }
            byte[] blob = row.stored[i];
            Optional<HeaderFields> header = Fieldseal.readHeader(blob);
            if (header.isEmpty()) {
                codes[i] = "INTERNAL";
                continue;
            }
            FieldContext ctx;
            try {
                ctx = t.spec().context(own);
            } catch (RuntimeException e) {
                codes[i] = errorCode(e);
                continue;
            }
            byte[] tenantId = BackfillPlan.tenantBytes(own);
            String probeKey = t.columnUuid() + ":"
                    + (tenantId == null ? "" : BackfillPlan.hex(tenantId));
            Object found = probes.get(probeKey);
            if (found == null) {
                found = probe(ctx);
                probes.put(probeKey, found);
            }
            if (found instanceof String code) {
                codes[i] = code;
                continue;
            }
            byte[] writeKeyId = (byte[]) found;
            if (header.get().suiteId() == plan.client.writeSuite()
                    && Arrays.equals(header.get().keyId(), writeKeyId)) {
                row.kinds[i] = Kind.CURRENT;
                continue;
            }
            byte[] out;
            try {
                // Step 1: the core's own rotate, under the row's context.
                FieldContext c0 = ctx;
                out = warmOnMiss(ctx, () -> plan.client.rotate(blob, c0));
            } catch (RuntimeException e) {
                if (isDatabaseError(e)) {
                    throw e;
                }
                codes[i] = errorCode(e);
                continue;
            }
            // Step 2, through the core's header accessor.
            Optional<HeaderFields> written = Fieldseal.readHeader(out);
            if (written.isEmpty()) {
                codes[i] = "INTERNAL";
                continue;
            }
            if (!Arrays.equals(written.get().keyId(), writeKeyId)) {
                throw new BackfillError(keyIdMismatch(runId));
            }
            // Step 3: that row and column alone, as a bound parameter, in the batch's transaction.
            int changed;
            try (PreparedStatement ps = c.prepareStatement("UPDATE " + plan.table + " SET "
                    + t.column() + " = ? WHERE " + keyMatch())) {
                ps.setBytes(1, out);
                for (int k = 0; k < plan.key.size(); k++) {
                    bindKey(ps, k + 2, plan.key.get(k).kind(), row.key.get(k));
                }
                changed = ps.executeUpdate();
            }
            if (changed != 1) {
                codes[i] = "INTERNAL";
            }
        }
        return codes;
    }

    // --- §14.3, docs/29 §11.6: one row's clear -----------------------------------------------------

    /**
     * §14.3 for a row in the scope: each pending target's declared index columns that hold a
     * value, all set to NULL in one native {@code UPDATE} of those columns alone, keyed by the
     * primary key, with no {@code @Version} bump; never the envelope column. No envelope is read
     * and no key is used, so a value fails only if the row is gone. A database error aborts the
     * batch.
     */
    private String[] clear(Connection c, Row row) throws SQLException {
        int m = plan.targets.size();
        String[] codes = new String[m];
        List<String> sets = new ArrayList<>();
        List<Integer> cleared = new ArrayList<>();
        for (int i = 0; i < m; i++) {
            if (row.kinds[i] != Kind.PENDING) {
                continue;
            }
            BackfillPlan.Target t = plan.targets.get(i);
            for (int j = 0; j < t.indexColumns().size(); j++) {
                if (row.held[i][j]) {
                    sets.add(t.indexColumns().get(j) + " = NULL");
                }
            }
            cleared.add(i);
        }
        if (cleared.isEmpty()) {
            return codes;
        }
        int changed;
        try (PreparedStatement ps = c.prepareStatement("UPDATE " + plan.table + " SET "
                + String.join(", ", sets) + " WHERE " + keyMatch())) {
            for (int k = 0; k < plan.key.size(); k++) {
                bindKey(ps, k + 1, plan.key.get(k).kind(), row.key.get(k));
            }
            changed = ps.executeUpdate();
        }
        if (changed != 1) {
            for (int i : cleared) {
                codes[i] = "INTERNAL";
            }
        }
        return codes;
    }

    /**
     * §13.3 steps 1 and 2 for one envelope: the target index of the value it holds, under the
     * tenant {@code own} (null for a column that is not tenant-bound). Shared with the sample
     * check (§13.5), so that the check derives as the run does. Raises what the read or the
     * derivation raises; {@link #errorCode} names it.
     */
    static byte[] derive(Fieldseal client, BackfillPlan.Target t, byte[] envelope, Object own) {
        IndexSpec ix = t.indexes().get(0);
        Object value = t.spec().read(client, envelope, t.spec().context(own));
        if (value == null) {
            throw new IllegalStateException("an envelope read as NULL");
        }
        byte[] rendered = t.spec().codec.render(value);
        return Indexing.derive(client, ix, rendered, ix.context(own));
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private void bindVersion(PreparedStatement ps, int at, Object value,
            SharedSessionContractImplementor s) throws SQLException {
        JdbcMapping vm = plan.version.mapping().getJdbcMapping();
        org.hibernate.type.descriptor.ValueBinder binder = vm.getJdbcValueBinder();
        binder.bind(ps, vm.convertToRelationalValue(value), at, s);
    }
}
