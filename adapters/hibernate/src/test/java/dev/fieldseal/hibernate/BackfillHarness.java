package dev.fieldseal.hibernate;

import dev.fieldseal.core.ReadMode;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import org.hibernate.SessionFactory;

/**
 * One database for one backfill test (docs/29 §11.7): the application's own session factory,
 * which creates the schema and stays open, and the frontend run on the same database with its
 * schema actions at {@code none}, as a deployment would run it. The clock is a fake one: each row
 * costs {@link #rowCost} seconds and a sleep moves it, so pacing is exact and nothing waits.
 */
final class BackfillHarness implements AutoCloseable {
    static final String RUNS = BackfillState.RUNS;
    static final String FAILURES = BackfillState.FAILURES;
    static final String COLUMNS = BackfillState.COLUMNS;

    final Map<String, Object> base;
    final List<Class<?>> entities;
    /** The keys of the application and of every run, by read mode: the shared test key by default. */
    final Function<ReadMode, FieldsealConfigurer> keys;
    final SessionFactory app;

    /** The fake clock's time, in seconds. */
    double now = 1000;
    /** What each row a batch takes costs on the fake clock. */
    double rowCost = 0.001;
    /** Every sleep the run asked for. */
    final List<Double> sleeps = Collections.synchronizedList(new ArrayList<>());
    /** Every batch's requested size, in order, retries included. */
    final List<Long> asked = Collections.synchronizedList(new ArrayList<>());
    /** Every batch's selected keys, in order. */
    final List<List<List<String>>> selected = Collections.synchronizedList(new ArrayList<>());

    /** The test's own points in the run; each may be null. */
    Consumer<Long> beforeBatch;
    Consumer<List<List<String>>> afterSelect;
    SqlAt beforeCommit;
    SqlStep afterRunInsert;
    Consumer<Long> betweenBatches;
    Consumer<List<String>> afterRow;
    /** A new clear run's plan, replaced before its run row (BF-50, BF-51). */
    Function<BackfillPlan, BackfillPlan> planned;

    @FunctionalInterface
    interface SqlAt {
        void at(long batchSeq, Connection c) throws SQLException;
    }

    @FunctionalInterface
    interface SqlStep {
        void at(Connection c) throws SQLException;
    }

    /** A kill: thrown from a hook, it leaves the run as a crashed process would. */
    static final class Kill extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Kill() {
            super("killed", null, false, false);
        }
    }

    BackfillHarness(Class<?>... entities) {
        this(TestSupport::configurer, entities);
    }

    /** As above, with the application and every run keyed by {@code keys} (the rotate tests). */
    BackfillHarness(Function<ReadMode, FieldsealConfigurer> keys, Class<?>... entities) {
        this.keys = keys;
        this.entities = List.of(entities);
        Map<String, Object> b = new HashMap<>(TestSupport.baseSettings());
        b.remove("hibernate.hbm2ddl.auto");
        b.remove("hibernate.session_factory.statement_inspector");
        if (!TestSupport.db().equals("postgres")) {
            // A writer that waits on a batch's row lock waits for it, as on Postgres (BF-07).
            b.put("hibernate.connection.url", b.get("hibernate.connection.url") + ";LOCK_TIMEOUT=20000");
        }
        this.base = Collections.unmodifiableMap(b);
        if (TestSupport.db().equals("postgres")) {
            dropState();
        }
        Map<String, Object> s = new HashMap<>(base);
        FieldsealSettings.apply(s, keys.apply(ReadMode.STRICT));
        s.put("hibernate.hbm2ddl.auto", "create-drop");
        // An entity whose table names a schema (BackfillCatalogTest) needs the schema created.
        s.put("hibernate.hbm2ddl.create_namespaces", "true");
        this.app = TestSupport.build(s, entities);
    }

    @Override
    public void close() {
        if (TestSupport.db().equals("postgres")) {
            dropState();
        }
        app.close();
    }

    private void dropState() {
        Map<String, Object> s = new HashMap<>(base);
        try (SessionFactory f = TestSupport.build(s)) {
            f.inTransaction(session -> session.doWork(c -> {
                try (Statement st = c.createStatement()) {
                    for (String t : List.of(RUNS, FAILURES, COLUMNS)) {
                        st.execute("DROP TABLE IF EXISTS " + t);
                    }
                }
            }));
        }
    }

    /** The frontend's settings: the application's own, at {@code none}, with the client in {@code mode}. */
    Map<String, Object> settings(ReadMode mode) {
        Map<String, Object> s = new LinkedHashMap<>(base);
        FieldsealSettings.apply(s, keys.apply(mode));
        s.put("hibernate.hbm2ddl.auto", "none");
        return s;
    }

    BackfillSetup setup(ReadMode mode) {
        Map<String, Object> s = settings(mode);
        return job -> new BackfillSetup.Bootstrap(s, entities);
    }

    BackfillSetup setup() {
        return setup(ReadMode.STRICT);
    }

    BackfillSetup permissive() {
        return setup(ReadMode.PERMISSIVE);
    }

    /** What one invocation printed and returned. */
    record Result(int exit, List<String> out, List<String> err) {
        String all() {
            return String.join("\n", out) + "\n" + String.join("\n", err);
        }

        String runId() {
            for (String line : out) {
                if (line.startsWith("run ") && line.contains(": job ")) {
                    return line.substring(4, line.indexOf(':'));
                }
            }
            throw new AssertionError("no run line in:\n" + all());
        }

        /** The last line: §9 item 4's JSON document. */
        String json() {
            return out.get(out.size() - 1);
        }
    }

    final BackfillLimits.Hooks hooks = new BackfillLimits.Hooks() {
        @Override
        public void beforeBatch(long n) {
            asked.add(n);
            if (beforeBatch != null) {
                beforeBatch.accept(n);
            }
        }

        @Override
        public void afterSelect(List<List<String>> keys) {
            selected.add(keys);
            if (afterSelect != null) {
                afterSelect.accept(keys);
            }
        }

        @Override
        public void beforeCommit(long batchSeq, Connection c) throws SQLException {
            if (beforeCommit != null) {
                beforeCommit.at(batchSeq, c);
            }
        }

        @Override
        public void afterRunInsert(Connection c) throws SQLException {
            if (afterRunInsert != null) {
                afterRunInsert.at(c);
            }
        }

        @Override
        public void betweenBatches(long batchSeq) {
            if (betweenBatches != null) {
                betweenBatches.accept(batchSeq);
            }
        }

        @Override
        public void afterRow(List<String> key) {
            synchronized (BackfillHarness.this) {
                now += rowCost;
            }
            if (afterRow != null) {
                afterRow.accept(key);
            }
        }

        @Override
        public void afterVerifyPass() {
            if (afterVerifyPass != null) {
                afterVerifyPass.run();
            }
        }

        @Override
        public BackfillPlan planned(BackfillPlan plan) {
            return planned == null ? plan : planned.apply(plan);
        }
    };

    /** Runs between verify's census pass and its sample (BF-61). */
    Runnable afterVerifyPass;

    /** Use the real monotonic clock and sleep instead of the fake ones (BF-58). */
    boolean real;

    FieldsealBackfill.Env env(List<String> out, List<String> err) {
        if (real) {
            return new FieldsealBackfill.Env(out::add, err::add, BackfillLimits.Clock.MONOTONIC,
                    BackfillLimits.Sleep.REAL, hooks);
        }
        return new FieldsealBackfill.Env(out::add, err::add, () -> {
            synchronized (this) {
                return now;
            }
        }, seconds -> {
            sleeps.add(seconds);
            synchronized (this) {
                now += seconds;
            }
        }, hooks);
    }

    Result run(BackfillSetup setup, String... args) {
        List<String> out = Collections.synchronizedList(new ArrayList<>());
        List<String> err = Collections.synchronizedList(new ArrayList<>());
        int exit = FieldsealBackfill.run(args, setup, env(out, err));
        return new Result(exit, List.copyOf(out), List.copyOf(err));
    }

    /** Runs and expects a kill from a hook; returns what was printed before it. */
    List<String> killed(BackfillSetup setup, String... args) {
        List<String> out = Collections.synchronizedList(new ArrayList<>());
        List<String> err = Collections.synchronizedList(new ArrayList<>());
        try {
            FieldsealBackfill.run(args, setup, env(out, err));
        } catch (Kill k) {
            return List.copyOf(out);
        }
        throw new AssertionError("the run was not killed:\n" + String.join("\n", out) + "\n"
                + String.join("\n", err));
    }

    static String[] args(String... a) {
        return a;
    }

    static String[] with(String[] a, String... more) {
        String[] out = Arrays.copyOf(a, a.length + more.length);
        System.arraycopy(more, 0, out, a.length, more.length);
        return out;
    }

    // --- the database, through the application's own connection -----------------------------

    void exec(String sql, Object... params) {
        app.inTransaction(s -> s.doWork(c -> exec(c, sql, params)));
    }

    static void exec(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, params);
            ps.executeUpdate();
        }
    }

    /** A NULL bound as bytes: PostgreSQL refuses a varchar NULL in a bytea column. */
    static final Object NULL_BYTES = new Object();

    private static void bind(PreparedStatement ps, Object... params) throws SQLException {
        for (int i = 0; i < params.length; i++) {
            Object p = params[i];
            if (p == NULL_BYTES) {
                ps.setNull(i + 1, java.sql.Types.BINARY);
            } else if (p == null) {
                ps.setNull(i + 1, java.sql.Types.VARCHAR);
            } else if (p instanceof byte[] b) {
                ps.setBytes(i + 1, b);
            } else {
                ps.setObject(i + 1, p);
            }
        }
    }

    List<Object[]> query(String sql, Object... params) {
        return app.fromTransaction(s -> s.doReturningWork(c -> query(c, sql, params)));
    }

    static List<Object[]> query(Connection c, String sql, Object... params) throws SQLException {
        List<Object[]> out = new ArrayList<>();
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            bind(ps, params);
            try (ResultSet rs = ps.executeQuery()) {
                int n = rs.getMetaData().getColumnCount();
                while (rs.next()) {
                    Object[] row = new Object[n];
                    for (int i = 0; i < n; i++) {
                        row[i] = rs.getObject(i + 1);
                    }
                    out.add(row);
                }
            }
        }
        return out;
    }

    Object one(String sql, Object... params) {
        List<Object[]> rows = query(sql, params);
        if (rows.size() != 1) {
            throw new AssertionError(rows.size() + " rows from " + sql);
        }
        return rows.get(0)[0];
    }

    long count(String sql, Object... params) {
        return ((Number) one(sql, params)).longValue();
    }

    byte[] bytes(String table, String column, long id) {
        return (byte[]) one("SELECT " + column + " FROM " + table + " WHERE id = ?", id);
    }

    /** Every column of every row of {@code table}, for "bytes unchanged" (PROCEDURE §10). */
    Map<Long, List<Object>> snapshot(String table) {
        Map<Long, List<Object>> out = new LinkedHashMap<>();
        for (Object[] row : query("SELECT t.id, t.* FROM " + table + " t ORDER BY t.id")) {
            List<Object> values = new ArrayList<>();
            for (Object v : row) {
                values.add(v instanceof byte[] b ? java.util.HexFormat.of().formatHex(b) : v);
            }
            out.put(((Number) row[0]).longValue(), values);
        }
        return out;
    }

    /** The run row's columns by name. */
    Map<String, Object> runRow(String runId) {
        List<Object[]> rows = query("SELECT " + String.join(", ", BackfillState.RUN_COLUMNS)
                + " FROM " + RUNS + " WHERE run_id = ?", runId);
        if (rows.size() != 1) {
            throw new AssertionError(rows.size() + " run rows for " + runId);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < BackfillState.RUN_COLUMNS.size(); i++) {
            m.put(BackfillState.RUN_COLUMNS.get(i), rows.get(0)[i]);
        }
        return m;
    }

    long runCount(String runId, String count) {
        return ((Number) runRow(runId).get(count)).longValue();
    }

    long runs() {
        return count("SELECT COUNT(*) FROM " + RUNS);
    }

    /** Every column row of the run: column_uuid → the five counts. */
    Map<String, long[]> columnRows(String runId) {
        Map<String, long[]> out = new LinkedHashMap<>();
        for (Object[] r : query("SELECT column_uuid, values_written, values_current, values_null, "
                + "values_anomalous, values_failed FROM " + COLUMNS + " WHERE run_id = ? ORDER BY "
                + "column_uuid", runId)) {
            long[] v = new long[5];
            for (int i = 0; i < 5; i++) {
                v[i] = ((Number) r[i + 1]).longValue();
            }
            out.put(((String) r[0]).trim(), v);
        }
        return out;
    }

    /** The failure rows of the run: row_key → error_code, for one column. */
    Map<String, String> failures(String runId, String columnUuid) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Object[] r : query("SELECT row_key, error_code FROM " + FAILURES + " WHERE run_id = ? "
                + "AND column_uuid = ? ORDER BY row_key", runId, columnUuid)) {
            out.put((String) r[0], (String) r[1]);
        }
        return out;
    }

    /** Rewrites a run's stored {@code config}, and its hash with it, as a planted earlier run. */
    @SuppressWarnings("unchecked")
    void rewriteConfig(String runId, Consumer<Map<String, Object>> change) {
        String text = (String) one("SELECT config FROM " + RUNS + " WHERE run_id = ?", runId);
        Map<String, Object> doc = (Map<String, Object>) BackfillJson.parse(text);
        change.accept(doc);
        String out = BackfillConfig.serialize(doc);
        exec("UPDATE " + RUNS + " SET config = ?, config_hash = ? WHERE run_id = ?", out,
                BackfillConfig.digest(out), runId);
    }

    /** The {@code columns} element of {@code doc} for one column. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> columnOf(Map<String, Object> doc, String uuid) {
        for (Object o : (List<Object>) doc.get("columns")) {
            Map<String, Object> c = (Map<String, Object>) o;
            if (uuid.equals(c.get("column_uuid"))) {
                return c;
            }
        }
        throw new AssertionError("no column " + uuid);
    }

    /** One index element of a column of {@code doc}, by {@code index_id}. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> indexOf(Map<String, Object> doc, String uuid, String indexId) {
        for (Object o : (List<Object>) columnOf(doc, uuid).get("indexes")) {
            Map<String, Object> i = (Map<String, Object>) o;
            if (indexId.equals(i.get("index_id"))) {
                return i;
            }
        }
        throw new AssertionError("no index " + indexId);
    }

    /** Removes one index element of a column of {@code doc}. */
    @SuppressWarnings("unchecked")
    static void dropIndex(Map<String, Object> doc, String uuid, String indexId) {
        ((List<Object>) columnOf(doc, uuid).get("indexes"))
                .removeIf(o -> indexId.equals(((Map<String, Object>) o).get("index_id")));
    }

    /** Sets a run's procedure version, in its row and its {@code config}. */
    void version(String runId, int v) {
        rewriteConfig(runId, doc -> doc.put("procedure_version", (long) v));
        exec("UPDATE " + RUNS + " SET procedure_version = ? WHERE run_id = ?", v, runId);
    }

    /** The counts of the three state tables, for "no run row or column rows remain". */
    List<Long> stateCounts() {
        return List.of(count("SELECT COUNT(*) FROM " + RUNS),
                count("SELECT COUNT(*) FROM " + FAILURES),
                count("SELECT COUNT(*) FROM " + COLUMNS));
    }

    /** Everything in the three state tables, as text, for BF-16. */
    String stateText() {
        StringBuilder sb = new StringBuilder();
        for (String t : List.of(RUNS, FAILURES, COLUMNS)) {
            for (Object[] row : query("SELECT * FROM " + t)) {
                for (Object v : row) {
                    sb.append(v instanceof byte[] b ? java.util.HexFormat.of().formatHex(b)
                            : String.valueOf(v)).append('\n');
                }
            }
        }
        return sb.toString();
    }
}
