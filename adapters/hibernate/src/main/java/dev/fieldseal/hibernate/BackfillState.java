package dev.fieldseal.hibernate;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The three state tables (PROCEDURE.md §3), through native SQL on the batch's connection.
 *
 * <p>They live in the target database, so a batch's data writes and its progress record commit
 * in one transaction. No table ever holds a plaintext value, an envelope, an index value or key
 * material. The DDL is the procedure's, in the same words as Django's and Prisma's, so a run one
 * frontend starts is resumable by another. H2 takes it as written (docs/29 §11.1).
 */
final class BackfillState {
    private BackfillState() {}

    static final String RUNS = "fieldseal_backfill_runs";
    static final String FAILURES = "fieldseal_backfill_failures";
    static final String COLUMNS = "fieldseal_backfill_columns";

    /** PROCEDURE.md §3, as written. */
    static final Map<String, String> DDL = new LinkedHashMap<>();

    static {
        DDL.put(RUNS, "CREATE TABLE " + RUNS + " (\n"
                + "    run_id             VARCHAR(36)   NOT NULL PRIMARY KEY,\n"
                + "    procedure_version  INTEGER       NOT NULL,\n"
                + "    job                VARCHAR(16)   NOT NULL,\n"
                + "    table_uuid         CHAR(32)      NOT NULL,\n"
                + "    running_table_uuid CHAR(32),\n"
                + "    table_name         VARCHAR(255)  NOT NULL,\n"
                + "    config_hash        CHAR(64)      NOT NULL,\n"
                + "    config             TEXT          NOT NULL,\n"
                + "    status             VARCHAR(16)   NOT NULL,\n"
                + "    batch_seq          BIGINT        NOT NULL,\n"
                + "    cursor_value       TEXT,\n"
                + "    rows_scanned       BIGINT        NOT NULL,\n"
                + "    values_written     BIGINT        NOT NULL,\n"
                + "    values_current     BIGINT        NOT NULL,\n"
                + "    values_null        BIGINT        NOT NULL,\n"
                + "    values_anomalous   BIGINT        NOT NULL,\n"
                + "    values_failed      BIGINT        NOT NULL,\n"
                + "    started_at         VARCHAR(20)   NOT NULL,\n"
                + "    updated_at         VARCHAR(20)   NOT NULL,\n"
                + "    completed_at       VARCHAR(20),\n"
                + "    frontend           VARCHAR(64)   NOT NULL,\n"
                + "    UNIQUE (running_table_uuid)\n"
                + ")");
        DDL.put(FAILURES, "CREATE TABLE " + FAILURES + " (\n"
                + "    run_id       VARCHAR(36)   NOT NULL,\n"
                + "    row_key      TEXT          NOT NULL,\n"
                + "    column_uuid  CHAR(32)      NOT NULL,\n"
                + "    error_code   VARCHAR(32)   NOT NULL,\n"
                + "    batch_seq    BIGINT        NOT NULL,\n"
                + "    recorded_at  VARCHAR(20)   NOT NULL,\n"
                + "    PRIMARY KEY (run_id, row_key, column_uuid)\n"
                + ")");
        DDL.put(COLUMNS, "CREATE TABLE " + COLUMNS + " (\n"
                + "    run_id            VARCHAR(36)   NOT NULL,\n"
                + "    column_uuid       CHAR(32)      NOT NULL,\n"
                + "    values_written    BIGINT        NOT NULL,\n"
                + "    values_current    BIGINT        NOT NULL,\n"
                + "    values_null       BIGINT        NOT NULL,\n"
                + "    values_anomalous  BIGINT        NOT NULL,\n"
                + "    values_failed     BIGINT        NOT NULL,\n"
                + "    PRIMARY KEY (run_id, column_uuid)\n"
                + ")");
    }

    static final List<String> RUN_COLUMNS = List.of("run_id", "procedure_version", "job",
            "table_uuid", "running_table_uuid", "table_name", "config_hash", "config", "status",
            "batch_seq", "cursor_value", "rows_scanned", "values_written", "values_current",
            "values_null", "values_anomalous", "values_failed", "started_at", "updated_at",
            "completed_at", "frontend");
    static final List<String> FAILURE_COLUMNS = List.of("run_id", "row_key", "column_uuid",
            "error_code", "batch_seq", "recorded_at");
    /** The five per-value counts: the run row's, and each column row's (§3). */
    static final List<String> VALUE_COUNTS = List.of("values_written", "values_current",
            "values_null", "values_anomalous", "values_failed");
    static final List<String> COLUMN_COLUMNS = List.of("run_id", "column_uuid", "values_written",
            "values_current", "values_null", "values_anomalous", "values_failed");

    /** The five value counts, in {@link #VALUE_COUNTS} order. */
    static final class Counts {
        final long[] v = new long[5];

        static final int WRITTEN = 0;
        static final int CURRENT = 1;
        static final int NULL = 2;
        static final int ANOMALOUS = 3;
        static final int FAILED = 4;

        long get(int i) {
            return v[i];
        }

        void add(int i) {
            v[i]++;
        }

        Map<String, Object> doc() {
            Map<String, Object> m = new TreeMap<>();
            for (int i = 0; i < 5; i++) {
                m.put(VALUE_COUNTS.get(i), v[i]);
            }
            return m;
        }
    }

    /** A run row (§3). */
    record Run(String runId, int procedureVersion, String job, String tableUuid,
            String runningTableUuid, String tableName, String configHash, String config,
            String status, long batchSeq, String cursorValue, long rowsScanned,
            long valuesWritten, long valuesCurrent, long valuesNull, long valuesAnomalous,
            long valuesFailed, String startedAt, String updatedAt, String completedAt,
            String frontend) {

        Object at(String column) {
            return switch (column) {
                case "run_id" -> runId;
                case "procedure_version" -> procedureVersion;
                case "job" -> job;
                case "table_uuid" -> tableUuid;
                case "running_table_uuid" -> runningTableUuid;
                case "table_name" -> tableName;
                case "config_hash" -> configHash;
                case "config" -> config;
                case "status" -> status;
                case "batch_seq" -> batchSeq;
                case "cursor_value" -> cursorValue;
                case "rows_scanned" -> rowsScanned;
                case "values_written" -> valuesWritten;
                case "values_current" -> valuesCurrent;
                case "values_null" -> valuesNull;
                case "values_anomalous" -> valuesAnomalous;
                case "values_failed" -> valuesFailed;
                case "started_at" -> startedAt;
                case "updated_at" -> updatedAt;
                case "completed_at" -> completedAt;
                case "frontend" -> frontend;
                default -> throw new IllegalArgumentException(column);
            };
        }

        /** When a terminal run ended: {@code completed_at}, or for an abandoned run the {@code updated_at} the abandon set. */
        String endedAt() {
            return completedAt != null ? completedAt : updatedAt;
        }
    }

    /** Another run is {@code running} on the table (§3's unique constraint). */
    static BackfillError held(String holder) {
        return new BackfillError("run " + (holder == null ? "(unknown)" : holder)
                + " is already running on this table. Resume it with `resume`, or mark it "
                + "abandoned with `abandon`, and start again.");
    }

    /** The run row's insert hit a constraint; the caller reads the holder after the rollback. */
    static final class RunRowRefused extends RuntimeException {
        private static final long serialVersionUID = 1L;

        RunRowRefused() {
            super("the run row's insert was refused", null, false, false);
        }
    }

    /** UTC, {@code YYYY-MM-DDTHH:MM:SSZ}: text, so every database and frontend stores the same bytes (§3). */
    static String now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }

    static long epochSeconds(String text) {
        return Instant.parse(text).getEpochSecond();
    }

    // --- the tables --------------------------------------------------------------------------

    /** A name as the catalog stores an unquoted identifier: upper case on H2, lower on Postgres. */
    static String folded(DatabaseMetaData md, String name) throws SQLException {
        if (md.storesUpperCaseIdentifiers()) {
            return name.toUpperCase(Locale.ROOT);
        }
        if (md.storesLowerCaseIdentifiers()) {
            return name.toLowerCase(Locale.ROOT);
        }
        return name;
    }

    /** The current schema, as the catalog calls it. */
    static String schema(Connection c) throws SQLException {
        return c.getSchema();
    }

    /**
     * A name as a {@link DatabaseMetaData} pattern that matches only itself: {@code _} and
     * {@code %} escaped with the driver's escape string. Callers also filter on the exact name,
     * since a driver may report no escape.
     */
    static String pattern(DatabaseMetaData md, String name) throws SQLException {
        if (name == null) {
            return null;
        }
        String escape = md.getSearchStringEscape();
        if (escape == null || escape.isEmpty()) {
            return name;
        }
        return name.replace(escape, escape + escape).replace("_", escape + "_")
                .replace("%", escape + "%");
    }

    private static boolean exists(Connection c, String table) throws SQLException {
        DatabaseMetaData md = c.getMetaData();
        String schema = schema(c);
        String name = folded(md, table);
        try (ResultSet rs = md.getTables(c.getCatalog(), pattern(md, schema), pattern(md, name),
                new String[] {"TABLE"})) {
            while (rs.next()) {
                if (name.equals(rs.getString("TABLE_NAME"))
                        && (schema == null || schema.equals(rs.getString("TABLE_SCHEM")))) {
                    return true;
                }
            }
            return false;
        }
    }

    private static TreeSet<String> columnsOf(Connection c, String table) throws SQLException {
        DatabaseMetaData md = c.getMetaData();
        String schema = schema(c);
        String name = folded(md, table);
        TreeSet<String> out = new TreeSet<>();
        try (ResultSet rs = md.getColumns(c.getCatalog(), pattern(md, schema), pattern(md, name),
                null)) {
            while (rs.next()) {
                if (name.equals(rs.getString("TABLE_NAME"))
                        && (schema == null || schema.equals(rs.getString("TABLE_SCHEM")))) {
                    out.add(rs.getString("COLUMN_NAME").toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    /**
     * Creates whichever state table is missing, in one transaction; returns the names created.
     * Never alters a table that exists (§3, §12).
     */
    static List<String> init(BackfillDb db) {
        return db.inTransaction((c, s) -> {
            List<String> created = new ArrayList<>();
            for (Map.Entry<String, String> e : DDL.entrySet()) {
                if (!exists(c, e.getKey())) {
                    try (Statement st = c.createStatement()) {
                        st.execute(e.getValue());
                    }
                    created.add(e.getKey());
                }
            }
            return created;
        });
    }

    /** Refuses to run when a table is missing or lacks a column (§3). */
    /**
     * True when none of §3's state tables exists on this connection: no backfill ever ran here,
     * so a clear check has no earlier run to compare (PROCEDURE §14.6).
     */
    static boolean hasNoTables(BackfillDb db) {
        return db.inTransaction((c, s) -> {
            for (String t : DDL.keySet()) {
                if (exists(c, t)) {
                    return false;
                }
            }
            return true;
        });
    }

    static void requireTables(BackfillDb db) {
        String refusal = db.inTransaction((c, s) -> {
            List<String> absent = new ArrayList<>();
            for (String t : DDL.keySet()) {
                if (!exists(c, t)) {
                    absent.add(t);
                }
            }
            if (!absent.isEmpty()) {
                boolean many = absent.size() > 1;
                return "the state table" + (many ? "s " : " ") + String.join(", ", absent) + " "
                        + (many ? "do" : "does") + " not exist in this database. Create "
                        + (many ? "them" : "it") + " with `init` (it creates what is missing and "
                        + "alters nothing that exists), or by your own migration from "
                        + "tools/backfill/PROCEDURE.md §3.";
            }
            for (Map.Entry<String, List<String>> e : Map.of(RUNS, RUN_COLUMNS, FAILURES,
                    FAILURE_COLUMNS, COLUMNS, COLUMN_COLUMNS).entrySet()) {
                TreeSet<String> have = columnsOf(c, e.getKey());
                TreeSet<String> missing = new TreeSet<>(e.getValue());
                missing.removeAll(have);
                if (!missing.isEmpty()) {
                    return "the state table " + e.getKey() + " lacks " + String.join(", ", missing)
                            + " (tools/backfill/PROCEDURE.md §3). `init` does not alter an "
                            + "existing table; add the column by your own migration.";
                }
            }
            return null;
        });
        if (refusal != null) {
            throw new BackfillError(refusal);
        }
    }

    // --- runs ----------------------------------------------------------------------------

    /**
     * Records a new {@code running} run, first statement of its transaction. The run row goes in
     * first, so a refused start never reaches the column rows. A refusal of the run row by a
     * constraint (SQLState class 23) throws {@link RunRowRefused}.
     */
    static void insertRun(Connection c, Run run, List<String> columnUuids) throws SQLException {
        String marks = String.join(", ", RUN_COLUMNS.stream().map(x -> "?").toList());
        try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + RUNS + " ("
                + String.join(", ", RUN_COLUMNS) + ") VALUES (" + marks + ")")) {
            for (int i = 0; i < RUN_COLUMNS.size(); i++) {
                Object v = run.at(RUN_COLUMNS.get(i));
                if (v == null) {
                    ps.setNull(i + 1, Types.VARCHAR);
                } else {
                    ps.setObject(i + 1, v);
                }
            }
            ps.executeUpdate();
        } catch (SQLException e) {
            if (e.getSQLState() != null && e.getSQLState().startsWith("23")) {
                throw new RunRowRefused();
            }
            throw e;
        }
        for (String uuid : columnUuids) {
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + COLUMNS + " ("
                    + String.join(", ", COLUMN_COLUMNS) + ") VALUES (?, ?, 0, 0, 0, 0, 0)")) {
                ps.setString(1, run.runId());
                ps.setString(2, uuid);
                ps.executeUpdate();
            }
        }
    }

    /** The {@code run_id} of the run {@code running} on the table, if any (§3). */
    static String runningRun(Connection c, String tableUuid) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT run_id FROM " + RUNS + " WHERE running_table_uuid = ?")) {
            ps.setString(1, tableUuid);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    private static Run toRun(ResultSet rs) throws SQLException {
        return new Run(rs.getString("run_id"), rs.getInt("procedure_version"),
                rs.getString("job"), trimmed(rs.getString("table_uuid")),
                trimmed(rs.getString("running_table_uuid")), rs.getString("table_name"),
                trimmed(rs.getString("config_hash")), rs.getString("config"),
                rs.getString("status"), rs.getLong("batch_seq"), rs.getString("cursor_value"),
                rs.getLong("rows_scanned"), rs.getLong("values_written"),
                rs.getLong("values_current"), rs.getLong("values_null"),
                rs.getLong("values_anomalous"), rs.getLong("values_failed"),
                rs.getString("started_at"), rs.getString("updated_at"),
                rs.getString("completed_at"), rs.getString("frontend"));
    }

    /** A CHAR(n) value as written: the drivers pad a shorter one with spaces. */
    private static String trimmed(String s) {
        return s == null ? null : s.stripTrailing();
    }

    private static List<Run> runs(Connection c, String where, String... params)
            throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT " + String.join(", ", RUN_COLUMNS)
                + " FROM " + RUNS + " WHERE " + where)) {
            for (int i = 0; i < params.length; i++) {
                ps.setString(i + 1, params[i]);
            }
            List<Run> out = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(toRun(rs));
                }
            }
            return out;
        }
    }

    static Run loadRun(Connection c, String runId) throws SQLException {
        List<Run> found = runs(c, "run_id = ?", runId);
        return found.isEmpty() ? null : found.get(0);
    }

    /** Every {@code encrypt} or {@code reindex} run on the table that wrote a value, oldest first (§4). */
    static List<Run> convertingRuns(Connection c, String tableUuid) throws SQLException {
        return runs(c, "table_uuid = ? AND job IN ('encrypt', 'reindex') AND values_written > 0 "
                + "ORDER BY started_at, run_id", tableUuid);
    }

    /** Every {@code encrypt} run on the table, the most recent {@code started_at} first (§8). */
    static List<Run> encryptRuns(Connection c, String tableUuid) throws SQLException {
        return runs(c, "table_uuid = ? AND job = 'encrypt' ORDER BY started_at DESC, run_id",
                tableUuid);
    }

    /** Every {@code complete} {@code reindex} run on the table, whatever it wrote (§4). */
    static List<Run> completedReindexRuns(Connection c, String tableUuid) throws SQLException {
        return runs(c, "table_uuid = ? AND job = 'reindex' AND status = 'complete' "
                + "ORDER BY started_at, run_id", tableUuid);
    }

    /** A run's per-column counts (§3), by {@code column_uuid}, in order. */
    static Map<String, Counts> loadColumnCounts(Connection c, String runId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT column_uuid, "
                + String.join(", ", VALUE_COUNTS) + " FROM " + COLUMNS
                + " WHERE run_id = ? ORDER BY column_uuid")) {
            ps.setString(1, runId);
            Map<String, Counts> out = new TreeMap<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Counts k = new Counts();
                    for (int i = 0; i < 5; i++) {
                        k.v[i] = rs.getLong(i + 2);
                    }
                    out.put(trimmed(rs.getString(1)), k);
                }
            }
            return out;
        }
    }

    /**
     * §5.2 step 3. False when another process owns the run or it has ended. Also locks the run
     * row until commit, and is the batch transaction's first statement.
     */
    static boolean claim(Connection c, String runId, long batchSeq) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE " + RUNS
                + " SET batch_seq = batch_seq + 1 WHERE run_id = ? AND batch_seq = ? "
                + "AND status = 'running'")) {
            ps.setString(1, runId);
            ps.setLong(2, batchSeq);
            return ps.executeUpdate() == 1;
        }
    }

    /** {@code (row_key, column_uuid, error_code)}. No message text is stored (§7.4). */
    record Failure(String rowKey, String columnUuid, String code) {}

    /** §5.2 step 7: the batch's failure rows, counts, cursor and status. */
    static void record(Connection c, String runId, long batchSeq, long rows, Counts counts,
            Map<String, Counts> columnCounts, String cursorValue, List<Failure> failures,
            boolean complete) throws SQLException {
        String at = now();
        for (Failure f : failures) {
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO " + FAILURES + " ("
                    + String.join(", ", FAILURE_COLUMNS) + ") VALUES (?, ?, ?, ?, ?, ?)")) {
                ps.setString(1, runId);
                ps.setString(2, f.rowKey());
                ps.setString(3, f.columnUuid());
                ps.setString(4, f.code());
                ps.setLong(5, batchSeq);
                ps.setString(6, at);
                ps.executeUpdate();
            }
        }
        StringBuilder sql = new StringBuilder("UPDATE " + RUNS + " SET rows_scanned = rows_scanned + ?");
        for (String n : VALUE_COUNTS) {
            sql.append(", ").append(n).append(" = ").append(n).append(" + ?");
        }
        sql.append(", updated_at = ?");
        if (cursorValue != null) {
            sql.append(", cursor_value = ?");
        }
        if (complete) {
            // One statement for the status and the release of the table (§3).
            sql.append(", status = 'complete', running_table_uuid = NULL, completed_at = ?");
        }
        sql.append(" WHERE run_id = ?");
        try (PreparedStatement ps = c.prepareStatement(sql.toString())) {
            int i = 1;
            ps.setLong(i++, rows);
            for (int k = 0; k < 5; k++) {
                ps.setLong(i++, counts.v[k]);
            }
            ps.setString(i++, at);
            if (cursorValue != null) {
                ps.setString(i++, cursorValue);
            }
            if (complete) {
                ps.setString(i++, at);
            }
            ps.setString(i, runId);
            ps.executeUpdate();
        }
        String sets = String.join(", ", VALUE_COUNTS.stream().map(n -> n + " = " + n + " + ?").toList());
        for (Map.Entry<String, Counts> e : columnCounts.entrySet()) {
            try (PreparedStatement ps = c.prepareStatement("UPDATE " + COLUMNS + " SET " + sets
                    + " WHERE run_id = ? AND column_uuid = ?")) {
                for (int k = 0; k < 5; k++) {
                    ps.setLong(k + 1, e.getValue().v[k]);
                }
                ps.setString(6, runId);
                ps.setString(7, e.getKey());
                if (ps.executeUpdate() != 1) {
                    // Not a database error, so it is not retried: the run has no row for this column.
                    throw new BackfillError("run " + runId + " has no " + COLUMNS + " row for column "
                            + e.getKey() + ", so the batch's per-column counts cannot be recorded "
                            + "(PROCEDURE §3). Nothing was written by this batch.");
                }
            }
        }
    }

    /** Marks a {@code running} run abandoned and releases its table, in one statement. */
    static boolean abandon(Connection c, String runId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("UPDATE " + RUNS + " SET status = "
                + "'abandoned', running_table_uuid = NULL, updated_at = ? WHERE run_id = ? "
                + "AND status = 'running'")) {
            ps.setString(1, now());
            ps.setString(2, runId);
            return ps.executeUpdate() == 1;
        }
    }

    static Map<String, Long> failuresByCode(Connection c, String runId) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT error_code, COUNT(*) FROM "
                + FAILURES + " WHERE run_id = ? GROUP BY error_code ORDER BY error_code")) {
            ps.setString(1, runId);
            Map<String, Long> out = new TreeMap<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.put(rs.getString(1), rs.getLong(2));
                }
            }
            return out;
        }
    }
}
