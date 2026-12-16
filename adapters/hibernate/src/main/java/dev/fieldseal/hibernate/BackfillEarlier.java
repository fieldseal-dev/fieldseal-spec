package dev.fieldseal.hibernate;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * PROCEDURE.md §4, <i>On a new {@code encrypt} or {@code reindex} run</i>: refuse a new run whose
 * index declarations or tenant columns differ from those of an earlier run that wrote values.
 * Django's {@code earlier.py} and Prisma's {@code earlier.ts}, spelled for Hibernate.
 *
 * <p>Only terminal runs are compared: {@link BackfillStart} inserts its own run row first, in the
 * same transaction, so §3's unique constraint has refused the start if any run was {@code
 * running} on the table, and no run can start until the comparison has ended (§4, #308).
 */
final class BackfillEarlier {
    private BackfillEarlier() {}

    /** The earlier-run versions this frontend can compare (§4, §12). */
    static final List<Integer> COMPARABLE = List.of(1, 2, 3, 4, BackfillConfig.PROCEDURE_VERSION);
    /** The versions whose {@code reindex} runs lift §4's refusal of an added serving index. */
    static final List<Integer> REINDEX_VERSIONS = List.of(4, BackfillConfig.PROCEDURE_VERSION);

    /** The command line, as the operator types it, for the routes the messages name. */
    static final String TOOL = "java dev.fieldseal.hibernate.FieldsealBackfill";

    /**
     * An index element of an earlier run, as version 5 records it. Before version 5 no run
     * recorded {@code index_key_version}, and no declaration could derive under any version but
     * 1, so it is read as 1 (§4, §12).
     */
    private static Map<String, Object> asVersion5Index(BackfillState.Run run,
            Map<String, Object> index) {
        if (run.procedureVersion() < 5 && !index.containsKey("index_key_version")) {
            Map<String, Object> m = new LinkedHashMap<>(index);
            m.put("index_key_version", 1L);
            return m;
        }
        return index;
    }

    private static String route(List<String> members) {
        if (members.stream().anyMatch(m -> m.endsWith("serves lookups)"))) {
            return " An index added since a run converted the column has no value in the rows "
                    + "that run converted: declare it with `building = true`, fill it with `" + TOOL
                    + " reindex`, and switch to it once that run completes with no failure in the "
                    + "column (PROCEDURE §13.4).";
        }
        if (members.stream().anyMatch(m -> m.contains(".indexes["))) {
            return " A changed declaration under the same index_id is never the way to change an "
                    + "index: declare the new one under a new index_id with `building = true` and "
                    + "fill it with `" + TOOL + " reindex` (spec §7.8; PROCEDURE §13).";
        }
        return "";
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> columnsOf(String config) {
        Object parsed = BackfillJson.parse(config);
        Object columns = ((Map<String, Object>) parsed).get("columns");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object c : (List<Object>) columns) {
            out.add((Map<String, Object>) c);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> indexesOf(Map<String, Object> column) {
        Object ix = column.get("indexes");
        List<Map<String, Object>> out = new ArrayList<>();
        if (ix instanceof List<?> l) {
            for (Object o : l) {
                out.add((Map<String, Object>) o);
            }
        }
        return out;
    }

    /**
     * A complete {@code reindex} run that targeted {@code indexId} on the column, started after
     * the earlier run ended, with no failure in the column (§4's exception).
     */
    private static boolean filled(Connection c, List<BackfillState.Run> reindexes, String uuid,
            String indexId, String ended) throws SQLException {
        for (BackfillState.Run run : reindexes) {
            if (!REINDEX_VERSIONS.contains(run.procedureVersion())
                    || run.startedAt().compareTo(ended) < 0) {
                continue;
            }
            List<Map<String, Object>> columns;
            try {
                columns = columnsOf(run.config());
            } catch (RuntimeException e) {
                continue;
            }
            boolean targeted = columns.stream().anyMatch(col -> uuid.equals(col.get("column_uuid"))
                    && indexesOf(col).stream().map(i -> i.get("index_id")).toList()
                            .equals(List.of(indexId)));
            if (!targeted) {
                continue;
            }
            BackfillState.Counts counts = BackfillState.loadColumnCounts(c, run.runId()).get(uuid);
            if (counts != null && counts.get(BackfillState.Counts.FAILED) == 0) {
                return true;
            }
        }
        return false;
    }

    private record Recorded(BackfillState.Run run, Set<String> ids) {}

    /** §4's warning: an index declared again under the same {@code index_id} after a gap. */
    private static List<String> declaredAgain(Map<String, List<Recorded>> history,
            Map<String, Map<String, Object>> live, Map<String, String> names) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, List<Recorded>> e : history.entrySet()) {
            String uuid = e.getKey();
            Map<String, Object> liveColumn = live.get(uuid);
            if (liveColumn == null) {
                continue;
            }
            for (Map<String, Object> entry : indexesOf(liveColumn)) {
                String indexId = String.valueOf(entry.get("index_id"));
                Recorded first = null;
                for (Recorded r : e.getValue()) {
                    if (r.ids().contains(indexId)) {
                        first = r;
                        break;
                    }
                }
                if (first == null) {
                    continue;
                }
                Recorded gap = null;
                for (Recorded r : e.getValue()) {
                    int byTime = r.run().startedAt().compareTo(first.run().startedAt());
                    if (r.run().job().equals("encrypt") && !r.ids().contains(indexId)
                            && (byTime > 0 || (byTime == 0
                                    && r.run().runId().compareTo(first.run().runId()) > 0))) {
                        gap = r;
                        break;
                    }
                }
                if (gap == null) {
                    continue;
                }
                out.add("warning: index '" + indexId + "' on column " + names.getOrDefault(uuid,
                        uuid) + " (" + uuid + ") was recorded by run " + first.run().runId()
                        + ", absent from the later run " + gap.run().runId() + ", and is declared "
                        + "again now under the same index_id. Its column may hold values that the "
                        + "writers of the window in which it was not declared left stale, and "
                        + "nothing re-derives them: run `" + TOOL + " reindex --check` over it, or "
                        + "declare it under a new index_id (PROCEDURE §4, §13.2).");
            }
        }
        return out;
    }

    /**
     * Returns the lines to print, or throws the refusal. Each line is a warning or a note, not a
     * refusal: the earlier runs do not change, so a refusal could never be lifted.
     */
    @SuppressWarnings("unchecked")
    static List<String> check(Connection c, BackfillPlan p) throws SQLException {
        List<String> lines = new ArrayList<>();
        Map<String, Map<String, Object>> live = new HashMap<>();
        for (Object o : (List<Object>) p.config.get("columns")) {
            Map<String, Object> col = (Map<String, Object>) o;
            live.put(String.valueOf(col.get("column_uuid")), col);
        }
        Map<String, String> serving = new HashMap<>();
        Map<String, String> names = new HashMap<>();
        List<String> boundNames = new ArrayList<>();
        Set<String> bound = new LinkedHashSet<>();
        for (BackfillPlan.Target t : p.targets) {
            String id = null;
            for (IndexSpec i : t.indexes()) {
                if (!i.building) {
                    id = i.indexId;
                    break;
                }
            }
            serving.put(t.columnUuid(), id);
            names.put(t.columnUuid(), t.spec().attribute);
            if (t.spec().tenantBound) {
                bound.add(t.columnUuid());
            }
        }
        List<BackfillState.Run> reindexes = null;
        Map<String, List<Recorded>> history = new LinkedHashMap<>();
        for (BackfillState.Run run : BackfillState.convertingRuns(c, p.tableUuid)) {
            if (!COMPARABLE.contains(run.procedureVersion())) {
                throw new BackfillError("refused: run " + run.runId() + " (" + run.status()
                        + ") wrote " + run.valuesWritten() + " values of this table under "
                        + "procedure version " + run.procedureVersion() + ". This frontend "
                        + "implements version " + BackfillConfig.PROCEDURE_VERSION + " and "
                        + "compares earlier runs of versions " + String.join(", ",
                                COMPARABLE.stream().map(String::valueOf).toList()) + ", so it "
                        + "cannot tell whether this run would write the index values and the "
                        + "tenant contexts that run did (PROCEDURE §4, §12). Nothing was written.");
            }
            boolean compareTenant = run.procedureVersion() != 1;
            List<Map<String, Object>> columns;
            Set<Object> covered = new LinkedHashSet<>();
            Map<String, Map<String, Map<String, Object>>> recorded = new HashMap<>();
            try {
                columns = columnsOf(run.config());
                for (Map<String, Object> col : columns) {
                    covered.add(col.get("column_uuid"));
                    Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
                    for (Map<String, Object> i : indexesOf(col)) {
                        byId.put(String.valueOf(i.get("index_id")), asVersion5Index(run, i));
                    }
                    recorded.put(String.valueOf(col.get("column_uuid")), byId);
                }
            } catch (RuntimeException e) {
                throw new BackfillError("refused: run " + run.runId() + " wrote values of this "
                        + "table and its recorded configuration cannot be read, so whether this run "
                        + "would write what it did cannot be checked (PROCEDURE §4). Nothing was "
                        + "written.");
            }
            Map<String, Long> written = null;
            if (run.procedureVersion() >= 3) {
                Map<String, BackfillState.Counts> perColumn =
                        BackfillState.loadColumnCounts(c, run.runId());
                long total = 0;
                for (BackfillState.Counts k : perColumn.values()) {
                    total += k.get(BackfillState.Counts.WRITTEN);
                }
                if (total != run.valuesWritten()) {
                    lines.add("warning: run " + run.runId() + " (" + run.status() + ") recorded "
                            + run.valuesWritten() + " values written, but its per-column counts "
                            + "add up to " + total + ". Which columns it wrote cannot be told, so "
                            + "it was compared per run, as a version 2 run is (PROCEDURE §4).");
                } else {
                    written = new HashMap<>();
                    for (Map.Entry<String, BackfillState.Counts> e : perColumn.entrySet()) {
                        written.put(e.getKey(), e.getValue().get(BackfillState.Counts.WRITTEN));
                    }
                }
            }
            boundNames.clear();
            for (BackfillPlan.Target t : p.targets) {
                if (bound.contains(t.columnUuid()) && covered.contains(t.columnUuid())) {
                    boundNames.add(t.spec().attribute);
                }
            }
            if (run.procedureVersion() == 1 && !boundNames.isEmpty()) {
                lines.add("warning: run " + run.runId() + " (" + run.status() + ") is a procedure "
                        + "version 1 run that converted " + run.valuesWritten() + " values of this "
                        + "table, and covered the tenant-bound column(s) " + String.join(", ",
                                boundNames) + ", which this run covers too. A version 1 run "
                        + "recorded no tenant, so the tool cannot tell whether that run wrote these "
                        + "columns without one. Values it wrote that way cannot be read under the "
                        + "application's tenant binding, and this run does not rewrite them "
                        + "(PROCEDURE §12).");
            }
            List<String> members = new ArrayList<>();
            for (Map<String, Object> column : columns) {
                String uuid = String.valueOf(column.get("column_uuid"));
                if (written != null && written.getOrDefault(uuid, 0L) == 0) {
                    continue; // covered, never written: it fixes nothing (§4)
                }
                Map<String, Object> liveColumn = live.get(uuid);
                if (liveColumn == null) {
                    continue;
                }
                String at = "columns[" + uuid + "]";
                if (compareTenant) {
                    Map<String, Object> was = new LinkedHashMap<>();
                    if (column.containsKey("tenant")) {
                        was.put("tenant", column.get("tenant"));
                    }
                    Map<String, Object> now = new LinkedHashMap<>();
                    now.put("tenant", liveColumn.get("tenant"));
                    members.addAll(BackfillConfig.differences(was, now, at));
                }
                Map<String, Map<String, Object>> old = recorded.getOrDefault(uuid, Map.of());
                Map<String, Map<String, Object>> now = new LinkedHashMap<>();
                for (Map<String, Object> i : indexesOf(liveColumn)) {
                    now.put(String.valueOf(i.get("index_id")), i);
                }
                for (String indexId : new TreeSet<>(old.keySet())) {
                    if (now.containsKey(indexId)) {
                        members.addAll(BackfillConfig.differences(old.get(indexId),
                                now.get(indexId), at + ".indexes[" + indexId + "]"));
                    }
                }
                history.computeIfAbsent(uuid, k -> new ArrayList<>())
                        .add(new Recorded(run, old.keySet()));
                if (!run.job().equals("encrypt")) {
                    continue;
                }
                for (String indexId : new TreeSet<>(now.keySet())) {
                    if (old.containsKey(indexId)) {
                        continue;
                    }
                    if (indexId.equals(serving.get(uuid))) {
                        if (reindexes == null) {
                            reindexes = BackfillState.completedReindexRuns(c, p.tableUuid);
                        }
                        if (!filled(c, reindexes, uuid, indexId, run.endedAt())) {
                            members.add(at + ".indexes[" + indexId + "] (added since the recorded "
                                    + "run, and it serves lookups)");
                        }
                    } else if (p.job.equals("encrypt")) {
                        String name = names.getOrDefault(uuid, uuid);
                        lines.add("note: index '" + indexId + "' on column " + name + " (" + uuid
                                + ") was added since run " + run.runId() + " (" + run.status()
                                + ") wrote values in it. The rows that run converted have no value "
                                + "in '" + indexId + "' until a reindex run fills it: `" + TOOL
                                + " reindex --target " + name + "=" + indexId + "` (PROCEDURE §4, "
                                + "§13).");
                    }
                }
            }
            if (!members.isEmpty()) {
                throw new BackfillError("refused: run " + run.runId() + " (" + run.status()
                        + "), a " + run.job() + " run, wrote " + run.valuesWritten() + " values of "
                        + "this table under index declarations or a tenant column that differ from "
                        + "the live ones. A value or an index value an earlier run wrote is never "
                        + "rewritten (PROCEDURE §6.2, §13.2), and its tenant is never rebound, so a "
                        + "new run would leave index values under two declarations, or values under "
                        + "two tenants' contexts, in one column, and reads or lookups would miss one "
                        + "half (PROCEDURE §4). Differs: " + String.join(", ", members) + "."
                        + BackfillConfig.unrecordedNote(members) + route(members)
                        + " Nothing was written.");
            }
        }
        lines.addAll(declaredAgain(history, live, names));
        return lines;
    }
    /**
     * PROCEDURE §14.6: a new {@code clear} run, and a clear check, compare the tenant column
     * alone with each earlier run that wrote values of a column they cover. The scope is read
     * through that column, so one other than the earlier runs' names other rows. Index
     * declarations are not compared: a clear sets every declared index column to NULL, whatever
     * it derived under. Throws the refusal; returns nothing.
     */
    @SuppressWarnings("unchecked")
    static void checkClearTenant(Connection c, BackfillPlan p) throws SQLException {
        Map<String, Map<String, Object>> live = new HashMap<>();
        for (Object o : (List<Object>) p.config.get("columns")) {
            Map<String, Object> col = (Map<String, Object>) o;
            live.put(String.valueOf(col.get("column_uuid")), col);
        }
        for (BackfillState.Run run : BackfillState.convertingRuns(c, p.tableUuid)) {
            if (!COMPARABLE.contains(run.procedureVersion())) {
                throw new BackfillError("refused: run " + run.runId() + " (" + run.status()
                        + ") wrote " + run.valuesWritten() + " values of this table under "
                        + "procedure version " + run.procedureVersion() + ". This frontend "
                        + "implements version " + BackfillConfig.PROCEDURE_VERSION + " and cannot "
                        + "read which tenant column that run bound its values to, so it cannot tell "
                        + "whether the scope names that tenant's rows (PROCEDURE §4, §14.6). Nothing "
                        + "was written.");
            }
            if (run.procedureVersion() == 1) {
                continue; // a version 1 run recorded no tenant (§12)
            }
            List<Map<String, Object>> columns;
            try {
                columns = columnsOf(run.config());
            } catch (RuntimeException e) {
                throw new BackfillError("refused: run " + run.runId() + " wrote values of this "
                        + "table and its recorded configuration cannot be read, so whether the "
                        + "scope's tenant column is the one that run bound its values to cannot be "
                        + "checked (PROCEDURE §14.6). Nothing was written.");
            }
            Map<String, Long> written = null;
            if (run.procedureVersion() >= 3) {
                Map<String, BackfillState.Counts> perColumn =
                        BackfillState.loadColumnCounts(c, run.runId());
                long total = 0;
                for (BackfillState.Counts k : perColumn.values()) {
                    total += k.get(BackfillState.Counts.WRITTEN);
                }
                if (total == run.valuesWritten()) {
                    written = new HashMap<>();
                    for (Map.Entry<String, BackfillState.Counts> e : perColumn.entrySet()) {
                        written.put(e.getKey(), e.getValue().get(BackfillState.Counts.WRITTEN));
                    }
                }
            }
            List<String> members = new ArrayList<>();
            for (Map<String, Object> column : columns) {
                String uuid = String.valueOf(column.get("column_uuid"));
                Map<String, Object> liveColumn = live.get(uuid);
                if (liveColumn == null) {
                    continue;
                }
                if (written != null && written.getOrDefault(uuid, 0L) == 0) {
                    continue; // covered, never written: it bound nothing (§4)
                }
                Map<String, Object> was = new LinkedHashMap<>();
                if (column.containsKey("tenant")) {
                    was.put("tenant", column.get("tenant"));
                }
                Map<String, Object> now = new LinkedHashMap<>();
                now.put("tenant", liveColumn.get("tenant"));
                members.addAll(BackfillConfig.differences(was, now, "columns[" + uuid + "]"));
            }
            if (!members.isEmpty()) {
                throw new BackfillError("refused: run " + run.runId() + " (" + run.status()
                        + "), a " + run.job() + " run, wrote " + run.valuesWritten() + " values of "
                        + "this table bound to a tenant column other than the one named here. The "
                        + "scope is read through that column, so this run would clear the index "
                        + "values of rows that are not the tenant's, and leave the tenant's own "
                        + "(PROCEDURE §14.6). Name the tenant column that run recorded. Differs: "
                        + String.join(", ", members) + ". Nothing was written.");
            }
        }
    }
}
