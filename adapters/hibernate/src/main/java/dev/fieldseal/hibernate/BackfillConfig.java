package dev.fieldseal.hibernate;

import dev.fieldseal.core.ValidatedIndex;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * The configuration document and its comparison (PROCEDURE.md §4).
 *
 * <p>A resumed run must write what the run it resumes was writing, so a run records what decides
 * its stored bytes and refuses to resume under anything else. Nothing operational is in here:
 * batch size, rate and {@code max_failures} may change on resume. The hash is a change detector
 * over public configuration, taken in {@link BackfillConfigHash}, the one file AD-1's check
 * excludes (docs/29 §11.2).
 */
final class BackfillConfig {
    private BackfillConfig() {}

    /** The {@code procedure_version} this frontend implements and writes. */
    static final int PROCEDURE_VERSION = 5;

    /** A tenant-bound column's {@code tenant} member (§4, §5.5). */
    record TenantMember(String column, String type) {}

    /** One column of a run, as {@link #build} takes it. */
    record Target(String columnUuid, String logicalType, String storage, String source,
            TenantMember tenant, List<ValidatedIndex> indexes) {}

    /** One element of {@code cursor}: a key column's SQL name and its §5.1 type. */
    record CursorColumn(String name, String type) {}

    /** The {@code config} object for a run (§4). */
    static Map<String, Object> build(String job, String tableUuid, Integer writeSuite,
            List<CursorColumn> cursor, List<Target> targets) {
        return build(job, tableUuid, writeSuite, null, cursor, targets);
    }

    /**
     * The {@code config} object for a run (§4), with {@code scope}: a clear run's SHA-256 of
     * its tenant's bytes, lowercase hex, and null for every other run and for a clear of every
     * row (§14.2).
     */
    static Map<String, Object> build(String job, String tableUuid, Integer writeSuite,
            String scope, List<CursorColumn> cursor, List<Target> targets) {
        List<Map<String, Object>> columns = new ArrayList<>();
        for (Target t : targets) {
            List<Map<String, Object>> indexes = new ArrayList<>();
            for (ValidatedIndex v : t.indexes()) {
                indexes.add(indexEntry(v));
            }
            indexes.sort(Comparator.comparing(m -> (String) m.get("index_id")));
            Map<String, Object> column = new LinkedHashMap<>();
            column.put("column_uuid", t.columnUuid());
            column.put("logical_type", t.logicalType());
            column.put("storage", t.storage());
            column.put("source", t.source());
            column.put("indexes", indexes);
            column.put("tenant", t.tenant() == null ? null : tenantDoc(t.tenant()));
            columns.add(column);
        }
        columns.sort(Comparator.comparing(m -> (String) m.get("column_uuid")));
        List<Map<String, Object>> keys = new ArrayList<>();
        for (CursorColumn c : cursor) {
            Map<String, Object> k = new LinkedHashMap<>();
            k.put("name", c.name());
            k.put("type", c.type());
            keys.add(k);
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("procedure_version", (long) PROCEDURE_VERSION);
        doc.put("job", job);
        doc.put("table_uuid", tableUuid);
        doc.put("write_suite", writeSuite == null ? null : (long) writeSuite);
        doc.put("scope", scope);
        doc.put("cursor", keys);
        doc.put("columns", columns);
        return doc;
    }

    static Map<String, Object> tenantDoc(TenantMember t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("column", t.column());
        m.put("type", t.type());
        return m;
    }

    /** One {@code indexes} element, from the validated registry (§4), never the declaration as written. */
    private static Map<String, Object> indexEntry(ValidatedIndex v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("index_id", v.indexId());
        m.put("idf", v.idf().id());
        if (v.argon2() == null) {
            m.put("argon2", null);
        } else {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("memory_kib", (long) v.argon2().memoryKib());
            a.put("time_cost", (long) v.argon2().timeCost());
            m.put("argon2", a);
        }
        m.put("normalize", v.normalize().id());
        m.put("truncate_bits", (long) v.truncateBits());
        m.put("on_unindexable", v.onUnindexable().id());
        // An index attribute is a byte[] in a VARBINARY or bytea column (docs/29 §2), so binary.
        m.put("storage", "binary");
        // The declared suite, as the core validated it (spec §7.2, #213): not write_suite.
        m.put("suite_id", (long) v.suiteId());
        // The tenant index key's version the index derives under (spec §5.6, #332), resolved.
        m.put("index_key_version", (long) v.indexKeyVersion());
        return m;
    }

    /** §4's serialization. */
    static String serialize(Object config) {
        return BackfillJson.config(config);
    }

    /** SHA-256 of the serialized document, lowercase hex. */
    static String digest(String text) {
        return BackfillConfigHash.sha256Hex(text.getBytes(StandardCharsets.US_ASCII));
    }

    /*
     * Suffixes differences() puts on what is present on one side only. A member the stored
     * document lacks was never recorded (§12); a column or an index on one side only was added
     * or removed by the declarations.
     */
    static final String NOT_RECORDED = " (not recorded)";
    static final String NOT_LIVE = " (not in the live configuration)";
    static final String ADDED = " (added since the recorded run)";
    static final String REMOVED = " (removed since the recorded run)";

    /** The sentence a refusal adds when a member was not recorded at all. */
    static String unrecordedNote(List<String> members) {
        if (members.stream().noneMatch(m -> m.endsWith(NOT_RECORDED))) {
            return "";
        }
        return " A member marked 'not recorded' is one the recorded configuration does not have, "
                + "not one whose value changed: the run was recorded under a construction of the "
                + "configuration without that member (PROCEDURE §12). The tool cannot tell what the "
                + "recorded run used for it.";
    }

    /** The members at which {@code live} differs from {@code stored}, by name. */
    static List<String> differences(Object stored, Object live, String path) {
        List<String> out = new ArrayList<>();
        if (stored instanceof Map<?, ?> a && live instanceof Map<?, ?> b) {
            Set<String> keys = new TreeSet<>();
            a.keySet().forEach(k -> keys.add((String) k));
            b.keySet().forEach(k -> keys.add((String) k));
            for (String key : keys) {
                String where = path.isEmpty() ? key : path + "." + key;
                if (!a.containsKey(key)) {
                    out.add(where + NOT_RECORDED);
                } else if (!b.containsKey(key)) {
                    out.add(where + NOT_LIVE);
                } else {
                    out.addAll(differences(a.get(key), b.get(key), where));
                }
            }
            return out;
        }
        if (stored instanceof List<?> a && live instanceof List<?> b) {
            String label = labelOf(path);
            if (label == null) {
                if (a.size() != b.size()) {
                    out.add(path);
                    return out;
                }
                for (int i = 0; i < a.size(); i++) {
                    out.addAll(differences(a.get(i), b.get(i), path + "[" + i + "]"));
                }
                return out;
            }
            Map<String, Object> aBy = byLabel(a, label);
            Map<String, Object> bBy = byLabel(b, label);
            Set<String> keys = new TreeSet<>(aBy.keySet());
            keys.addAll(bBy.keySet());
            for (String key : keys) {
                String where = path + "[" + key + "]";
                if (!aBy.containsKey(key)) {
                    out.add(where + ADDED);
                } else if (!bBy.containsKey(key)) {
                    out.add(where + REMOVED);
                } else {
                    out.addAll(differences(aBy.get(key), bBy.get(key), where));
                }
            }
            return out;
        }
        if (!same(stored, live)) {
            out.add(path);
        }
        return out;
    }

    private static boolean same(Object a, Object b) {
        if (a instanceof Number x && b instanceof Number y
                && !(a instanceof Double) && !(b instanceof Double)) {
            return x.longValue() == y.longValue();
        }
        return Objects.equals(a, b);
    }

    private static Map<String, Object> byLabel(List<?> items, String label) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Object item : items) {
            Object id = item instanceof Map<?, ?> m ? m.get(label) : null;
            out.put(String.valueOf(id), item);
        }
        return out;
    }

    private static String labelOf(String path) {
        if (path.equals("columns")) {
            return "column_uuid";
        }
        if (path.endsWith(".indexes")) {
            return "index_id";
        }
        return null;
    }

    /** The sorted, de-duplicated union of two lists of members. */
    static List<String> union(List<String> a, List<String> b) {
        Set<String> s = new TreeSet<>(a);
        s.addAll(b);
        return new ArrayList<>(new LinkedHashSet<>(s));
    }
}
