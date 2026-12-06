package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.ACK;
import static dev.fieldseal.hibernate.BackfillEncryptTest.PG;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.legacy;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.two;
import static dev.fieldseal.hibernate.BackfillStartTest.killedAfterFirst;
import static dev.fieldseal.hibernate.BackfillStartTest.refused;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.hibernate.fixture.Composite;
import dev.fieldseal.hibernate.fixture.Grouped;
import dev.fieldseal.hibernate.fixture.Ledger;
import dev.fieldseal.hibernate.fixture.Schemed;
import dev.fieldseal.hibernate.fixture.Texted;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * What the backfill takes from the database's catalog rather than from the mapping (PROCEDURE
 * §4, §5.1; docs/29 §11.3): the key's column order, every name the run records, a table that
 * names its schema, and catalog lookups that match a name exactly.
 */
class BackfillCatalogTest {
    static final String COMPOSITE_SECRET = "018f3c2e7a1b7c3d8e4f000000000071";
    static final String GROUPED_SECRET = "018f3c2e7a1b7c3d8e4f00000000007b";

    /** An unquoted name as the catalog stores it: upper case on H2, lower on Postgres. */
    static String cat(String name) {
        return PG ? name.toLowerCase(Locale.ROOT) : name.toUpperCase(Locale.ROOT);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> config(BackfillHarness h, String runId) {
        return (Map<String, Object>) BackfillJson.parse((String) h.runRow(runId).get("config"));
    }

    @SuppressWarnings("unchecked")
    static List<List<String>> cursor(BackfillHarness h, String runId) {
        List<List<String>> out = new ArrayList<>();
        for (Object o : (List<Object>) config(h, runId).get("cursor")) {
            Map<String, Object> m = (Map<String, Object>) o;
            out.add(List.of((String) m.get("name"), (String) m.get("type")));
        }
        return out;
    }

    /** Every key a batch selected, across the whole test. */
    static List<List<String>> visited(BackfillHarness h) {
        List<List<String>> out = new ArrayList<>();
        synchronized (h.selected) {
            h.selected.forEach(out::addAll);
        }
        return out;
    }

    static void eachOnce(BackfillHarness h, int rows) {
        List<List<String>> keys = visited(h);
        assertEquals(rows, keys.size(), "rows selected: " + keys);
        assertEquals(rows, new HashSet<>(keys).size(), "a row selected twice: " + keys);
    }

    // --- the key's order ----------------------------------------------------------------------

    static void compositeRows(BackfillHarness h) {
        for (String zone : List.of("z", "a", "m")) {
            for (long n : List.of(3L, 1L, 2L)) {
                h.exec("INSERT INTO bf_composite (zone, a_id, secretLegacy) VALUES (?, ?, ?)",
                        zone, n, "secret " + zone + n);
            }
        }
    }

    /** Redefines the table's primary key, as a migration tool or hand-written DDL would. */
    static void primaryKey(BackfillHarness h, String columns) {
        primaryKey(h, "bf_composite", columns);
    }

    static void primaryKey(BackfillHarness h, String table, String columns) {
        String name = (String) h.one("SELECT constraint_name FROM "
                + "information_schema.table_constraints WHERE LOWER(table_name) = '" + table
                + "' AND constraint_type = 'PRIMARY KEY'");
        h.exec("ALTER TABLE " + table + " DROP CONSTRAINT " + name);
        h.exec("ALTER TABLE " + table + " ADD CONSTRAINT " + table + "_key PRIMARY KEY ("
                + columns + ")");
    }

    static void assertConverted(BackfillHarness h) {
        for (String zone : List.of("z", "a", "m")) {
            for (long n : List.of(3L, 1L, 2L)) {
                Composite c = h.app.fromTransaction(s -> s.find(Composite.class,
                        new Composite.Key(zone, n)));
                assertEquals("secret " + zone + n, c.secret);
            }
        }
    }

    @Test
    void aCompositeKeyIsTakenInTheCatalogsOrderNotTheMappings() {
        // Hibernate maps (zone, aId) as (a_id, zone), and creates the key in that order.
        for (String order : List.of("a_id, zone", "zone, a_id")) {
            try (BackfillHarness h = new BackfillHarness(Composite.class)) {
                if (order.startsWith("zone")) {
                    primaryKey(h, order);
                }
                compositeRows(h);
                init(h);
                String[] args = {"encrypt", "Composite", "--source", "secret=secretLegacy", ACK,
                    "--batch-size", "2"};
                // Killed after its first batch and resumed: the saved position is read back in
                // the recorded order.
                String id = killedAfterFirst(h, h.setup(), args);
                ok(h.run(h.setup(), "resume", id, "--batch-size", "2"));
                List<List<String>> expected = new ArrayList<>();
                for (String column : order.split(", ")) {
                    expected.add(List.of(cat(column), column.equals("zone") ? "text" : "int"));
                }
                assertEquals(expected, cursor(h, id), order);
                eachOnce(h, 9);
                assertEquals(9L, h.runCount(id, "values_written"));
                assertEquals("complete", h.runRow(id).get("status"));
                assertConverted(h);
                // The rows were visited in the catalog's key order.
                List<List<String>> inOrder = new ArrayList<>();
                for (String a : List.of("a", "m", "z")) {
                    for (String n : List.of("1", "2", "3")) {
                        inOrder.add(order.startsWith("zone") ? List.of(a, n) : List.of(n, a));
                    }
                }
                inOrder.sort((x, y) -> x.get(0).equals(y.get(0)) ? x.get(1).compareTo(y.get(1))
                        : x.get(0).compareTo(y.get(0)));
                assertEquals(inOrder, visited(h));
            }
        }
    }

    /**
     * BF-67: a composite key the catalog lists in another order than the mapping, and legacy and
     * tenant columns the catalog names in another spelling (PROCEDURE §4, §5.1, as #418 clarified
     * them). On Postgres the unquoted camelCase names fold to lower case; on H2, to upper case.
     */
    @Test
    @SuppressWarnings("unchecked")
    void bf67ACompositeKeyAndFoldedNamesAreRecordedAsTheCatalogHasThem() {
        byte[] table = TestSupport.hex("018f3c2e7a1b7c3d8e4f00000000007a");
        byte[] column = TestSupport.hex(GROUPED_SECRET);
        Fieldseal c = BackfillEncryptTest.client();
        try (BackfillHarness h = new BackfillHarness(Grouped.class)) {
            // Hibernate creates the key as (a_id, zone); a migration created it (zone, a_id).
            primaryKey(h, "bf_grouped", "zone, a_id");
            for (String zone : List.of("z", "a", "m")) {
                for (long n : List.of(3L, 1L, 2L)) {
                    h.exec("INSERT INTO bf_grouped (zone, a_id, tenantId, secretLegacy) VALUES "
                            + "(?, ?, ?, ?)", zone, n, "tenant-" + zone, "secret " + zone + n);
                }
            }
            // A row with no tenant, so the run records one row_key.
            h.exec("INSERT INTO bf_grouped (zone, a_id, secretLegacy) VALUES (?, ?, ?)", "m", 4L,
                    "secret m4");
            init(h);
            String id = killedAfterFirst(h, h.setup(), "encrypt", "Grouped", "--source",
                    "secret=secretLegacy", "--tenant", "tenantId", ACK, "--batch-size", "2");
            ok(h.run(h.setup(), "resume", id, "--batch-size", "2"));
            assertEquals("complete", h.runRow(id).get("status"));
            eachOnce(h, 10);
            assertEquals(9L, h.runCount(id, "values_written"));

            // config: the key in the catalog's order, every name the catalog's spelling.
            assertEquals(List.of(List.of(cat("zone"), "text"), List.of(cat("a_id"), "int")),
                    cursor(h, id));
            Map<String, Object> col = BackfillHarness.columnOf(config(h, id), GROUPED_SECRET);
            assertEquals(cat("secretLegacy"), col.get("source"));
            assertEquals(Map.of("column", cat("tenantId"), "type", "text"), col.get("tenant"));
            if (PG) {
                String raw = (String) h.runRow(id).get("config");
                assertTrue(raw.contains("\"source\":\"secretlegacy\""), raw);
                assertTrue(raw.contains("\"column\":\"tenantid\""), raw);
            }
            // cursor_value and row_key follow the same order: (zone, a_id).
            assertEquals(List.of("z", "3"),
                    BackfillJson.parse((String) h.runRow(id).get("cursor_value")));
            Map<Object, String> failed = new LinkedHashMap<>();
            h.failures(id, GROUPED_SECRET).forEach((k, v) -> failed.put(BackfillJson.parse(k), v));
            assertEquals(Map.of(List.of("m", "4"), "CONTEXT_UNAVAILABLE"), failed);

            // Each row's value is sealed under its own tenant.
            for (String zone : List.of("z", "a", "m")) {
                for (long n : List.of(3L, 1L, 2L)) {
                    byte[] stored = (byte[]) h.one("SELECT secret FROM bf_grouped WHERE zone = ? "
                            + "AND a_id = ?", zone, n);
                    assertEquals("secret " + zone + n, new String(c.decrypt(stored,
                            FieldContext.of(table, column).withTenant(("tenant-" + zone)
                                    .getBytes(StandardCharsets.UTF_8))), StandardCharsets.UTF_8));
                }
            }
        }
    }

    @Test
    void aKeyOfOtherColumnsThanTheMappingsIsRefusedNamingBoth() {
        try (BackfillHarness h = new BackfillHarness(Composite.class)) {
            primaryKey(h, "zone");
            init(h);
            refused(h.run(h.setup(), "encrypt", "Composite", "--source", "secret=secretLegacy",
                    ACK), "holds the columns (" + cat("a_id") + ", " + cat("zone") + ")",
                    "holds (" + cat("zone") + ")");
            assertEquals(0L, h.runs());
        }
    }

    // --- names --------------------------------------------------------------------------------

    @Test
    @SuppressWarnings("unchecked")
    void everyRecordedNameIsTheCatalogs() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 3);
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), two());
            ok(r);
            Map<String, Object> config = config(h, r.runId());
            assertEquals(List.of(List.of(cat("id"), "int")), cursor(h, r.runId()));
            Map<String, String> sources = new LinkedHashMap<>();
            for (Object o : (List<Object>) config.get("columns")) {
                Map<String, Object> c = (Map<String, Object>) o;
                sources.put((String) c.get("column_uuid"), (String) c.get("source"));
            }
            // emailLegacy is unquoted, so Postgres stores it as emaillegacy: the name Django and
            // Prisma record for the same column.
            assertEquals(Map.of(BackfillEncryptTest.EMAIL, cat("emailLegacy"),
                    BackfillEncryptTest.AGE, cat("ageLegacy")), sources);
            if (PG) {
                assertTrue(((String) h.runRow(r.runId()).get("config"))
                        .contains("\"source\":\"emaillegacy\""));
            }
        }
    }

    // --- a text key ---------------------------------------------------------------------------

    @Test
    void aTextKeyThatNeedsEscapingIsSavedAndReadBack() {
        List<String> keys = List.of("a\"b", "back\\slash", "new\nline", "café", "中文",
                "😀 astral", "plain");
        try (BackfillHarness h = new BackfillHarness(Texted.class)) {
            for (String k : keys) {
                h.exec("INSERT INTO bf_texted (id, secretLegacy) VALUES (?, ?)", k, "secret " + k);
            }
            init(h);
            String id = killedAfterFirst(h, h.setup(), "encrypt", "Texted", "--source",
                    "secret=secretLegacy", ACK, "--batch-size", "2");
            ok(h.run(h.setup(), "resume", id, "--batch-size", "2"));
            assertEquals(List.of(List.of(cat("id"), "text")), cursor(h, id));
            eachOnce(h, keys.size());
            Set<String> seen = new HashSet<>();
            visited(h).forEach(k -> seen.add(k.get(0)));
            assertEquals(new HashSet<>(keys), seen);
            assertEquals((long) keys.size(), h.runCount(id, "values_written"));
            for (String k : keys) {
                assertEquals("secret " + k, h.app.fromTransaction(s -> s.find(Texted.class, k))
                        .secret);
            }
        }
    }

    // --- a table that names its schema --------------------------------------------------------

    @Test
    void aTableThatNamesItsSchemaIsReadAndWritten() {
        try (BackfillHarness h = new BackfillHarness(Schemed.class)) {
            for (long i = 1; i <= 5; i++) {
                h.exec("INSERT INTO bfschema.bf_schemed (id, secretLegacy) VALUES (?, ?)", i,
                        "secret " + i);
            }
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Schemed", "--source",
                    "secret=secretLegacy", ACK, "--batch-size", "2");
            ok(r);
            assertEquals(5L, h.runCount(r.runId(), "values_written"));
            for (long i = 1; i <= 5; i++) {
                long n = i;
                assertEquals("secret " + i, h.app.fromTransaction(s -> s.find(Schemed.class, n))
                        .secret);
            }
            // A column the schema's table lacks is still refused, by the schema's catalog.
            h.exec("ALTER TABLE bfschema.bf_schemed DROP COLUMN secretLegacy");
            refused(h.run(h.setup(), "encrypt", "Schemed", "--source", "secret=secretLegacy",
                    ACK), "secretLegacy (column " + cat("secretLegacy") + ")", "does not have");
        }
    }

    // --- names match exactly, not as LIKE patterns --------------------------------------------

    @Test
    void anUnderscoreInATableNameMatchesOnlyItself() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            try {
                legacy(h, 1, 3);
                init(h);
                // bfxledger matches the pattern bf_ledger, and holds the column bf_ledger lacks.
                h.exec("CREATE TABLE bfxledger (id BIGINT, emailLegacy VARCHAR(64))");
                h.exec("ALTER TABLE bf_ledger DROP COLUMN emailLegacy");
                refused(h.run(h.setup(), "encrypt", "Ledger", "--source", "email=emailLegacy",
                        ACK), "emailLegacy (column " + cat("emailLegacy") + ")", "does not have");
                assertEquals(0L, h.runs());

                // The same for a state table: a look-alike does not stand in for it.
                h.exec("CREATE TABLE fieldsealxbackfillxcolumns AS SELECT * FROM "
                        + BackfillHarness.COLUMNS);
                h.exec("DROP TABLE " + BackfillHarness.COLUMNS);
                refused(h.run(h.setup(), "encrypt", "Ledger", "--source", "age=ageLegacy", ACK),
                        BackfillHarness.COLUMNS + " does not exist");
            } finally {
                h.exec("DROP TABLE IF EXISTS bfxledger");
                h.exec("DROP TABLE IF EXISTS fieldsealxbackfillxcolumns");
            }
        }
    }
}
