package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.ACK;
import static dev.fieldseal.hibernate.BackfillEncryptTest.PG;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.num;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.report;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.hibernate.fixture.Clock;
import dev.fieldseal.hibernate.fixture.Mistyped;
import dev.fieldseal.hibernate.fixture.Paired;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/**
 * The legacy column's type against its attribute's (PROCEDURE §6.3 step 1, BF-68; docs/29 §11.6;
 * #454). Every pair the compatibility table allows is measured here on the leg the suite runs on:
 * each value the column holds, boundaries included, reads as itself. A sample of the pairs it
 * does not allow is refused value by value, with one start-time warning per column, in {@code
 * encrypt} and in {@code verify}. The supported path, a {@code String} over text feeding a target
 * of another type, converts one spelling of each value and refuses every other.
 */
class BackfillLegacyTypesTest {

    // --- the catalog's report, printed as the measurement (docs/29 §11.6) ----------------------

    /** Every column of {@code table} as the catalog reports it: DATA_TYPE, TYPE_NAME, scale. */
    static Map<String, String> catalog(BackfillHarness h, String table) {
        return h.app.fromTransaction(s -> s.doReturningWork(c -> {
            DatabaseMetaData md = c.getMetaData();
            String t = md.storesUpperCaseIdentifiers() ? table.toUpperCase(Locale.ROOT) : table;
            Map<String, String> out = new TreeMap<>();
            try (ResultSet rs = md.getColumns(c.getCatalog(), null, t, null)) {
                while (rs.next()) {
                    int digits = rs.getInt("DECIMAL_DIGITS");
                    String scale = rs.wasNull() ? "" : "," + digits;
                    out.put(rs.getString("COLUMN_NAME").toLowerCase(Locale.ROOT),
                            LegacyTypes.name(rs.getInt("DATA_TYPE")) + "/"
                                    + rs.getString("TYPE_NAME") + scale);
                }
            }
            return out;
        }));
    }

    /** Each attribute's JDBC type, the key the table is read by. */
    static void printMappings(BackfillHarness h, Class<?> entity) {
        var d = h.app.unwrap(org.hibernate.engine.spi.SessionFactoryImplementor.class)
                .getMappingMetamodel().getEntityDescriptor(entity);
        d.forEachAttributeMapping(a -> {
            if (a instanceof org.hibernate.metamodel.mapping.BasicValuedModelPart b) {
                System.out.println("measured on " + TestSupport.db() + ": "
                        + entity.getSimpleName() + "." + a.getAttributeName() + " JDBC "
                        + LegacyTypes.name(LegacyTypes.jdbcType(b.getJdbcMapping())));
            }
        });
    }

    static void print(String what, Map<String, String> catalog) {
        catalog.forEach((k, v) -> System.out.println("measured on " + TestSupport.db() + ": "
                + what + " " + k + " = " + v));
    }

    // --- the compatible pairs: every value reads as itself ----------------------------------------

    /** One pair: the legacy attribute, its target, the SQL literals of rows 1-3, what each holds. */
    record Pair(String legacy, String target, String[] literals, Object[] expected) {
        static String[] instants() {
            return new String[] {"TIMESTAMP WITH TIME ZONE '1970-01-01 00:00:00+00:00'",
                "TIMESTAMP WITH TIME ZONE '2026-12-16 21:12:00.123456+02:00'",
                "TIMESTAMP WITH TIME ZONE '9999-12-31 23:59:59.999999+00:00'"};
        }
    }

    static final String MAX_NUM = "99999999999999999999999999999999999999";

    static final List<Pair> PAIRS = List.of(
            new Pair("intInt", "anInt", new String[] {"-2147483648", "7", "2147483647"},
                    new Object[] {Integer.MIN_VALUE, 7, Integer.MAX_VALUE}),
            new Pair("intSmall", "anInt", new String[] {"-32768", "7", "32767"},
                    new Object[] {-32768, 7, 32767}),
            new Pair("longBig", "aLong",
                    new String[] {"-9223372036854775808", "7", "9223372036854775807"},
                    new Object[] {Long.MIN_VALUE, 7L, Long.MAX_VALUE}),
            new Pair("longInt", "aLong", new String[] {"-2147483648", "7", "2147483647"},
                    new Object[] {(long) Integer.MIN_VALUE, 7L, (long) Integer.MAX_VALUE}),
            new Pair("longSmall", "aLong", new String[] {"-32768", "7", "32767"},
                    new Object[] {-32768L, 7L, 32767L}),
            new Pair("shortSmall", "aShort", new String[] {"-32768", "7", "32767"},
                    new Object[] {Short.MIN_VALUE, (short) 7, Short.MAX_VALUE}),
            new Pair("bigNum", "aBig", new String[] {"-" + MAX_NUM, "0", MAX_NUM},
                    new Object[] {new BigInteger("-" + MAX_NUM), BigInteger.ZERO,
                        new BigInteger(MAX_NUM)}),
            new Pair("decNum", "aDec",
                    new String[] {"-12345678901234567890123456789012.123456", "0.1", "21.9"},
                    new Object[] {new BigDecimal("-12345678901234567890123456789012.123456"),
                        new BigDecimal("0.1"), new BigDecimal("21.9")}),
            new Pair("decDec", "aDec", new String[] {"-12345678901234.123456", "0.1", "21.9"},
                    new Object[] {new BigDecimal("-12345678901234.123456"), new BigDecimal("0.1"),
                        new BigDecimal("21.9")}),
            new Pair("dblDbl", "aDbl", new String[] {"-1.5", "0.1", "1.7976931348623157E308"},
                    new Object[] {-1.5, 0.1, Double.MAX_VALUE}),
            new Pair("boolBool", "aBool", new String[] {"TRUE", "FALSE", "TRUE"},
                    new Object[] {true, false, true}),
            new Pair("dateDate", "aDate", new String[] {"DATE '1900-02-28'", "DATE '2024-02-29'",
                "DATE '9999-12-31'"},
                    new Object[] {LocalDate.of(1900, 2, 28), LocalDate.of(2024, 2, 29),
                        LocalDate.of(9999, 12, 31)}),
            new Pair("instTz", "anInstant", Pair.instants(), new Object[] {Instant.EPOCH,
                Instant.parse("2026-12-16T19:12:00.123456Z"),
                Instant.parse("9999-12-31T23:59:59.999999Z")}),
            new Pair("offTz", "anOffset", Pair.instants(), new Object[] {Instant.EPOCH,
                Instant.parse("2026-12-16T19:12:00.123456Z"),
                Instant.parse("9999-12-31T23:59:59.999999Z")}),
            new Pair("textVar", "aText", new String[] {"'plain'", "'café ☕'", "''"},
                    new Object[] {"plain", "café ☕", ""}),
            new Pair("textChar", "aText", new String[] {"'abcdefgh'", "'12345678'",
                "'ABCDEFGH'"}, new Object[] {"abcdefgh", "12345678", "ABCDEFGH"}),
            new Pair("textText", "aText", new String[] {"'plain'", "'café ☕'", "''"},
                    new Object[] {"plain", "café ☕", ""}));

    /** The byte pairs, bound as parameters: a literal for bytes is spelled apart on each. */
    static final List<String> BLOBS = List.of("blobBin", "blobDefault");
    static final byte[][] BYTES = {{}, {0, 1, (byte) 0xFF, 0x5C}, new byte[64]};

    static {
        BYTES[2][63] = 7;
    }

    static Object target(Paired p, String attribute) {
        return switch (attribute) {
            case "anInt" -> p.anInt;
            case "aLong" -> p.aLong;
            case "aShort" -> p.aShort;
            case "aBig" -> p.aBig;
            case "aDec" -> p.aDec;
            case "aDbl" -> p.aDbl;
            case "aBool" -> p.aBool;
            case "aDate" -> p.aDate;
            case "anInstant" -> p.anInstant;
            case "anOffset" -> p.anOffset;
            case "aText" -> p.aText;
            case "aBlob" -> p.aBlob;
            default -> throw new AssertionError(attribute);
        };
    }

    static void sameValue(Object expected, Object actual, String what) {
        if (expected instanceof BigDecimal e) {
            assertEquals(0, e.compareTo((BigDecimal) actual), what + ": " + actual);
        } else if (expected instanceof Instant e && actual instanceof OffsetDateTime o) {
            assertEquals(e, o.toInstant(), what);
        } else if (expected instanceof byte[] e) {
            assertArrayEquals(e, (byte[]) actual, what);
        } else {
            assertEquals(expected, actual, what);
        }
    }

    static Map<String, Object> encrypt(BackfillHarness h, String entity, String target,
            String legacy) {
        BackfillHarness.Result r = h.run(h.setup(), "encrypt", entity, "--source",
                target + "=" + legacy, ACK);
        ok(r);
        Map<String, Object> rep = report(r);
        rep.put("_out", r.all());
        return rep;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> failures(Map<String, Object> rep) {
        return (Map<String, Object>) rep.get("failures_by_code");
    }

    /**
     * Each pair the compatibility table allows, measured: the catalog's report for the column is
     * printed, the pair raises no warning, and each value, boundaries included, is sealed as the
     * value the column holds, which the encrypted attribute then loads.
     */
    @Test
    void everyAllowedPairReadsEachValueAsItselfWithNoWarning() {
        try (BackfillHarness h = new BackfillHarness(Paired.class)) {
            for (int row = 0; row < 3; row++) {
                StringBuilder cols = new StringBuilder("id");
                StringBuilder vals = new StringBuilder(String.valueOf(row + 1));
                for (Pair p : PAIRS) {
                    cols.append(", ").append(p.legacy());
                    vals.append(", ").append(p.literals()[row]);
                }
                h.exec("INSERT INTO bf_paired (" + cols + ") VALUES (" + vals + ")");
                for (String b : BLOBS) {
                    h.exec("UPDATE bf_paired SET " + b + " = ? WHERE id = ?", BYTES[row],
                            (long) row + 1);
                }
            }
            print("bf_paired", catalog(h, "bf_paired"));
            printMappings(h, Paired.class);
            init(h);
            List<Pair> all = new ArrayList<>(PAIRS);
            for (String b : BLOBS) {
                all.add(new Pair(b, "aBlob", null, BYTES.clone()));
            }
            for (Pair p : all) {
                Map<String, Object> rep = encrypt(h, "Paired", p.target(), p.legacy());
                String out = (String) rep.get("_out");
                assertEquals("complete", rep.get("status"), out);
                assertEquals(Map.of(), failures(rep), p.legacy() + ": " + out);
                assertEquals(3, num(rep, "values_written"), p.legacy());
                assertFalse(out.contains("warning: Paired." + p.legacy()), out);
                for (int row = 0; row < 3; row++) {
                    long id = row + 1;
                    Paired loaded = h.app.fromTransaction(s -> s.find(Paired.class, id));
                    sameValue(p.expected()[row], target(loaded, p.target()),
                            p.legacy() + " row " + id);
                }
                h.exec("UPDATE bf_paired SET " + p.target() + " = NULL");
            }
        }
    }

    // --- the pairs the table does not allow: every value refused ----------------------------------

    /** One refused pair: the legacy attribute, its target, values a driver might read leniently. */
    record Refused(String legacy, String target, String[] literals) {}

    static final List<Refused> REFUSED = List.of(
            new Refused("intVar", "anInt", new String[] {"'21'", "'21.9'", "'1e1'"}),
            new Refused("intBig", "anInt", new String[] {"21", "2147483648", "-1"}),
            new Refused("intNum", "anInt", new String[] {"21", "52817.39", "-0.5"}),
            new Refused("longNum", "aLong", new String[] {"21", "52817.39", "-0.5"}),
            new Refused("bigNum", "aBig", new String[] {"21", "52817.39", "-0.5"}),
            new Refused("decVar", "aDec", new String[] {"'21'", "'1e1'", "' 21 '"}),
            new Refused("decDbl", "aDec", new String[] {"21", "0.1", "1e300"}),
            new Refused("dblReal", "aDbl", new String[] {"21", "0.1", "-1.5"}),
            new Refused("dblVar", "aDbl", new String[] {"'21'", "'0x1p3'", "'NaN'"}),
            new Refused("boolInt", "aBool", new String[] {"1", "0", "2"}),
            new Refused("dateTs", "aDate", new String[] {"TIMESTAMP '2026-12-16 00:00:00'",
                "TIMESTAMP '2026-12-16 23:59:59'", "TIMESTAMP '1900-02-28 12:00:00'"}),
            new Refused("instPlain", "anInstant", new String[] {"TIMESTAMP '1970-01-01 00:00:00'",
                "TIMESTAMP '2026-12-16 19:12:00.123456'", "TIMESTAMP '9999-12-31 23:59:59'"}),
            new Refused("textInt", "aText", new String[] {"21", "-1", "0"}),
            new Refused("intChar", "anInt", new String[] {"'21'", "'7'", "'-1'"}));

    /** Mistyped's target column UUIDs, by attribute. */
    static final Map<String, String> MISTYPED_COLUMNS = Map.of("anInt",
            "018f3c2e7a1b7c3d8e4f000000454101", "aLong", "018f3c2e7a1b7c3d8e4f000000454102",
            "aBig", "018f3c2e7a1b7c3d8e4f000000454103", "aDec",
            "018f3c2e7a1b7c3d8e4f000000454104", "aDbl", "018f3c2e7a1b7c3d8e4f000000454105",
            "aBool", "018f3c2e7a1b7c3d8e4f000000454106", "aDate",
            "018f3c2e7a1b7c3d8e4f000000454107", "anInstant", "018f3c2e7a1b7c3d8e4f000000454108",
            "aText", "018f3c2e7a1b7c3d8e4f000000454109");

    /** The sentinel a refused row 4 holds beside the column under test, to show the rest goes on. */
    static void refusedRows(BackfillHarness h) {
        for (int row = 0; row < 3; row++) {
            StringBuilder cols = new StringBuilder("id");
            StringBuilder vals = new StringBuilder(String.valueOf(row + 1));
            for (Refused p : REFUSED) {
                cols.append(", ").append(p.legacy());
                vals.append(", ").append(p.literals()[row]);
            }
            h.exec("INSERT INTO bf_mistyped (" + cols + ") VALUES (" + vals + ")");
        }
        // A row whose legacy values are all NULL: NULL, never a failure.
        h.exec("INSERT INTO bf_mistyped (id) VALUES (4)");
    }

    /**
     * A sample of the pairs the table does not allow, through {@code encrypt}: one warning per
     * column at start, naming the attribute, the column and both types and the supported path,
     * never a value; every non-NULL value RENDERING_REFUSED in its own row and column and left as
     * it was, a NULL left NULL, and nothing written.
     */
    @Test
    void everyRefusedPairIsRefusedValueByValueWithOneWarningInEncrypt() {
        try (BackfillHarness h = new BackfillHarness(Mistyped.class)) {
            refusedRows(h);
            Map<String, String> cat = catalog(h, "bf_mistyped");
            print("bf_mistyped", cat);
            printMappings(h, Mistyped.class);
            init(h);
            for (Refused p : REFUSED) {
                Map<String, Object> rep = encrypt(h, "Mistyped", p.target(), p.legacy());
                String out = (String) rep.get("_out");
                assertEquals("complete", rep.get("status"), out);
                assertEquals(Map.of("RENDERING_REFUSED", 3L), failures(rep), p.legacy() + out);
                assertEquals(0, num(rep, "values_written"), p.legacy());
                List<String> warnings = out.lines()
                        .filter(l -> l.startsWith("warning: Mistyped." + p.legacy() + " ")).toList();
                assertEquals(1, warnings.size(), out);
                String w = warnings.get(0);
                String column = PG ? p.legacy().toLowerCase(Locale.ROOT)
                        : p.legacy().toUpperCase(Locale.ROOT);
                assertTrue(w.contains("over the column " + column + ","), w);
                String typeName = cat.get(p.legacy().toLowerCase(Locale.ROOT)).split("/")[1]
                        .split(",")[0];
                assertTrue(w.contains(typeName), w + " / " + typeName);
                assertTrue(w.contains("RENDERING_REFUSED") && w.contains("docs/29 §11.6"), w);
                // The advice is one that works: a String only over text into a target the strict
                // conversion takes, trimmed first from a CHAR(n); the matching date-time mapping;
                // otherwise the column or the target has to change.
                assertTrue(w.contains(ADVICE.getOrDefault(p.legacy(),
                        "No mapping of the legacy attribute reads this column as ")), w);
                assertNull(h.one("SELECT " + p.target() + " FROM bf_mistyped WHERE id = 1"));
                for (String literal : p.literals()) {
                    String bare = literal.replace("'", "");
                    if (bare.length() > 3 && !bare.startsWith("TIMESTAMP")) {
                        assertFalse(out.contains(bare), "BF-16: " + bare + " in " + out);
                    }
                }
            }
            // A String over an integer column into an Integer target: the advice is the
            // target's own type, which the table lists over the column.
            Map<String, Object> rep = encrypt(h, "Mistyped", "anInt", "textInt");
            assertEquals(Map.of("RENDERING_REFUSED", 3L), failures(rep), (String) rep.get("_out"));
            assertTrue(((String) rep.get("_out")).contains("Map the legacy attribute as an "
                    + "Integer, the encrypted attribute's type"), (String) rep.get("_out"));
            // The String over the same CHAR(8) the advice names: no warning, since the column is
            // text, and every padded value refused by the strict conversion, as the advice says.
            for (int row = 1; row <= 3; row++) {
                h.exec("UPDATE bf_mistyped SET textChar = " + REFUSED.get(REFUSED.size() - 1)
                        .literals()[row - 1] + " WHERE id = " + row);
            }
            rep = encrypt(h, "Mistyped", "anInt", "textChar");
            assertEquals(Map.of("RENDERING_REFUSED", 3L), failures(rep), (String) rep.get("_out"));
            assertFalse(((String) rep.get("_out")).contains("warning: Mistyped.textChar "),
                    (String) rep.get("_out"));
            assertTrue(h.stateText().contains("RENDERING_REFUSED"));
            // A dotted value: a run's UUIDs and hex digests cannot hold it by chance.
            assertFalse(h.stateText().contains("52817.39"), "BF-16");
        }
    }

    /**
     * docs/29 §11.3's path, measured with rows (the review of #460): an {@code Instant} or
     * {@code OffsetDateTime} mapped as a plain {@code TIMESTAMP} over a plain {@code timestamp}
     * column, read through {@code hibernate.jdbc.time_zone}, is sealed as the stored local
     * date-time at that zone, with no warning; without the setting the run is refused at start,
     * and the default mapping over the same column ({@code TIMESTAMP_UTC}) stays refused.
     */
    @Test
    void aPlainTimestampReadThroughTheJdbcTimeZoneIsSealedAsItsInstant() {
        String[] stored = {"1970-01-01 00:00:00", "2026-12-16 19:12:00.123456",
            "9999-12-31 23:59:59"};
        for (String zone : List.of("UTC", "Asia/Kolkata")) {
            try (BackfillHarness h = new BackfillHarness(Clock.class)) {
                for (int row = 0; row < stored.length; row++) {
                    h.exec("INSERT INTO bf_clock (id, atLegacy, stampLegacy) VALUES (" + (row + 1)
                            + ", TIMESTAMP '" + stored[row] + "', TIMESTAMP '" + stored[row]
                            + "')");
                }
                h.exec("INSERT INTO bf_clock (id) VALUES (4)");
                print("bf_clock", catalog(h, "bf_clock"));
                init(h);
                String instant = "hibernate.type.preferred_instant_jdbc_type";
                String storage = "hibernate.timezone.default_storage";
                BackfillHarness.Result refused = h.run(BackfillStartTest.with(h, instant,
                        "TIMESTAMP", storage, "NORMALIZE"), "encrypt", "Clock", "--source",
                        "at=atLegacy", "--source", "stamp=stampLegacy");
                assertEquals(1, refused.exit(), refused.all());
                assertTrue(refused.all().contains("hibernate.jdbc.time_zone"), refused.all());
                BackfillHarness.Result r = h.run(BackfillStartTest.with(h, instant, "TIMESTAMP",
                        storage, "NORMALIZE", "hibernate.jdbc.time_zone", zone), "encrypt",
                        "Clock", "--source", "at=atLegacy", "--source", "stamp=stampLegacy", ACK);
                ok(r);
                Map<String, Object> rep = report(r);
                assertEquals(Map.of(), failures(rep), r.all());
                assertEquals(6, num(rep, "values_written"), r.all());
                assertFalse(r.all().contains("warning: Clock."), r.all());
                for (int row = 0; row < stored.length; row++) {
                    long id = row + 1;
                    Instant expected = LocalDateTime.parse(stored[row].replace(' ', 'T'))
                            .atZone(ZoneId.of(zone)).toInstant();
                    Clock c = h.app.fromTransaction(s -> s.find(Clock.class, id));
                    assertEquals(expected, c.at, zone + " row " + id);
                    assertEquals(expected, c.stamp.toInstant(), zone + " row " + id);
                }
                Clock empty = h.app.fromTransaction(s -> s.find(Clock.class, 4L));
                assertNull(empty.at);
                assertNull(empty.stamp);
            }
        }
        // The default mapping, TIMESTAMP_UTC, over the same plain column: refused value by value.
        try (BackfillHarness h = new BackfillHarness(Clock.class)) {
            h.exec("INSERT INTO bf_clock (id, atLegacy) VALUES (1, TIMESTAMP '" + stored[1] + "')");
            init(h);
            Map<String, Object> rep = encrypt(h, "Clock", "at", "atLegacy");
            assertEquals(Map.of("RENDERING_REFUSED", 1L), failures(rep), (String) rep.get("_out"));
            assertTrue(((String) rep.get("_out")).contains("warning: Clock.atLegacy "),
                    (String) rep.get("_out"));
            assertTrue(((String) rep.get("_out")).contains("Map the legacy attribute as an "
                    + "Instant with @JdbcTypeCode(SqlTypes.TIMESTAMP)"), (String) rep.get("_out"));
        }
    }

    /**
     * The advice for a plain {@code timestamp}, measured (the re-review of #460): an {@code
     * Instant} and an {@code OffsetDateTime} mapped with {@code @JdbcTypeCode(SqlTypes.TIMESTAMP)},
     * with no setting but {@code hibernate.jdbc.time_zone}, are sealed as the stored local
     * date-time at that zone; the same mapping over a column with an offset is refused, and its
     * warning names the default mapping, which the table lists there.
     */
    @Test
    void thePerAttributeTimestampMappingReadsAPlainColumnAndNotAZonedOne() {
        String[] stored = {"1970-01-01 00:00:00", "2026-12-16 19:12:00.123456",
            "9999-12-31 23:59:59"};
        for (String zone : List.of("UTC", "Asia/Kolkata")) {
            try (BackfillHarness h = new BackfillHarness(Clock.class)) {
                for (int row = 0; row < stored.length; row++) {
                    h.exec("INSERT INTO bf_clock (id, atCoded, stampCoded) VALUES (" + (row + 1)
                            + ", TIMESTAMP '" + stored[row] + "', TIMESTAMP '" + stored[row]
                            + "')");
                }
                h.exec("INSERT INTO bf_clock (id) VALUES (4)");
                init(h);
                BackfillHarness.Result r = h.run(BackfillStartTest.with(h,
                        "hibernate.jdbc.time_zone", zone), "encrypt", "Clock", "--source",
                        "at=atCoded", "--source", "stamp=stampCoded", ACK);
                ok(r);
                Map<String, Object> rep = report(r);
                assertEquals(Map.of(), failures(rep), r.all());
                assertEquals(6, num(rep, "values_written"), r.all());
                assertFalse(r.all().contains("warning: Clock."), r.all());
                for (int row = 0; row < stored.length; row++) {
                    long id = row + 1;
                    Instant expected = LocalDateTime.parse(stored[row].replace(' ', 'T'))
                            .atZone(ZoneId.of(zone)).toInstant();
                    Clock c = h.app.fromTransaction(s -> s.find(Clock.class, id));
                    assertEquals(expected, c.at, zone + " row " + id);
                    assertEquals(expected, c.stamp.toInstant(), zone + " row " + id);
                }
            }
        }
        try (BackfillHarness h = new BackfillHarness(Clock.class)) {
            h.exec("INSERT INTO bf_clock (id, atZoned) VALUES (1, TIMESTAMP WITH TIME ZONE "
                    + "'2026-12-16 19:12:00+00:00')");
            init(h);
            BackfillHarness.Result r = h.run(BackfillStartTest.with(h,
                    "hibernate.jdbc.time_zone", "UTC"), "encrypt", "Clock", "--source",
                    "at=atZoned", ACK);
            Map<String, Object> rep = report(r);
            assertEquals(Map.of("RENDERING_REFUSED", 1L), failures(rep), r.all());
            assertTrue(r.all().contains("warning: Clock.atZoned "), r.all());
            assertTrue(r.all().contains("Map the legacy attribute as an Instant in a mapping "
                    + "that holds an offset"), r.all());
            assertTrue(r.all().contains("Hibernate's default mapping for it, or @JdbcTypeCode("
                    + "SqlTypes.TIMESTAMP_UTC) where a global setting"), r.all());
        }
        // The advice's second route, measured: under the global settings that map an Instant and
        // an OffsetDateTime as a plain TIMESTAMP, @JdbcTypeCode(SqlTypes.TIMESTAMP_UTC) reads a
        // column with an offset as itself, with no warning (the review of 56c49fe).
        String[] zoned = {"1970-01-01 00:00:00+00:00", "2026-12-16 19:12:00.123456+05:30",
            "9999-12-31 23:59:59+00:00"};
        Instant[] expected = {Instant.parse("1970-01-01T00:00:00Z"),
            Instant.parse("2026-12-16T13:42:00.123456Z"), Instant.parse("9999-12-31T23:59:59Z")};
        try (BackfillHarness h = new BackfillHarness(Clock.class)) {
            for (int row = 0; row < zoned.length; row++) {
                h.exec("INSERT INTO bf_clock (id, atUtc, stampUtc) VALUES (" + (row + 1)
                        + ", TIMESTAMP WITH TIME ZONE '" + zoned[row] + "', TIMESTAMP WITH TIME ZONE '"
                        + zoned[row] + "')");
            }
            init(h);
            BackfillHarness.Result r = h.run(BackfillStartTest.with(h,
                    "hibernate.type.preferred_instant_jdbc_type", "TIMESTAMP",
                    "hibernate.timezone.default_storage", "NORMALIZE",
                    "hibernate.jdbc.time_zone", "Asia/Kolkata"), "encrypt", "Clock", "--source",
                    "at=atUtc", "--source", "stamp=stampUtc", ACK);
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(Map.of(), failures(rep), r.all());
            assertEquals(6, num(rep, "values_written"), r.all());
            assertFalse(r.all().contains("warning: Clock."), r.all());
            for (int row = 0; row < zoned.length; row++) {
                long id = row + 1;
                Clock c = h.app.fromTransaction(s -> s.find(Clock.class, id));
                assertEquals(expected[row], c.at, "row " + id);
                assertEquals(expected[row], c.stamp.toInstant(), "row " + id);
            }
        }
    }

    /** The advice a refused pair's warning gives, where it is not that no mapping reads it. */
    static final Map<String, String> ADVICE = Map.of(
            "intVar", "Map the legacy attribute as a String, its column's own type",
            "decVar", "Map the legacy attribute as a String, its column's own type",
            "intChar", "pads a shorter value with spaces, which that conversion refuses, so trim "
                    + "the values into a VARCHAR column first",
            "instPlain", "Map the legacy attribute as an Instant with @JdbcTypeCode(SqlTypes."
                    + "TIMESTAMP), and set hibernate.jdbc.time_zone");

    /**
     * The same sample through {@code verify --source}: each target holds a value written by the
     * application, so the sample reads each legacy value; every one is a RENDERING_REFUSED
     * failure, none is compared, and the start-time warning names the column.
     */
    @Test
    void everyRefusedPairIsAFailureNotAComparisonInVerify() {
        try (BackfillHarness h = new BackfillHarness(Mistyped.class)) {
            init(h);
            // Each target holds a value the application would have written, sealed here: an
            // entity write would bind each legacy attribute in its own type, which the
            // mistyped column refuses on Postgres.
            Map<String, Object> written = new LinkedHashMap<>();
            written.put("anInt", 21);
            written.put("aLong", 21L);
            written.put("aBig", BigInteger.valueOf(21));
            written.put("aDec", new BigDecimal("21"));
            written.put("aDbl", 21.0);
            written.put("aBool", true);
            written.put("aDate", LocalDate.of(2026, 12, 16));
            written.put("anInstant", Instant.EPOCH);
            written.put("aText", "21");
            dev.fieldseal.core.Fieldseal client = BackfillEncryptTest.client();
            for (long id = 1; id <= 3; id++) {
                h.exec("INSERT INTO bf_mistyped (id) VALUES (?)", id);
                for (Map.Entry<String, Object> e : written.entrySet()) {
                    String column = MISTYPED_COLUMNS.get(e.getKey());
                    byte[] envelope = client.encrypt(Codec.of(e.getValue().getClass(), e.getKey())
                            .render(e.getValue()), dev.fieldseal.core.FieldContext.of(
                                    TestSupport.hex("018f3c2e7a1b7c3d8e4f000000454100"),
                                    TestSupport.hex(column)));
                    h.exec("UPDATE bf_mistyped SET " + e.getKey() + " = ? WHERE id = ?",
                            envelope, id);
                }
            }
            for (Refused p : REFUSED) {
                for (int row = 0; row < 3; row++) {
                    h.exec("UPDATE bf_mistyped SET " + p.legacy() + " = " + p.literals()[row]
                            + " WHERE id = " + (row + 1));
                }
            }
            for (Refused p : REFUSED) {
                BackfillHarness.Result r = BackfillVerifyTest.verify(h, "Mistyped", "--source",
                        p.target() + "=" + p.legacy(), "--columns", p.target());
                BackfillVerifyTest.failsWith(r,
                        "verify's sample found 0 mismatch(es) and 3 failure(s).");
                Map<String, Object> d = BackfillVerifyTest.doc(r);
                assertEquals(Map.of("RENDERING_REFUSED", 3L),
                        BackfillVerifyTest.failed(d, p.target()), p.legacy());
                assertEquals(0, BackfillVerifyTest.sample(d, p.target(), "compared"), p.legacy());
                assertEquals(0, BackfillVerifyTest.sample(d, p.target(), "mismatched"));
                assertEquals(1, r.out().stream()
                        .filter(l -> l.startsWith("warning: Mistyped." + p.legacy() + " "))
                        .count(), r.all());
                assertFalse(r.all().contains("52817.39"), "BF-16");
            }
        }
    }

    // --- the supported path: a String over text, converted strictly ---------------------------

    /** The text column, its target, the text it accepts and what each is, the text it refuses. */
    record Text(String legacy, String target, Map<String, Object> accepted, List<String> refused) {}

    static Map<String, Object> ordered(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    /** The values the brief names for every numeric target, refused alike. */
    static final List<String> NOT_NUMBERS = List.of("21.9", "1e1", "", " 21 ", "+21", "21\n",
            "٢١", "0x15");

    static List<String> plus(List<String> a, String... more) {
        List<String> out = new ArrayList<>(a);
        out.addAll(List.of(more));
        return out;
    }

    static final List<Text> TEXTS = List.of(
            new Text("intText", "anInt", ordered("21", 21, "007", 7, "-0", 0, "-2147483648",
                    Integer.MIN_VALUE, "2147483647", Integer.MAX_VALUE),
                    plus(NOT_NUMBERS, "2147483648", "-2147483649")),
            new Text("longText", "aLong", ordered("21", 21L, "007", 7L, "-9223372036854775808",
                    Long.MIN_VALUE, "9223372036854775807", Long.MAX_VALUE),
                    plus(NOT_NUMBERS, "9223372036854775808")),
            new Text("shortText", "aShort", ordered("21", (short) 21, "-32768", Short.MIN_VALUE),
                    plus(NOT_NUMBERS, "32768")),
            new Text("bigText", "aBig", ordered("21", BigInteger.valueOf(21),
                    "123456789012345678901234567890",
                    new BigInteger("123456789012345678901234567890")), NOT_NUMBERS),
            new Text("decText", "aDec", ordered("21", new BigDecimal("21"), "21.9",
                    new BigDecimal("21.9"), "007.50", new BigDecimal("7.5"), "-0.001",
                    new BigDecimal("-0.001")),
                    List.of("1e1", "", " 21 ", "+21", ".5", "5.", "1,5", "21.9 ", "NaN",
                            "Infinity")),
            new Text("dateText", "aDate", ordered("2031-05-17", LocalDate.of(2031, 5, 17),
                    "2024-02-29", LocalDate.of(2024, 2, 29)),
                    List.of("2031-02-30", "2025-02-29", "2031-05-17T00:00", "17/05/2031", "",
                            " 2031-05-17", "+2031-05-17", "20310517")),
            new Text("instText", "anInstant", ordered("2031-05-17T19:12:00Z",
                    Instant.parse("2031-05-17T19:12:00Z"), "2031-05-17T21:12:00.123456+02:00",
                    Instant.parse("2031-05-17T19:12:00.123456Z")),
                    List.of("2031-05-17 19:12:00Z", "2031-05-17T19:12:00", "", "1e1",
                            "2031-05-17T19:12Z", "2031-05-17T19:12:00+0200",
                            "2031-05-17T25:00:00Z")),
            new Text("offText", "anOffset", ordered("2031-05-17T21:12:00+02:00",
                    Instant.parse("2031-05-17T19:12:00Z")),
                    List.of("2031-05-17T21:12:00", "2031-05-17T21:12:00 +02:00", "")));

    /**
     * The supported path through {@code encrypt}, then {@code verify --source}: each accepted text
     * is sealed as its value with no warning; each refused text is RENDERING_REFUSED in its own
     * row, left as it was, and appears in no output; planted after the run into a sampled row, a
     * refused text is a failure, not a comparison.
     */
    @Test
    void theStringPathConvertsOneSpellingOfEachValueAndRefusesTheRest() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Paired.class)) {
            init(h);
            long base = 0;
            for (Text t : TEXTS) {
                List<String> texts = new ArrayList<>(t.accepted().keySet());
                texts.addAll(t.refused());
                for (int k = 0; k < texts.size(); k++) {
                    h.exec("INSERT INTO bf_paired (id, " + t.legacy() + ") VALUES (?, ?)",
                            base + k + 1, texts.get(k));
                }
                Map<String, Object> rep = encrypt(h, "Paired", t.target(), t.legacy());
                String out = (String) rep.get("_out");
                assertEquals("complete", rep.get("status"), out);
                assertEquals(t.accepted().size(), num(rep, "values_written"), t.legacy() + out);
                assertEquals(Map.of("RENDERING_REFUSED", (long) t.refused().size()),
                        failures(rep), t.legacy());
                assertFalse(out.contains("warning:"), out);
                for (int k = 0; k < texts.size(); k++) {
                    long id = base + k + 1;
                    Paired p = h.app.fromTransaction(s -> s.find(Paired.class, id));
                    if (k < t.accepted().size()) {
                        sameValue(t.accepted().get(texts.get(k)), target(p, t.target()),
                                t.legacy() + " '" + texts.get(k) + "'");
                    } else {
                        assertNull(target(p, t.target()), "'" + texts.get(k) + "' refused");
                        assertEquals(texts.get(k), p.getClass().getField(t.legacy()).get(p));
                    }
                }
                for (String bad : t.refused()) {
                    if (bad.strip().length() > 3) {
                        assertFalse(out.contains(bad.strip()), "BF-16: " + bad);
                        assertFalse(h.stateText().contains(bad.strip()), "BF-16: " + bad);
                    }
                }

                // verify: the accepted rows compare; each refused text planted into one of them
                // after the run is a failure, never a comparison.
                String[] args = {"--source", t.target() + "=" + t.legacy(), "--columns",
                    t.target()};
                h.exec("DELETE FROM bf_paired WHERE " + t.target() + " IS NULL AND id > ?",
                        base);
                BackfillHarness.Result clean = BackfillVerifyTest.verify(h, "Paired", args);
                ok(clean);
                Map<String, Object> c = BackfillVerifyTest.doc(clean);
                assertEquals(t.accepted().size(),
                        BackfillVerifyTest.sample(c, t.target(), "compared"), clean.all());
                assertEquals(0, BackfillVerifyTest.sample(c, t.target(), "mismatched"));
                String planted = t.refused().get(0);
                h.exec("UPDATE bf_paired SET " + t.legacy() + " = ? WHERE id = ?", planted,
                        base + 1);
                BackfillHarness.Result f = BackfillVerifyTest.verify(h, "Paired", args);
                BackfillVerifyTest.failsWith(f,
                        "verify's sample found 0 mismatch(es) and 1 failure(s).");
                Map<String, Object> d = BackfillVerifyTest.doc(f);
                assertEquals(Map.of("RENDERING_REFUSED", 1L),
                        BackfillVerifyTest.failed(d, t.target()));
                assertEquals(t.accepted().size() - 1,
                        BackfillVerifyTest.sample(d, t.target(), "compared"));
                assertEquals(0, BackfillVerifyTest.sample(d, t.target(), "mismatched"));
                h.exec("DELETE FROM bf_paired WHERE id > ?", base);
                base += 100;
            }
        }
    }

    // --- the table itself ------------------------------------------------------------------------

    /** A pair the table lists only by a refinement: Postgres's bool and timestamptz reports. */
    @Test
    void theTableRefinesPostgresReportsByTypeName() {
        LegacyTypes.ColumnType bool = new LegacyTypes.ColumnType(java.sql.Types.BIT, "bool", 0);
        LegacyTypes.ColumnType bit = new LegacyTypes.ColumnType(java.sql.Types.BIT, "bit", 0);
        LegacyTypes.ColumnType tz = new LegacyTypes.ColumnType(java.sql.Types.TIMESTAMP,
                "timestamptz", 6);
        LegacyTypes.ColumnType plain = new LegacyTypes.ColumnType(java.sql.Types.TIMESTAMP,
                "timestamp", 6);
        int b = org.hibernate.type.SqlTypes.BOOLEAN;
        int utc = org.hibernate.type.SqlTypes.TIMESTAMP_UTC;
        int ts = org.hibernate.type.SqlTypes.TIMESTAMP;
        assertTrue(LegacyTypes.compatible(b, Boolean.class, bool));
        assertFalse(LegacyTypes.compatible(b, Boolean.class, bit));
        assertTrue(LegacyTypes.compatible(utc, Instant.class, tz));
        assertFalse(LegacyTypes.compatible(utc, Instant.class, plain));
        // A plain TIMESTAMP mapping reads a plain timestamp, through hibernate.jdbc.time_zone
        // (aPlainTimestampReadThroughTheJdbcTimeZoneIsSealedAsItsInstant), and not timestamptz.
        assertTrue(LegacyTypes.compatible(ts, Instant.class, plain));
        assertTrue(LegacyTypes.compatible(ts, OffsetDateTime.class, plain));
        assertFalse(LegacyTypes.compatible(ts, Instant.class, tz));
        LegacyTypes.ColumnType num2 = new LegacyTypes.ColumnType(java.sql.Types.NUMERIC,
                "numeric", 2);
        int numeric = org.hibernate.type.SqlTypes.NUMERIC;
        assertFalse(LegacyTypes.compatible(numeric, BigInteger.class, num2));
        assertTrue(LegacyTypes.compatible(numeric, BigDecimal.class, num2));
        assertFalse(LegacyTypes.compatible(org.hibernate.type.SqlTypes.INTEGER, Integer.class,
                new LegacyTypes.ColumnType(java.sql.Types.VARCHAR, "varchar", null)));
    }

    /** The strict text conversion's messages carry no part of the value (BF-16). */
    @Test
    void aRefusedTextNamesNoPartOfTheValue() {
        for (Text t : TEXTS) {
            Class<?> type = typeOf(t.target());
            for (String bad : t.refused()) {
                try {
                    LegacyTypes.fromText(bad, type);
                } catch (RuntimeException e) {
                    assertTrue(BackfillRunner.isConversionFailure(e), bad + ": " + e);
                    if (bad.strip().length() > 1) {
                        assertFalse(String.valueOf(e.getMessage()).contains(bad.strip()),
                                e.getMessage());
                    }
                    continue;
                }
                throw new AssertionError("'" + bad + "' converted to " + type);
            }
        }
    }

    static Class<?> typeOf(String target) {
        try {
            return Paired.class.getField(target).getType();
        } catch (NoSuchFieldException e) {
            throw new AssertionError(e);
        }
    }
}
