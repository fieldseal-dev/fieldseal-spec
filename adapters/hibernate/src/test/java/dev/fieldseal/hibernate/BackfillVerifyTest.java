package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.RESERVED;
import static dev.fieldseal.hibernate.BackfillEncryptTest.email;
import static dev.fieldseal.hibernate.BackfillEncryptTest.inPlace;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.legacy;
import static dev.fieldseal.hibernate.BackfillEncryptTest.note;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.plain;
import static dev.fieldseal.hibernate.BackfillEncryptTest.two;
import static dev.fieldseal.hibernate.BackfillRotateTest.NEW;
import static dev.fieldseal.hibernate.BackfillRotateTest.OLD;
import static dev.fieldseal.hibernate.BackfillRotateTest.hex;
import static dev.fieldseal.hibernate.BackfillRotateTest.plant;
import static dev.fieldseal.hibernate.BackfillRotateTest.seed;
import static dev.fieldseal.hibernate.BackfillStartTest.refused;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.hibernate.fixture.Converted;
import dev.fieldseal.hibernate.fixture.Ledger;
import dev.fieldseal.hibernate.fixture.Tenanted;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.hibernate.Session;
import org.junit.jupiter.api.Test;

/**
 * The {@code verify} job (tools/backfill/PROCEDURE.md §8; docs/29 §11.9 step 5): each test cites
 * the scenario it proves. Verify runs under a {@code readonly} client and writes nothing; its
 * report is counts, codes and header identifiers, its last line §8's JSON document.
 */
class BackfillVerifyTest {
    static final String[] TWO = {"--source", "email=emailLegacy", "--source", "age=ageLegacy",
        "--columns", "email,age"};

    static BackfillSetup readonly(BackfillHarness h) {
        return h.setup(ReadMode.READONLY);
    }

    static BackfillHarness.Result verify(BackfillHarness h, String entity, String... more) {
        return h.run(readonly(h), BackfillHarness.with(new String[] {"verify", entity}, more));
    }

    static BackfillHarness.Result ledger(BackfillHarness h, String... more) {
        return verify(h, "Ledger", more);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> doc(BackfillHarness.Result r) {
        return (Map<String, Object>) BackfillJson.parse(r.json());
    }

    /** One covered column's element of the JSON document, by attribute. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> col(Map<String, Object> doc, String attribute) {
        for (Object o : (List<Object>) doc.get("columns")) {
            Map<String, Object> c = (Map<String, Object>) o;
            if (attribute.equals(c.get("column"))) {
                return c;
            }
        }
        throw new AssertionError("no column " + attribute + " in " + doc);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> part(Map<String, Object> doc, String attribute, String part) {
        return (Map<String, Object>) col(doc, attribute).get(part);
    }

    static long census(Map<String, Object> doc, String attribute, String count) {
        return ((Number) part(doc, attribute, "census").get(count)).longValue();
    }

    static long sample(Map<String, Object> doc, String attribute, String count) {
        return ((Number) part(doc, attribute, "sample").get(count)).longValue();
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> failed(Map<String, Object> doc, String attribute) {
        return (Map<String, Object>) part(doc, attribute, "sample").get("failed_by_code");
    }

    /** The census by key, as {@code suite_id/key_id -> current}. */
    @SuppressWarnings("unchecked")
    static Map<String, Long> byKey(Map<String, Object> doc, String attribute) {
        Map<String, Long> out = new java.util.TreeMap<>();
        for (Object o : (List<Object>) part(doc, attribute, "census").get("by_key")) {
            Map<String, Object> e = (Map<String, Object>) o;
            out.put(e.get("suite_id") + "/" + e.get("key_id"),
                    ((Number) e.get("current")).longValue());
        }
        return out;
    }

    static void failsWith(BackfillHarness.Result r, String message) {
        assertEquals(1, r.exit(), r.all());
        assertTrue(String.join("\n", r.err()).contains(message), r.all());
    }

    static void notReady(BackfillHarness.Result r) {
        assertTrue(r.out().stream().anyMatch(l -> l.startsWith("NOT ready to switch to strict")),
                r.all());
        assertFalse(r.all().contains("The strict switch's requirements verify can see hold"),
                r.all());
    }

    /**
     * §8's third input on this core, in every report: the client's metrics hook, per process,
     * which verify cannot see; the JSON document has no member for it, as on Prisma.
     */
    static void saysWhereTheThirdInputComesFrom(BackfillHarness.Result r) {
        assertTrue(r.out().contains(BackfillVerify.PLAINTEXT_READS), r.all());
        assertTrue(BackfillVerify.PLAINTEXT_READS.contains("FieldsealMetrics.plaintextRead()"));
        assertFalse(doc(r).containsKey("plaintext_reads_measurable"), r.all());
    }

    static boolean stateTableExists(BackfillHarness h, String table) {
        return h.count("SELECT COUNT(*) FROM information_schema.tables WHERE "
                + "LOWER(table_name) = ?", table) > 0;
    }

    static void dropStateTables(BackfillHarness h) {
        for (String t : List.of(BackfillHarness.RUNS, BackfillHarness.FAILURES,
                BackfillHarness.COLUMNS)) {
            h.exec("DROP TABLE " + t);
        }
    }

    // --- BF-15 ---------------------------------------------------------------------------------

    @Test
    void bf15TwoColumnsACleanTableMeetsTheGateAndAMismatchFailsTheSample() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 6);
            init(h);
            ok(h.run(h.setup(), two()));
            Map<Long, List<Object>> before = h.snapshot("bf_ledger");
            List<Long> state = h.stateCounts();

            BackfillHarness.Result r = ledger(h, BackfillHarness.with(TWO, "--gate", "strict"));
            ok(r);
            Map<String, Object> d = doc(r);
            assertEquals(6L, ((Number) d.get("rows_scanned")).longValue());
            for (String a : List.of("email", "age")) {
                assertEquals(6, census(d, a, "current"));
                assertEquals(0, census(d, a, "pending") + census(d, a, "anomalous")
                        + census(d, a, "null"));
                assertEquals(6, sample(d, a, "decrypted"));
                assertEquals(6, sample(d, a, "compared"));
                assertEquals(0, sample(d, a, "mismatched"));
                assertEquals(true, part(d, a, "shape").get("determinable"));
                assertEquals("two columns", part(d, a, "shape").get("verified"));
            }
            assertEquals(true, d.get("sample_clean"));
            assertEquals(true, d.get("strict_gate"));
            assertTrue(r.all().contains("the plaintext-read count at zero"), r.all());
            saysWhereTheThirdInputComesFrom(r);
            assertEquals(before, h.snapshot("bf_ledger"), "verify writes nothing");
            assertEquals(state, h.stateCounts(), "nor any state");

            // A two-column mismatch: the legacy value no longer matches the target.
            h.exec("UPDATE bf_ledger SET emailLegacy = ? WHERE id = 3", "Other3@Example.com");
            BackfillHarness.Result m = ledger(h, TWO);
            failsWith(m, "verify's sample found 1 mismatch(es) and 0 failure(s).");
            Map<String, Object> md = doc(m);
            assertEquals(1, sample(md, "email", "mismatched"));
            assertEquals(0, sample(md, "age", "mismatched"));
            assertEquals(false, md.get("sample_clean"));
            notReady(m);
            assertFalse(m.all().contains("Other3"), "BF-16");
            failsWith(ledger(h, BackfillHarness.with(TWO, "--gate", "strict")),
                    "verify --gate strict");

            // A legacy value gone NULL beside a value is a mismatch too.
            h.exec("UPDATE bf_ledger SET emailLegacy = 'User3@Example.com' WHERE id = 3");
            h.exec("UPDATE bf_ledger SET ageLegacy = NULL WHERE id = 4");
            BackfillHarness.Result n = ledger(h, TWO);
            failsWith(n, "verify's sample found 1 mismatch(es) and 0 failure(s).");
            assertEquals(1, sample(doc(n), "age", "mismatched"));
        }
    }

    @Test
    void bf15InPlacePendingAndAReservedVersionAreCountedAndATargetThisToolDidNotWriteIsAnomalous() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            plain(h, 1, 4);
            init(h);
            String[] notes = {"--columns", "note,blob", "--in-place", "note,blob"};
            BackfillHarness.Result p = ledger(h, notes);
            ok(p); // the census never sets the default exit
            Map<String, Object> pd = doc(p);
            assertEquals(4, census(pd, "note", "pending"));
            assertEquals(4, census(pd, "blob", "pending"));
            assertEquals(4, sample(pd, "note", "not_current"));
            assertEquals(0, sample(pd, "note", "decrypted"));
            notReady(p);
            failsWith(ledger(h, BackfillHarness.with(notes, "--gate", "strict")),
                    "verify --gate strict");

            ok(h.run(h.permissive(), inPlace()));
            h.exec("UPDATE bf_ledger SET note = ? WHERE id = 2", RESERVED);
            BackfillHarness.Result r = ledger(h, notes);
            ok(r);
            Map<String, Object> d = doc(r);
            assertEquals(3, census(d, "note", "current"));
            assertEquals(1, census(d, "note", "pending"), "a reserved version is pending in place");
            assertEquals(4, census(d, "blob", "current"));
            assertEquals(3L, byKey(d, "note").values().stream().mapToLong(Long::longValue).sum(),
                    "the reserved value is under no key");
            assertEquals(3, sample(d, "note", "decrypted"));
            assertEquals(1, sample(d, "note", "not_current"));
            assertEquals("in place", part(d, "note", "shape").get("verified"));
            assertEquals(true, part(d, "note", "shape").get("stated"));

            // Two columns: a target holding bytes no run wrote is anomalous.
            h.exec("INSERT INTO bf_ledger (id, version, email, emailLegacy, status) VALUES "
                    + "(9, 0, ?, ?, 'a')", RESERVED, email(9));
            BackfillHarness.Result a = ledger(h, "--source", "email=emailLegacy", "--columns",
                    "email");
            ok(a);
            assertEquals(1, census(doc(a), "email", "anomalous"));
            assertEquals(1, sample(doc(a), "email", "not_current"));
        }
    }

    // --- BF-15k: the census by key and suite -----------------------------------------------

    @Test
    void bf15kTheCensusCountsCurrentValuesBySuiteAndKeyAndAStaleSuiteFailsToDecrypt() {
        BackfillRotateTest.Versions keys = new BackfillRotateTest.Versions();
        try (BackfillHarness h = BackfillRotateTest.harness(keys)) {
            seed(h, keys, 1, 3, OLD);
            seed(h, keys, 4, 5, NEW);
            try (Session s = h.app.withOptions().tenantIdentifier((Object) "t1").openSession()) {
                s.beginTransaction();
                s.find(Tenanted.class, 1L).secret = "secret 1 " + "x".repeat(300);
                s.getTransaction().commit();
            }
            // As BF-11's stale-suite envelope: a write-key envelope whose header names 0xFF02.
            byte[] stale = h.bytes("bf_tenanted", "secret", 1).clone();
            stale[1] = (byte) 0xFF;
            stale[2] = 0x02;
            HeaderFields header = Fieldseal.readHeader(stale).orElseThrow();
            assertEquals(0xFF02, header.suiteId());
            h.exec("UPDATE bf_tenanted SET secret = ? WHERE id = 1", stale);
            byte[] reserved = new byte[121];
            reserved[0] = 0x02;
            java.util.Arrays.fill(reserved, 1, reserved.length, (byte) 9);
            plant(h, 6, "t2", reserved, reserved);

            BackfillHarness.Result r = verify(h, "Tenanted", "--tenant", "tenant", "--in-place",
                    "plain,secret");
            failsWith(r, "verify's sample found 0 mismatch(es) and 1 failure(s).");
            Map<String, Object> d = doc(r);
            // Row 1's update wrote its plain value again too, under the write key.
            assertEquals(Map.of("ff01/" + hex(OLD), 2L, "ff01/" + hex(NEW), 3L),
                    byKey(d, "plain"));
            assertEquals(Map.of("ff01/" + hex(OLD), 2L, "ff01/" + hex(NEW), 2L,
                    "ff02/" + hex(NEW), 1L), byKey(d, "secret"));
            for (String a : List.of("plain", "secret")) {
                assertEquals(5, census(d, a, "current"));
                assertEquals(1, census(d, a, "pending"), "a reserved version is under no key");
                assertEquals(1, sample(d, a, "not_current"));
            }
            assertEquals(5, sample(d, "plain", "decrypted"));
            assertEquals(4, sample(d, "secret", "decrypted"));
            assertEquals(Map.of("SUITE_NOT_ALLOWED", 1L), failed(d, "secret"));
            assertTrue(r.out().contains("    current under suite_id ff02 key_id " + hex(NEW)
                    + ": 1"), r.all());
            assertTrue(r.out().contains("    failed with SUITE_NOT_ALLOWED: 1"), r.all());
        }
    }

    // --- BF-16 ---------------------------------------------------------------------------------

    @Test
    void bf16NothingSensitiveInTheReport() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            String bad = "secret-not-a-number";
            legacy(h, 1, 6);
            plain(h, 7, 8);
            init(h);
            ok(h.run(h.setup(), two()));
            ok(h.run(h.permissive(), inPlace()));
            h.exec("UPDATE bf_ledger SET ageLegacy = ? WHERE id = 2", bad);
            h.exec("UPDATE bf_ledger SET emailLegacy = ? WHERE id = 3", "Mismatch3@Example.com");
            List<String> out = new ArrayList<>();
            for (BackfillHarness.Result r : List.of(ledger(h, TWO),
                    ledger(h, "--columns", "note,blob", "--in-place", "note,blob"),
                    ledger(h))) {
                out.addAll(r.out());
                out.addAll(r.err());
            }
            String text = String.join("\n", out).toLowerCase();
            List<String> needles = new ArrayList<>(List.of(bad, "mismatch3@example.com"));
            for (long i = 1; i <= 8; i++) {
                needles.add(email(i));
                needles.add(note(i));
            }
            for (Object[] row : h.query("SELECT email, emailIndex, age, note, blob FROM bf_ledger")) {
                for (Object v : row) {
                    if (v instanceof byte[] b && b.length >= 4) {
                        needles.add(HexFormat.of().formatHex(b));
                        needles.add(Base64.getEncoder().encodeToString(b));
                    }
                }
            }
            for (String n : needles) {
                assertFalse(text.contains(n.toLowerCase()), "leaked: " + n);
            }
        }
    }

    // --- BF-59: a row no run reached ---------------------------------------------------------

    @Test
    void bf59ARowNoRunReachedIsPendingInTwoColumnsNotNull() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 4);
            init(h);
            BackfillHarness.Result r = ledger(h, "--source", "email=emailLegacy", "--columns",
                    "email");
            ok(r);
            Map<String, Object> d = doc(r);
            assertEquals(4, census(d, "email", "pending"));
            assertEquals(0, census(d, "email", "null"));
            assertEquals(4, sample(d, "email", "null"), "nothing to decrypt");
            assertEquals(0, sample(d, "email", "mismatched"));
            notReady(r);
            failsWith(ledger(h, "--source", "email=emailLegacy", "--columns", "email",
                    "--gate", "strict"), "verify --gate strict");

            // The same rows with the shape not stated: verified in place, the NULL targets
            // count as null, and the gate is not determinable.
            BackfillHarness.Result u = ledger(h, "--columns", "email");
            ok(u);
            assertEquals(4, census(doc(u), "email", "null"));
            assertEquals(false, part(doc(u), "email", "shape").get("determinable"));
            assertTrue(u.all().contains("the strict switch is NOT DETERMINABLE for email"),
                    u.all());
            failsWith(ledger(h, "--columns", "email", "--gate", "strict"),
                    "verify --gate strict");

            ok(h.run(h.setup(), two()));
            legacy(h, 5, 5);
            BackfillHarness.Result a = ledger(h, "--source", "email=emailLegacy", "--columns",
                    "email");
            ok(a);
            assertEquals(4, census(doc(a), "email", "current"));
            assertEquals(1, census(doc(a), "email", "pending"));
            notReady(a);
        }
    }

    // --- BF-60: the legacy value as the write path converts it --------------------------------

    @Test
    void bf60ALegacyValueOfAnotherTypeComparesAndAnUnconvertibleOneIsAFailure() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            String bad = "secret-not-a-number";
            legacy(h, 1, 4);
            init(h);
            ok(h.run(h.setup(), two()));
            // ageLegacy is text: "21" converts to the integer the target holds.
            String[] age = {"--source", "age=ageLegacy", "--columns", "age"};
            BackfillHarness.Result r = ledger(h, age);
            ok(r);
            assertEquals(4, sample(doc(r), "age", "compared"));
            assertEquals(0, sample(doc(r), "age", "mismatched"));

            h.exec("UPDATE bf_ledger SET ageLegacy = ? WHERE id = 3", bad);
            BackfillHarness.Result f = ledger(h, age);
            failsWith(f, "verify's sample found 0 mismatch(es) and 1 failure(s).");
            Map<String, Object> d = doc(f);
            assertEquals(Map.of("RENDERING_REFUSED", 1L), failed(d, "age"));
            assertEquals(0, sample(d, "age", "mismatched"), "a failure, not a mismatch");
            assertEquals(3, sample(d, "age", "compared"));
            assertFalse(f.all().contains(bad), "BF-16");
        }
    }

    // --- BF-68: a legacy value the read could change -----------------------------------------

    /**
     * BF-68's verify half, on both legs (PROCEDURE §6.3 step 1, §8; #445, #454). After a clean
     * run, text with a fraction planted in a sampled row's ageMistyped, an Integer attribute over
     * a varchar column: H2's read refuses it and pgjdbc reads its integer part with no error.
     * {@code verify --source age=ageMistyped} warns at start and counts every sampled value of
     * the column as a RENDERING_REFUSED failure, the planted one included, compares none, and
     * finds no mismatch; the same sample over the supported path, ageLegacy, compares each row.
     */
    @Test
    void bf68ALegacyValueTheReadCouldChangePlantedInTheSampleIsAFailureNotAComparison() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            String planted = BackfillEncryptTest.FRACTION;
            BackfillEncryptTest.mistyped(h, 1, 4);
            init(h);
            ok(h.run(h.setup(), two()));
            BackfillHarness.Result clean = ledger(h, "--source", "age=ageLegacy", "--columns",
                    "age");
            ok(clean);
            assertEquals(4, sample(doc(clean), "age", "compared"));
            assertEquals(0, sample(doc(clean), "age", "mismatched"));

            h.exec("UPDATE bf_ledger SET ageMistyped = ? WHERE id = 3", planted);
            assertEquals(BackfillEncryptTest.PG ? null : "22018",
                    BackfillEncryptTest.ageMistypedReadState(h, 3));
            BackfillHarness.Result f = ledger(h, "--source", "age=ageMistyped", "--columns",
                    "age");
            failsWith(f, "verify's sample found 0 mismatch(es) and 4 failure(s).");
            assertEquals(1, f.out().stream().filter(l -> l.startsWith(
                    BackfillEncryptTest.MISTYPED_WARNING)).count(), f.all());
            Map<String, Object> d = doc(f);
            assertEquals(Map.of("RENDERING_REFUSED", 4L), failed(d, "age"));
            assertEquals(0, sample(d, "age", "mismatched"), "a failure, not a mismatch");
            assertEquals(0, sample(d, "age", "compared"), "no value of the column is compared");
            assertFalse(f.all().contains(planted), "BF-16: the value appears in no output");
            assertFalse(clean.all().contains(planted));
        }
    }

    // --- BF-61: the sample reads a row after the pass, in one statement ---------------------

    @Test
    void bf61AnApplicationWriteAfterThePassIsReadWholeAndADeletedRowIsGone() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 4);
            init(h);
            ok(h.run(h.setup(), two()));
            h.afterVerifyPass = () -> {
                h.app.inTransaction(s -> {
                    Ledger l = s.find(Ledger.class, 2L);
                    l.email = "Changed2@Example.com";
                    l.emailLegacy = "Changed2@Example.com";
                });
                h.exec("DELETE FROM bf_ledger WHERE id = 4");
            };
            BackfillHarness.Result r = ledger(h, TWO);
            ok(r);
            Map<String, Object> d = doc(r);
            assertEquals(4L, ((Number) d.get("rows_scanned")).longValue());
            assertEquals(1L, ((Number) ((Map<?, ?>) d.get("sample")).get("rows_gone"))
                    .longValue());
            assertEquals(3, sample(d, "email", "compared"));
            assertEquals(0, sample(d, "email", "mismatched"));
            assertTrue(r.all().contains("1 sampled row(s) were deleted before the sample read them "
                    + "again"), r.all());
        }
    }

    // --- BF-62: the exit statuses ------------------------------------------------------------

    @Test
    void bf62TheDefaultExitIsTheSamplesAndTheStrictGateIsEverythingVerifyCanSee() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 3);
            init(h);
            ok(h.run(h.setup(), two()));
            String[] strict = BackfillHarness.with(TWO, "--gate", "strict");
            ok(ledger(h, TWO));
            BackfillHarness.Result s = ledger(h, strict);
            ok(s);
            saysWhereTheThirdInputComesFrom(s);

            // Pending in the census: the default exit stays 0, the gate does not.
            legacy(h, 4, 4);
            ok(ledger(h, TWO));
            failsWith(ledger(h, strict), "verify --gate strict");
            ok(h.run(h.setup(), two()));
            ok(ledger(h, strict));

            // A failure in the sample: both non-zero.
            h.exec("UPDATE bf_ledger SET ageLegacy = 'secret-not-a-number' WHERE id = 1");
            failsWith(ledger(h, TWO), "verify's sample found 0 mismatch(es) and 1 failure(s).");
            failsWith(ledger(h, strict), "verify --gate strict");
        }
    }

    // --- BF-63: the shape ----------------------------------------------------------------------

    @Test
    void bf63WithNoStateTablesTheShapeIsComparedWithNothingAndNothingIsCreated() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            plain(h, 1, 3);
            init(h);
            ok(h.run(h.permissive(), inPlace()));
            dropStateTables(h);
            String[] notes = {"--columns", "note,blob", "--in-place", "note,blob", "--gate",
                "strict"};
            BackfillHarness.Result r = ledger(h, notes);
            ok(r);
            assertTrue(r.out().contains(BackfillVerify.NO_STATE_TABLES), r.all());
            assertEquals(false, doc(r).get("state_tables"));
            assertEquals(true, doc(r).get("strict_gate"));
            for (String t : List.of(BackfillHarness.RUNS, BackfillHarness.FAILURES,
                    BackfillHarness.COLUMNS)) {
                assertFalse(stateTableExists(h, t), t + " was created");
            }

            // Some of the tables: refused, naming init.
            init(h);
            h.exec("DROP TABLE " + BackfillHarness.FAILURES);
            refused(ledger(h, notes), BackfillHarness.FAILURES, "`init`");
        }
    }

    @Test
    void bf63AColumnVerifiedInPlaceThatTheLatestEncryptRunGaveALegacyColumnIsNotDeterminable() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 3);
            init(h);
            // init with no run: nothing to compare with, and a stated shape is determinable.
            ok(ledger(h, "--columns", "email", "--in-place", "email"));
            assertEquals(true, part(doc(ledger(h, "--columns", "email", "--in-place", "email")),
                    "email", "shape").get("determinable"));

            String a = h.run(h.setup(), two()).runId();
            for (String[] args : List.of(new String[] {"--columns", "email"},
                    new String[] {"--columns", "email", "--in-place", "email"})) {
                BackfillHarness.Result r = ledger(h, args);
                ok(r);
                Map<String, Object> shape = part(doc(r), "email", "shape");
                assertEquals("emailLegacy", shape.get("recorded_source"));
                assertEquals(false, shape.get("determinable"));
                assertTrue(r.out().stream().anyMatch(l -> l.startsWith("WARNING: column email "
                        + "was verified in place") && l.contains("legacy column emailLegacy")),
                        r.all());
                failsWith(ledger(h, BackfillHarness.with(args, "--gate", "strict")),
                        "verify --gate strict");
            }
            // Naming the legacy column: no warning.
            BackfillHarness.Result named = ledger(h, "--source", "email=emailLegacy",
                    "--columns", "email", "--gate", "strict");
            ok(named);
            assertFalse(named.all().contains("WARNING"), named.all());

            // A later run that covers another column says nothing about this one.
            plain(h, 10, 10);
            ok(h.run(h.permissive(), inPlace()));
            BackfillHarness.Result other = ledger(h, "--columns", "email,note", "--in-place",
                    "email,note");
            assertEquals("emailLegacy", part(doc(other), "email", "shape").get("recorded_source"));
            assertNull(part(doc(other), "note", "shape").get("recorded_source"));
            assertEquals(true, part(doc(other), "note", "shape").get("determinable"));

            // A later run over email that recorded no legacy column: the latest decides...
            String b = h.run(h.setup(), two()).runId();
            h.rewriteConfig(b, d -> BackfillHarness.columnOf(d, BackfillEncryptTest.EMAIL)
                    .put("source", null));
            h.exec("UPDATE " + BackfillHarness.RUNS + " SET started_at = ? WHERE run_id = ?",
                    "2099-01-01T00:00:00Z", b);
            BackfillHarness.Result latest = ledger(h, "--columns", "email", "--in-place", "email");
            assertNull(part(doc(latest), "email", "shape").get("recorded_source"), latest.all());
            assertEquals(true, part(doc(latest), "email", "shape").get("determinable"));

            // ...and where two share the latest started_at, both count.
            Object startedA = h.one("SELECT started_at FROM " + BackfillHarness.RUNS
                    + " WHERE run_id = ?", a);
            h.exec("UPDATE " + BackfillHarness.RUNS + " SET started_at = ? WHERE run_id = ?",
                    startedA, b);
            BackfillHarness.Result tie = ledger(h, "--columns", "email", "--in-place", "email");
            assertEquals("emailLegacy", part(doc(tie), "email", "shape").get("recorded_source"));

            // The same tie with the two runs' sources swapped, so that whichever of the two the
            // run_id order puts first, one of the two cases has the source-less run first.
            Object[] source = new Object[1];
            h.rewriteConfig(a, d -> source[0] = BackfillHarness.columnOf(d,
                    BackfillEncryptTest.EMAIL).put("source", null));
            assertNotNull(source[0]);
            h.rewriteConfig(b, d -> BackfillHarness.columnOf(d, BackfillEncryptTest.EMAIL)
                    .put("source", source[0]));
            BackfillHarness.Result swapped = ledger(h, "--columns", "email", "--in-place", "email");
            assertEquals("emailLegacy",
                    part(doc(swapped), "email", "shape").get("recorded_source"), swapped.all());
        }
    }

    // --- pacing (§5.3) ------------------------------------------------------------------------

    @Test
    void theCensusIsPacedByRowsPerSecond() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 30);
            init(h);
            ok(h.run(h.setup(), two()));
            double start = h.now;
            BackfillHarness.Result r = ledger(h, BackfillHarness.with(TWO, "--sample", "1",
                    "--rows-per-second", "10", "--batch-size", "5"));
            ok(r);
            assertEquals(30L, ((Number) doc(r).get("rows_scanned")).longValue());
            // Seven selects of five rows' tokens each, one batch of burst: 30 rows at 10 a second.
            // The one sampled row's token adds a tenth of a second.
            double elapsed = h.now - start;
            assertTrue(elapsed >= 3.0 - 1e-6 && elapsed <= 3.1 + 1e-6, "elapsed " + elapsed);
        }
    }

    @Test
    void eachSampledRowIsPacedByRowsPerSecond() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 30);
            init(h);
            ok(h.run(h.setup(), two()));
            double start = h.now;
            // One select of the census takes the whole burst; the 30 sampled rows then take one
            // token each, at 10 a second.
            BackfillHarness.Result r = ledger(h, BackfillHarness.with(TWO, "--sample", "30",
                    "--rows-per-second", "10", "--batch-size", "100"));
            ok(r);
            assertEquals(30, sample(doc(r), "email", "decrypted"));
            double elapsed = h.now - start;
            assertTrue(elapsed >= 3.0 - 1e-6 && elapsed <= 3.1 + 1e-6, "elapsed " + elapsed);
        }
    }

    @Test
    void verifysTransactionsAreMarkedReadOnlyAndARunsAreNot() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            boolean postgres = TestSupport.db().equals("postgres");
            BackfillDb db = new BackfillDb(h.app, null, postgres);
            assertEquals(false, db.inTransaction((c, s) -> c.isReadOnly()));
            if (!postgres) {
                return; // H2 takes setReadOnly as a hint and reports false.
            }
            assertEquals(true, db.inReadOnlyTransaction((c, s) -> c.isReadOnly()));
            // A write inside one is refused by the database (SQLState 25006), and the next
            // transaction on the pool's connection is no longer read-only.
            BackfillDbError e = org.junit.jupiter.api.Assertions.assertThrows(
                    BackfillDbError.class, () -> db.inReadOnlyTransaction((c, s) -> {
                        try (var st = c.createStatement()) {
                            return st.executeUpdate("UPDATE bf_ledger SET id = id");
                        }
                    }));
            assertEquals("25006", e.sqlState());
            assertEquals(false, db.inTransaction((c, s) -> c.isReadOnly()));
        }
    }

    @Test
    void aSourceNamedTwiceForOneAttributeIsRefused() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 2);
            init(h);
            refused(ledger(h, "--source", "email=emailLegacy", "--source", "email=ageLegacy"),
                    "--source names email twice");
            refused(h.run(h.setup(), "encrypt", "Ledger", "--source", "email=emailLegacy",
                    "--source", "email=emailLegacy"), "--source names email twice");
            assertEquals(0, h.runs());
        }
    }

    // --- refusals and the tenant -------------------------------------------------------------

    @Test
    void verifyRefusesAClientThatCanWriteAndABadSampleOrGate() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 2);
            init(h);
            refused(h.run(h.setup(), "verify", "Ledger"), "verify runs under a `readonly` client");
            refused(h.run(h.permissive(), "verify", "Ledger"),
                    "verify runs under a `readonly` client");
            refused(ledger(h, "--sample", "0"), "--sample must be");
            refused(ledger(h, "--sample", "ten"), "--sample must be");
            refused(ledger(h, "--gate", "loose"), "--gate takes `strict`");
            BackfillHarness.Result one = ledger(h, BackfillHarness.with(TWO, "--sample", "1"));
            ok(one);
            assertEquals(1L, ((Number) ((Map<?, ?>) doc(one).get("sample")).get("rows_sampled"))
                    .longValue());
        }
    }

    @Test
    void theSampleDecryptsUnderEachRowsTenantAndAMissingTenantOrARefusedConversionIsAFailure() {
        try (BackfillHarness h = new BackfillHarness(Converted.class)) {
            String ins = "INSERT INTO bf_converted (id, tenant, codeLegacy) VALUES (?, ?, ?)";
            for (long i = 1; i <= 4; i++) {
                h.exec(ins, i, i % 2 == 0 ? "t2" : "t1", "code " + i);
            }
            init(h);
            ok(h.run(h.setup(), "encrypt", "Converted", "--source", "code=codeLegacy",
                    "--tenant", "tenant", BackfillEncryptTest.ACK));
            refused(verify(h, "Converted", "--source", "code=codeLegacy"), "tenant");
            String[] args = {"--source", "code=codeLegacy", "--tenant", "tenant"};
            BackfillHarness.Result r = verify(h, "Converted", args);
            ok(r);
            assertEquals(4, sample(doc(r), "code", "decrypted"));
            assertEquals(0, sample(doc(r), "code", "mismatched"));

            h.exec("UPDATE bf_converted SET codeLegacy = 'bad value' WHERE id = 2");
            h.exec("UPDATE bf_converted SET tenant = NULL WHERE id = 3");
            BackfillHarness.Result f = verify(h, "Converted", args);
            failsWith(f, "verify's sample found 0 mismatch(es) and 2 failure(s).");
            assertEquals(Map.of("RENDERING_REFUSED", 1L, "CONTEXT_UNAVAILABLE", 1L),
                    failed(doc(f), "code"));
            assertFalse(f.all().contains("bad value"), "BF-16");
        }
    }
}
