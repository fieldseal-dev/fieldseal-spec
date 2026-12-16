package dev.fieldseal.hibernate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.hibernate.fixture.Ledger;
import dev.fieldseal.hibernate.fixture.Moment;
import dev.fieldseal.hibernate.fixture.Patient;
import dev.fieldseal.hibernate.fixture.Stamp;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.Test;

/**
 * The {@code encrypt} job's data scenarios (tools/backfill/PROCEDURE.md §10; docs/29 §11.7): each
 * test cites the scenario it proves. The schema comes from the application's own session factory,
 * and the frontend runs over the same database at {@code none}, as a deployment runs it.
 */
class BackfillEncryptTest {
    static final String EMAIL = "018f3c2e7a1b7c3d8e4f0000000000d1";
    static final String AGE = "018f3c2e7a1b7c3d8e4f0000000000d2";
    static final String NOTE = "018f3c2e7a1b7c3d8e4f0000000000d3";
    static final String BLOB = "018f3c2e7a1b7c3d8e4f0000000000d4";
    static final String ACK = "--acknowledge-preexisting-backups";
    static final boolean PG = TestSupport.db().equals("postgres");
    static final byte[] RESERVED = reserved();

    private static byte[] reserved() {
        byte[] b = new byte[121];
        b[0] = 0x02;
        java.util.Arrays.fill(b, 1, b.length, (byte) 7);
        return b;
    }

    static String[] two(String... more) {
        return BackfillHarness.with(new String[] {"encrypt", "Ledger", "--source",
            "email=emailLegacy", "--source", "age=ageLegacy", ACK}, more);
    }

    static String[] inPlace(String... more) {
        String[] a = {"encrypt", "Ledger", "--in-place", "note,blob", ACK};
        if (PG) {
            a = BackfillHarness.with(a, "--acknowledge-in-place-conversion");
        }
        return BackfillHarness.with(a, more);
    }

    static String email(long i) {
        return "User" + i + "@Example.com";
    }

    static int age(long i) {
        return (int) (20 + i);
    }

    static String note(long i) {
        return "note " + i + " café";
    }

    static byte[] blob(long i) {
        return new byte[] {(byte) i, 0, 1, (byte) 0xFF};
    }

    /** Legacy rows for the two-column shape: every target NULL. */
    static void legacy(BackfillHarness h, long from, long to) {
        for (long i = from; i <= to; i++) {
            h.exec("INSERT INTO bf_ledger (id, version, emailLegacy, ageLegacy, status) VALUES "
                    + "(?, 0, ?, ?, 'active')", i, email(i), String.valueOf(age(i)));
        }
    }

    /** Rows for the in-place shape: the note's UTF-8 bytes and the blob, in their own columns. */
    static void plain(BackfillHarness h, long from, long to) {
        for (long i = from; i <= to; i++) {
            h.exec("INSERT INTO bf_ledger (id, version, note, blob, status) VALUES (?, 0, ?, ?, "
                    + "'active')", i, note(i).getBytes(StandardCharsets.UTF_8), blob(i));
        }
    }

    static Ledger load(BackfillHarness h, long id) {
        return h.app.fromTransaction(s -> s.find(Ledger.class, id));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> report(BackfillHarness.Result r) {
        return (Map<String, Object>) BackfillJson.parse(r.json());
    }

    static long num(Map<String, Object> m, String key) {
        return ((Number) m.get(key)).longValue();
    }

    @SuppressWarnings("unchecked")
    static long column(Map<String, Object> report, String uuid, String count) {
        return num((Map<String, Object>) ((Map<String, Object>) report.get("columns")).get(uuid),
                count);
    }

    static void ok(BackfillHarness.Result r) {
        assertEquals(0, r.exit(), r.all());
    }

    static void init(BackfillHarness h) {
        ok(h.run(h.setup(), "init"));
    }

    static Fieldseal client() {
        return TestSupport.independentClient();
    }

    static List<Long> ids(BackfillHarness h, String where) {
        List<Long> out = new ArrayList<>();
        for (Object[] r : h.query("SELECT id FROM bf_ledger WHERE " + where + " ORDER BY id")) {
            out.add(((Number) r[0]).longValue());
        }
        return out;
    }

    static List<Long> found(BackfillHarness h, String email) {
        return h.app.fromTransaction(s -> FieldsealQueries.of(s, Ledger.class)
                .whereIndex("emailIndex", email).list()).stream().map(l -> l.id).toList();
    }

    // --- BF-01, BF-02, BF-03, BF-04 ----------------------------------------------------------

    @Test
    void bf01EncryptFreshTableTwoColumns() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 25);
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), two("--batch-size", "4"));
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(true, rep.get("fully_converted"));
            assertEquals(50, num(rep, "values_written"));
            assertEquals(0, num(rep, "values_failed") + num(rep, "values_anomalous"));
            // The census: nothing pending.
            assertEquals(List.of(), ids(h, "(email IS NULL AND emailLegacy IS NOT NULL) OR (age IS "
                    + "NULL AND ageLegacy IS NOT NULL) OR emailIndex IS NULL"));
            Fieldseal c = client();
            for (long i = 1; i <= 25; i++) {
                Ledger l = load(h, i);
                assertEquals(email(i), l.email);
                assertEquals(age(i), l.age);
                assertEquals(1L, l.version, "both columns in one statement, the version once");
                assertTrue(c.isCiphertext(h.bytes("bf_ledger", "email", i)));
                assertEquals(List.of(i), found(h, email(i).toLowerCase()));
            }
        }
    }

    @Test
    void bf01EncryptFreshTableInPlace() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            plain(h, 1, 12);
            init(h);
            BackfillHarness.Result r = h.run(h.permissive(), inPlace("--batch-size", "5"));
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(24, num(rep, "values_written"));
            assertEquals(true, rep.get("fully_converted"));
            for (long i = 1; i <= 12; i++) {
                Ledger l = load(h, i);
                assertEquals(note(i), l.note);
                assertArrayEquals(blob(i), l.blob);
                assertEquals(1L, l.version);
            }
        }
    }

    @Test
    void bf02KillBetweenBatchesThenResume() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 20);
            init(h);
            h.betweenBatches = seq -> {
                if (seq == 3) {
                    throw new BackfillHarness.Kill();
                }
            };
            String id = new BackfillHarness.Result(0, h.killed(h.setup(), two("--batch-size",
                    "4")), List.of()).runId();
            h.betweenBatches = null;
            assertEquals("running", h.runRow(id).get("status"));
            List<Long> done = ids(h, "email IS NOT NULL");
            assertFalse(done.isEmpty());
            assertTrue(done.size() < 20);
            Map<Long, List<Object>> before = h.snapshot("bf_ledger");
            BackfillHarness.Result r = h.run(h.setup(), "resume", id, "--batch-size", "4");
            ok(r);
            assertTrue(r.out().get(0).contains(", resumed, "), r.all());
            for (long k : done) {
                assertEquals(before.get(k), h.snapshot("bf_ledger").get(k), "row " + k);
            }
            assertEquals("complete", h.runRow(id).get("status"));
            assertEquals(40, h.runCount(id, "values_written"));
            for (long i = 1; i <= 20; i++) {
                assertEquals(email(i), load(h, i).email);
                assertEquals(age(i), load(h, i).age);
                assertEquals(List.of(i), found(h, email(i)));
            }
        }
    }

    @Test
    void bf03KillInsideBatchBeforeCommit() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            AtomicReference<Map<String, Object>> after1 = new AtomicReference<>();
            AtomicReference<String> run = new AtomicReference<>();
            h.betweenBatches = seq -> {
                if (seq == 1) {
                    String id = (String) h.query("SELECT run_id FROM " + BackfillHarness.RUNS)
                            .get(0)[0];
                    run.set(id);
                    after1.set(h.runRow(id));
                }
            };
            h.beforeCommit = (seq, c) -> {
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            h.killed(h.setup(), two());
            List<List<String>> second = h.selected.get(1);
            assertFalse(second.isEmpty());
            for (List<String> key : second) {
                Object[] row = h.query("SELECT email, emailIndex, age FROM bf_ledger WHERE id = ?",
                        Long.parseLong(key.get(0))).get(0);
                assertNull(row[0]);
                assertNull(row[1]);
                assertNull(row[2]);
            }
            Map<String, Object> now = h.runRow(run.get());
            assertEquals(after1.get().get("batch_seq"), now.get("batch_seq"));
            assertEquals(after1.get().get("cursor_value"), now.get("cursor_value"));
            assertEquals(after1.get().get("values_written"), now.get("values_written"));
        }
    }

    @Test
    void bf04NewRunOverCompletedTableWritesNothing() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 9);
            init(h);
            ok(h.run(h.setup(), two()));
            Map<Long, List<Object>> before = h.snapshot("bf_ledger");
            BackfillHarness.Result r = h.run(h.setup(), two());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(0, num(rep, "values_written"));
            assertEquals(18, num(rep, "values_current"));
            assertEquals(before, h.snapshot("bf_ledger"));
        }
    }

    // --- BF-07, and docs/29 §11.4 item 3's stale session ---------------------------------------

    /** BF-07 runs on Patient, which has no @Version (docs/29 §11.7). */
    @Test
    void bf07ApplicationUpdatesARowTheBatchSelected() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Patient.class)) {
            List<UUID> ids = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                UUID id = UUID.randomUUID();
                ids.add(id);
                h.exec("INSERT INTO Patient (id, email, note, status) VALUES (?, ?, ?, 'a')", id,
                        ("p" + i + "@example.com").getBytes(StandardCharsets.UTF_8),
                        ("n" + i).getBytes(StandardCharsets.UTF_8));
            }
            init(h);
            Map<String, Object> s = h.settings(dev.fieldseal.core.ReadMode.PERMISSIVE);
            try (SessionFactory permissive = TestSupport.build(new java.util.HashMap<>(s),
                    Patient.class)) {
                AtomicReference<CompletableFuture<Void>> app = new AtomicReference<>();
                AtomicReference<UUID> target = new AtomicReference<>();
                h.afterSelect = keys -> {
                    if (app.get() != null || keys.size() < 1) {
                        return;
                    }
                    UUID id = UUID.fromString(keys.get(keys.size() - 1).get(0));
                    target.set(id);
                    app.set(CompletableFuture.runAsync(() -> permissive.inTransaction(session -> {
                        Patient p = session.find(Patient.class, id);
                        p.email = "changed@example.com";
                    })));
                    try {
                        Thread.sleep(300);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                };
                String[] args = {"encrypt", "Patient", "--in-place", "email,note", ACK};
                if (PG) {
                    args = BackfillHarness.with(args, "--acknowledge-in-place-conversion");
                }
                ok(h.run(h.permissive(), args));
                app.get().get(30, TimeUnit.SECONDS);
                Patient p = h.app.fromTransaction(session -> session.find(Patient.class,
                        target.get()));
                assertEquals("changed@example.com", p.email, "the application's update is kept");
                byte[] stored = (byte[]) h.one("SELECT email FROM Patient WHERE id = ?",
                        target.get());
                assertTrue(client().isCiphertext(stored));
            }
        }
    }

    /**
     * docs/29 §11.4 item 3: a session that loaded the row before the backfill and flushes after
     * it. On a numeric and a timestamp {@code @Version} the flush fails with the optimistic-lock
     * error, the row keeps its envelope, and a retried write keeps the application's value,
     * encrypted. With no {@code @Version} the flush writes back its NULL target: the window the
     * design names, pinned so that a change to it goes red.
     */
    @Test
    void staleSessionOverNumericVersionFailsAndRetries() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            h.app.inTransaction(s -> {
                Ledger l = new Ledger();
                l.id = 1L;
                l.emailLegacy = email(1);
                l.ageLegacy = String.valueOf(age(1));
                l.status = "a";
                s.persist(l);
            });
            init(h);
            try (Session stale = h.app.openSession()) {
                Ledger l = stale.find(Ledger.class, 1L);
                assertNull(l.email);
                ok(h.run(h.setup(), two()));
                byte[] envelope = h.bytes("bf_ledger", "email", 1);
                stale.beginTransaction();
                l.status = "b";
                RuntimeException e = assertThrows(RuntimeException.class,
                        () -> stale.getTransaction().commit());
                assertTrue(TestSupport.causeOf(e, jakarta.persistence.OptimisticLockException.class)
                        != null || TestSupport.causeOf(e, org.hibernate.StaleStateException.class)
                                != null, e.toString());
                assertArrayEquals(envelope, h.bytes("bf_ledger", "email", 1));
            }
            h.app.inTransaction(s -> s.find(Ledger.class, 1L).status = "b");
            Ledger l = load(h, 1);
            assertEquals("b", l.status);
            assertEquals(email(1), l.email);
            assertTrue(client().isCiphertext(h.bytes("bf_ledger", "email", 1)));
        }
    }

    @Test
    void staleSessionOverTimestampVersionFailsAndRetries() {
        try (BackfillHarness h = new BackfillHarness(Stamp.class)) {
            h.app.inTransaction(s -> {
                Stamp st = new Stamp();
                st.id = 1L;
                st.noteLegacy = "kept note";
                st.status = "a";
                s.persist(st);
            });
            init(h);
            Instant seeded = h.app.fromTransaction(s -> s.find(Stamp.class, 1L).version);
            try (Session stale = h.app.openSession()) {
                Stamp st = stale.find(Stamp.class, 1L);
                ok(h.run(h.setup(), "encrypt", "Stamp", "--source", "note=noteLegacy", ACK));
                Instant advanced = h.app.fromTransaction(s -> s.find(Stamp.class, 1L).version);
                assertTrue(advanced.isAfter(seeded), seeded + " then " + advanced);
                byte[] envelope = h.bytes("bf_stamp", "note", 1);
                stale.beginTransaction();
                st.status = "b";
                RuntimeException e = assertThrows(RuntimeException.class,
                        () -> stale.getTransaction().commit());
                assertTrue(TestSupport.causeOf(e, jakarta.persistence.OptimisticLockException.class)
                        != null || TestSupport.causeOf(e, org.hibernate.StaleStateException.class)
                                != null, e.toString());
                assertArrayEquals(envelope, h.bytes("bf_stamp", "note", 1));
            }
            h.app.inTransaction(s -> s.find(Stamp.class, 1L).status = "b");
            Stamp st = h.app.fromTransaction(s -> s.find(Stamp.class, 1L));
            assertEquals("kept note", st.note);
            assertEquals("b", st.status);
        }
    }

    @Test
    void staleSessionWithNoVersionWritesItsNullTargetBack() {
        try (BackfillHarness h = new BackfillHarness(Moment.class)) {
            Instant when = Instant.parse("2026-12-05T10:15:30.123456Z");
            h.app.inTransaction(s -> {
                Moment m = new Moment();
                m.id = 1L;
                m.atLegacy = when;
                s.persist(m);
            });
            init(h);
            try (Session stale = h.app.openSession()) {
                Moment m = stale.find(Moment.class, 1L);
                ok(h.run(h.setup(), "encrypt", "Moment", "--source", "at=atLegacy", ACK));
                assertNotNull(h.bytes("bf_moment", "at", 1));
                stale.beginTransaction();
                m.atLegacy = when.plusSeconds(1);
                stale.getTransaction().commit();
            }
            // The envelope is gone: the next run finds the row pending again (docs/29 §11.4).
            assertNull(h.bytes("bf_moment", "at", 1));
            BackfillHarness.Result again = h.run(h.setup(), "encrypt", "Moment", "--source",
                    "at=atLegacy", ACK);
            ok(again);
            assertEquals(1, num(report(again), "values_written"));
            assertEquals(when.plusSeconds(1), h.app.fromTransaction(s -> s.find(Moment.class,
                    1L)).at);
        }
    }

    // --- BF-08, BF-09, BF-60, BF-65, BF-68 -------------------------------------------------------

    @Test
    void bf08NullValuesInBothShapes() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 3);
            h.exec("INSERT INTO bf_ledger (id, version, status) VALUES (4, 0, 'a')");
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), two());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(2, num(rep, "values_null"));
            assertEquals(1, column(rep, EMAIL, "values_null"));
            assertEquals(1, column(rep, AGE, "values_null"));
            Object[] row = h.query("SELECT email, emailIndex, age FROM bf_ledger WHERE id = 4")
                    .get(0);
            assertNull(row[0]);
            assertNull(row[1]);
            assertNull(row[2]);

            // In place: a NULL note and blob stay NULL.
            h.exec("INSERT INTO bf_ledger (id, version, note, status) VALUES (5, 0, ?, 'a')",
                    note(5).getBytes(StandardCharsets.UTF_8));
            BackfillHarness.Result p = h.run(h.permissive(), inPlace());
            ok(p);
            Map<String, Object> in = report(p);
            assertEquals(1, column(in, NOTE, "values_written"));
            assertEquals(4, column(in, NOTE, "values_null"));
            assertEquals(5, column(in, BLOB, "values_null"));
            assertNull(h.bytes("bf_ledger", "blob", 5));
        }
    }

    @Test
    void bf09ReservedVersionValueInPlaceFails() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            plain(h, 1, 3);
            h.exec("UPDATE bf_ledger SET note = ? WHERE id = 2", RESERVED);
            init(h);
            BackfillHarness.Result r = h.run(h.permissive(), inPlace());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(1, num(rep, "values_failed"));
            assertEquals(false, rep.get("fully_converted"));
            assertEquals(Map.of("UNKNOWN_FORMAT_VERSION", 1L), rep.get("failures_by_code"));
            assertTrue(r.out().contains(BackfillReport.NOT_CONVERTED), r.all());
            assertArrayEquals(RESERVED, h.bytes("bf_ledger", "note", 2));
            assertEquals(Map.of("[\"2\"]", "UNKNOWN_FORMAT_VERSION"),
                    h.failures(r.runId(), NOTE));
        }
    }

    /**
     * BF-60's encrypt half: an integer stored as text converts; "secret-not-a-number" is the
     * value's failure. The sentinel has letters outside [0-9a-f], so it cannot turn up inside
     * the run's random UUID or a hex digest and fail the BF-16 check by chance.
     */
    @Test
    void bf60LegacyValueOfAnotherTypeConvertsAndAnUnconvertibleOneFails() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            String bad = "secret-not-a-number";
            legacy(h, 1, 6);
            h.exec("UPDATE bf_ledger SET ageLegacy = ? WHERE id = 4", bad);
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Ledger", "--source",
                    "age=ageLegacy", ACK, "--batch-size", "2");
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(5, num(rep, "values_written"));
            assertEquals(Map.of("RENDERING_REFUSED", 1L), rep.get("failures_by_code"));
            assertNull(h.one("SELECT age FROM bf_ledger WHERE id = 4"));
            assertEquals(bad, h.one("SELECT ageLegacy FROM bf_ledger WHERE id = 4"));
            assertEquals(age(5), load(h, 5).age);
            assertFalse(r.all().contains(bad), "BF-16: the value appears in no output");
            assertFalse(h.stateText().contains(bad));
        }
    }

    /**
     * BF-68's legacy value: text with a fraction under ageMistyped, an Integer attribute mapped
     * over a varchar column (the shape of #454). H2's read refuses it; pgjdbc reads it as its
     * integer part with no error. Its dot keeps it out of the run's UUID and any hex digest, so
     * the leak checks cannot find it there by chance.
     */
    static final String FRACTION = "52817.3906";

    /** The start-time warning for ageMistyped, as far as it is the same on both legs. */
    static final String MISTYPED_WARNING = "warning: Ledger.ageMistyped is an Integer attribute "
            + "(JDBC INTEGER) mapped over the column ";

    /** Legacy rows whose ageMistyped holds the age as text, as ageLegacy does. */
    static void mistyped(BackfillHarness h, long from, long to) {
        legacy(h, from, to);
        h.exec("UPDATE bf_ledger SET ageMistyped = ageLegacy");
    }

    /**
     * The SQLState the ordinary read raises for one row's ageMistyped, or null when it reads the
     * value without an error. Hibernate's Integer extractor reads the column with {@code getInt}.
     */
    static String ageMistypedReadState(BackfillHarness h, long id) {
        return h.app.fromTransaction(s -> s.doReturningWork(c -> {
            try (java.sql.PreparedStatement ps = c.prepareStatement(
                    "SELECT ageMistyped FROM bf_ledger WHERE id = ?")) {
                ps.setLong(1, id);
                try (java.sql.ResultSet rs = ps.executeQuery()) {
                    assertTrue(rs.next());
                    try {
                        rs.getInt(1);
                        return null;
                    } catch (SQLException e) {
                        return e.getSQLState();
                    }
                }
            }
        }));
    }

    /**
     * BF-68's encrypt half, on both legs (PROCEDURE §6.3 step 1, §7.4; #445, #454). ageMistyped
     * is an Integer attribute over a varchar column: H2's read refuses text with a fraction
     * (SQLState 22018), and pgjdbc reads it as its integer part with no error, so a read across
     * the two types can return another value. The frontend finds the pair in the catalog before
     * any batch, warns once at start naming the attribute, the column and both types, and refuses
     * every non-NULL value of the column, the fraction and the plain integers alike, as
     * RENDERING_REFUSED in its own row and column, left as it was and never counted written; a
     * NULL stays NULL, and the row's email and every other value of the batch convert. The
     * supported path, a String over the same text (ageLegacy), then converts each plain integer.
     */
    @Test
    void bf68ALegacyValueTheReadCouldChangeIsRefusedInItsOwnRowAndColumnAndTheRestConverts() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            mistyped(h, 1, 6);
            h.exec("UPDATE bf_ledger SET ageMistyped = ? WHERE id = 3", FRACTION);
            h.exec("UPDATE bf_ledger SET ageMistyped = NULL WHERE id = 5");
            // The hazard itself: H2 refuses the read, Postgres returns another value.
            assertEquals(PG ? null : "22018", ageMistypedReadState(h, 3));
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Ledger", "--source",
                    "email=emailLegacy", "--source", "age=ageMistyped", ACK, "--batch-size", "3");
            ok(r);
            List<String> warnings = r.out().stream()
                    .filter(l -> l.startsWith("warning: Ledger.ageMistyped")).toList();
            assertEquals(1, warnings.size(), r.all());
            String w = warnings.get(0);
            assertTrue(w.startsWith(MISTYPED_WARNING + (PG ? "agemistyped" : "AGEMISTYPED")
                    + ", whose type in the database catalog is " + (PG ? "varchar"
                    : "CHARACTER VARYING") + " (VARCHAR)."), w);
            assertTrue(w.contains("RENDERING_REFUSED") && w.contains("Map the legacy attribute as a String, its column's own type"),
                    w);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(Map.of("RENDERING_REFUSED", 5L), rep.get("failures_by_code"));
            Map<String, String> refused = new java.util.TreeMap<>();
            for (long i : new long[] {1, 2, 3, 4, 6}) {
                refused.put("[\"" + i + "\"]", "RENDERING_REFUSED");
            }
            assertEquals(refused, new java.util.TreeMap<>(h.failures(r.runId(), AGE)));
            assertEquals(Map.of(), h.failures(r.runId(), EMAIL));
            assertEquals(0, column(rep, AGE, "values_written"));
            assertEquals(5, column(rep, AGE, "values_failed"));
            assertEquals(6, column(rep, EMAIL, "values_written"));
            assertEquals(0, column(rep, EMAIL, "values_failed"));
            assertEquals(0, h.count("SELECT COUNT(*) FROM bf_ledger WHERE age IS NOT NULL"),
                    "every value left as it was");
            assertEquals(FRACTION, h.one("SELECT ageMistyped FROM bf_ledger WHERE id = 3"));
            // The rows' other column converts. Read without the entity, whose load reads
            // ageMistyped and so raises H2's 22018.
            for (long i = 1; i <= 6; i++) {
                assertEquals(email(i), new String(client().decrypt(h.bytes("bf_ledger", "email",
                        i), dev.fieldseal.core.FieldContext.of(TestSupport.hex(
                                "018f3c2e7a1b7c3d8e4f0000000000d0"), TestSupport.hex(EMAIL))),
                        StandardCharsets.UTF_8));
                assertNotNull(h.one("SELECT emailIndex FROM bf_ledger WHERE id = ?", i));
            }
            assertFalse(r.all().contains(FRACTION), "BF-16: the value appears in no output");
            assertFalse(h.stateText().contains(FRACTION));

            // The supported path over the same text: each integer converts.
            h.exec("UPDATE bf_ledger SET ageMistyped = NULL");
            BackfillHarness.Result s = h.run(h.setup(), "encrypt", "Ledger", "--source",
                    "age=ageLegacy", ACK);
            ok(s);
            assertFalse(s.all().contains("warning: Ledger."), s.all());
            for (long i = 1; i <= 6; i++) {
                assertEquals(age(i), load(h, i).age);
            }
        }
    }

    @Test
    void bf65PendingValueBesideAnEnvelopeWritesItsIndexesOnly() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 6);
            init(h);
            // The age only: email stays pending.
            ok(h.run(h.setup(), "encrypt", "Ledger", "--source", "age=ageLegacy", ACK));
            Map<Long, List<Object>> ages = new java.util.HashMap<>();
            for (long i = 1; i <= 6; i++) {
                ages.put(i, List.of(HexFormat.of().formatHex(h.bytes("bf_ledger", "age", i))));
            }
            // One column of a row whose other encrypted column, outside the run, holds an envelope.
            ok(h.run(h.setup(), "encrypt", "Ledger", "--source", "email=emailLegacy", ACK));
            for (long i = 1; i <= 6; i++) {
                assertEquals(ages.get(i), List.of(HexFormat.of().formatHex(h.bytes("bf_ledger",
                        "age", i))));
                assertEquals(List.of(i), found(h, email(i)));
            }
            // Two columns, one current and one pending in the same row.
            h.exec("UPDATE bf_ledger SET email = NULL, emailIndex = NULL WHERE id <= 3");
            BackfillHarness.Result r = h.run(h.setup(), two());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(3, column(rep, EMAIL, "values_written"));
            assertEquals(6, column(rep, AGE, "values_current"));
            for (long i = 1; i <= 6; i++) {
                assertEquals(ages.get(i), List.of(HexFormat.of().formatHex(h.bytes("bf_ledger",
                        "age", i))));
                assertEquals(List.of(i), found(h, email(i)));
                assertEquals(email(i), load(h, i).email);
            }
        }
    }

    // --- BF-14, BF-20, BF-64: pacing and stops --------------------------------------------------

    @Test
    void bf14RowsPerSecondBinds() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 60);
            init(h);
            double start = h.now;
            ok(h.run(h.setup(), two("--rows-per-second", "20", "--batch-size", "5")));
            double elapsed = h.now - start;
            // At most the limit, beyond one batch of burst (the bucket starts full).
            assertTrue((60 - 5) / elapsed <= 20 + 1e-6, "elapsed " + elapsed);
            assertFalse(h.sleeps.isEmpty());
        }
    }

    @Test
    void bf20MaxFailuresStopsAfterTheCommitAndResumeGoesOn() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            h.exec("UPDATE bf_ledger SET ageLegacy = 'x' WHERE id IN (2, 3, 4)");
            init(h);
            BackfillHarness.Result stop = h.run(h.setup(), "encrypt", "Ledger", "--source",
                    "age=ageLegacy", ACK, "--max-failures", "2", "--batch-size", "4");
            assertEquals(1, stop.exit(), stop.all());
            assertTrue(stop.err().get(0).contains("stopped at --max-failures"), stop.all());
            String id = stop.runId();
            Map<String, Object> run = h.runRow(id);
            assertEquals("running", run.get("status"));
            Map<String, String> failed = h.failures(id, AGE);
            assertTrue(failed.size() >= 2, failed.toString());
            long cursor = Long.parseLong(((String) run.get("cursor_value")).replaceAll("[^0-9]",
                    ""));
            for (String key : failed.keySet()) {
                assertTrue(Long.parseLong(key.replaceAll("[^0-9]", "")) <= cursor, key);
            }
            BackfillHarness.Result resume = h.run(h.setup(), "resume", id, "--max-failures", "2",
                    "--batch-size", "4");
            ok(resume);
            assertEquals("complete", h.runRow(id).get("status"));
            assertEquals(3, h.failures(id, AGE).size());
            assertEquals(9, h.runCount(id, "values_written"));
        }
    }

    @Test
    void bf64BatchesAreSizedFromTheirCost() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 30);
            init(h);
            // Each row costs 0.3 s against a 1 s hold: the first batch has one row, none grows
            // more than twice the one before, and none holds past batch_seconds plus a row.
            h.rowCost = 0.3;
            BackfillHarness.Result r = h.run(h.setup(), two("--rows-per-second", "1000"));
            ok(r);
            assertEquals(1L, h.asked.get(0));
            for (int i = 1; i < h.asked.size(); i++) {
                assertTrue(h.asked.get(i) <= 2 * h.asked.get(i - 1), h.asked.toString());
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> process = (Map<String, Object>) report(r).get("process");
            assertTrue(((Number) process.get("max_batch_seconds")).doubleValue() <= 1.3 + 1e-9,
                    process.toString());
            assertEquals(1L, num(process, "batch_rows_min"));
            assertTrue(r.out().stream().anyMatch(l -> l.startsWith("batches this process: ")));

            // Mostly converted, a few pending, then a stretch of pending rows.
            legacy(h, 31, 60);
            h.exec("UPDATE bf_ledger SET email = NULL, emailIndex = NULL, age = NULL WHERE id IN "
                    + "(10, 20)");
            h.asked.clear();
            h.selected.clear();
            h.rowCost = 0;
            Set<Long> pending = new TreeSet<>(List.of(10L, 20L));
            for (long i = 31; i <= 60; i++) {
                pending.add(i);
            }
            h.afterRow = key -> h.now += pending.contains(Long.parseLong(key.get(0))) ? 0.3
                    : 0.001;
            BackfillHarness.Result second = h.run(h.setup(), two("--rows-per-second", "1000"));
            ok(second);
            assertEquals(64, num(report(second), "values_written"));
            assertTrue(h.asked.stream().anyMatch(n -> n >= 16), "over converted rows the batches "
                    + "grow toward the cap: " + h.asked);
            @SuppressWarnings("unchecked")
            Map<String, Object> p2 = (Map<String, Object>) report(second).get("process");
            assertTrue(((Number) p2.get("max_batch_seconds")).doubleValue() <= 1.3 + 1e-9,
                    p2.toString());
            for (long i = 1; i <= 60; i++) {
                assertEquals(email(i), load(h, i).email);
            }

            // A batch rolled back on a database error: the retry selects half.
            legacy(h, 61, 100);
            h.afterRow = null;
            h.rowCost = 0.001;
            h.asked.clear();
            boolean[] thrown = {false};
            h.beforeCommit = (seq, c) -> {
                if (!thrown[0] && h.asked.get(h.asked.size() - 1) >= 8) {
                    thrown[0] = true;
                    throw new SQLException("planted", "40001");
                }
            };
            BackfillHarness.Result third = h.run(h.setup(), two("--rows-per-second", "1000"));
            ok(third);
            int at = -1;
            for (int i = 0; i < h.asked.size(); i++) {
                if (h.asked.get(i) >= 8) {
                    at = i;
                    break;
                }
            }
            assertEquals(h.asked.get(at) / 2, h.asked.get(at + 1), h.asked.toString());
            assertEquals(80, num(report(third), "values_written"), "each row exactly once");
        }
    }

    // --- BF-16, BF-30 ---------------------------------------------------------------------------

    @Test
    void bf16NothingSensitiveInOutputOrState() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 8);
            h.exec("UPDATE bf_ledger SET ageLegacy = 'secret-not-a-number' WHERE id = 5");
            init(h);
            List<String> out = new ArrayList<>();
            BackfillHarness.Result r = h.run(h.setup(), two());
            ok(r);
            out.addAll(r.out());
            out.addAll(r.err());
            plain(h, 9, 10);
            BackfillHarness.Result p = h.run(h.permissive(), inPlace());
            ok(p);
            out.addAll(p.out());
            out.addAll(p.err());
            String text = String.join("\n", out) + "\n" + h.stateText();
            List<String> needles = new ArrayList<>(List.of("secret-not-a-number"));
            for (long i = 1; i <= 10; i++) {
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
                assertFalse(text.contains(n) || text.toLowerCase().contains(n.toLowerCase()),
                        "leaked: " + n);
            }
        }
    }

    @Test
    void bf30ColumnSumsEqualTheRunRowInsideAndAfterEveryBatch() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            plain(h, 1, 16);
            h.exec("UPDATE bf_ledger SET note = NULL WHERE id IN (3, 9)");
            h.exec("UPDATE bf_ledger SET blob = ? WHERE id IN (5, 12)", RESERVED);
            init(h);
            List<String> problems = new ArrayList<>();
            AtomicReference<String> started = new AtomicReference<>();
            h.afterRunInsert = c -> started.set(BackfillHarness.query(c, "SELECT run_id FROM "
                    + BackfillHarness.RUNS + " WHERE status = 'running'").get(0)[0].toString());
            h.beforeCommit = (seq, c) -> check(problems, "before commit " + seq, started.get(), c);
            h.betweenBatches = seq -> {
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            String id = new BackfillHarness.Result(0, h.killed(h.permissive(), inPlace(
                    "--batch-size", "3")), List.of()).runId();
            h.app.inTransaction(s -> s.doWork(c -> check(problems, "after kill", id, c)));
            Map<String, long[]> killedAt = h.columnRows(id);
            // A batch killed before its commit moves none of them.
            h.betweenBatches = null;
            h.beforeCommit = (seq, c) -> {
                if (seq == 3) {
                    throw new BackfillHarness.Kill();
                }
            };
            h.killed(h.permissive(), "resume", id, "--batch-size", "3");
            Map<String, long[]> afterKilledBatch = h.columnRows(id);
            for (String k : killedAt.keySet()) {
                assertArrayEquals(killedAt.get(k), afterKilledBatch.get(k), k);
            }
            h.beforeCommit = (seq, c) -> check(problems, "before commit " + seq, id, c);
            h.betweenBatches = seq -> h.app.inTransaction(s -> s.doWork(c -> check(problems,
                    "after commit " + seq, id, c)));
            ok(h.run(h.permissive(), "resume", id, "--batch-size", "3"));
            Map<String, Object> run = h.runRow(id);
            assertEquals(28, ((Number) run.get("values_written")).longValue());
            assertEquals(2, ((Number) run.get("values_null")).longValue());
            assertEquals(2, ((Number) run.get("values_failed")).longValue());
            // A second run, in which every converted value is current.
            h.beforeCommit = (seq, c) -> check(problems, "second run, before commit " + seq,
                    started.get(), c);
            BackfillHarness.Result second = h.run(h.permissive(), inPlace("--batch-size", "3"));
            ok(second);
            Map<String, Object> rep = report(second);
            assertEquals(28, num(rep, "values_current"));
            assertEquals(0, num(rep, "values_written"));
            h.app.inTransaction(s -> s.doWork(c -> check(problems, "second run, after", second
                    .runId(), c)));
            assertEquals(List.of(), problems);
        }
    }

    /** BF-30: the column rows exist, and their sums equal the run row's, for each count. */
    static void check(List<String> problems, String where, String runId, java.sql.Connection c)
            throws SQLException {
        List<Object[]> run = BackfillHarness.query(c, "SELECT values_written, values_current, "
                + "values_null, values_anomalous, values_failed FROM " + BackfillHarness.RUNS
                + " WHERE run_id = ?", runId);
        List<Object[]> cols = BackfillHarness.query(c, "SELECT values_written, values_current, "
                + "values_null, values_anomalous, values_failed FROM " + BackfillHarness.COLUMNS
                + " WHERE run_id = ?", runId);
        if (cols.size() != 2) {
            problems.add(where + ": " + cols.size() + " column rows");
        }
        for (int i = 0; i < 5; i++) {
            long sum = 0;
            for (Object[] col : cols) {
                sum += ((Number) col[i]).longValue();
            }
            if (sum != ((Number) run.get(0)[i]).longValue()) {
                problems.add(where + ": " + BackfillState.VALUE_COUNTS.get(i) + " sums to " + sum
                        + ", run row " + run.get(0)[i]);
            }
        }
    }
}
