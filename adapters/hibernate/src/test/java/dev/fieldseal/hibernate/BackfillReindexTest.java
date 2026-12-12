package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.ACK;
import static dev.fieldseal.hibernate.BackfillEncryptTest.client;
import static dev.fieldseal.hibernate.BackfillEncryptTest.column;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.num;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.report;
import static dev.fieldseal.hibernate.BackfillStartTest.killedAfterFirst;
import static dev.fieldseal.hibernate.BackfillStartTest.member;
import static dev.fieldseal.hibernate.BackfillStartTest.refused;
import static dev.fieldseal.hibernate.BackfillStartTest.tenantId;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.core.IndexDeclaration.OnUnindexable;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.core.ValidatedIndex;
import dev.fieldseal.hibernate.fixture.Rebuild;
import dev.fieldseal.hibernate.fixture.RebuildSwitched;
import dev.fieldseal.hibernate.fixture.Reindexed;
import dev.fieldseal.hibernate.fixture.ReindexedSwitched;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.Test;

/**
 * The {@code reindex} job's scenarios and its sample check (tools/backfill/PROCEDURE.md §13,
 * §13.5; docs/29 §11.9 step 4): each test cites the scenario it proves. The table is filled by an
 * {@code encrypt} run first, then its building indexes are cleared, so that every row holds an
 * envelope and a NULL target: the state §13 starts from.
 */
class BackfillReindexTest {
    static final String TABLE = "018f3c2e7a1b7c3d8e4f0000000000c8";
    static final String EMAIL = "018f3c2e7a1b7c3d8e4f0000000000c9";
    static final String CODE = "018f3c2e7a1b7c3d8e4f0000000000ca";

    // --- helpers -----------------------------------------------------------------------------

    static String email(long i) {
        return "Reader" + i + "@Example.com";
    }

    static String code(long i) {
        return "Code-" + i;
    }

    static String tenant(long i) {
        return i % 2 == 0 ? "t2" : "t1";
    }

    static String[] encrypt(String... more) {
        return BackfillHarness.with(new String[] {"encrypt", "Reindexed", "--source",
            "email=emailLegacy", "--source", "code=codeLegacy", "--tenant", "tenant", ACK}, more);
    }

    static String[] reindex(String... more) {
        return BackfillHarness.with(new String[] {"reindex", "Reindexed", "--target",
            "email=exact-v2", "--target", "code=exact", "--tenant", "tenant"}, more);
    }

    static String[] check(String... more) {
        return BackfillHarness.with(reindex("--check"), more);
    }

    static void rows(BackfillHarness h, long from, long to) {
        for (long i = from; i <= to; i++) {
            h.exec("INSERT INTO bf_reindexed (id, version, tenant, region, emailLegacy, "
                    + "codeLegacy, status) VALUES (?, 0, ?, ?, ?, ?, 'a')", i, tenant(i), "r" + i,
                    email(i), code(i));
        }
    }

    /**
     * Rows 1 to {@code n}, encrypted with every index written, then the building indexes cleared:
     * every row holds an envelope in both columns and NULL in both targets. Returns the encrypt
     * run's id.
     */
    static String seeded(BackfillHarness h, long n) {
        return seeded(h, n, List.of());
    }

    /**
     * As {@link #seeded(BackfillHarness, long)}, but the rows in {@code current} keep the building
     * indexes the encrypt run wrote: their targets already hold the value a reindex would derive.
     */
    static String seeded(BackfillHarness h, long n, List<Long> current) {
        rows(h, 1, n);
        init(h);
        BackfillHarness.Result r = h.run(h.setup(), encrypt());
        ok(r);
        StringBuilder where = new StringBuilder();
        for (long id : current) {
            where.append(where.isEmpty() ? " WHERE id NOT IN (" : ", ").append(id);
        }
        h.exec("UPDATE bf_reindexed SET emailIndexV2 = NULL, codeIndex = NULL" + where
                + (where.isEmpty() ? "" : ")"));
        return r.runId();
    }

    /** The table's columns that a reindex run must not touch, one entry per row, bytes as hex. */
    static List<List<Object>> untouched(BackfillHarness h) {
        return cols(h, "version, tenant, email, emailIndex, code, emailLegacy, codeLegacy");
    }

    static List<List<Object>> cols(BackfillHarness h, String list) {
        List<List<Object>> out = new ArrayList<>();
        for (Object[] row : h.query("SELECT id, " + list + " FROM bf_reindexed ORDER BY id")) {
            List<Object> r = new ArrayList<>();
            for (Object v : row) {
                r.add(v instanceof byte[] b ? HexFormat.of().formatHex(b)
                        : v instanceof Number n ? n.longValue() : v);
            }
            out.add(r);
        }
        return out;
    }

    static byte[] envelope(String column, String value, String tenant) {
        FieldContext ctx = FieldContext.of(TestSupport.hex(TABLE), TestSupport.hex(column));
        if (tenant != null) {
            ctx = ctx.withTenant(tenantId(tenant));
        }
        return client().encrypt(value.getBytes(StandardCharsets.UTF_8), ctx);
    }

    /** The application after the switch, over the same database. */
    static SessionFactory switched(BackfillHarness h) {
        return TestSupport.build(new HashMap<>(h.settings(ReadMode.STRICT)),
                ReindexedSwitched.class);
    }

    static List<Long> found(SessionFactory f, String tenant, String attribute, String value) {
        try (Session s = f.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            return FieldsealQueries.of(s, ReindexedSwitched.class).whereIndex(attribute, value)
                    .list().stream().map(r -> r.id).toList();
        }
    }

    // --- BF-33, BF-34 -------------------------------------------------------------------------

    @Test
    void bf33CompleteRunFillsTheTargetAndLookupsWorkAfterTheSwitch() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 9);
            List<List<Object>> before = untouched(h);
            BackfillHarness.Result r = h.run(h.setup(), reindex("--batch-size", "4"));
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(true, rep.get("index_complete"));
            assertNull(rep.get("fully_converted"));
            assertEquals(18, num(rep, "values_written"));
            assertEquals(9, column(rep, EMAIL, "values_written"));
            assertEquals(9, column(rep, CODE, "values_written"));
            // §9 item 7, verbatim, as the last of the human-readable report.
            assertEquals(BackfillReport.REINDEX_END, r.out().get(r.out().size() - 2), r.all());
            assertTrue(r.out().contains("`complete` means the cursor reached the end of the table, "
                    + "not that every row has the index."), r.all());
            assertFalse(r.out().contains(BackfillReport.NOT_INDEXED));
            assertEquals(0, h.count("SELECT COUNT(*) FROM bf_reindexed WHERE emailIndexV2 IS NULL "
                    + "OR codeIndex IS NULL"));
            assertEquals(before, untouched(h), "envelopes, A and the version are unchanged");
            try (SessionFactory after = switched(h)) {
                for (long i = 1; i <= 9; i++) {
                    assertEquals(List.of(i), found(after, tenant(i), "emailIndexV2", email(i)));
                    assertEquals(List.of(), found(after, tenant(i), "emailIndexV2",
                            email(i).toLowerCase()), "exact-v2 does not fold case");
                    assertEquals(List.of(i), found(after, tenant(i), "codeIndex", code(i)));
                }
            }
        }
    }

    @Test
    void bf34KillAndResumeThenANewRunWritesNothing() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 12);
            String id = killedAfterFirst(h, h.setup(), reindex("--batch-size", "4"));
            assertEquals("running", h.runRow(id).get("status"));
            long first = h.runCount(id, "values_written");
            assertTrue(first > 0 && first < 24, "the first batch wrote " + first);
            // The rows the killed run reached, with the bytes it wrote.
            List<List<Object>> reached = new ArrayList<>();
            for (List<Object> row : cols(h, "emailIndexV2, codeIndex")) {
                if (row.get(1) != null) {
                    reached.add(row);
                }
            }
            assertEquals(first, 2L * reached.size());
            BackfillHarness.Result r = h.run(h.setup(), "resume", id, "--batch-size", "4");
            ok(r);
            assertTrue(r.out().get(0).contains(", resumed, "), r.all());
            assertEquals("complete", h.runRow(id).get("status"));
            assertEquals(24, h.runCount(id, "values_written"));
            // The resume starts after the stored cursor: the run scanned each row once, and the
            // rows reached before the kill keep their bytes.
            assertEquals(12L, ((Number) h.runRow(id).get("rows_scanned")).longValue());
            List<List<Object>> b = cols(h, "emailIndexV2, codeIndex");
            for (List<Object> row : reached) {
                assertTrue(b.contains(row), "row " + row.get(0) + " was rewritten");
            }
            assertEquals(BackfillReport.REINDEX_END, r.out().get(r.out().size() - 2));
            List<List<Object>> before = untouched(h);
            BackfillHarness.Result again = h.run(h.setup(), reindex());
            ok(again);
            Map<String, Object> rep = report(again);
            assertEquals(0, num(rep, "values_written"));
            assertEquals(24, num(rep, "values_current"));
            assertEquals(true, rep.get("index_complete"));
            assertEquals(b, cols(h, "emailIndexV2, codeIndex"), "B has bytes unchanged");
            assertEquals(before, untouched(h));
        }
    }

    // --- BF-35 ---------------------------------------------------------------------------------

    @Test
    void bf35AChangedMemberIsRefusedOnResumeAndAfterAnAbandonedRunThatWrote() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 8);
            String id = killedAfterFirst(h, h.setup(), reindex("--batch-size", "3"));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact-v2")
                    .put("truncate_bits", 16L));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), "resume", id), "run " + id, "cannot be resumed",
                    member(EMAIL, ".indexes[exact-v2].truncate_bits"));
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 8);
            String id = killedAfterFirst(h, h.setup(), reindex("--batch-size", "3"));
            ok(h.run(h.setup(), "abandon", id));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, CODE, "exact")
                    .put("normalize", "identity"));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), reindex()), "run " + id, "(abandoned)", member(CODE,
                    ".indexes[exact].normalize"), "Nothing was written");
            assertEquals(counts, h.stateCounts(), "no run row or column rows remain");
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
    }

    // --- BF-36, BF-42 --------------------------------------------------------------------------

    @Test
    void bf36NullNonEnvelopeAndStaleRowsAreCountedAndLeftAlone() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 6);
            byte[] stale = {1, 2, 3, 4};
            h.exec("UPDATE bf_reindexed SET email = NULL, emailIndex = NULL WHERE id = 2");
            h.exec("UPDATE bf_reindexed SET email = ?, emailIndex = NULL WHERE id = 3",
                    "not an envelope".getBytes(StandardCharsets.UTF_8));
            h.exec("UPDATE bf_reindexed SET email = NULL, emailIndexV2 = ? WHERE id = 4", stale);
            List<List<Object>> beforeRows = cols(h, "version, tenant, email, emailIndex, "
                    + "emailIndexV2");
            BackfillHarness.Result r = h.run(h.permissive(), reindex());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(false, rep.get("index_complete"));
            assertEquals(3, column(rep, EMAIL, "values_written"));
            assertEquals(1, column(rep, EMAIL, "values_null"));
            assertEquals(1, column(rep, EMAIL, "values_anomalous"));
            assertEquals(1, column(rep, EMAIL, "values_failed"));
            assertEquals(6, column(rep, CODE, "values_written"));
            assertEquals(Map.of("[\"4\"]", "STALE_INDEX"), h.failures(r.runId(), EMAIL));
            assertTrue(r.out().contains(BackfillReport.NOT_INDEXED), r.all());
            List<List<Object>> after = cols(h, "version, tenant, email, emailIndex, emailIndexV2");
            for (int k : List.of(1, 2, 3)) {
                assertEquals(beforeRows.get(k), after.get(k), "row " + (k + 1) + " is unchanged");
            }
            assertNull(h.one("SELECT emailIndexV2 FROM bf_reindexed WHERE id = 2"));
            assertNull(h.one("SELECT emailIndexV2 FROM bf_reindexed WHERE id = 3"));
            assertEquals(HexFormat.of().formatHex(stale), HexFormat.of().formatHex(
                    (byte[]) h.one("SELECT emailIndexV2 FROM bf_reindexed WHERE id = 4")));
        }
    }

    @Test
    void bf42ANonDerivingWriterAfterACompletedRunIsFoundByTheNextRun() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 4);
            ok(h.run(h.setup(), reindex()));
            // A writer that does not derive the new index: it inserts a row with only the old
            // index, and NULLs another row's value without clearing the new index.
            h.exec("INSERT INTO bf_reindexed (id, version, tenant, email, status) VALUES (5, 0, "
                    + "'t1', ?, 'a')", envelope(EMAIL, email(5), null));
            h.exec("UPDATE bf_reindexed SET email = NULL WHERE id = 2");
            BackfillHarness.Result r = h.run(h.setup(), reindex());
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(1, num(rep, "values_written"));
            assertEquals(1, num(rep, "values_failed"));
            assertEquals(false, rep.get("index_complete"));
            assertEquals(Map.of("[\"2\"]", "STALE_INDEX"), h.failures(r.runId(), EMAIL));
            assertTrue(r.out().contains(BackfillReport.NOT_INDEXED), r.all());
            assertNotNull(h.one("SELECT emailIndexV2 FROM bf_reindexed WHERE id = 5"));
        }
    }

    // --- BF-37, BF-38 --------------------------------------------------------------------------

    @Test
    void bf37EachRowsIndexIsUnderItsOwnTenant() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 4);
            h.exec("INSERT INTO bf_reindexed (id, version, tenant, email, code, status) VALUES (5, "
                    + "0, NULL, ?, ?, 'a')", envelope(EMAIL, email(5), null), envelope(CODE,
                    code(5), "t1"));
            BackfillHarness.Result r = h.run(h.setup(), reindex());
            ok(r);
            assertEquals(Map.of("[\"5\"]", "CONTEXT_UNAVAILABLE"), h.failures(r.runId(), CODE));
            assertEquals(Map.of(), h.failures(r.runId(), EMAIL));
            assertNull(h.one("SELECT codeIndex FROM bf_reindexed WHERE id = 5"));
            assertNotNull(h.one("SELECT emailIndexV2 FROM bf_reindexed WHERE id = 5"));
            try (SessionFactory after = switched(h)) {
                for (long i = 1; i <= 4; i++) {
                    String other = i % 2 == 0 ? "t1" : "t2";
                    assertEquals(List.of(i), found(after, tenant(i), "codeIndex", code(i)));
                    assertEquals(List.of(), found(after, other, "codeIndex", code(i)));
                }
            }
        }
    }

    /** BF-38: the application updates a row the batch selected; its write is not lost. */
    @Test
    void bf38ApplicationUpdatesARowTheBatchSelected() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 6);
            AtomicReference<CompletableFuture<Void>> app = new AtomicReference<>();
            AtomicReference<Long> target = new AtomicReference<>();
            h.afterSelect = keys -> {
                if (app.get() != null || keys.isEmpty()) {
                    return;
                }
                long id = Long.parseLong(keys.get(keys.size() - 1).get(0));
                target.set(id);
                app.set(CompletableFuture.runAsync(() -> {
                    try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant(id))
                            .openSession()) {
                        s.beginTransaction();
                        s.find(Reindexed.class, id).email = "Changed@example.com";
                        s.getTransaction().commit();
                    }
                }));
                try {
                    Thread.sleep(300);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            };
            ok(h.run(h.setup(), reindex()));
            app.get().get(30, TimeUnit.SECONDS);
            long id = target.get();
            try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant(id))
                    .openSession()) {
                assertEquals("Changed@example.com", s.find(Reindexed.class, id).email);
                assertEquals(List.of(id), FieldsealQueries.of(s, Reindexed.class)
                        .whereIndex("emailIndex", "changed@EXAMPLE.com").list().stream()
                        .map(x -> x.id).toList(), "A is the application's value's");
            }
            try (SessionFactory after = switched(h)) {
                assertEquals(List.of(id), found(after, tenant(id), "emailIndexV2",
                        "Changed@example.com"), "B is the application's value's");
                assertEquals(List.of(), found(after, tenant(id), "emailIndexV2", email(id)));
            }
        }
    }

    // --- BF-39: refusals -----------------------------------------------------------------------

    @Test
    void bf39RefusedTargetsWriteNothing() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 4);
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), "reindex", "Reindexed", "--target", "email=exact"),
                    "--target email=exact", "serves", "building = true");
            refused(h.run(h.setup(), "reindex", "Reindexed", "--target", "email=nope"),
                    "--target email=nope", "declares no index 'nope'", "exact-v2");
            refused(h.run(h.setup(), "reindex", "Reindexed", "--target", "email=exact-v2",
                    "--target", "email=exact"), "two targets on one column");
            refused(h.run(h.setup(), "reindex", "Reindexed"), "needs a target");
            refused(h.run(h.setup(), "reindex", "Reindexed", "--target", "email"),
                    "--target takes ATTRIBUTE=INDEX_ID");
            refused(h.run(h.setup(), reindex("--sample", "5")), "--sample is an option of the "
                    + "sample check", "Nothing was written");
            refused(h.run(h.setup(), check("--sample", "0")), "--sample must be");
            refused(h.run(h.setup(), check("--sample", "lots")), "--sample must be");
            BackfillHarness.Result source = h.run(h.setup(), reindex("--source",
                    "email=emailLegacy"));
            assertEquals(2, source.exit(), source.all());
            assertEquals(counts, h.stateCounts(), "no run row");
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
    }

    @Test
    void bf39AResumeWhoseTargetNowServesIsRefused() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 8);
            String id = killedAfterFirst(h, h.setup(), reindex("--batch-size", "3"));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            Map<String, Object> s = h.settings(ReadMode.STRICT);
            BackfillSetup afterSwitch = job -> new BackfillSetup.Bootstrap(s,
                    List.of(ReindexedSwitched.class));
            refused(h.run(afterSwitch, "resume", id), "run " + id, "cannot be resumed",
                    "'exact-v2'", "serves lookups now", "Nothing was written");
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_reindexed"));
            assertEquals("running", h.runRow(id).get("status"));
        }
    }

    // --- BF-40, third case: a serving index filled by a real reindex run ------------------------

    @Test
    void bf40AServingIndexFilledByAReindexRunLetsANewEncryptRunStart() {
        try (BackfillHarness h = new BackfillHarness(Rebuild.class)) {
            BackfillStartTest.rebuildRows(h, 1, 3);
            init(h);
            String a = h.run(h.permissive(), BackfillStartTest.rebuildArgs()).runId();
            String email = BackfillStartTest.REBUILD_EMAIL;
            h.rewriteConfig(a, d -> BackfillHarness.dropIndex(d, email, "exact"));
            refused(h.run(h.permissive(), BackfillStartTest.rebuildArgs()), "run " + a,
                    member(email, ".indexes[exact] (added since the recorded run, and it serves "
                            + "lookups)"));
            // The index as it was while it was built: building, filled by reindex, then switched.
            h.exec("UPDATE fs_rebuild SET emailIndex = NULL");
            Map<String, Object> s = h.settings(ReadMode.PERMISSIVE);
            BackfillSetup building = job -> new BackfillSetup.Bootstrap(s,
                    List.of(RebuildSwitched.class));
            BackfillHarness.Result r = h.run(building, "reindex", "RebuildSwitched", "--target",
                    "email=exact");
            ok(r);
            assertEquals(3, num(report(r), "values_written"));
            BackfillHarness.Result e = h.run(h.permissive(), BackfillStartTest.rebuildArgs());
            ok(e);
            assertFalse(e.runId().equals(r.runId()));
        }
    }

    // --- BF-41 ---------------------------------------------------------------------------------

    @Test
    void bf41AValueTheRefuseIndexCannotIndexFailsAndTheRunGoesOn() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 4);
            // U+0378 is unassigned: nfc-casefold-v1 cannot index it, and code's index refuses.
            h.exec("INSERT INTO bf_reindexed (id, version, tenant, email, code, status) VALUES (5, "
                    + "0, 't1', ?, ?, 'a')", envelope(EMAIL, email(5), null), envelope(CODE,
                    "x͸", "t1"));
            rowsAfter(h);
            BackfillHarness.Result r = h.run(h.setup(), reindex("--batch-size", "2"));
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(Map.of("[\"5\"]", "INVALID_ARGUMENT"), h.failures(r.runId(), CODE));
            assertNull(h.one("SELECT codeIndex FROM bf_reindexed WHERE id = 5"));
            assertEquals(6, column(rep, CODE, "values_written"));
            assertEquals(7, column(rep, EMAIL, "values_written"));
        }
    }

    /** Two more ordinary rows after the one that fails, so the run is seen to go on past it. */
    static void rowsAfter(BackfillHarness h) {
        for (long i = 6; i <= 7; i++) {
            h.exec("INSERT INTO bf_reindexed (id, version, tenant, email, code, status) VALUES (?, "
                    + "0, ?, ?, ?, 'a')", i, tenant(i), envelope(EMAIL, email(i), null),
                    envelope(CODE, code(i), tenant(i)));
        }
    }

    // --- BF-43 ---------------------------------------------------------------------------------

    @Test
    void bf43RunsOfTheOtherJobUnderOtherMembersAreRefused() {
        // 1: reindex after an encrypt run that wrote B under other members.
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            String enc = seeded(h, 4);
            h.rewriteConfig(enc, d -> BackfillHarness.indexOf(d, EMAIL, "exact-v2")
                    .put("truncate_bits", 16L));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), reindex()), "run " + enc, member(EMAIL,
                    ".indexes[exact-v2].truncate_bits"), "Nothing was written");
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
        // 2: encrypt after a reindex run that wrote B under other members.
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 4);
            String re = h.run(h.setup(), reindex()).runId();
            h.rewriteConfig(re, d -> BackfillHarness.indexOf(d, CODE, "exact")
                    .put("truncate_bits", 16L));
            rows(h, 5, 6);
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), encrypt()), "run " + re, member(CODE,
                    ".indexes[exact].truncate_bits"), "Nothing was written");
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
        // 3: reindex with another tenant column than the encrypt run used.
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            String enc = seeded(h, 4);
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            refused(h.run(h.setup(), "reindex", "Reindexed", "--target", "code=exact", "--tenant",
                    "region"), "run " + enc, member(CODE, ".tenant"), "Nothing was written");
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_reindexed"));
        }
    }

    // --- BF-44 ---------------------------------------------------------------------------------

    @Test
    void bf44ColumnSumsEqualTheRunRowInsideAndAfterEveryBatch() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            // Rows 1 and 2 already hold both targets: four current values.
            seeded(h, 10, List.of(1L, 2L));
            h.exec("UPDATE bf_reindexed SET email = NULL WHERE id IN (3, 7)");
            h.exec("UPDATE bf_reindexed SET code = NULL, codeIndex = ? WHERE id = 5",
                    new byte[] {9, 9});
            List<String> problems = new ArrayList<>();
            AtomicReference<String> started = new AtomicReference<>();
            h.afterRunInsert = c -> started.set(BackfillHarness.query(c, "SELECT run_id FROM "
                    + BackfillHarness.RUNS + " WHERE status = 'running'").get(0)[0].toString());
            h.beforeCommit = (seq, c) -> BackfillEncryptTest.check(problems, "before commit "
                    + seq, started.get(), c);
            h.betweenBatches = seq -> {
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            String id = new BackfillHarness.Result(0, h.killed(h.setup(), reindex(
                    "--batch-size", "3")), List.of()).runId();
            h.app.inTransaction(s -> s.doWork(c -> BackfillEncryptTest.check(problems,
                    "after kill", id, c)));
            h.betweenBatches = null;
            h.beforeCommit = (seq, c) -> {
                if (seq == 3) {
                    throw new BackfillHarness.Kill();
                }
            };
            Map<String, long[]> killedAt = h.columnRows(id);
            h.killed(h.setup(), "resume", id, "--batch-size", "3");
            Map<String, long[]> afterKilledBatch = h.columnRows(id);
            for (String k : killedAt.keySet()) {
                assertTrue(java.util.Arrays.equals(killedAt.get(k), afterKilledBatch.get(k)), k);
            }
            h.beforeCommit = (seq, c) -> BackfillEncryptTest.check(problems, "before commit "
                    + seq, id, c);
            h.betweenBatches = seq -> h.app.inTransaction(s -> s.doWork(c -> BackfillEncryptTest
                    .check(problems, "after commit " + seq, id, c)));
            ok(h.run(h.setup(), "resume", id, "--batch-size", "3"));
            Map<String, Object> run = h.runRow(id);
            assertEquals(13L, ((Number) run.get("values_written")).longValue());
            assertEquals(4L, ((Number) run.get("values_current")).longValue());
            assertEquals(2L, ((Number) run.get("values_null")).longValue());
            assertEquals(1L, ((Number) run.get("values_failed")).longValue());
            assertEquals(List.of(), problems);
        }
    }

    // --- BF-45 and the sample check (§13.5) ----------------------------------------------------

    @SuppressWarnings("unchecked")
    static Map<String, Object> target(BackfillHarness.Result r, String column) {
        for (Object t : (List<Object>) report(r).get("targets")) {
            Map<String, Object> m = (Map<String, Object>) t;
            if (column.equals(m.get("column"))) {
                return m;
            }
        }
        throw new AssertionError("no target " + column + " in:\n" + r.all());
    }

    @Test
    void bf45APlantedMismatchIsFoundAndTheCheckWritesNothing() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 6);
            ok(h.run(h.setup(), reindex()));
            BackfillHarness.Result clean = h.run(h.setup(), check("--sample", "100"));
            ok(clean);
            assertEquals(6, num(target(clean, "email"), "matched"));
            assertEquals(6, num(target(clean, "code"), "matched"));
            byte[] b = h.bytes("bf_reindexed", "emailIndexV2", 3);
            b[0] ^= 1;
            h.exec("UPDATE bf_reindexed SET emailIndexV2 = ? WHERE id = 3", b);
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_reindexed");
            BackfillHarness.Result r = h.run(h.setup(), check("--sample", "100"));
            assertEquals(1, r.exit(), r.all());
            Map<String, Object> t = target(r, "email");
            assertEquals(1, num(t, "mismatched"));
            assertEquals(5, num(t, "matched"));
            assertEquals(0, num(t, "gone"));
            assertEquals(6, num(t, "sampled"));
            assertEquals(0, num(target(r, "code"), "mismatched"));
            assertTrue(String.join("\n", r.err()).contains("1 mismatch(es)"), r.all());
            assertEquals(counts, h.stateCounts(), "no run row");
            assertEquals(before, h.snapshot("bf_reindexed"), "nothing written");
        }
    }

    @Test
    void sampleCheckBeforeReindexProvesNothingAndExitsNonZero() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 3);
            BackfillHarness.Result r = h.run(h.setup(), check());
            assertEquals(1, r.exit(), r.all());
            assertTrue(String.join("\n", r.err()).contains("run reindex first"), r.all());
            assertEquals(3, num(target(r, "email"), "envelopes"));
            assertEquals(0, num(target(r, "email"), "eligible"));
        }
    }

    @Test
    void sampleCheckOverAColumnWithNoEnvelopeExitsZeroAndNeedsNoStateTables() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            for (long i = 1; i <= 3; i++) {
                h.exec("INSERT INTO bf_reindexed (id, version, tenant, status) VALUES (?, 0, ?, "
                        + "'a')", i, tenant(i));
            }
            BackfillHarness.Result r = h.run(h.setup(), check());
            ok(r);
            assertEquals(0, num(target(r, "email"), "envelopes"));
            assertEquals(3, num(report(r), "rows_scanned"));
        }
    }

    @Test
    void sampleCheckDrawsAtMostNRowsUniformly() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 9);
            ok(h.run(h.setup(), reindex()));
            BackfillHarness.Result r = h.run(h.setup(), check("--sample", "4"));
            ok(r);
            assertEquals(4, num(target(r, "email"), "sampled"));
            assertEquals(9, num(target(r, "email"), "eligible"));
            assertEquals(4, num(target(r, "email"), "matched"));
            assertTrue(r.out().get(0).startsWith("sample check: N=4, method: "
                    + BackfillSample.METHOD), r.all());
        }
        // Algorithm R: each of 10 items kept with probability 3/10, over 20 000 draws.
        SplittableRandom rng = new SplittableRandom(7);
        int[] kept = new int[10];
        for (int trial = 0; trial < 20_000; trial++) {
            BackfillSample.Reservoir<Integer> res = new BackfillSample.Reservoir<>(3,
                    bound -> rng.nextLong(bound));
            for (int i = 0; i < 10; i++) {
                res.offer(i);
            }
            assertEquals(3, res.items.size());
            for (int i : res.items) {
                kept[i]++;
            }
        }
        for (int i = 0; i < 10; i++) {
            assertTrue(Math.abs(kept[i] - 6000) < 400, "item " + i + " kept " + kept[i]);
        }
    }

    /** The source the check itself uses draws uniformly too, not only the seeded one above. */
    @Test
    void sampleChecksOwnRandomSourceIsUniform() {
        int[] kept = new int[10];
        for (int trial = 0; trial < 20_000; trial++) {
            BackfillSample.Reservoir<Integer> res = new BackfillSample.Reservoir<>(3,
                    BackfillSample.defaultRandom());
            for (int i = 0; i < 10; i++) {
                res.offer(i);
            }
            for (int i : res.items) {
                kept[i]++;
            }
        }
        // 6000 expected, standard deviation about 65: 600 is over nine of them.
        for (int i = 0; i < 10; i++) {
            assertTrue(Math.abs(kept[i] - 6000) < 600, "item " + i + " kept " + kept[i]);
        }
    }

    /**
     * §13.5 (#437): the check is paced as a run is, and the bucket grants one row for each row
     * compared, before its comparison, on top of the pass's reads. The fake clock moves only
     * when the bucket sleeps, so the time slept counts the tokens taken exactly.
     */
    @Test
    void sampleCheckPacesEachComparison() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 9);
            ok(h.run(h.setup(), reindex()));
            h.rowCost = 0;
            h.sleeps.clear();
            BackfillHarness.Result r = h.run(h.setup(), check("--sample", "3", "--batch-size",
                    "4", "--rows-per-second", "10"));
            ok(r);
            assertEquals(3, num(target(r, "email"), "sampled"));
            assertEquals(3, num(target(r, "code"), "sampled"));
            // The pass takes 4 rows for each of its 3 selects (4, 4 and 1 rows), the comparisons
            // 6 more: 18 tokens, 4 of them in the full bucket, 14 slept for at 10 a second.
            double slept = h.sleeps.stream().mapToDouble(Double::doubleValue).sum();
            assertEquals(1.4, slept, 1e-6, "slept " + h.sleeps);
        }
    }

    /**
     * BF-66 (a value re-read between the sample's read and its derivation) does not apply: this
     * adapter derives from the bytes of {@code T} its own pass read, in the same statement's row,
     * so there is no second read and {@code gone} is always 0 (docs/29 §11.9).
     */
    @Test
    void bf66NotApplicableGoneIsAlwaysZero() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 5);
            ok(h.run(h.setup(), reindex()));
            BackfillHarness.Result r = h.run(h.setup(), check("--sample", "100"));
            ok(r);
            assertEquals(0, num(target(r, "email"), "gone"));
            assertEquals(0, num(target(r, "code"), "gone"));
        }
    }

    // --- BF-16, BF-17 --------------------------------------------------------------------------

    @Test
    void bf16NothingSensitiveInOutputOrState() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 6);
            h.exec("UPDATE bf_reindexed SET email = NULL, emailIndexV2 = ? WHERE id = 4",
                    new byte[] {5, 6, 7, 8, 9});
            List<String> out = new ArrayList<>();
            for (String[] args : List.of(reindex(), check("--sample", "100"))) {
                BackfillHarness.Result r = h.run(h.setup(), args);
                out.addAll(r.out());
                out.addAll(r.err());
            }
            String text = String.join("\n", out) + "\n" + h.stateText();
            List<String> needles = new ArrayList<>();
            for (long i = 1; i <= 6; i++) {
                needles.add(email(i));
                needles.add(code(i));
            }
            // The targets are 32 bits wide, so each derived index value is a needle of its own: a
            // 2-byte value would be found by chance in any text this long.
            int derived = 0;
            for (Object[] row : h.query("SELECT email, emailIndex, emailIndexV2, code, codeIndex "
                    + "FROM bf_reindexed")) {
                for (int i = 0; i < row.length; i++) {
                    if (row[i] instanceof byte[] b && b.length >= 4) {
                        needles.add(HexFormat.of().formatHex(b));
                        needles.add(Base64.getEncoder().encodeToString(b));
                        if ((i == 2 || i == 4) && b.length == 4) {
                            derived++;
                        }
                    }
                }
            }
            assertEquals(11, derived, "every derived target value is a needle");
            for (String n : needles) {
                assertFalse(text.toLowerCase().contains(n.toLowerCase()), "leaked: " + n);
            }
        }
    }

    @Test
    void bf17TheSecondWorkedExampleReproducesItsHash() {
        String text = "{\"columns\":[{\"column_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f\","
                + "\"indexes\":[{\"argon2\":null,\"idf\":\"hmac-sha512\",\"index_id\":\"exact2\","
                + "\"index_key_version\":2,\"normalize\":\"nfc-casefold-v1\",\"on_unindexable\":"
                + "\"bucket\",\"storage\":\"binary\",\"suite_id\":65282,\"truncate_bits\":16}],"
                + "\"logical_type\":\"string\",\"source\":null,\"storage\":\"binary\",\"tenant\":"
                + "{\"column\":\"tenant_id\",\"type\":\"int\"}}],\"cursor\":[{\"name\":\"id\","
                + "\"type\":\"int\"}],\"job\":\"reindex\",\"procedure_version\":5,\"scope\":null,"
                + "\"table_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00\",\"write_suite\":null}";
        // Built from the example's inputs, as a run builds its config, not parsed back from it.
        // index_key_version 2 cannot come from @BlindIndex (docs/29 §11.6), so the validated
        // index is built by hand: BackfillConfig.build reads only what the config records.
        ValidatedIndex exact2 = new ValidatedIndex(TestSupport.hex(
                "018f3c2e7a1b7c3d8e4f5a6b7c8d9e00"), TestSupport.hex(
                "018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f"), 0xFF02, 2, "exact2", Idf.HMAC_SHA512, null,
                Normalizer.NFC_CASEFOLD_V1, 16, 1L << 20, false, null, OnUnindexable.BUCKET, null);
        Map<String, Object> config = BackfillConfig.build("reindex",
                "018f3c2e7a1b7c3d8e4f5a6b7c8d9e00", null,
                List.of(new BackfillConfig.CursorColumn("id", "int")),
                List.of(new BackfillConfig.Target("018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f", "string",
                        "binary", null, new BackfillConfig.TenantMember("tenant_id", "int"),
                        List.of(exact2))));
        assertEquals(text, BackfillConfig.serialize(config));
        assertEquals("0280141f8d4aebdd05af7a4376da081d6c47b51a504b900a6a999bc05f1c90ec",
                BackfillConfig.digest(BackfillConfig.serialize(config)));
    }

    @Test
    void bf17AReindexRunsStoredConfigNamesOnlyItsTarget() {
        try (BackfillHarness h = new BackfillHarness(Reindexed.class)) {
            seeded(h, 2);
            String id = h.run(h.setup(), reindex()).runId();
            String config = (String) h.runRow(id).get("config");
            assertEquals(config, BackfillConfig.serialize(BackfillJson.parse(config)));
            assertEquals(BackfillConfig.digest(config), h.runRow(id).get("config_hash"));
            assertTrue(config.contains("\"job\":\"reindex\""), config);
            assertTrue(config.contains("\"write_suite\":null"), config);
            assertTrue(config.contains("\"index_id\":\"exact-v2\""), config);
            assertFalse(config.contains("\"index_id\":\"exact\",\"index_key_version\":1,"
                    + "\"normalize\":\"nfc-casefold-v1\",\"on_unindexable\":\"bucket\""), config);
            assertEquals(2, config.split("\"index_id\"").length - 1, config);
            assertTrue(config.contains("\"source\":null"), config);
        }
    }
}
