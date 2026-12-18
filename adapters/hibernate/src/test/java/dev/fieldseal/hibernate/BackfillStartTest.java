package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.ACK;
import static dev.fieldseal.hibernate.BackfillEncryptTest.EMAIL;
import static dev.fieldseal.hibernate.BackfillEncryptTest.PG;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.legacy;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.two;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.hibernate.fixture.Hashed;
import dev.fieldseal.hibernate.fixture.Ledger;
import dev.fieldseal.hibernate.fixture.Moment;
import dev.fieldseal.hibernate.fixture.Rebuild;
import dev.fieldseal.hibernate.fixture.Tenanted;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.hibernate.Session;
import org.junit.jupiter.api.Test;

/**
 * Starting, resuming and refusing runs (tools/backfill/PROCEDURE.md §2-§5, §9, §10; docs/29 §11):
 * the configuration and its hash, the comparison with earlier runs, the tenant column, the
 * acknowledgements, the two processes at once, and the frontend's own guards on the setup. Each
 * test cites the scenario it proves; the earlier runs of other versions or declarations are
 * planted by rewriting a stored run's {@code config}, with its hash, as the Prisma tests do.
 */
class BackfillStartTest {
    static final String PLAIN = "018f3c2e7a1b7c3d8e4f0000000000e1";
    static final String SECRET = "018f3c2e7a1b7c3d8e4f0000000000e2";
    static final String REBUILD_EMAIL = "018f3c2e7a1b7c3d8e4f0000000000b2";

    // --- helpers -----------------------------------------------------------------------------

    /** Runs {@code args} and kills it after its first batch commits; returns the run id. */
    static String killedAfterFirst(BackfillHarness h, BackfillSetup setup, String... args) {
        h.betweenBatches = seq -> {
            if (seq == 1) {
                throw new BackfillHarness.Kill();
            }
        };
        try {
            return new BackfillHarness.Result(0, h.killed(setup, args), List.of()).runId();
        } finally {
            h.betweenBatches = null;
        }
    }

    /** Runs {@code args} and kills it before its first batch commits: it wrote nothing. */
    static String killedBeforeFirst(BackfillHarness h, BackfillSetup setup, String... args) {
        h.beforeCommit = (seq, c) -> {
            throw new BackfillHarness.Kill();
        };
        try {
            return new BackfillHarness.Result(0, h.killed(setup, args), List.of()).runId();
        } finally {
            h.beforeCommit = null;
        }
    }

    /** Refused at exit 1, its error naming every one of {@code names}. */
    static BackfillHarness.Result refused(BackfillHarness.Result r, String... names) {
        assertEquals(1, r.exit(), r.all());
        String err = String.join("\n", r.err());
        for (String n : names) {
            assertTrue(err.contains(n), "expected «" + n + "» in:\n" + r.all());
        }
        return r;
    }

    static String member(String uuid, String rest) {
        return "columns[" + uuid + "]" + rest;
    }

    static BackfillSetup with(BackfillHarness h, ReadMode mode, Object... keyValues) {
        Map<String, Object> s = h.settings(mode);
        for (int i = 0; i < keyValues.length; i += 2) {
            if (keyValues[i + 1] == null) {
                s.remove((String) keyValues[i]);
            } else {
                s.put((String) keyValues[i], keyValues[i + 1]);
            }
        }
        return job -> new BackfillSetup.Bootstrap(s, h.entities);
    }

    static BackfillSetup with(BackfillHarness h, Object... keyValues) {
        return with(h, ReadMode.STRICT, keyValues);
    }

    /** Tenanted rows: {@code {id, tenant, region}}, each with both legacy values. */
    static void tenanted(BackfillHarness h, Object[]... rows) {
        for (Object[] r : rows) {
            h.exec("INSERT INTO bf_tenanted (id, tenant, region, plainLegacy, secretLegacy) VALUES "
                    + "(?, ?, ?, ?, ?)", r[0], r[1], r[2], "plain " + r[0], "secret " + r[0]);
        }
    }

    static Object[] row(long id, String tenant, String region) {
        return new Object[] {id, tenant, region};
    }

    static String[] tenantArgs(String tenant, String... more) {
        return BackfillHarness.with(new String[] {"encrypt", "Tenanted", "--source",
            "plain=plainLegacy", "--source", "secret=secretLegacy", "--tenant", tenant, ACK}, more);
    }

    static String[] secretOnly(String tenant, String... more) {
        return BackfillHarness.with(new String[] {"encrypt", "Tenanted", "--columns", "secret",
            "--source", "secret=secretLegacy", "--tenant", tenant, ACK}, more);
    }

    static byte[] tenantId(String t) {
        return t.getBytes(StandardCharsets.UTF_8);
    }

    // --- BF-05, BF-18, BF-21: a resume across a change ---------------------------------------

    @Test
    void bf05ResumeWithAChangedIndexParameterOrWriteSuiteIsRefused() {
        for (String what : List.of("truncate_bits", "write_suite")) {
            try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
                legacy(h, 1, 12);
                init(h);
                String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
                if (what.equals("truncate_bits")) {
                    h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                            .put("truncate_bits", 16L));
                } else {
                    h.rewriteConfig(id, d -> d.put("write_suite", 0xFF02L));
                }
                var before = h.snapshot("bf_ledger");
                var run = h.runRow(id);
                refused(h.run(h.setup(), "resume", id), "cannot be resumed", what.equals(
                        "write_suite") ? "write_suite" : member(EMAIL, ".indexes[exact].truncate_bits"));
                assertEquals(before, h.snapshot("bf_ledger"), "nothing written");
                assertEquals(run, h.runRow(id));
            }
        }
    }

    @Test
    void bf18ResumingARunOfAnotherProcedureVersionIsRefused() {
        for (int v : new int[] {4, 6}) {
            try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
                legacy(h, 1, 12);
                init(h);
                String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
                h.version(id, v);
                var before = h.snapshot("bf_ledger");
                refused(h.run(h.setup(), "resume", id), "run " + id,
                        "procedure version " + v);
                assertEquals(before, h.snapshot("bf_ledger"));
            }
        }
    }

    @Test
    void bf21ResumeWithAChangedIndexSuiteIsRefused() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("suite_id", 0xFF02L));
            var before = h.snapshot("bf_ledger");
            refused(h.run(h.setup(), "resume", id), member(EMAIL, ".indexes[exact].suite_id"));
            assertEquals(before, h.snapshot("bf_ledger"));
            assertEquals("running", h.runRow(id).get("status"));
        }
    }

    // --- BF-06, BF-19, BF-32: two processes at once -------------------------------------------

    @Test
    void bf06TwoProcessesResumeOneRunExactlyOneProceeds() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
            AtomicReference<CompletableFuture<BackfillHarness.Result>> second =
                    new AtomicReference<>();
            AtomicBoolean once = new AtomicBoolean();
            h.afterSelect = keys -> {
                if (once.compareAndSet(false, true)) {
                    // The first holds the run row's claim until this batch commits.
                    // It waits on that claim, and once the batch commits, finds it taken.
                    second.set(CompletableFuture.supplyAsync(
                            () -> h.run(h.setup(), "resume", id, "--batch-size", "4")));
                    try {
                        Thread.sleep(300);
                    } catch (InterruptedException e) {
                        throw new AssertionError(e);
                    }
                }
            };
            BackfillHarness.Result first = h.run(h.setup(), "resume", id, "--batch-size", "4");
            ok(first);
            assertNotNull(second.get());
            refused(second.get().get(60, TimeUnit.SECONDS), "run " + id,
                    "owned by another process");
            assertEquals("complete", h.runRow(id).get("status"));
            assertEquals(24, h.runCount(id, "values_written"));
        }
    }

    @Test
    void bf19TwoStartsOnOneTableOneRunRowTheOtherNamesIt() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 8);
            init(h);
            AtomicReference<CompletableFuture<BackfillHarness.Result>> second =
                    new AtomicReference<>();
            AtomicReference<String> first = new AtomicReference<>();
            h.afterRunInsert = c -> {
                if (second.get() == null) {
                    first.set((String) BackfillHarness.query(c, "SELECT run_id FROM "
                            + BackfillHarness.RUNS).get(0)[0]);
                    // The second inserts its own row while the first's is not committed yet.
                    second.set(CompletableFuture.supplyAsync(() -> h.run(h.setup(), two())));
                }
            };
            h.beforeBatch = n -> {
                // The first's run row is committed by now, so the second's insert has failed.
                try {
                    refused(second.get().get(60, TimeUnit.SECONDS), "run " + first.get(),
                            "already running on this table");
                } catch (Exception e) {
                    throw new AssertionError(e);
                }
                h.beforeBatch = null;
            };
            ok(h.run(h.setup(), two()));
            assertEquals(1, h.runs());
            assertEquals("complete", h.runRow(first.get()).get("status"));
        }
    }

    @Test
    void bf32ARunStartedWhileAnotherComparesIsRefusedAndTheComparisonReadsCommitted()
            throws Exception {
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "r1"), row(2, "t2", "r2"));
            init(h);
            BackfillSetup setup = PG ? with(h, "hibernate.connection.isolation",
                    "REPEATABLE_READ") : h.setup();
            AtomicReference<CompletableFuture<BackfillHarness.Result>> x = new AtomicReference<>();
            AtomicReference<String> r = new AtomicReference<>();
            AtomicReference<String> isolation = new AtomicReference<>();
            h.afterRunInsert = c -> {
                if (x.get() != null) {
                    return;
                }
                r.set((String) BackfillHarness.query(c, "SELECT run_id FROM "
                        + BackfillHarness.RUNS).get(0)[0]);
                if (PG) {
                    isolation.set((String) BackfillHarness.query(c, "SHOW transaction_isolation")
                            .get(0)[0]);
                }
                x.set(CompletableFuture.supplyAsync(() -> h.run(setup, secretOnly("tenant"))));
            };
            h.beforeBatch = n -> {
                try {
                    refused(x.get().get(60, TimeUnit.SECONDS), "run " + r.get(),
                            "already running on this table");
                } catch (Exception e) {
                    throw new AssertionError(e);
                }
                throw new BackfillHarness.Kill();
            };
            h.killed(setup, secretOnly("region"));
            h.beforeBatch = null;
            h.afterRunInsert = null;
            assertEquals(1, h.runs(), "X inserted no row");
            assertEquals("running", h.runRow(r.get()).get("status"));
            assertEquals(0L, ((Number) h.runRow(r.get()).get("values_written")).longValue());
            assertEquals(2, h.count("SELECT COUNT(*) FROM bf_tenanted WHERE secret IS NULL"));
            if (PG) {
                assertEquals("read committed", isolation.get());
            }
        }
        // Separately: a run that the comparison refuses leaves no run row and no column rows.
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "r1"), row(2, "t2", "r2"));
            init(h);
            ok(h.run(h.setup(), secretOnly("tenant")));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_tenanted");
            h.exec("UPDATE bf_tenanted SET secret = NULL, secretIndex = NULL WHERE id = 2");
            var cleared = h.snapshot("bf_tenanted");
            refused(h.run(h.setup(), secretOnly("region")), member(SECRET, ".tenant"));
            assertEquals(counts, h.stateCounts());
            assertEquals(cleared, h.snapshot("bf_tenanted"));
            assertFalse(before.equals(cleared));
        }
    }

    // --- BF-10, BF-27: the acknowledgements ---------------------------------------------------

    @Test
    void bf10NoAcknowledgementPrintsText1AndCreatesNoRun() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 3);
            init(h);
            var before = h.snapshot("bf_ledger");
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Ledger", "--source",
                    "email=emailLegacy", "--source", "age=ageLegacy");
            refused(r, "--acknowledge-preexisting-backups");
            assertTrue(String.join("\n", r.out()).contains(BackfillReport.PREEXISTING_BACKUPS),
                    r.all());
            assertEquals(0, h.runs());
            assertEquals(before, h.snapshot("bf_ledger"));
        }
    }

    @Test
    void bf27InPlaceConversionAcknowledgement() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            BackfillEncryptTest.plain(h, 1, 3);
            init(h);
            var before = h.snapshot("bf_ledger");
            BackfillHarness.Result r = h.run(h.permissive(), "encrypt", "Ledger", "--in-place",
                    "note,blob", ACK);
            String out = String.join("\n", r.out());
            if (PG) {
                refused(r, "--acknowledge-in-place-conversion");
                assertTrue(out.contains(BackfillReport.IN_PLACE_CONVERSION), r.all());
                assertTrue(r.out().contains("  Ledger.note"), r.all());
                assertTrue(r.out().contains("  Ledger.blob"), r.all());
                assertEquals(0, h.runs());
                assertEquals(before, h.snapshot("bf_ledger"));
                ok(h.run(h.permissive(), "encrypt", "Ledger", "--in-place", "note,blob", ACK,
                        "--acknowledge-in-place-conversion"));
            } else {
                // H2 names no column: its conversion cannot rewrite a value (docs/29 §11.6).
                ok(r);
                assertFalse(out.contains(BackfillReport.IN_PLACE_CONVERSION), r.all());
            }
            assertEquals(1, h.runs());
        }
    }

    // --- BF-17: the configuration and its hash ------------------------------------------------

    @Test
    void bf17TheFirstWorkedExampleReproducesItsHash() {
        String text = "{\"columns\":[{\"column_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f\","
                + "\"indexes\":[{\"argon2\":{\"memory_kib\":19456,\"time_cost\":2},\"idf\":"
                + "\"argon2id\",\"index_id\":\"exact\",\"index_key_version\":1,\"normalize\":"
                + "\"nfc-casefold-v1\",\"on_unindexable\":\"refuse\",\"storage\":\"binary\","
                + "\"suite_id\":65282,\"truncate_bits\":24}],\"logical_type\":\"string\","
                + "\"source\":null,\"storage\":\"binary\",\"tenant\":{\"column\":\"tenant_id\","
                + "\"type\":\"int\"}},{\"column_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e10\","
                + "\"indexes\":[],\"logical_type\":\"date\",\"source\":\"birth_date_legacy\","
                + "\"storage\":\"base64\",\"tenant\":null}],\"cursor\":[{\"name\":\"id\","
                + "\"type\":\"int\"}],\"job\":\"encrypt\",\"procedure_version\":5,\"scope\":null,"
                + "\"table_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00\",\"write_suite\":65281}";
        Object parsed = BackfillJson.parse(text);
        assertEquals(text, BackfillConfig.serialize(parsed));
        assertEquals("8c4b8b1de44c78f683b4dde0889c7527d5e44ed9b4e6196c061348f097e72ae1",
                BackfillConfig.digest(text));
    }

    @Test
    void bf17ALiveRunsStoredConfigIsItsOwnSerializationAndHash() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 2);
            init(h);
            String id = h.run(h.setup(), two()).runId();
            String config = (String) h.runRow(id).get("config");
            assertEquals(config, BackfillConfig.serialize(BackfillJson.parse(config)));
            assertEquals(BackfillConfig.digest(config), h.runRow(id).get("config_hash"));
            assertTrue(config.contains("\"index_key_version\":1"), config);
            assertTrue(config.contains("\"scope\":null"), config);
            assertTrue(config.contains("\"procedure_version\":5"), config);
        }
    }

    // --- BF-22, BF-25: a new run after an abandoned one ---------------------------------------

    @Test
    void bf22AbandonedRunThatWroteFixesTheIndexOneThatWroteNothingDoesNot() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
            ok(h.run(h.setup(), "abandon", id));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("suite_id", 0xFF02L));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_ledger");
            refused(h.run(h.setup(), two()), "run " + id, "(abandoned)",
                    member(EMAIL, ".indexes[exact].suite_id"), "Nothing was written");
            assertEquals(counts, h.stateCounts(), "no run row or column rows remain");
            assertEquals(before, h.snapshot("bf_ledger"));
        }
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            String id = killedBeforeFirst(h, h.setup(), two("--batch-size", "4"));
            assertEquals(0L, ((Number) h.runRow(id).get("values_written")).longValue());
            ok(h.run(h.setup(), "abandon", id));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("suite_id", 0xFF02L));
            ok(h.run(h.setup(), two()));
        }
    }

    @Test
    void bf25AbandonedTenantRunFixesTheTenantColumn() {
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "r1"), row(2, "t2", "r2"), row(3, "t3", "r3"),
                    row(4, "t4", "r4"));
            init(h);
            String id = killedAfterFirst(h, h.setup(), secretOnly("region", "--batch-size", "2"));
            ok(h.run(h.setup(), "abandon", id));
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_tenanted");
            refused(h.run(h.setup(), secretOnly("tenant")), "run " + id, "(abandoned)",
                    member(SECRET, ".tenant"));
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_tenanted"));
        }
    }

    // --- BF-23, BF-24, BF-26, BF-28: the tenant column ----------------------------------------

    @Test
    void bf23EachRowsValueIsBoundToItsOwnTenant() {
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "a"), row(2, "t2", "b"), row(3, "t3", null),
                    row(4, "t4", ""));
            init(h);
            var before = h.snapshot("bf_tenanted");
            BackfillHarness.Result r = h.run(h.setup(), secretOnly("region"));
            ok(r);
            String id = r.runId();
            assertEquals(2L, ((Number) h.runRow(id).get("values_written")).longValue());
            assertEquals(2L, ((Number) h.runRow(id).get("values_failed")).longValue());
            assertEquals(Map.of("[\"3\"]", "CONTEXT_UNAVAILABLE", "[\"4\"]",
                    "CONTEXT_UNAVAILABLE"), h.failures(id, SECRET));
            assertEquals(before.get(3L), h.snapshot("bf_tenanted").get(3L));
            assertEquals(before.get(4L), h.snapshot("bf_tenanted").get(4L));
            Fieldseal c = BackfillEncryptTest.client();
            byte[] table = TestSupport.hex("018f3c2e7a1b7c3d8e4f0000000000e0");
            byte[] column = TestSupport.hex(SECRET);
            String[] tenant = {null, "a", "b"};
            for (long i = 1; i <= 2; i++) {
                byte[] stored = h.bytes("bf_tenanted", "secret", i);
                assertEquals("secret " + i, new String(c.decrypt(stored, FieldContext.of(table,
                        column).withTenant(tenantId(tenant[(int) i]))), StandardCharsets.UTF_8));
                String other = tenant[(int) (3 - i)];
                assertThrows(RuntimeException.class, () -> c.decrypt(stored, FieldContext.of(table,
                        column).withTenant(tenantId(other))));
                final long id2 = i;
                try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant[(int) i])
                        .openSession()) {
                    assertEquals(List.of(id2), FieldsealQueries.of(s, Tenanted.class)
                            .whereIndex("secretIndex", "secret " + i).list().stream()
                            .map(t -> t.id).toList());
                }
                try (Session s = h.app.withOptions().tenantIdentifier((Object) other)
                        .openSession()) {
                    assertEquals(List.of(), FieldsealQueries.of(s, Tenanted.class)
                            .whereIndex("secretIndex", "secret " + i).list());
                }
            }
        }
    }

    @Test
    void bf24ResumeWithTheTenantColumnChangedIsRefused() {
        for (String what : List.of("type", "unbound")) {
            try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
                tenanted(h, row(1, "t1", "r1"), row(2, "t2", "r2"), row(3, "t3", "r3"));
                init(h);
                String id = killedAfterFirst(h, h.setup(), secretOnly("region", "--batch-size",
                        "1"));
                h.rewriteConfig(id, d -> {
                    if (what.equals("type")) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> t = (Map<String, Object>) BackfillHarness.columnOf(d,
                                SECRET).get("tenant");
                        t.put("type", "int");
                    } else {
                        BackfillHarness.columnOf(d, SECRET).put("tenant", null);
                    }
                });
                var before = h.snapshot("bf_tenanted");
                refused(h.run(h.setup(), "resume", id), member(SECRET, ".tenant"));
                assertEquals(before, h.snapshot("bf_tenanted"));
            }
        }
    }

    @Test
    void bf26TenantColumnMismatchesAreRefusedAtStart() {
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "r1"));
            init(h);
            refused(h.run(h.setup(), "encrypt", "Tenanted", "--columns", "secret", "--source",
                    "secret=secretLegacy", ACK), "secret");
            refused(h.run(h.setup(), "encrypt", "Tenanted", "--columns", "plain", "--source",
                    "plain=plainLegacy", "--tenant", "region", ACK), "--tenant region");
            refused(h.run(h.setup(), "encrypt", "Tenanted", "--columns", "secret", "--source",
                    "secret=secretLegacy", "--tenant", "plain", ACK), "--tenant plain");
            assertEquals(0, h.runs());
        }
    }

    @Test
    void bf28ATenantColumnNullOnEveryRowFixesNothingForItsColumn() {
        for (boolean both : new boolean[] {true, false}) {
            try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
                tenanted(h, row(1, null, "r1"), row(2, null, "r2"), row(3, null, "r3"),
                        row(4, null, "r4"));
                init(h);
                String a = killedAfterFirst(h, h.setup(), tenantArgs("tenant", "--batch-size",
                        "2"));
                ok(h.run(h.setup(), "abandon", a));
                Map<String, long[]> perColumn = h.columnRows(a);
                assertTrue(perColumn.get(PLAIN)[0] > 0);
                assertEquals(0, perColumn.get(SECRET)[0]);
                assertTrue(((Number) h.runRow(a).get("values_written")).longValue() > 0);
                assertTrue(h.failures(a, SECRET).values().stream()
                        .allMatch("CONTEXT_UNAVAILABLE"::equals));
                BackfillHarness.Result r = h.run(h.setup(), both ? tenantArgs("region")
                        : secretOnly("region"));
                ok(r);
                assertEquals("complete", h.runRow(r.runId()).get("status"));
                Fieldseal c = BackfillEncryptTest.client();
                byte[] table = TestSupport.hex("018f3c2e7a1b7c3d8e4f0000000000e0");
                for (long i = 1; i <= 4; i++) {
                    assertEquals("secret " + i, new String(c.decrypt(h.bytes("bf_tenanted",
                            "secret", i), FieldContext.of(table, TestSupport.hex(SECRET))
                            .withTenant(tenantId("r" + i))), StandardCharsets.UTF_8));
                }
            }
        }
    }

    // --- BF-29, BF-31: earlier runs of versions 3 and 2 ---------------------------------------

    @Test
    void bf29AVersion3RunIsComparedPerColumn() {
        // The tenant column of a column it wrote.
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, "t1", "r1"), row(2, "t2", "r2"));
            init(h);
            String a = h.run(h.setup(), secretOnly("tenant", "--batch-size", "1")).runId();
            h.version(a, 3);
            h.exec("UPDATE bf_tenanted SET secret = NULL, secretIndex = NULL WHERE id = 2");
            List<Long> counts = h.stateCounts();
            var before = h.snapshot("bf_tenanted");
            refused(h.run(h.setup(), secretOnly("region")), "run " + a, member(SECRET, ".tenant"));
            assertEquals(counts, h.stateCounts());
            assertEquals(before, h.snapshot("bf_tenanted"));
        }
        // A changed index declaration on a column it wrote; then on one it covered and did not.
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            h.exec("INSERT INTO bf_ledger (id, version, ageLegacy, status) VALUES (1, 0, '30', "
                    + "'active')");
            h.exec("INSERT INTO bf_ledger (id, version, emailLegacy, ageLegacy, status) VALUES (2, "
                    + "0, 'b@example.com', '31', 'active')");
            init(h);
            String a = h.run(h.setup(), two()).runId();
            h.version(a, 3);
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("truncate_bits", 16L));
            refused(h.run(h.setup(), two()), "run " + a, member(EMAIL, ".indexes[exact]"
                    + ".truncate_bits"));
        }
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            h.exec("INSERT INTO bf_ledger (id, version, ageLegacy, status) VALUES (1, 0, '30', "
                    + "'active')");
            init(h);
            String a = h.run(h.setup(), two()).runId();
            assertEquals(0, h.columnRows(a).get(EMAIL)[0], "the run wrote nothing in email");
            h.version(a, 3);
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("truncate_bits", 16L));
            ok(h.run(h.setup(), two()));
        }
    }

    @Test
    void bf31AVersion2RunIsComparedPerRun() {
        // The index half: email wrote nothing, but a version 2 run is compared per run.
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            h.exec("INSERT INTO bf_ledger (id, version, ageLegacy, status) VALUES (1, 0, '30', "
                    + "'active')");
            init(h);
            String a = h.run(h.setup(), two()).runId();
            asVersion2(h, a);
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("suite_id", 0xFF02L));
            refused(h.run(h.setup(), two()), "run " + a, member(EMAIL, ".indexes[exact]"
                    + ".suite_id"));
        }
        // The tenant half: secret failed on every row, plain was written.
        try (BackfillHarness h = new BackfillHarness(Tenanted.class)) {
            tenanted(h, row(1, null, "r1"), row(2, null, "r2"));
            init(h);
            String a = h.run(h.setup(), tenantArgs("tenant")).runId();
            asVersion2(h, a);
            List<Long> counts = h.stateCounts();
            refused(h.run(h.setup(), tenantArgs("region")), "run " + a, member(SECRET,
                    ".tenant"));
            assertEquals(counts, h.stateCounts());
        }
    }

    /** A version 2 run as it was recorded: no column rows, no scope or index key version. */
    @SuppressWarnings("unchecked")
    static void asVersion2(BackfillHarness h, String runId) {
        h.version(runId, 2);
        h.rewriteConfig(runId, d -> {
            d.remove("scope");
            for (Object col : (List<Object>) d.get("columns")) {
                for (Object i : (List<Object>) ((Map<String, Object>) col).get("indexes")) {
                    ((Map<String, Object>) i).remove("index_key_version");
                }
            }
        });
        h.exec("DELETE FROM " + BackfillHarness.COLUMNS + " WHERE run_id = ?", runId);
    }

    // --- BF-57: the index key version ---------------------------------------------------------

    @Test
    void bf57AChangedIndexKeyVersionIsRefusedAndAVersion4RunReadsAsOne() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 4);
            init(h);
            String a = h.run(h.setup(), two()).runId();
            String keyVersion = member(EMAIL, ".indexes[exact].index_key_version");
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("index_key_version", 2L));
            var before = h.snapshot("bf_ledger");
            refused(h.run(h.setup(), two()), "run " + a, keyVersion);
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .remove("index_key_version"));
            refused(h.run(h.setup(), two()), "run " + a, keyVersion);
            assertEquals(before, h.snapshot("bf_ledger"));
            h.version(a, 4);
            ok(h.run(h.setup(), two()));
        }
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 12);
            init(h);
            String id = killedAfterFirst(h, h.setup(), two("--batch-size", "4"));
            h.rewriteConfig(id, d -> BackfillHarness.indexOf(d, EMAIL, "exact")
                    .put("index_key_version", 2L));
            refused(h.run(h.setup(), "resume", id), member(EMAIL,
                    ".indexes[exact].index_key_version"));
        }
    }

    // --- BF-40: an index added, changed or declared again --------------------------------------

    static void rebuildRows(BackfillHarness h, int from, int to) {
        for (int i = from; i <= to; i++) {
            h.exec("INSERT INTO fs_rebuild (id, email, kind) VALUES (?, ?, 'a')",
                    new UUID(0, i), ("r" + i + "@example.com").getBytes(StandardCharsets.UTF_8));
        }
    }

    static String[] rebuildArgs() {
        String[] a = {"encrypt", "Rebuild", "--columns", "email", "--in-place", "email", ACK};
        return PG ? BackfillHarness.with(a, "--acknowledge-in-place-conversion") : a;
    }

    @Test
    void bf40IndexesAddedChangedAndDeclaredAgain() {
        // 1: a building index added since: a note, and both indexes written.
        try (BackfillHarness h = new BackfillHarness(Rebuild.class)) {
            rebuildRows(h, 1, 3);
            init(h);
            String a = h.run(h.permissive(), rebuildArgs()).runId();
            h.rewriteConfig(a, d -> BackfillHarness.dropIndex(d, REBUILD_EMAIL, "exact-v2"));
            rebuildRows(h, 4, 5);
            BackfillHarness.Result r = h.run(h.permissive(), rebuildArgs());
            ok(r);
            String note = r.out().stream().filter(l -> l.startsWith("note: index 'exact-v2'"))
                    .findFirst().orElseThrow(() -> new AssertionError(r.all()));
            assertTrue(note.contains("email (" + REBUILD_EMAIL + ")") && note.contains(a), note);
            assertEquals(0, h.count("SELECT COUNT(*) FROM fs_rebuild WHERE emailIndex IS NULL OR "
                    + "emailIndexV2 IS NULL"));
        }
        // 2: a serving index added since: refused, naming it. 3: filled by a reindex: starts.
        try (BackfillHarness h = new BackfillHarness(Rebuild.class)) {
            rebuildRows(h, 1, 3);
            init(h);
            String a = h.run(h.permissive(), rebuildArgs()).runId();
            AtomicReference<Map<String, Object>> exact = new AtomicReference<>();
            h.rewriteConfig(a, d -> {
                exact.set(BackfillHarness.indexOf(d, REBUILD_EMAIL, "exact"));
                BackfillHarness.dropIndex(d, REBUILD_EMAIL, "exact");
            });
            refused(h.run(h.permissive(), rebuildArgs()), "run " + a, member(REBUILD_EMAIL,
                    ".indexes[exact] (added since the recorded run, and it serves lookups)"));
            String reindex = plantReindex(h, a, exact.get());
            BackfillHarness.Result r = h.run(h.permissive(), rebuildArgs());
            ok(r);
            assertFalse(r.runId().equals(reindex));
        }
        // 4: a changed declaration under the same index_id: refused, naming the member.
        try (BackfillHarness h = new BackfillHarness(Rebuild.class)) {
            rebuildRows(h, 1, 3);
            init(h);
            String a = h.run(h.permissive(), rebuildArgs()).runId();
            h.rewriteConfig(a, d -> BackfillHarness.indexOf(d, REBUILD_EMAIL, "exact")
                    .put("normalize", "identity"));
            refused(h.run(h.permissive(), rebuildArgs()), "run " + a, member(REBUILD_EMAIL,
                    ".indexes[exact].normalize"));
        }
        // 5: removed by one run and present again in the next: starts, warning naming both.
        try (BackfillHarness h = new BackfillHarness(Rebuild.class)) {
            rebuildRows(h, 1, 3);
            init(h);
            String a = h.run(h.permissive(), rebuildArgs()).runId();
            rebuildRows(h, 4, 5);
            String b = h.run(h.permissive(), rebuildArgs()).runId();
            h.exec("UPDATE " + BackfillHarness.RUNS + " SET started_at = '2026-01-02T00:00:00Z' "
                    + "WHERE run_id = ?", b);
            h.exec("UPDATE " + BackfillHarness.RUNS + " SET started_at = '2026-01-01T00:00:00Z' "
                    + "WHERE run_id = ?", a);
            h.rewriteConfig(b, d -> BackfillHarness.dropIndex(d, REBUILD_EMAIL, "exact-v2"));
            rebuildRows(h, 6, 6);
            BackfillHarness.Result r = h.run(h.permissive(), rebuildArgs());
            ok(r);
            assertTrue(r.out().stream().anyMatch(l -> l.startsWith("warning: index 'exact-v2'")
                    && l.contains("run " + a) && l.contains("later run " + b)), r.all());
        }
    }

    /**
     * A {@code complete} {@code reindex} run of one index, started after run {@code after}
     * ended, with no failure in the column: §4's way to lift an added serving index's refusal.
     */
    static String plantReindex(BackfillHarness h, String after, Map<String, Object> index) {
        String id = "00000000-0000-7000-8000-000000000001";
        h.exec("INSERT INTO " + BackfillHarness.RUNS + " (" + String.join(", ",
                BackfillState.RUN_COLUMNS) + ") SELECT ?, 5, 'reindex', table_uuid, NULL, "
                + "table_name, config_hash, config, 'complete', 1, NULL, rows_scanned, 0, 0, 0, 0, "
                + "0, '2999-01-01T00:00:00Z', '2999-01-01T00:00:01Z', '2999-01-01T00:00:01Z', "
                + "frontend FROM " + BackfillHarness.RUNS + " WHERE run_id = ?", id, after);
        h.rewriteConfig(id, d -> {
            d.put("job", "reindex");
            d.put("write_suite", null);
            BackfillHarness.columnOf(d, REBUILD_EMAIL).put("indexes",
                    new ArrayList<>(List.of(index)));
        });
        h.exec("INSERT INTO " + BackfillHarness.COLUMNS + " (" + String.join(", ",
                BackfillState.COLUMN_COLUMNS) + ") VALUES (?, ?, 0, 3, 0, 0, 0)", id,
                REBUILD_EMAIL);
        return id;
    }

    // --- BF-58: application writes go through between batches --------------------------------

    @Test
    void bf58ApplicationWritesCompleteBetweenBatchesNotAfterTheRun() throws Exception {
        try (BackfillHarness h = new BackfillHarness(Hashed.class)) {
            for (long i = 1; i <= 24; i++) {
                h.exec("INSERT INTO bf_hashed (id, emailLegacy, label) VALUES (?, ?, 'x')", i,
                        "h" + i + "@example.com");
            }
            init(h);
            h.real = true;
            List<Long> batchNanos = Collections.synchronizedList(new ArrayList<>());
            long[] batchStart = {0};
            h.beforeBatch = n -> batchStart[0] = System.nanoTime();
            h.betweenBatches = seq -> batchNanos.add(System.nanoTime() - batchStart[0]);
            AtomicBoolean done = new AtomicBoolean();
            List<Long> writeNanos = Collections.synchronizedList(new ArrayList<>());
            CompletableFuture<Void> writer = CompletableFuture.runAsync(() -> {
                int k = 0;
                while (!done.get()) {
                    long t0 = System.nanoTime();
                    String label = "w" + k++;
                    h.exec("UPDATE bf_hashed SET label = ? WHERE id = 12", label);
                    writeNanos.add(System.nanoTime() - t0);
                    try {
                        Thread.sleep(20);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            });
            long t0 = System.nanoTime();
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Hashed", "--source",
                    "email=emailLegacy", ACK, "--batch-size", "4", "--rows-per-second", "100000");
            long run = System.nanoTime() - t0;
            done.set(true);
            writer.get(60, TimeUnit.SECONDS);
            ok(r);
            assertTrue(batchNanos.size() >= 3, "several batches: " + batchNanos.size());
            long longest = Collections.max(batchNanos);
            long slowest = Collections.max(writeNanos);
            assertTrue(writeNanos.size() >= 3, "writes went through during the run");
            // Within about the longest batch's hold (with room for a slow machine), not the run.
            assertTrue(slowest < longest + TimeUnit.MILLISECONDS.toNanos(500),
                    "slowest write " + slowest / 1_000_000 + " ms, longest batch "
                            + longest / 1_000_000 + " ms, run " + run / 1_000_000 + " ms");
            assertTrue(slowest < run, "a write waited for the whole run");
        }
    }

    // --- the frontend's guards on the setup (docs/29 §11.3) ------------------------------------

    @Test
    void schemaActionsAreRefusedExceptValidateWhichIsSetToNone() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 2);
            init(h);
            // A contributor-qualified key is read before the unqualified one (docs/29 §11.3).
            String qualified = "orm." + FieldsealBackfill.DATABASE_ACTION;
            for (Object[] kv : new Object[][] {
                {FieldsealBackfill.HBM2DDL, "create-drop"},
                {FieldsealBackfill.HBM2DDL, "update"},
                {FieldsealBackfill.DATABASE_ACTION, "drop-and-create"},
                {qualified, "drop-and-create", FieldsealBackfill.DATABASE_ACTION, "none"},
            }) {
                BackfillHarness.Result r = h.run(with(h, kv), two());
                refused(r, (String) kv[0] + " to " + kv[1], "a schema action",
                        "Nothing was built");
                assertEquals(2, h.count("SELECT COUNT(*) FROM bf_ledger"), "the table is there");
                assertEquals(0, h.runs());
            }
            // validate would fail on the dropped column; the frontend runs no schema action.
            h.exec("ALTER TABLE bf_ledger DROP COLUMN status");
            for (String key : List.of(FieldsealBackfill.HBM2DDL,
                    FieldsealBackfill.DATABASE_ACTION, qualified)) {
                h.exec("UPDATE bf_ledger SET email = NULL, emailIndex = NULL, age = NULL");
                BackfillHarness.Result r = h.run(with(h, key, "validate"), two());
                ok(r);
                assertTrue(r.out().contains("override: " + key + " was validate, set to none for "
                        + "this run: the frontend runs no schema action, and checks the columns it "
                        + "needs itself (docs/29 §11.3)"), r.all());
            }
        }
    }

    @Test
    void aTenantChosenByConnectionSchemaOrCredentialsIsRefused() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            init(h);
            for (String key : FieldsealBackfill.MULTI_TENANT_KEYS) {
                refused(h.run(with(h, key, "com.example.Unused"), two()), key,
                        "Nothing was built");
            }
            refused(h.run(with(h, TestSchemaMapperFactory.KEY, "true"), two()),
                    "the session factory chooses the tenant by connection, schema or credentials");
            assertEquals(0, h.runs());
        }
    }

    @Test
    void aPlainTimestampInstantNeedsTheJdbcTimeZone() {
        try (BackfillHarness h = new BackfillHarness(Moment.class)) {
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Moment", "--source",
                    "at=atLegacy");
            ok(r);
            assertTrue(r.out().contains("setting: hibernate.jdbc.time_zone = (not set)"), r.all());
            String preferred = "hibernate.type.preferred_instant_jdbc_type";
            refused(h.run(with(h, preferred, "TIMESTAMP"), "encrypt", "Moment", "--source",
                    "at=atLegacy"), "plain TIMESTAMP", "hibernate.jdbc.time_zone");
            BackfillHarness.Result zoned = h.run(with(h, preferred, "TIMESTAMP",
                    "hibernate.jdbc.time_zone", "UTC"), "encrypt", "Moment", "--source",
                    "at=atLegacy");
            ok(zoned);
            assertTrue(zoned.out().contains("setting: hibernate.jdbc.time_zone = UTC"),
                    zoned.all());
        }
    }

    // --- the command line ----------------------------------------------------------------------

    /** A setup named on the command line (docs/29 §11.3). */
    public static final class NamedSetup implements BackfillSetup {
        static volatile BackfillSetup delegate;

        public NamedSetup() {}

        @Override
        public Bootstrap configure(Job job) {
            return delegate.configure(job);
        }
    }

    @Test
    void theCommandLine() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            BackfillHarness.Result help = h.run(null, "--help");
            assertEquals(0, help.exit());
            assertTrue(help.out().get(0).contains(FieldsealBackfill.USAGE.lines().findFirst()
                    .orElseThrow()), help.all());
            assertEquals(2, h.run(null, "init").exit(), "no setup");
            assertEquals(2, h.run(h.setup(), "bogus").exit());
            assertEquals(2, h.run(h.setup(), "encrypt").exit());
            assertEquals(2, h.run(h.setup(), "init", "--batch-size", "4").exit());
            assertEquals(2, h.run(h.setup(), "init", "--setup", "x").exit());
            refused(h.run(h.setup(), "verify", "Ledger"), "verify runs under a `readonly` client");
            refused(h.run(null, "init", "--setup", "no.such.Setup"), "no such class");
            refused(h.run(null, "init", "--setup", String.class.getName()), "does not implement");

            NamedSetup.delegate = h.setup();
            BackfillHarness.Result first = h.run(null, "init", "--setup",
                    NamedSetup.class.getName());
            ok(first);
            assertTrue(first.out().contains("Created " + String.join(", ", BackfillHarness.RUNS,
                    BackfillHarness.FAILURES, BackfillHarness.COLUMNS) + "."), first.all());
            BackfillHarness.Result again = h.run(h.setup(), "init");
            ok(again);
            assertTrue(again.out().contains("All three state tables already exist."), again.all());

            legacy(h, 1, 6);
            refused(h.run(h.setup(), two("--batch-size", "abc")), "--batch-size");
            refused(h.run(h.setup(), two("--batch-size", "0")), "--batch-size");
            refused(h.run(h.setup(), two("--rows-per-second", "-1")), "--rows-per-second");
            assertEquals(0, h.runs());

            String id = killedAfterFirst(h, h.setup(), two("--batch-size", "2"));
            String version = System.getProperty("fieldseal.version");
            assertNotNull(version, "fieldseal.version is unset: build.gradle.kts sets it for `test`");
            assertEquals("hibernate/" + version, h.runRow(id).get("frontend"));
            BackfillHarness.Result abandoned = h.run(h.setup(), "abandon", id);
            ok(abandoned);
            assertEquals("abandoned", h.runRow(id).get("status"));
            refused(h.run(h.setup(), "abandon", id), "no running run " + id);
            refused(h.run(h.setup(), "resume", id), "`abandoned`, not `running`");
            refused(h.run(h.setup(), "resume", "nope"), "no run nope");
        }
    }
}
