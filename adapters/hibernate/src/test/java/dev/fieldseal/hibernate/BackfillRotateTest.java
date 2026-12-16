package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.num;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.report;
import static dev.fieldseal.hibernate.BackfillStartTest.refused;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import dev.fieldseal.core.KeyProviders;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.keyprovider.EnvelopeHeader;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.hibernate.fixture.Tenanted;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.hibernate.Session;
import org.junit.jupiter.api.Test;

/**
 * The {@code rotate} job (tools/backfill/PROCEDURE.md §7; docs/29 §11.9 step 6): each test cites
 * the scenario it proves. {@link Versions} is a key provider with three DEK versions, one active
 * for writes, as Django's and Prisma's rotate tests build theirs: every scope gets the same keys,
 * and its index key is the shared test key's, so the blind indexes are the ones the rest of the
 * suite derives. The application and every run use the same provider, so a test changes the
 * active version for both. The rows are {@link Tenanted} rows the application wrote: {@code plain}
 * is not tenant-bound and has no index, {@code secret} is tenant-bound and indexed.
 */
class BackfillRotateTest {
    static final String PLAIN = "018f3c2e7a1b7c3d8e4f0000000000e1";
    static final String SECRET = "018f3c2e7a1b7c3d8e4f0000000000e2";
    static final byte[] OLD = TestSupport.hex(TestSupport.key().get("key_id").asText());
    static final byte[] NEW = seq(16, 16);
    static final byte[] NEWER = seq(16, 32);
    static final String[] ROTATE = {"rotate", "Tenanted", "--tenant", "tenant"};
    static final Pattern VALUES = Pattern.compile("(plain|secret) \\d|plaintext@");

    static byte[] seq(int n, int from) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) (from + i);
        }
        return b;
    }

    static String hex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    /** Three DEK versions under one index key; {@link #active} is the write version. */
    static final class Versions implements KeyProvider {
        final Map<String, byte[]> deks = new ConcurrentHashMap<>();
        final KeyProvider fixed;
        volatile byte[] active = OLD;
        /** When set, the write key id alternates from one call to the next (§7.2's bad provider). */
        volatile byte[][] flapping;
        /** When set, a tenant-bound request's write version, by the tenant id's hex. */
        final Map<String, byte[]> perTenant = new ConcurrentHashMap<>();
        /**
         * When set, a DEK request misses ({@code KEY_UNAVAILABLE}) until a warm: a provider doing
         * I/O with a cold cache, or one whose cached key aged out or used up its budget.
         */
        volatile boolean cold;
        /** When set, a warm leaves the provider cold: a miss the warm cannot cure. */
        volatile boolean warmFails;
        final AtomicInteger warms = new AtomicInteger();
        private int turn;

        Versions() {
            byte[] dek = TestSupport.hex(TestSupport.key().get("tenant_dek").asText());
            deks.put(hex(OLD), dek);
            deks.put(hex(NEW), seq(32, 64));
            deks.put(hex(NEWER), seq(32, 96));
            fixed = KeyProviders.staticKeys(dek,
                    TestSupport.hex(TestSupport.key().get("tenant_index_key").asText()), OLD);
        }

        @Override
        public KeyMaterial encryptionKey(KeyRequest request) {
            if (request.isIndex()) {
                return fixed.encryptionKey(request);
            }
            if (cold) {
                throw new KeyUnavailableError("the key is not cached");
            }
            byte[] keyId;
            synchronized (this) {
                keyId = flapping == null ? active : flapping[turn++ % flapping.length];
            }
            if (request.tenantId() != null && perTenant.containsKey(hex(request.tenantId()))) {
                keyId = perTenant.get(hex(request.tenantId()));
            }
            byte[] dek = deks.get(hex(keyId));
            if (dek == null) {
                throw new KeyUnavailableError("the write version was destroyed");
            }
            return new KeyMaterial(dek.clone(), keyId.clone());
        }

        @Override
        public List<byte[]> decryptionKeys(EnvelopeHeader header) {
            byte[] dek = deks.get(hex(header.keyId()));
            return dek == null ? List.of() : List.of(dek.clone());
        }

        @Override
        public byte[] indexKey(KeyRequest request, int version) {
            return fixed.indexKey(request, version);
        }

        @Override
        public CompletableFuture<Void> warm(Collection<KeyRequest> requests) {
            warms.incrementAndGet();
            if (!warmFails) {
                cold = false;
            }
            return CompletableFuture.completedFuture(null);
        }

        void destroy(byte[] keyId) {
            deks.remove(hex(keyId));
        }
    }

    static FieldsealConfigurer configurer(Versions keys, ReadMode mode) {
        return b -> b.keyProvider(keys).allowedSuites(Set.of(0xFF01)).writeSuite(0xFF01)
                .readMode(mode).armProvisionalSuites(true).onWarning(w -> {});
    }

    /** A database with {@link Tenanted}'s table and the state tables, keyed by {@code keys}. */
    static BackfillHarness harness(Versions keys) {
        BackfillHarness h = new BackfillHarness(mode -> configurer(keys, mode), Tenanted.class);
        ok(h.run(h.setup(), "init"));
        return h;
    }

    static String tenant(long id) {
        return id % 2 == 0 ? "t2" : "t1";
    }

    /** Rows {@code from..to}, written by the application under {@code under}. */
    static void seed(BackfillHarness h, Versions keys, long from, long to, byte[] under) {
        keys.active = under;
        for (long i = from; i <= to; i++) {
            try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant(i))
                    .openSession()) {
                s.beginTransaction();
                Tenanted t = new Tenanted();
                t.id = i;
                t.tenant = tenant(i);
                t.region = "r" + i;
                t.plain = "plain " + i;
                t.secret = "secret " + i;
                s.persist(t);
                s.getTransaction().commit();
            }
        }
    }

    static Tenanted read(BackfillHarness h, long id) {
        String t = (String) h.one("SELECT tenant FROM bf_tenanted WHERE id = ?", id);
        try (Session s = h.app.withOptions().tenantIdentifier((Object) t).openSession()) {
            return s.find(Tenanted.class, id);
        }
    }

    static String keyIdOf(BackfillHarness h, String column, long id) {
        HeaderFields header = Fieldseal.readHeader(h.bytes("bf_tenanted", column, id)).orElseThrow();
        return hex(header.keyId());
    }

    static void plant(BackfillHarness h, long id, String tenant, byte[] plain, byte[] secret) {
        h.exec("INSERT INTO bf_tenanted (id, tenant, region, plain, secret) VALUES (?, ?, ?, ?, ?)",
                id, tenant, "r" + id, BackfillClearTest.bytes(plain),
                BackfillClearTest.bytes(secret));
    }

    static String[] rotate(String... more) {
        return BackfillHarness.with(ROTATE, more);
    }

    /** The text after a §9 item's heading, between its first pair of fences. */
    static String procedureText(String heading) throws IOException {
        String p = Files.readString(TestSupport.VECTORS.getParent()
                .resolve(Path.of("tools", "backfill", "PROCEDURE.md")));
        String after = p.split(Pattern.quote(heading), 2)[1];
        String block = after.split("```", 3)[1];
        return block.substring(block.indexOf('\n') + 1).replaceAll("\n$", "");
    }

    @Test
    void printsSection9Item2Verbatim() throws IOException {
        assertEquals(procedureText("**2. At the end of every `rotate` run**"),
                BackfillReport.ROTATE_END);
    }

    // --- BF-11 ----------------------------------------------------------------------------------

    @Test
    void bf11RotatesStaleEnvelopesAndLeavesTheRest() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 12, OLD);
            seed(h, keys, 13, 15, NEW);
            plant(h, 16, "t2", null, null);
            plant(h, 17, "t1", "plain@legacy.example".getBytes(StandardCharsets.UTF_8),
                    "plaintext@legacy.example".getBytes(StandardCharsets.UTF_8));
            Map<Long, List<Object>> before = h.snapshot("bf_tenanted");
            keys.active = NEW;

            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            assertEquals(List.of(), r.err());
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(17, num(rep, "rows_scanned"));
            assertEquals(24, num(rep, "values_written"));
            assertEquals(6, num(rep, "values_current"));
            assertEquals(2, num(rep, "values_null"));
            assertEquals(2, num(rep, "values_anomalous"));
            assertEquals(0, num(rep, "values_failed"));
            assertEquals(false, rep.get("fully_converted"));
            // §9 item 2, the line before the JSON report; §9 item 4's first line, for the anomalies.
            assertEquals(BackfillReport.ROTATE_END, r.out().get(r.out().size() - 2), r.all());
            assertTrue(r.out().contains(BackfillReport.NOT_ROTATED), r.all());
            // BF-16.
            assertFalse(VALUES.matcher(r.all()).find(), r.all());

            Map<Long, List<Object>> after = h.snapshot("bf_tenanted");
            List<String> cols = columns(h);
            for (long id = 1; id <= 12; id++) {
                assertEquals(hex(NEW), keyIdOf(h, "plain", id));
                assertEquals(hex(NEW), keyIdOf(h, "secret", id));
                assertNotEquals(at(before, cols, id, "secret"), at(after, cols, id, "secret"));
                assertEquals(at(before, cols, id, "secretindex"), at(after, cols, id, "secretindex"),
                        "the index column is never touched (§7.3)");
                Tenanted t = read(h, id);
                assertEquals("plain " + id, t.plain);
                assertEquals("secret " + id, t.secret);
            }
            for (long id = 13; id <= 17; id++) {
                assertEquals(before.get(id), after.get(id), "row " + id + " has bytes unchanged");
            }
            // The index still finds a rotated row.
            try (Session s = h.app.withOptions().tenantIdentifier((Object) "t1").openSession()) {
                assertEquals(List.of(1L), FieldsealQueries.of(s, Tenanted.class)
                        .whereIndex("secretIndex", "secret 1").list().stream().map(t -> t.id)
                        .toList());
            }

            // A second run finds every envelope current.
            BackfillHarness.Result again = h.run(h.setup(), ROTATE);
            ok(again);
            Map<String, Object> second = report(again);
            assertEquals(0, num(second, "values_written"));
            assertEquals(30, num(second, "values_current"));
            assertEquals(2, num(second, "values_anomalous"));
            assertEquals(after, h.snapshot("bf_tenanted"));
        }
    }

    /** The snapshot's column names, lower-cased, in order: the id first, then {@code t.*}. */
    static List<String> columns(BackfillHarness h) {
        List<String> out = new ArrayList<>();
        out.add("id");
        h.app.inTransaction(s -> s.doWork(c -> {
            try (var st = c.createStatement();
                    var rs = st.executeQuery("SELECT t.* FROM bf_tenanted t WHERE 1 = 0")) {
                for (int i = 1; i <= rs.getMetaData().getColumnCount(); i++) {
                    out.add(rs.getMetaData().getColumnName(i).toLowerCase());
                }
            }
        }));
        return out;
    }

    static Object at(Map<Long, List<Object>> snap, List<String> cols, long id, String column) {
        return snap.get(id).get(cols.indexOf(column));
    }

    @Test
    void bf11AStaleSuiteEnvelopeIsAttemptedAndAReservedVersionValueIsAnomalous() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 2, NEW);
            // Long enough for 0xFF02's fixed overhead, so that the patched header is recognized.
            try (Session s = h.app.withOptions().tenantIdentifier((Object) "t1").openSession()) {
                s.beginTransaction();
                s.find(Tenanted.class, 1L).secret = "secret 1 " + "x".repeat(300);
                s.getTransaction().commit();
            }
            // One suite can be written here (0xFF02 is registered and unbuilt), so the stale-suite
            // envelope is a write-key envelope whose header names 0xFF02, as Prisma's BF-11 builds
            // it. Its key id is the probe's, so only the suite tells it from a current one;
            // rotating it fails at the decrypt, as any value whose header was altered does.
            byte[] stale = h.bytes("bf_tenanted", "secret", 1).clone();
            stale[1] = (byte) 0xFF;
            stale[2] = 0x02;
            HeaderFields header = Fieldseal.readHeader(stale).orElseThrow();
            assertEquals(0xFF02, header.suiteId());
            assertArrayEquals(NEW, header.keyId());
            h.exec("UPDATE bf_tenanted SET secret = ? WHERE id = 1", stale);
            // §6.2's reserved version: fmt_ver 0x02, 111 bytes or more, is not an envelope.
            byte[] reserved = new byte[121];
            reserved[0] = 0x02;
            java.util.Arrays.fill(reserved, 1, reserved.length, (byte) 9);
            byte[] reservedPlain = new byte[116];
            reservedPlain[0] = 0x02;
            java.util.Arrays.fill(reservedPlain, 1, reservedPlain.length, (byte) 7);
            plant(h, 3, "t1", reservedPlain, reserved);
            Map<Long, List<Object>> before = h.snapshot("bf_tenanted");
            keys.active = NEW;

            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(3, num(rep, "rows_scanned"));
            assertEquals(0, num(rep, "values_written"));
            assertEquals(3, num(rep, "values_current"));
            assertEquals(0, num(rep, "values_null"));
            assertEquals(2, num(rep, "values_anomalous"));
            assertEquals(1, num(rep, "values_failed"));
            assertEquals(before, h.snapshot("bf_tenanted"));
            assertEquals(Set.of("[\"1\"]"), h.failures(r.runId(), SECRET).keySet());
            assertEquals(Map.of(), h.failures(r.runId(), PLAIN));
        }
    }

    @Test
    void bf11TheRotatedEnvelopeDecryptsToTheSamePlaintextBytes() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 4, OLD);
            keys.active = NEWER;
            ok(h.run(h.setup(), ROTATE));
            keys.destroy(OLD);
            for (long id = 1; id <= 4; id++) {
                Tenanted t = read(h, id);
                assertEquals("plain " + id, t.plain);
                assertEquals("secret " + id, t.secret);
            }
        }
    }

    // --- §7.2, §4: the config and the probe -------------------------------------------------------

    @Test
    void recordsTheWriteSuiteAndNoIndexAndComparesWithNoEarlierRun() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 2, OLD);
            keys.active = NEW;
            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            String line = r.out().stream().filter(l -> l.startsWith("config: ")).findFirst()
                    .orElseThrow();
            @SuppressWarnings("unchecked")
            Map<String, Object> config = (Map<String, Object>) BackfillJson.parse(
                    line.substring("config: ".length()));
            assertEquals("rotate", config.get("job"));
            assertEquals(0xFF01L, ((Number) config.get("write_suite")).longValue());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> columns = (List<Map<String, Object>>) config.get("columns");
            assertEquals(2, columns.size());
            for (Map<String, Object> c : columns) {
                assertEquals(List.of(), c.get("indexes"));
            }
            // An earlier run under another tenant column would refuse an encrypt or reindex run
            // (§4.2); rotate compares none.
            ok(h.run(h.setup(), "rotate", "Tenanted", "--columns", "plain"));
        }
    }

    @Test
    void takesTheWriteKeyIdOncePerBatchSoANewVersionIsPickedUpAtTheNextBatch() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 12, OLD);
            keys.active = NEW;
            h.betweenBatches = seq -> {
                if (seq == 1) {
                    keys.active = NEWER;
                }
            };
            BackfillHarness.Result r = h.run(h.setup(), rotate("--batch-size", "4"));
            ok(r);
            assertEquals(24, num(report(r), "values_written"));
            List<String> ids = new ArrayList<>();
            for (long id = 1; id <= 12; id++) {
                ids.add(keyIdOf(h, "plain", id));
            }
            assertTrue(ids.contains(hex(NEW)), ids.toString());
            assertTrue(ids.contains(hex(NEWER)), ids.toString());
        }
    }

    @Test
    void takesTheWriteKeyIdPerTenantSoEachTenantsValuesGoToItsOwnVersion() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 6, OLD);
            keys.active = NEW;
            // A provider with a write version per tenant: one batch holds both tenants' rows,
            // so a probe shared between them would stop the process on a key id mismatch.
            keys.perTenant.put(hex("t1".getBytes(StandardCharsets.UTF_8)), NEW);
            keys.perTenant.put(hex("t2".getBytes(StandardCharsets.UTF_8)), NEWER);
            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            assertEquals(12, num(report(r), "values_written"), r.all());
            for (long id = 1; id <= 6; id++) {
                assertEquals(hex(NEW), keyIdOf(h, "plain", id));
                assertEquals(hex(id % 2 == 0 ? NEWER : NEW), keyIdOf(h, "secret", id));
                assertEquals("secret " + id, read(h, id).secret);
            }
            BackfillHarness.Result again = h.run(h.setup(), ROTATE);
            ok(again);
            assertEquals(0, num(report(again), "values_written"), again.all());
            assertEquals(12, num(report(again), "values_current"), again.all());
        }
    }

    // --- docs/29 §11.6 item 7: a key miss is retried once after a warm -------------------------

    @Test
    void rotateRetriesAKeyMissOnceAfterAWarmAndAMissTheWarmCannotCureFailsTheValue() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 8, OLD);
            keys.active = NEW;
            keys.cold = true;
            // The cache goes cold again between batches, as a key that ages out mid-run does.
            h.betweenBatches = seq -> keys.cold = true;
            BackfillHarness.Result r = h.run(h.setup(), rotate("--batch-size", "4"));
            ok(r);
            assertEquals(16, num(report(r), "values_written"), r.all());
            assertTrue(keys.warms.get() >= 2, "warms " + keys.warms.get());
            for (long id = 1; id <= 8; id++) {
                assertEquals(hex(NEW), keyIdOf(h, "secret", id));
            }
        }
        Versions dead = new Versions();
        try (BackfillHarness h = harness(dead)) {
            seed(h, dead, 1, 4, OLD);
            dead.active = NEW;
            dead.cold = true;
            dead.warmFails = true;
            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            assertEquals(0, num(report(r), "values_written"), r.all());
            assertEquals(8, num(report(r), "values_failed"), r.all());
            assertEquals(Map.of("KEY_UNAVAILABLE", 8L), report(r).get("failures_by_code"));
            assertTrue(dead.warms.get() >= 1);
        }
    }

    @Test
    void encryptRetriesAKeyMissOnceAfterAWarm() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            for (long id = 1; id <= 8; id++) {
                h.exec("INSERT INTO bf_tenanted (id, tenant, region, plainLegacy, secretLegacy) "
                        + "VALUES (?, ?, ?, ?, ?)", id, tenant(id), "r" + id, "plain " + id,
                        "secret " + id);
            }
            keys.cold = true;
            h.betweenBatches = seq -> keys.cold = true;
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Tenanted", "--source",
                    "plain=plainLegacy", "--source", "secret=secretLegacy", "--tenant", "tenant",
                    BackfillEncryptTest.ACK, "--batch-size", "4");
            ok(r);
            assertEquals(16, num(report(r), "values_written"), r.all());
            assertTrue(keys.warms.get() >= 2, "warms " + keys.warms.get());
            for (long id = 1; id <= 8; id++) {
                assertEquals("secret " + id, read(h, id).secret);
            }
        }
    }

    @Test
    void aRotatedKeyIdOtherThanTheProbesStopsTheProcessWithTheBatchRolledBack() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 6, OLD);
            Map<Long, List<Object>> before = h.snapshot("bf_tenanted");
            keys.flapping = new byte[][] {NEW, NEWER};
            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            assertEquals(1, r.exit(), r.all());
            assertTrue(String.join("\n", r.err()).contains(
                    "carries a key id other than the one this batch's encryption"), r.all());
            assertEquals(before, h.snapshot("bf_tenanted"));
            String runId = (String) h.one("SELECT run_id FROM " + BackfillHarness.RUNS);
            assertEquals("running", ((String) h.runRow(runId).get("status")).trim());
            assertEquals(0, h.runCount(runId, "values_written"));
        }
    }

    // --- BF-12, BF-13 -----------------------------------------------------------------------------

    @Test
    void bf12KilledBetweenBatchesResumedThenANewRunFindsEveryValueCurrent() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 10, OLD);
            keys.active = NEW;
            h.betweenBatches = seq -> {
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            String runId = new BackfillHarness.Result(0,
                    h.killed(h.setup(), rotate("--batch-size", "3")), List.of()).runId();
            h.betweenBatches = null;
            Map<Long, List<Object>> mid = h.snapshot("bf_tenanted");

            BackfillHarness.Result resumed = h.run(h.setup(), "resume", runId);
            ok(resumed);
            assertTrue(resumed.out().get(0).startsWith("run " + runId + ": job rotate, resumed"),
                    resumed.all());
            Map<String, Object> rep = report(resumed);
            assertEquals("complete", rep.get("status"));
            assertEquals(10, num(rep, "rows_scanned"));
            assertEquals(20, num(rep, "values_written"));
            assertEquals(0, num(rep, "values_current"));
            Map<Long, List<Object>> end = h.snapshot("bf_tenanted");
            List<String> cols = columns(h);
            int rotatedBefore = 0;
            for (long id = 1; id <= 10; id++) {
                String plain = (String) at(mid, cols, id, "plain");
                HeaderFields was = Fieldseal.readHeader(HexFormat.of().parseHex(plain)).orElseThrow();
                if (hex(NEW).equals(hex(was.keyId()))) {
                    rotatedBefore++;
                    assertEquals(mid.get(id), end.get(id), "rotated before the kill: unchanged");
                }
                assertEquals(hex(NEW), keyIdOf(h, "secret", id));
            }
            assertTrue(rotatedBefore > 0 && rotatedBefore < 10, "rotated before the kill: "
                    + rotatedBefore);

            // BF-04's half: the new run writes nothing, and every envelope keeps its bytes.
            BackfillHarness.Result again = h.run(h.setup(), ROTATE);
            ok(again);
            assertEquals(0, num(report(again), "values_written"));
            assertEquals(20, num(report(again), "values_current"));
            assertEquals(end, h.snapshot("bf_tenanted"));
        }
    }

    @Test
    void bf13AnUndecryptableEnvelopeAndOneUnderADestroyedKeyFailAlone() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 5, OLD);
            seed(h, keys, 6, 6, NEWER);
            byte[] broken = h.bytes("bf_tenanted", "secret", 2).clone();
            broken[broken.length - 1] ^= 1;
            h.exec("UPDATE bf_tenanted SET secret = ? WHERE id = 2", broken);
            keys.destroy(NEWER);
            keys.active = NEW;

            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(3, num(rep, "values_failed"));
            assertEquals(9, num(rep, "values_written"));
            assertEquals(false, rep.get("fully_converted"));
            @SuppressWarnings("unchecked")
            Map<String, Object> codes = (Map<String, Object>) rep.get("failures_by_code");
            assertEquals(2L, ((Number) codes.get("KEY_UNAVAILABLE")).longValue());
            List<String> tampered = codes.keySet().stream()
                    .filter(c -> !c.equals("KEY_UNAVAILABLE")).toList();
            assertEquals(1, tampered.size(), codes.toString());
            assertTrue(Set.of("TAG_INVALID", "COMMITMENT_INVALID").contains(tampered.get(0)),
                    codes.toString());
            assertEquals(Map.of("[\"2\"]", tampered.get(0), "[\"6\"]", "KEY_UNAVAILABLE"),
                    h.failures(r.runId(), SECRET));
            assertEquals(Map.of("[\"6\"]", "KEY_UNAVAILABLE"), h.failures(r.runId(), PLAIN));
            // §9 item 4: the report's first line says the table is not fully converted.
            assertTrue(r.out().contains(BackfillReport.NOT_ROTATED), r.all());
            assertArrayEquals(broken, h.bytes("bf_tenanted", "secret", 2));
            assertFalse(r.all().contains(hex(broken)));
            assertFalse(VALUES.matcher(r.all()).find(), r.all());
        }
    }

    // --- §7.3: context, refusals --------------------------------------------------------------

    @Test
    void failsATenantBoundValueWhoseRowHasNoTenantAndNeedsATenantColumn() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 2, OLD);
            h.exec("UPDATE bf_tenanted SET tenant = NULL WHERE id = 1");
            keys.active = NEW;
            BackfillHarness.Result r = h.run(h.setup(), ROTATE);
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals(3, num(rep, "values_written"));
            assertEquals(1, num(rep, "values_failed"));
            assertEquals(Map.of("CONTEXT_UNAVAILABLE", 1L), rep.get("failures_by_code"));

            refused(h.run(h.setup(), "rotate", "Tenanted"), "tenant-bound");
        }
    }

    @Test
    void isRefusedUnderAReadonlyClient() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 1, OLD);
            refused(h.run(h.setup(ReadMode.READONLY), ROTATE), "readonly");
            assertEquals(0, h.runs());
        }
    }

    @Test
    void hasNoSourceOption() {
        Versions keys = new Versions();
        try (BackfillHarness h = harness(keys)) {
            seed(h, keys, 1, 1, OLD);
            BackfillHarness.Result r = h.run(h.setup(), rotate("--source", "plain=plainLegacy"));
            assertEquals(2, r.exit(), r.all());
            assertTrue(r.all().contains("unknown option --source for rotate"), r.all());
            assertEquals(0, h.runs());
        }
    }
}
