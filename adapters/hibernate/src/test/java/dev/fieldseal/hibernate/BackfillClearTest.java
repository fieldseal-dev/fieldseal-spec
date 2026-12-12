package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillEncryptTest.column;
import static dev.fieldseal.hibernate.BackfillEncryptTest.num;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.report;
import static dev.fieldseal.hibernate.BackfillStartTest.refused;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.ReadMode;
import dev.fieldseal.hibernate.fixture.Cleared;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.hibernate.Session;
import org.junit.jupiter.api.Test;

/**
 * The {@code clear} job and its check (tools/backfill/PROCEDURE.md §14; docs/29 §11.9 step 6):
 * each test cites the scenario it proves. Rows are written by the application, so each holds
 * envelopes and every declared index value, then cleared by scope. {@link Cleared}'s {@code
 * body} and {@code memo} are tenant-bound under the text column {@code tenant}; {@code note} is
 * not, and is cleared with {@code --all-rows}. A clear reads no envelope, so the scope parsing
 * tests may name the integer {@code org} or the binary {@code bin} as the tenant column.
 *
 * <p>BF-50 and BF-51 need a prefilter that lets another tenant through, or misses a row of the
 * scope; no column type here makes the equality do either, so those two tests replace the
 * plan's prefilter before the run row, as Django's and Prisma's tests do.
 */
class BackfillClearTest {
    static final String BODY = "018f3c2e7a1b7c3d8e4f000000000101";
    static final String MEMO = "018f3c2e7a1b7c3d8e4f000000000102";
    static final String NOTE = "018f3c2e7a1b7c3d8e4f000000000103";
    static final String ACK = "--acknowledge-lookups-end";
    static final String[] TENANT = {"clear", "Cleared", "--columns", "body,memo", "--tenant",
        "tenant"};
    static final Pattern VALUES = Pattern.compile("(body|memo|note) \\d");

    static String tenant(long id) {
        return id % 2 == 0 ? "t2" : "t1";
    }

    static BackfillHarness harness() {
        BackfillHarness h = new BackfillHarness(Cleared.class);
        ok(h.run(h.setup(), "init"));
        return h;
    }

    /** Rows {@code from..to}, written by the application under their own tenant. */
    static void seed(BackfillHarness h, long from, long to) {
        for (long i = from; i <= to; i++) {
            try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant(i))
                    .openSession()) {
                s.beginTransaction();
                Cleared c = new Cleared();
                c.id = i;
                c.tenant = tenant(i);
                c.site = tenant(i);
                c.org = 100L + i % 2;
                c.bin = i % 2 == 0 ? new byte[] {0x0c, 0x0d} : new byte[] {0x0a, 0x0b};
                c.body = "body " + i;
                c.memo = "memo " + i;
                c.note = "note " + i;
                s.persist(c);
                s.getTransaction().commit();
            }
        }
    }

    /** A row written past the application: a tenant (or none) and index bytes of its own. */
    static void plant(BackfillHarness h, long id, String tenant, byte[] body, byte[] index) {
        h.exec("INSERT INTO bf_cleared (id, version, tenant, site, body, bodyIndex, bodyIndexV2, "
                + "memoIndex) VALUES (?, 0, ?, ?, ?, ?, ?, ?)", id, tenant, tenant, bytes(body),
                bytes(index), bytes(index), bytes(index));
    }

    static Object bytes(byte[] b) {
        return b == null ? BackfillHarness.NULL_BYTES : b;
    }

    static String[] tenant(String... more) {
        return BackfillHarness.with(TENANT, more);
    }

    /** Every row's every column, by lower-cased name; bytes as hex, numbers as longs. */
    static Map<Long, Map<String, Object>> rows(BackfillHarness h) {
        return h.app.fromTransaction(s -> s.doReturningWork(c -> {
            Map<Long, Map<String, Object>> out = new LinkedHashMap<>();
            try (var st = c.createStatement();
                    ResultSet rs = st.executeQuery("SELECT * FROM bf_cleared ORDER BY id")) {
                int n = rs.getMetaData().getColumnCount();
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    for (int i = 1; i <= n; i++) {
                        Object v = rs.getObject(i);
                        row.put(rs.getMetaData().getColumnName(i).toLowerCase(),
                                v instanceof byte[] b ? HexFormat.of().formatHex(b)
                                        : v instanceof Number x ? x.longValue() : v);
                    }
                    out.put((Long) row.get("id"), row);
                }
            }
            return out;
        }));
    }

    static final List<String> INDEXES = List.of("bodyindex", "bodyindexv2", "memoindex");

    static Map<String, Object> config(BackfillHarness.Result r) {
        String line = r.out().stream().filter(l -> l.startsWith("config: ")).findFirst()
                .orElseThrow(() -> new AssertionError(r.all()));
        @SuppressWarnings("unchecked")
        Map<String, Object> doc = (Map<String, Object>) BackfillJson.parse(
                line.substring("config: ".length()));
        return doc;
    }

    static List<Long> found(BackfillHarness h, String tenant, String index, String value) {
        try (Session s = h.app.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            return FieldsealQueries.of(s, Cleared.class).whereIndex(index, value).list().stream()
                    .map(c -> c.id).toList();
        }
    }

    static String sha256(String text) {
        return BackfillConfigHash.sha256Hex(text.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void printsSection9Items8And9Verbatim() throws IOException {
        assertEquals(BackfillRotateTest.procedureText("**8. Before a new `clear` run**"),
                BackfillReport.CLEAR_START);
        assertEquals(BackfillRotateTest.procedureText("**9. At the end of every `clear` run**"),
                BackfillReport.CLEAR_END);
    }

    // --- BF-17 ----------------------------------------------------------------------------------

    @Test
    void bf17TheThirdWorkedExampleReproducesItsHash() {
        String text = "{\"columns\":[{\"column_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e0f\","
                + "\"indexes\":[{\"argon2\":{\"memory_kib\":19456,\"time_cost\":2},\"idf\":"
                + "\"argon2id\",\"index_id\":\"exact\",\"index_key_version\":1,\"normalize\":"
                + "\"nfc-casefold-v1\",\"on_unindexable\":\"refuse\",\"storage\":\"binary\","
                + "\"suite_id\":65282,\"truncate_bits\":24},{\"argon2\":null,\"idf\":"
                + "\"hmac-sha512\",\"index_id\":\"exact2\",\"index_key_version\":1,\"normalize\":"
                + "\"nfc-casefold-v1\",\"on_unindexable\":\"bucket\",\"storage\":\"binary\","
                + "\"suite_id\":65282,\"truncate_bits\":16}],\"logical_type\":\"string\","
                + "\"source\":null,\"storage\":\"binary\",\"tenant\":{\"column\":\"tenant_id\","
                + "\"type\":\"int\"}}],\"cursor\":[{\"name\":\"id\",\"type\":\"int\"}],\"job\":"
                + "\"clear\",\"procedure_version\":5,\"scope\":"
                + "\"ecdf40652aebdf50b736bd5f8e8c4c7b905583c9fae09404af66bf87da0237c4\","
                + "\"table_uuid\":\"018f3c2e7a1b7c3d8e4f5a6b7c8d9e00\",\"write_suite\":null}";
        assertEquals(text, BackfillConfig.serialize(BackfillJson.parse(text)));
        assertEquals("e1db657cc66b6f8547dea57c808e66c1bf6323a4eb918c28bf2d015d2be317ad",
                BackfillConfig.digest(text));
        // The scope is the digest of the int tenant 4182's rendering, as a run computes it.
        BackfillPlan.ScopeValue v = BackfillPlan.scopeValue(BackfillPlan.TenantKind.INT, "4182",
                null, true);
        assertEquals("ecdf40652aebdf50b736bd5f8e8c4c7b905583c9fae09404af66bf87da0237c4",
                BackfillConfigHash.sha256Hex(v.bytes()));
        assertEquals(4182L, v.param());
    }

    @Test
    void aUuidScopeIsCanonicalizedBeforeItIsHashedAndBound() {
        // §5.5: a uuid tenant renders as lowercase hyphenated text, whatever form it was typed in,
        // so `scope` and the prefilter's parameter do not depend on the operator's typing.
        String canonical = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        for (String typed : List.of(canonical, "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0",
                "0f1e2d3c4b5a69788796a5b4c3d2e1f0", "0F1E2D3C4B5A69788796A5B4C3D2E1F0")) {
            BackfillPlan.ScopeValue v = BackfillPlan.scopeValue(BackfillPlan.TenantKind.UUID,
                    typed, null, true);
            assertEquals(sha256(canonical), BackfillConfigHash.sha256Hex(v.bytes()), typed);
            assertEquals(java.util.UUID.fromString(canonical), v.param(), typed);
        }
    }

    // --- BF-46 ----------------------------------------------------------------------------------

    @Test
    void bf46PrintsItem8AndRefusesWithoutTheAcknowledgement() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 4);
            Map<Long, Map<String, Object>> before = rows(h);
            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "t2"));
            refused(r, "--acknowledge-lookups-end was not given. Nothing was written.");
            assertTrue(String.join("\n", r.out()).contains(BackfillReport.CLEAR_START), r.all());
            assertEquals(before, rows(h));
            assertEquals(0, h.runs());
        }
    }

    @Test
    void bf46ClearsOneTenantsIndexValuesAndNothingElseThenTheLookups() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 10);
            // A row of the scope with no value; one whose body indexes are already NULL; rows
            // whose tenant is NULL and empty, with index bytes of their own.
            plant(h, 11, "t2", null, null);
            h.exec("UPDATE bf_cleared SET bodyIndex = NULL, bodyIndexV2 = NULL WHERE id = 2");
            plant(h, 12, null, "no tenant".getBytes(StandardCharsets.UTF_8),
                    new byte[] {(byte) 0xaa});
            plant(h, 13, "", "empty tenant".getBytes(StandardCharsets.UTF_8),
                    new byte[] {(byte) 0xcc});
            Map<Long, Map<String, Object>> before = rows(h);
            // The application wrote both of body's indexes, the serving one and the building one.
            for (long id = 1; id <= 10; id++) {
                if (id != 2) {
                    for (String index : INDEXES) {
                        assertNotNull(before.get(id).get(index), id + " " + index);
                    }
                }
            }

            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "t2", ACK));
            ok(r);
            assertEquals(List.of(), r.err());
            Map<String, Object> rep = report(r);
            assertEquals("clear", rep.get("job"));
            assertEquals("complete", rep.get("status"));
            assertEquals(6, num(rep, "rows_scanned"));
            assertEquals(9, num(rep, "values_written"));
            assertEquals(1, num(rep, "values_current"));
            assertEquals(2, num(rep, "values_null"));
            assertEquals(0, num(rep, "values_anomalous"));
            assertEquals(0, num(rep, "values_failed"));
            assertEquals(true, rep.get("scope_cleared"));
            assertFalse(rep.containsKey("fully_converted"));
            assertEquals(4, column(rep, BODY, "values_written"));
            assertEquals(1, column(rep, BODY, "values_current"));
            assertEquals(1, column(rep, BODY, "values_null"));
            assertEquals(5, column(rep, MEMO, "values_written"));
            assertEquals(1, column(rep, MEMO, "values_null"));
            // §9 item 9, verbatim, the line before the JSON report.
            assertEquals(BackfillReport.CLEAR_END, r.out().get(r.out().size() - 2), r.all());
            assertTrue(r.out().stream().anyMatch(l -> l.toLowerCase().startsWith("prefilter: an "
                    + "equality on tenant")), r.all());
            // The config records the scope as a digest, never the tenant (§14.2, §9 item 5).
            Map<String, Object> config = config(r);
            assertEquals(sha256("t2"), config.get("scope"));
            assertNull(config.get("write_suite"));
            @SuppressWarnings("unchecked")
            Map<String, Object> body = BackfillHarness.columnOf(config, BODY);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> indexes = (List<Map<String, Object>>) body.get("indexes");
            assertEquals(List.of("exact", "exact-v2"),
                    indexes.stream().map(i -> i.get("index_id")).toList());
            // BF-16.
            assertFalse(VALUES.matcher(r.all() + h.stateText()).find(), r.all());

            Map<Long, Map<String, Object>> after = rows(h);
            for (Map.Entry<Long, Map<String, Object>> e : before.entrySet()) {
                long id = e.getKey();
                Map<String, Object> b = e.getValue();
                Map<String, Object> a = after.get(id);
                for (String col : b.keySet()) {
                    if ("t2".equals(b.get("tenant")) && INDEXES.contains(col)) {
                        assertNull(a.get(col), id + " " + col);
                    } else {
                        // Envelopes, the other tenant's and the tenantless rows, and @Version.
                        assertEquals(b.get(col), a.get(col), id + " " + col);
                    }
                }
            }
            // An equality lookup under the scope's tenant finds none of its rows; under the other
            // tenant, each of its rows. The envelopes still read back.
            for (long id = 4; id <= 10; id += 2) {
                assertEquals(List.of(), found(h, "t2", "bodyIndex", "body " + id));
                assertEquals(List.of(), found(h, "t2", "memoIndex", "memo " + id));
            }
            for (long id = 1; id <= 9; id += 2) {
                assertEquals(List.of(id), found(h, "t1", "bodyIndex", "body " + id));
            }
            try (Session s = h.app.withOptions().tenantIdentifier((Object) "t2").openSession()) {
                assertEquals("body 4", s.find(Cleared.class, 4L).body);
            }

            // A second run finds them current.
            BackfillHarness.Result again = h.run(h.setup(), tenant("--scope", "t2", ACK));
            ok(again);
            Map<String, Object> second = report(again);
            assertEquals(0, num(second, "values_written"));
            assertEquals(10, num(second, "values_current"));
            assertEquals(2, num(second, "values_null"));
            assertEquals(true, second.get("scope_cleared"));
        }
    }

    @Test
    void saysWhenARunFoundNoValueOfItsScope() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 4);
            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "nobody", ACK));
            ok(r);
            assertEquals(0, num(report(r), "rows_scanned"));
            assertEquals(0, num(report(r), "values_written"));
            assertTrue(r.all().contains("This run found no value of the scope"), r.all());
        }
    }

    // --- BF-47 ----------------------------------------------------------------------------------

    @Test
    void bf47AllRowsClearsEveryDeclaredIndexOfAColumnThatIsNotTenantBound() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 5);
            Map<Long, Map<String, Object>> before = rows(h);
            BackfillHarness.Result r = h.run(h.setup(), "clear", "Cleared", "--columns", "note",
                    "--all-rows", ACK);
            ok(r);
            assertEquals(List.of(), r.err());
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(5, num(rep, "rows_scanned"));
            assertEquals(5, num(rep, "values_written"));
            assertEquals(true, rep.get("scope_cleared"));
            assertTrue(r.out().contains("prefilter: none (every row is in the scope)"), r.all());
            assertNull(config(r).get("scope"));
            Map<Long, Map<String, Object>> after = rows(h);
            for (long id = 1; id <= 5; id++) {
                for (String col : before.get(id).keySet()) {
                    if (col.equals("noteindex")) {
                        assertNull(after.get(id).get(col));
                    } else {
                        assertEquals(before.get(id).get(col), after.get(id).get(col), id + col);
                    }
                }
            }
        }
    }

    // --- BF-49 ----------------------------------------------------------------------------------

    @Test
    void bf49RefusesAStartThatNamesItsScopeWrongly() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 2);
            Map<Long, Map<String, Object>> before = rows(h);
            List<String[]> cases = List.of(
                    new String[] {"body, memo of Cleared is tenant-bound and note is not",
                        "clear", "Cleared", "--tenant", "tenant", "--scope", "t1"},
                    new String[] {"--all-rows would clear every tenant's", "clear", "Cleared",
                        "--columns", "body", "--tenant", "tenant", "--all-rows"},
                    new String[] {"names no tenant to clear", "clear", "Cleared", "--columns",
                        "body", "--tenant", "tenant"},
                    new String[] {"a tenant names nothing", "clear", "Cleared", "--columns",
                        "note", "--scope", "x"},
                    new String[] {"Say so with --all-rows", "clear", "Cleared", "--columns",
                        "note"},
                    new String[] {"must be written in decimal", "clear", "Cleared", "--columns",
                        "body", "--tenant", "org", "--scope", "0100"},
                    new String[] {"name the same tenant two ways", "clear", "Cleared",
                        "--columns", "body", "--tenant", "tenant", "--scope", "t1",
                        "--scope-hex", "00"},
                    new String[] {"--scope-hex", "clear", "Cleared", "--columns", "body",
                        "--tenant", "bin", "--scope", "ab"},
                    new String[] {"--scope-hex is not hexadecimal", "clear", "Cleared",
                        "--columns", "body", "--tenant", "bin", "--scope-hex", "zz"},
                    new String[] {"unknown option --source for clear", "clear", "Cleared", "--columns", "body",
                        "--tenant", "tenant", "--scope", "t1", "--source", "body=bodyLegacy"});
            for (String[] c : cases) {
                String[] args = BackfillHarness.with(java.util.Arrays.copyOfRange(c, 1, c.length),
                        ACK);
                BackfillHarness.Result r = h.run(h.setup(), args);
                assertTrue(r.exit() != 0, String.join(" ", args) + "\n" + r.all());
                assertTrue(r.all().contains(c[0]), "expected «" + c[0] + "» from "
                        + String.join(" ", args) + ":\n" + r.all());
            }
            assertEquals(0, h.runs());
            assertEquals(before, rows(h));
        }
    }

    @Test
    void bf49AReadonlyClientIsRefusedAndTheCheckIsNot() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 2);
            refused(h.run(h.setup(ReadMode.READONLY), tenant("--scope", "t2", ACK)), "readonly");
            BackfillHarness.Result check = h.run(h.setup(ReadMode.READONLY),
                    tenant("--scope", "t2", "--check"));
            assertEquals(1, check.exit(), check.all());
            assertTrue(String.join("\n", check.out()).contains("NOT at the gate"), check.all());
            assertEquals(0, h.runs());
        }
    }

    @Test
    void bf56RefusesAnIntScopeNo64BitColumnHoldsAndTheCheckSaysNoRowIsInIt() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 2);
            Map<Long, Map<String, Object>> before = rows(h);
            String[] org = {"clear", "Cleared", "--columns", "body,memo", "--tenant", "org"};
            for (String scope : List.of("9223372036854775808", "-9223372036854775809",
                    "99999999999999999999")) {
                refused(h.run(h.setup(), BackfillHarness.with(org, "--scope=" + scope, ACK)),
                        "outside the 64-bit range, so no row can hold it");
                BackfillHarness.Result checked = h.run(h.setup(),
                        BackfillHarness.with(org, "--scope=" + scope, "--check"));
                ok(checked);
                assertTrue(checked.out().contains(BackfillReport.NO_ROW_IN_SCOPE), checked.all());
                Map<String, Object> doc = report(checked);
                assertEquals(0, num(doc, "rows_in_scope"));
                assertEquals(true, doc.get("at_gate"));
            }
            // The ends of the range are tenants like any other.
            for (String scope : List.of("9223372036854775807", "-9223372036854775808")) {
                ok(h.run(h.setup(), BackfillHarness.with(org, "--scope=" + scope, ACK)));
            }
            assertEquals(before, rows(h));
            assertEquals(2, h.runs());
            // An int tenant that rows hold is cleared through the same column.
            BackfillHarness.Result r = h.run(h.setup(), BackfillHarness.with(org, "--scope", "100",
                    ACK));
            ok(r);
            assertEquals(2, num(report(r), "values_written"));
            assertNull(rows(h).get(2L).get("memoindex"));
            assertNotNull(rows(h).get(1L).get("memoindex"));
        }
    }

    @Test
    void clearsABinaryTenantNamedInHex() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 3);
            BackfillHarness.Result r = h.run(h.setup(), "clear", "Cleared", "--columns",
                    "body,memo", "--tenant", "bin", "--scope-hex", "0A 0B", ACK);
            ok(r);
            assertEquals(List.of(), r.err());
            assertEquals(4, num(report(r), "values_written"));
            assertEquals(true, report(r).get("scope_cleared"));
            Map<Long, Map<String, Object>> after = rows(h);
            assertNull(after.get(1L).get("bodyindex"));
            assertNotNull(after.get(2L).get("bodyindex"));
            assertNull(after.get(3L).get("bodyindex"));
        }
    }

    // --- BF-50, BF-51 ---------------------------------------------------------------------------

    @Test
    void bf50RowsOfAnotherTenantThePrefilterLetsThroughAreComparedAndSkipped() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 6);
            Map<Long, Map<String, Object>> before = rows(h);
            // A prefilter that lets both tenants through, as a case-insensitive comparison would.
            h.planned = p -> p.withPrefilter("(tenant = ? OR tenant = 't1')", p.prefilter);
            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "t2", ACK));
            ok(r);
            Map<String, Object> rep = report(r);
            assertEquals("complete", rep.get("status"));
            assertEquals(6, num(rep, "rows_scanned"));
            assertEquals(6, num(rep, "values_written"));
            assertEquals(0, num(rep, "values_current"));
            assertEquals(0, num(rep, "values_null"));
            // No count includes the other tenant's rows.
            for (String c : List.of(BODY, MEMO)) {
                assertEquals(3, column(rep, c, "values_written") + column(rep, c,
                        "values_current") + column(rep, c, "values_null") + column(rep, c,
                        "values_failed"));
            }
            Map<Long, Map<String, Object>> after = rows(h);
            for (long id = 1; id <= 6; id++) {
                for (String index : INDEXES) {
                    if (id % 2 == 0) {
                        assertNull(after.get(id).get(index));
                    } else {
                        assertEquals(before.get(id).get(index), after.get(id).get(index));
                    }
                }
            }
        }
    }

    @Test
    void bf51ARowThePrefilterMissesKeepsItsIndexValueAndTheCheckFindsIt() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 6);
            // Rows 2, 4 and 6 are t2's; the prefilter misses row 4.
            h.planned = p -> p.withPrefilter("tenant = ? AND id <> 4", p.prefilter);
            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "t2", ACK));
            ok(r);
            assertEquals(4, num(report(r), "values_written"));
            h.planned = null;
            assertNotNull(rows(h).get(4L).get("bodyindex"));
            BackfillHarness.Result check = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            assertEquals(1, check.exit(), check.all());
            Map<String, Object> doc = report(check);
            assertEquals(false, doc.get("at_gate"));
            assertEquals(3, num(doc, "rows_in_scope"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> columns = (List<Map<String, Object>>) doc.get("columns");
            Map<String, Object> body = columns.stream()
                    .filter(c -> c.get("column").equals("body")).findFirst().orElseThrow();
            assertEquals(Map.of("exact", 1L, "exact-v2", 1L), body.get("index_values"));
            assertEquals(0L, ((Number) body.get("not_envelopes")).longValue());
            assertEquals(false, body.get("at_gate"));
        }
    }

    // --- BF-48, BF-54 ---------------------------------------------------------------------------

    @Test
    void bf48KilledAndResumedWithItsTenantEndsAsAWholeRunAnotherOrNoneIsRefused() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 12);
            h.betweenBatches = seq -> {
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            String runId = new BackfillHarness.Result(0, h.killed(h.setup(),
                    tenant("--scope", "t1", "--batch-size", "2", ACK)), List.of()).runId();
            h.betweenBatches = null;
            Map<Long, Map<String, Object>> mid = rows(h);

            refused(h.run(h.setup(), "resume", runId), "Name the tenant again with --scope");
            refused(h.run(h.setup(), "resume", runId, "--scope", "t2"), "Differs: scope");
            assertEquals(mid, rows(h), "a refused resume writes nothing");

            BackfillHarness.Result resumed = h.run(h.setup(), "resume", runId, "--scope", "t1");
            ok(resumed);
            assertEquals(List.of(), resumed.err());
            Map<String, Object> rep = report(resumed);
            assertEquals("complete", rep.get("status"));
            assertEquals(6, num(rep, "rows_scanned"));
            assertEquals(12, num(rep, "values_written"));
            assertEquals(true, rep.get("scope_cleared"));
            for (Map<String, Object> row : rows(h).values()) {
                assertEquals(row.get("tenant").equals("t1"), row.get("bodyindex") == null);
            }
        }
    }

    @Test
    void bf48TheResumeOfAnAllRowsRunNamingATenantIsRefused() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 6);
            h.betweenBatches = seq -> {
                throw new BackfillHarness.Kill();
            };
            String runId = new BackfillHarness.Result(0, h.killed(h.setup(), "clear", "Cleared",
                    "--columns", "note", "--all-rows", "--batch-size", "2", ACK), List.of())
                    .runId();
            h.betweenBatches = null;
            refused(h.run(h.setup(), "resume", runId, "--scope", "x"), "--scope names nothing");
            ok(h.run(h.setup(), "resume", runId));
        }
    }

    /** BF-30's invariant: the run row's five counts are the sums over its column rows. */
    static void sumsHold(BackfillHarness h, String runId) {
        Map<String, Object> run = h.runRow(runId);
        long[] sums = new long[5];
        for (long[] c : h.columnRows(runId).values()) {
            for (int i = 0; i < 5; i++) {
                sums[i] += c[i];
            }
        }
        List<String> names = List.of("values_written", "values_current", "values_null",
                "values_anomalous", "values_failed");
        for (int i = 0; i < 5; i++) {
            assertEquals(((Number) run.get(names.get(i))).longValue(), sums[i], names.get(i));
        }
    }

    @Test
    void bf54TwoColumnsKilledBetweenBatchesAndBeforeACommitKeepTheirSums() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 9);
            // Two NULL memos, and one body whose index values are already NULL (current).
            h.exec("UPDATE bf_cleared SET memo = NULL, memoIndex = NULL WHERE id IN (2, 7)");
            h.exec("UPDATE bf_cleared SET bodyIndex = NULL, bodyIndexV2 = NULL WHERE id = 4");
            // Every row in one scope: site holds the same tenant on every row.
            h.exec("UPDATE bf_cleared SET site = 'all'");
            String[] args = {"clear", "Cleared", "--columns", "body,memo", "--tenant", "site",
                "--scope", "all", "--batch-size", "2", ACK};
            List<String> runIds = new ArrayList<>();
            h.betweenBatches = seq -> {
                sumsHold(h, runIds.get(0));
                if (seq == 2) {
                    throw new BackfillHarness.Kill();
                }
            };
            h.afterRunInsert = c -> {
                try (var st = c.createStatement(); ResultSet rs = st.executeQuery(
                        "SELECT run_id FROM " + BackfillHarness.RUNS + " WHERE status = "
                                + "'running'")) {
                    rs.next();
                    runIds.add(rs.getString(1).trim());
                }
            };
            h.killed(h.setup(), args);
            h.afterRunInsert = null;
            String runId = runIds.get(0);
            sumsHold(h, runId);
            Map<String, Object> atKill = h.runRow(runId);

            // A batch killed before its commit moves none of the counts.
            h.betweenBatches = null;
            h.beforeCommit = (seq, c) -> {
                throw new BackfillHarness.Kill();
            };
            h.killed(h.setup(), "resume", runId, "--scope", "all");
            h.beforeCommit = null;
            sumsHold(h, runId);
            assertEquals(atKill, h.runRow(runId));

            h.betweenBatches = seq -> sumsHold(h, runId);
            BackfillHarness.Result resumed = h.run(h.setup(), "resume", runId, "--scope", "all",
                    "--batch-size", "2");
            ok(resumed);
            sumsHold(h, runId);
            Map<String, Object> rep = report(resumed);
            assertEquals("complete", rep.get("status"));
            assertEquals(9, num(rep, "rows_scanned"));
            assertEquals(15, num(rep, "values_written"));
            assertEquals(1, num(rep, "values_current"));
            assertEquals(2, num(rep, "values_null"));
            assertEquals(8, column(rep, BODY, "values_written"));
            assertEquals(1, column(rep, BODY, "values_current"));
            assertEquals(0, column(rep, BODY, "values_null"));
            assertEquals(7, column(rep, MEMO, "values_written"));
            assertEquals(0, column(rep, MEMO, "values_current"));
            assertEquals(2, column(rep, MEMO, "values_null"));
        }
    }

    // --- BF-52 ----------------------------------------------------------------------------------

    @Test
    void bf52TheCheckCountsTheScopesIndexValuesBeforeARunAndIsAtItsGateAfter() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 6);
            BackfillHarness.Result before = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            assertEquals(1, before.exit(), before.all());
            Map<String, Object> doc = report(before);
            assertEquals(false, doc.get("all_rows"));
            assertEquals(false, doc.get("at_gate"));
            assertEquals(3, num(doc, "rows_in_scope"));
            assertEquals(6, num(doc, "rows_scanned"));
            assertEquals(true, doc.get("earlier_runs_compared"));
            assertEquals(sha256("t2"), doc.get("scope"));
            assertTrue(String.join("\n", before.out()).contains("NOT at the gate"), before.all());
            assertEquals(0, h.runs());

            ok(h.run(h.setup(), tenant("--scope", "t2", ACK)));
            BackfillHarness.Result after = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            ok(after);
            assertEquals(List.of(), after.err());
            assertEquals(true, report(after).get("at_gate"));
            assertEquals(3, num(report(after), "rows_in_scope"));
            assertFalse(after.out().contains(BackfillReport.NO_ROW_IN_SCOPE), after.all());
            // BF-16: no value, envelope, index value or tenant in the check's report.
            assertFalse(VALUES.matcher(before.all() + after.all()).find());
            assertFalse((before.all() + after.all()).contains("t2"));

            // An application write after the clear derives the scope's index values again.
            try (Session s = h.app.withOptions().tenantIdentifier((Object) "t2").openSession()) {
                s.beginTransaction();
                s.find(Cleared.class, 4L).body = "late";
                s.getTransaction().commit();
            }
            BackfillHarness.Result late = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            assertEquals(1, late.exit(), late.all());
            Map<String, Object> lateDoc = report(late);
            assertEquals(false, lateDoc.get("at_gate"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> lateColumns = (List<Map<String, Object>>) lateDoc.get("columns");
            Map<String, Object> lateBody = lateColumns.stream()
                    .filter(c -> c.get("column").equals("body")).findFirst().orElseThrow();
            // One value per declared index: the late write derived both again.
            assertEquals(Map.of("exact", 1L, "exact-v2", 1L), lateBody.get("index_values"));
            assertEquals(false, lateBody.get("at_gate"));
        }
    }

    @Test
    void bf52AValueOfTheScopeThatIsNotAnEnvelopeKeepsItFromItsGate() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 6);
            ok(h.run(h.setup(), tenant("--scope", "t2", ACK)));
            // Row 2 is t2's: plaintext with its index values NULL. Row 1 is t1's, not the scope's.
            for (long id : List.of(2L, 1L)) {
                h.exec("UPDATE bf_cleared SET body = ?, bodyIndex = NULL, bodyIndexV2 = NULL "
                        + "WHERE id = ?", "plain@example.com".getBytes(StandardCharsets.UTF_8), id);
            }
            BackfillHarness.Result check = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            assertEquals(1, check.exit(), check.all());
            assertTrue(String.join("\n", check.out()).contains("NOT at the gate"), check.all());
            Map<String, Object> doc = report(check);
            assertEquals(false, doc.get("at_gate"));
            assertEquals(3, num(doc, "rows_in_scope"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> columns = (List<Map<String, Object>>) doc.get("columns");
            Map<String, Object> body = columns.stream()
                    .filter(c -> c.get("column").equals("body")).findFirst().orElseThrow();
            assertEquals(3L, ((Number) body.get("values")).longValue());
            assertEquals(2L, ((Number) body.get("envelopes")).longValue());
            assertEquals(1L, ((Number) body.get("not_envelopes")).longValue());
            assertEquals(Map.of("exact", 0L, "exact-v2", 0L), body.get("index_values"));
            assertEquals(false, body.get("at_gate"));
            assertFalse(check.all().contains("plain@"));
        }
    }

    @Test
    void theCheckIsPacedByRowsPerSecond() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 30);
            double start = h.now;
            BackfillHarness.Result r = h.run(h.setup(), tenant("--scope", "t2", "--check",
                    "--rows-per-second", "10", "--batch-size", "5"));
            assertEquals(30, num(report(r), "rows_scanned"), r.all());
            double elapsed = h.now - start;
            // At most the limit, beyond one batch of burst (the bucket starts full).
            assertTrue((30 - 5) / elapsed <= 10 + 1e-6, "elapsed " + elapsed);
            assertFalse(h.sleeps.isEmpty());
        }
    }

    /**
     * A clear value fails only when its row is gone between the select and the {@code UPDATE},
     * which the batch's row lock prevents, so no run reaches it: the report is checked directly.
     */
    @Test
    void aClearRunWithFailuresSaysTheScopeIsNotCleared() {
        for (long failed : new long[] {0, 1}) {
            BackfillState.Run run = new BackfillState.Run("r", 5, "clear", "t", null, "bf_cleared",
                    "h", "{}", "complete", 1, null, 2, 2 - failed, 0, 0, 0, failed,
                    "2026-12-12T00:00:00Z", "2026-12-12T00:00:01Z", "2026-12-12T00:00:01Z",
                    "hibernate");
            BackfillRunner.Outcome o = new BackfillRunner.Outcome(run, false, false, 2, 1.0, 2L,
                    2L, 0.5, failed == 0 ? Map.of() : Map.of("INTERNAL", 1L), Map.of());
            List<String> lines = BackfillReport.finalLines(o);
            assertEquals(failed > 0, lines.contains(BackfillReport.NOT_CLEARED), lines.toString());
            assertTrue(String.join("\n", lines).contains("\"scope_cleared\": " + (failed == 0)),
                    lines.toString());
        }
    }

    // --- BF-53 ---------------------------------------------------------------------------------

    /** A clear run over body that wrote values, bound to the tenant column {@code site}. */
    static String clearBodyBySite(BackfillHarness h) {
        plant(h, 1, "eu", null, new byte[] {1, 2});
        BackfillHarness.Result r = h.run(h.setup(), "clear", "Cleared", "--columns", "body",
                "--tenant", "site", "--scope", "eu", ACK);
        ok(r);
        assertTrue(num(report(r), "values_written") > 0, r.all());
        return r.runId();
    }

    @Test
    void bf53NewEncryptAndReindexRunsAfterAClearRunUnderOtherDeclarationsAndTenantAreNotRefused() {
        try (BackfillHarness h = harness()) {
            String clear = clearBodyBySite(h);
            // The clear run's index declarations differ from the ones below, and its tenant
            // column (site) from theirs (tenant): neither is compared (§4, §14.6).
            h.rewriteConfig(clear, d -> {
                BackfillHarness.indexOf(d, BODY, "exact").put("truncate_bits", 16L);
                BackfillHarness.indexOf(d, BODY, "exact-v2").put("truncate_bits", 16L);
            });
            encryptBody(h);
            BackfillHarness.Result re = h.run(h.setup(), "reindex", "Cleared", "--target",
                    "body=exact-v2", "--tenant", "tenant");
            ok(re);
            assertFalse(re.all().contains("run " + clear), re.all());
            // encrypt derived exact-v2 for row 100 already; the run completes with it current.
            assertEquals("complete", report(re).get("status"), re.all());
            assertEquals(1, num(report(re), "values_current"), re.all());
            assertEquals(3, h.runs());
        }
    }

    @Test
    void bf53ANewClearRunAfterAnEncryptRunUnderOtherDeclarationsIsNotRefused() {
        try (BackfillHarness h = harness()) {
            String enc = encryptBody(h);
            h.rewriteConfig(enc, d -> BackfillHarness.indexOf(d, BODY, "exact")
                    .put("truncate_bits", 16L));
            BackfillHarness.Result r = h.run(h.setup(), "clear", "Cleared", "--columns", "body",
                    "--tenant", "tenant", "--scope", "eu", ACK);
            ok(r);
            assertFalse(r.all().contains("run " + enc), r.all());
            assertTrue(num(report(r), "values_written") > 0, r.all());
        }
    }

    // --- BF-55, BF-56 ---------------------------------------------------------------------------

    @Test
    void bf55Bf56TheCheckSaysWhenThereAreNoStateTablesAndWhenNoRowIsInTheScope() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 2);
            for (String t : List.of(BackfillHarness.RUNS, BackfillHarness.FAILURES,
                    BackfillHarness.COLUMNS)) {
                h.exec("DROP TABLE " + t);
            }
            BackfillHarness.Result bare = h.run(h.setup(), tenant("--scope", "nobody",
                    "--check"));
            ok(bare);
            assertTrue(bare.out().contains(BackfillReport.NO_STATE_TABLE), bare.all());
            assertTrue(bare.out().contains(BackfillReport.NO_ROW_IN_SCOPE), bare.all());
            Map<String, Object> doc = report(bare);
            assertEquals(false, doc.get("earlier_runs_compared"));
            assertEquals(0, num(doc, "rows_in_scope"));
            assertEquals(true, doc.get("at_gate"));
            assertEquals(sha256("nobody"), doc.get("scope"));
            // The scope is still counted, and no table is created.
            BackfillHarness.Result counted = h.run(h.setup(), tenant("--scope", "t2", "--check"));
            assertEquals(false, report(counted).get("earlier_runs_compared"));
            assertEquals(1, num(report(counted), "rows_in_scope"));
            assertEquals(0, h.count("SELECT COUNT(*) FROM information_schema.tables WHERE "
                    + "lower(table_name) IN (?, ?, ?)", BackfillHarness.RUNS.toLowerCase(),
                    BackfillHarness.FAILURES.toLowerCase(), BackfillHarness.COLUMNS.toLowerCase()),
                    "no table was created");
        }
    }

    @Test
    void bf55WithOneStateTableMissingTheRunAndTheCheckAreRefusedNamingInit() {
        try (BackfillHarness h = harness()) {
            seed(h, 1, 2);
            h.exec("DROP TABLE " + BackfillHarness.FAILURES);
            for (String extra : List.of(ACK, "--check")) {
                refused(h.run(h.setup(), tenant("--scope", "t2", extra)),
                        BackfillHarness.FAILURES, "init");
            }
            assertEquals(0, h.runs());
        }
    }

    @Test
    void bf56ATextTenantInAnotherUnicodeNormalizationIsAScopeNoRowIsIn() {
        try (BackfillHarness h = harness()) {
            String nfc = "café";
            String nfd = "café";
            plant(h, 1, nfc, null, null);
            BackfillHarness.Result other = h.run(h.setup(), tenant("--scope", nfd, "--check"));
            ok(other);
            assertTrue(other.out().contains(BackfillReport.NO_ROW_IN_SCOPE), other.all());
            assertEquals(0, num(report(other), "rows_in_scope"));
            assertEquals(true, report(other).get("at_gate"));
            BackfillHarness.Result same = h.run(h.setup(), tenant("--scope", nfc, "--check"));
            assertEquals(1, num(report(same), "rows_in_scope"));
        }
    }

    /** An encrypt run that writes body under tenant column {@code tenant}: an earlier run. */
    static String encryptBody(BackfillHarness h) {
        h.exec("INSERT INTO bf_cleared (id, version, tenant, site, bodyLegacy) VALUES "
                + "(100, 0, 'eu', 'eu', 'legacy')");
        BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Cleared", "--columns", "body",
                "--source", "body=bodyLegacy", "--tenant", "tenant",
                BackfillEncryptTest.ACK);
        ok(r);
        assertEquals(1, num(report(r), "values_written"));
        return r.runId();
    }

    @Test
    void bf55RefusesATenantColumnOtherThanTheOneAnEarlierRunBoundItsValuesTo() {
        try (BackfillHarness h = harness()) {
            encryptBody(h);
            Map<Long, Map<String, Object>> before = rows(h);
            String[] site = {"clear", "Cleared", "--columns", "body", "--tenant", "site",
                "--scope", "eu"};
            BackfillHarness.Result r = h.run(h.setup(), BackfillHarness.with(site, ACK));
            refused(r, "bound to a tenant column other than the one named here",
                    "Differs: columns[" + BODY + "].tenant");
            assertEquals(1, h.runs(), "no run row beside the earlier one");
            assertEquals(before, rows(h));
            refused(h.run(h.setup(), BackfillHarness.with(site, "--check")),
                    "bound to a tenant column other than the one named here");
            // The tenant column that run recorded is accepted.
            ok(h.run(h.setup(), "clear", "Cleared", "--columns", "body", "--tenant", "tenant",
                    "--scope", "eu", ACK));
        }
    }

    @Test
    void bf55AVersion1RunIsNotCompared() {
        try (BackfillHarness h = harness()) {
            String runId = encryptBody(h);
            h.version(runId, 1);
            String[] site = {"clear", "Cleared", "--columns", "body", "--tenant", "site",
                "--scope", "eu"};
            // The check finds the scope's index values (exit 1), and is not refused.
            BackfillHarness.Result check = h.run(h.setup(), BackfillHarness.with(site,
                    "--check"));
            assertTrue(String.join("\n", check.out()).contains("NOT at the gate"), check.all());
            assertFalse(check.all().contains("tenant column other than"), check.all());
            ok(h.run(h.setup(), BackfillHarness.with(site, ACK)));
        }
    }
}
