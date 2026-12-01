package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.TestSupport.causeOf;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.fixture.Rebuild;
import dev.fieldseal.hibernate.fixture.RebuildSwitched;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.nio.charset.StandardCharsets;
import java.sql.PreparedStatement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Serving and building indexes (spec §7.5, §7.8, §10.2; {@code tools/backfill/PROCEDURE.md}
 * §13; docs/29 §2.3, #331). {@link Rebuild} is a rebuild in progress; {@link RebuildSwitched}
 * maps the same table after the switch, through a second session factory over the same database.
 */
class BuildingIndexTest {
    static final byte[] TABLE = TestSupport.hex("018f3c2e7a1b7c3d8e4f0000000000b1");
    static final byte[] EMAIL = TestSupport.hex("018f3c2e7a1b7c3d8e4f0000000000b2");
    static final byte[] CODE = TestSupport.hex("018f3c2e7a1b7c3d8e4f0000000000b3");
    static final String T = "018f3c2e-7a1b-7c3d-8e4f-0000000000c1";

    static Map<String, Object> settings;
    static SessionFactory sf;

    @BeforeAll
    static void start() {
        settings = new HashMap<>(TestSupport.baseSettings());
        FieldsealSettings.apply(settings, TestSupport.configurer());
        sf = TestSupport.build(settings, Rebuild.class);
    }

    @AfterAll
    static void stop() {
        sf.close();
    }

    static FieldsealRuntime runtime(SessionFactory factory) {
        return ((FieldsealSqmTranslatorFactory) factory.unwrap(
                org.hibernate.engine.spi.SessionFactoryImplementor.class)
                .getSessionFactoryOptions().getCustomSqmTranslatorFactory()).runtime();
    }

    static byte[] raw(Session s, String column, UUID id) {
        return ValuePathTest.raw(s, "fs_rebuild", column, id);
    }

    /** Sets an index column to NULL behind the adapter: a row written before it was declared. */
    static void unfill(String column, UUID id) {
        sf.inTransaction(s -> s.doWork(c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "update fs_rebuild set " + column + " = null where id = ?")) {
                ps.setObject(1, id);
                assertEquals(1, ps.executeUpdate());
            }
        }));
    }

    static byte[] derive(byte[] column, String indexId, String value) {
        return FieldsealHibernate.client(sf).blindIndex(value.getBytes(StandardCharsets.UTF_8),
                FieldContext.of(TABLE, column).forIndex(indexId));
    }

    static Rebuild persisted(String email, String code) {
        Rebuild r = new Rebuild(email, code);
        sf.inTransaction(s -> s.persist(r));
        return r;
    }

    static List<Rebuild> find(Consumer<FieldsealQueries<Rebuild>> how) {
        return sf.fromTransaction(s -> {
            FieldsealQueries<Rebuild> q = FieldsealQueries.of(s, Rebuild.class);
            how.accept(q);
            return q.list();
        });
    }

    static FieldsealNotSupportedException refused(Executable call) {
        var e = assertThrows(RuntimeException.class, call);
        FieldsealNotSupportedException n = causeOf(e, FieldsealNotSupportedException.class);
        assertNotNull(n, e.toString());
        return n;
    }

    // ---- declarations ----------------------------------------------------------------------

    @Entity @FieldsealTable(T) public static class TwoServing {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000c2") String email;
        @BlindIndex(source = "email", id = "a", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] ia;
        @BlindIndex(source = "email", id = "b", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] ib;
    }

    @Entity @FieldsealTable(T) public static class SameIdBuilding {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000c2") String email;
        @BlindIndex(source = "email", id = "a", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] ia;
        @BlindIndex(source = "email", id = "a", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000, building = true)
        byte[] ib;
    }

    @Entity @FieldsealTable(T) public static class TwoBuilding {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000c2") String email;
        @BlindIndex(source = "email", id = "a", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000,
                building = true)
        byte[] ia;
        @BlindIndex(source = "email", id = "b", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000,
                building = true)
        byte[] ib;
    }

    static String refusedAtStartup(Class<?> entity) {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(entity).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H003:"), c.getMessage());
        return c.getMessage();
    }

    /** A column has one equality, so one index serves it (spec §7.5); the message names the route. */
    @Test
    void twoServingIndexesOverOneSourceAreRefused() {
        String m = refusedAtStartup(TwoServing.class);
        assertTrue(m.contains("TwoServing.ib and TwoServing.ia both serve lookups over "
                + "TwoServing.email"), m);
        assertTrue(m.contains("building = true"), m);
    }

    /** The id is in the key context (spec §7.2): one id twice is refused, building or not. */
    @Test
    void oneIdTwiceOverOneSourceIsRefusedEvenWhenOneIsBuilding() {
        String m = refusedAtStartup(SameIdBuilding.class);
        assertTrue(m.contains("under id 'a'"), m);
    }

    /** Any number of building indexes, and a source with no serving one, are accepted. */
    @Test
    void buildingIndexesAreAcceptedAndRegisteredWithTheCore() {
        TestSupport.sessionFactory(TwoBuilding.class).close();
        var keys = FieldsealHibernate.client(sf).indexes().keySet();
        assertEquals(3, keys.size(), keys.toString());
        FieldsealRuntime.EntityPlan plan = runtime(sf).plan(Rebuild.class.getName());
        assertFalse(plan.index("emailIndex").building);
        assertTrue(plan.index("emailIndexV2").building);
        assertTrue(plan.index("codeIndex").building);
        assertEquals("emailIndex", plan.serving(plan.column("email")).attribute);
        assertNull(plan.serving(plan.column("code")));
    }

    // ---- writes ----------------------------------------------------------------------------

    /** Every write derives every index, each under its own declaration (spec §7.8). */
    @Test
    void aWriteDerivesEveryIndexUnderItsOwnDeclaration() {
        Rebuild r = persisted("Ada@Example.com", "C-1");
        sf.inTransaction(s -> {
            assertArrayEquals(derive(EMAIL, "exact", "ada@example.com"),
                    raw(s, "emailIndex", r.id), "NFC_CASEFOLD_V1 folds");
            assertArrayEquals(derive(EMAIL, "exact-v2", "Ada@Example.com"),
                    raw(s, "emailIndexV2", r.id));
            assertArrayEquals(derive(CODE, "exact", "c-1"), raw(s, "codeIndex", r.id));
        });
        sf.inTransaction(s -> s.find(Rebuild.class, r.id).email = "grace@example.com");
        sf.inTransaction(s -> {
            assertArrayEquals(derive(EMAIL, "exact", "grace@example.com"),
                    raw(s, "emailIndex", r.id));
            assertArrayEquals(derive(EMAIL, "exact-v2", "grace@example.com"),
                    raw(s, "emailIndexV2", r.id));
        });
    }

    /** Spec §10.2: every sibling, building ones included, is NULL exactly when its source is. */
    @Test
    void everySiblingIsNullExactlyWhenItsSourceIs() {
        Rebuild r = persisted(null, "");
        sf.inTransaction(s -> {
            assertNull(raw(s, "emailIndex", r.id));
            assertNull(raw(s, "emailIndexV2", r.id));
            assertNotNull(raw(s, "codeIndex", r.id), "the empty string is a value");
        });
        sf.inTransaction(s -> {
            Rebuild x = s.find(Rebuild.class, r.id);
            x.email = "set@example.com";
            x.code = null;
        });
        sf.inTransaction(s -> {
            assertNotNull(raw(s, "emailIndex", r.id));
            assertNotNull(raw(s, "emailIndexV2", r.id));
            assertNull(raw(s, "codeIndex", r.id));
        });
    }

    /**
     * Spec §10.2's one exception: a building index is NULL on a row the rebuild has not reached,
     * though its source is not. Any write of that row through the adapter fills it, even one
     * that leaves the source unchanged, while the serving index keeps its stored bytes.
     */
    @Test
    void aWriteOfARowTheRebuildHasNotReachedFillsItsBuildingIndex() {
        Rebuild r = persisted("unreached@example.com", "C-2");
        unfill("emailIndexV2", r.id);
        unfill("codeIndex", r.id);
        byte[] serving = sf.fromTransaction(s -> raw(s, "emailIndex", r.id));
        sf.inTransaction(s -> s.find(Rebuild.class, r.id).kind = "b");
        sf.inTransaction(s -> {
            assertArrayEquals(derive(EMAIL, "exact-v2", "unreached@example.com"),
                    raw(s, "emailIndexV2", r.id));
            assertArrayEquals(derive(CODE, "exact", "c-2"), raw(s, "codeIndex", r.id));
            assertArrayEquals(serving, raw(s, "emailIndex", r.id));
        });
    }

    @Test
    void aStatelessUpdateFillsTheBuildingIndex() {
        Rebuild r = persisted("stateless@example.com", "C-3");
        unfill("emailIndexV2", r.id);
        sf.inStatelessTransaction(s -> {
            Rebuild x = s.get(Rebuild.class, r.id);
            x.kind = "c";
            s.update(x);
        });
        sf.inTransaction(s -> assertArrayEquals(derive(EMAIL, "exact-v2",
                "stateless@example.com"), raw(s, "emailIndexV2", r.id)));
    }

    // ---- lookups ---------------------------------------------------------------------------

    /** The serving index answers, including for a row the building index has not reached. */
    @Test
    void lookupsUseTheServingIndex() {
        Rebuild r = persisted("serving@example.com", "C-4");
        unfill("emailIndexV2", r.id);
        List<Rebuild> hits = find(q -> q.whereIndex("emailIndex", "Serving@Example.com"));
        assertEquals(List.of(r.id), hits.stream().map(x -> x.id).toList());
    }

    /** A lookup through a building index is refused, naming the index that serves. */
    @Test
    void aLookupThroughABuildingIndexIsRefused() {
        persisted("refused@example.com", "C-5");
        String m = refused(() -> find(q -> q.whereIndex("emailIndexV2", "refused@example.com")))
                .getMessage();
        assertTrue(m.startsWith("Rebuild.emailIndexV2 (\"exact-v2\") is building"), m);
        assertTrue(m.contains("Look up through Rebuild.emailIndex (\"exact\")"), m);
        assertTrue(m.contains("PROCEDURE.md §13.4"), m);
        assertFalse(m.contains("candidates"), m);
        refused(() -> find(q -> q.whereIndexIn("emailIndexV2", List.of("refused@example.com"))));
    }

    /** With only building indexes, there is no equality yet, and nothing silently empty. */
    @Test
    void aSourceWithOnlyBuildingIndexesRefusesEquality() {
        persisted("x@example.com", "C-6");
        String m = refused(() -> find(q -> q.whereIndex("codeIndex", "C-6"))).getMessage();
        assertTrue(m.contains("No index serves Rebuild.code yet"), m);
    }

    /** The escape hatch hands over a bucket; from an unfilled column it is short, so no hatch. */
    @Test
    void candidatesDoNotLiftTheRefusal() {
        refused(() -> sf.fromTransaction(s -> FieldsealQueries.of(s, Rebuild.class).candidates()
                .whereIndex("emailIndexV2", "a@example.com").list()));
    }

    /**
     * HQL over a building index outside the finder is refused, but by the rule for every index
     * outside the finder, not by anything about building: the message is that rule's.
     */
    @Test
    void hqlOverABuildingIndexIsRefusedAsAnyIndexOutsideTheFinder() {
        String m = refused(() -> sf.fromTransaction(s -> s.createSelectionQuery(
                "from Rebuild r where r.emailIndexV2 = :v", Rebuild.class)
                .setParameter("v", new byte[] {1}).getResultList())).getMessage();
        assertTrue(m.contains("is queried outside FieldsealQueries"), m);
        assertFalse(m.contains("is building"), m);
    }

    /** The walker refuses it even inside a finder's own statement: a second layer, not the first. */
    @Test
    void theWalkerRefusesABuildingIndexInTheFindersOwnStatement() {
        FinderScope scope = FinderScope.enter();
        try {
            String m = refused(() -> sf.fromTransaction(s -> s.createSelectionQuery(
                    "from Rebuild r where r.emailIndexV2 = :v", Rebuild.class)
                    .setParameter("v", new byte[] {1}).setComment(scope.token())
                    .setQueryPlanCacheable(false).getResultList())).getMessage();
            assertTrue(m.contains("is building"), m);
            // The same statement over the serving index is the finder's, and passes.
            sf.inTransaction(s -> s.createSelectionQuery(
                    "from Rebuild r where r.emailIndex = :v", Rebuild.class)
                    .setParameter("v", new byte[] {1}).setComment(scope.token())
                    .setQueryPlanCacheable(false).getResultList());
        } finally {
            scope.close();
        }
    }

    // ---- the switch ------------------------------------------------------------------------

    /**
     * Why the refusal exists, measured: a switch made before the fill misses the unfilled row,
     * with nothing raised. Once the row is written (here by the adapter; a reindex run in
     * practice), the switched mapping finds it under the new equality, and refuses the old index.
     */
    @Test
    void anEarlySwitchMissesAnUnfilledRowAndTheFilledSwitchFindsIt() {
        Rebuild r = persisted("Switch@Example.com", "C-7");
        unfill("emailIndexV2", r.id);
        Map<String, Object> same = new HashMap<>(settings);
        same.put("hibernate.hbm2ddl.auto", "none");
        try (SessionFactory switched = TestSupport.build(same, RebuildSwitched.class)) {
            List<RebuildSwitched> miss = switched.fromTransaction(s -> FieldsealQueries.of(s,
                    RebuildSwitched.class).whereIndex("emailIndexV2", "Switch@Example.com")
                    .list());
            assertEquals(List.of(), miss, "an unfilled row is silently missed");

            sf.inTransaction(s -> s.find(Rebuild.class, r.id).kind = "filled");
            List<UUID> hit = switched.fromTransaction(s -> FieldsealQueries.of(s,
                    RebuildSwitched.class).whereIndex("emailIndexV2", "Switch@Example.com")
                    .list()).stream().map(x -> x.id).toList();
            assertEquals(List.of(r.id), hit);
            assertEquals(List.of(), switched.fromTransaction(s -> FieldsealQueries.of(s,
                    RebuildSwitched.class).whereIndex("emailIndexV2", "switch@example.com")
                    .list()), "IDENTITY: the switch changed the column's equality (spec §7.5)");

            String m = refused(() -> switched.fromTransaction(s -> FieldsealQueries.of(s,
                    RebuildSwitched.class).whereIndex("emailIndex", "Switch@Example.com")
                    .list())).getMessage();
            assertTrue(m.contains("Look up through RebuildSwitched.emailIndexV2"), m);
        }
    }

    /**
     * The switch changes no stored byte: the two mappings register the same index declarations
     * with the core, and the same value written through each stores the same bytes in every index
     * column. So rows written before the switch need no rewrite after it.
     */
    @Test
    void theSwitchChangesNoStoredByte() {
        Map<String, Object> same = new HashMap<>(settings);
        same.put("hibernate.hbm2ddl.auto", "none");
        try (SessionFactory switched = TestSupport.build(same, RebuildSwitched.class)) {
            assertEquals(FieldsealHibernate.client(sf).indexes(),
                    FieldsealHibernate.client(switched).indexes());

            Rebuild r = persisted("Same@Example.com", "C-9");
            RebuildSwitched w = new RebuildSwitched();
            w.id = UUID.randomUUID();
            w.email = "Same@Example.com";
            w.code = "C-9";
            switched.inTransaction(s -> s.persist(w));
            sf.inTransaction(s -> {
                for (String column : List.of("emailIndex", "emailIndexV2", "codeIndex")) {
                    byte[] before = raw(s, column, r.id);
                    assertNotNull(before, column);
                    assertArrayEquals(before, raw(s, column, w.id), column);
                }
            });
        }
    }
}
