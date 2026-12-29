package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.TestSupport.causeOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.core.IndexDeclaration.OnUnindexable;
import dev.fieldseal.hibernate.fixture.Patient;
import jakarta.persistence.Cacheable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Embeddable;
import jakarta.persistence.Embedded;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Inheritance;
import jakarta.persistence.Version;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.SessionFactory;
import org.hibernate.annotations.DynamicUpdate;
import org.hibernate.annotations.NaturalId;
import org.hibernate.annotations.OptimisticLock;
import org.hibernate.annotations.OptimisticLockType;
import org.hibernate.annotations.OptimisticLocking;
import org.hibernate.cfg.QuerySettings;
import org.junit.jupiter.api.Test;

/** docs/29 §5: each check refuses its condition, by id, when the session factory is built. */
class StartupChecksTest {

    static final String T = "018f3c2e-7a1b-7c3d-8e4f-0000000000a1";

    static void refusedWith(String id, Map<String, Object> extra, Class<?>... entities) {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(extra, entities).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith(id + ":"), c.getMessage());
    }

    static void refusedWith(String id, Class<?>... entities) {
        refusedWith(id, Map.of(), entities);
    }

    // ---- FS-H001 --------------------------------------------------------------------------

    @Entity public static class NoTable {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Entity @FieldsealTable("not-a-uuid") public static class BadTable {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Entity @FieldsealTable(T) public static class BadColumn {
        @Id UUID id;
        @Encrypted(column = "018f3c2e7a1b7c3d8e4f0000000000a2") String v;
    }

    @Entity @FieldsealTable(T) public static class DuplicateColumn {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String w;
    }

    @Test
    void fsH001() {
        refusedWith("FS-H001", NoTable.class);
        refusedWith("FS-H001", BadTable.class);
        refusedWith("FS-H001", BadColumn.class);
        refusedWith("FS-H001", DuplicateColumn.class);
    }

    // ---- FS-H002 --------------------------------------------------------------------------

    @Entity @FieldsealTable(T) public static class UniqueEnc {
        @Id UUID id;
        @Column(unique = true)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Entity @FieldsealTable(T) public static class NaturalEnc {
        @Id UUID id;
        @NaturalId
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Entity @FieldsealTable(T) public static class UniqueIndex {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @Column(unique = true)
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class EncId {
        @Id @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String id;
    }

    @Entity @FieldsealTable(T) public static class EncVersion {
        @Id UUID id;
        @Version @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") Long v;
    }

    @Test
    void fsH002() {
        refusedWith("FS-H002", UniqueEnc.class);
        refusedWith("FS-H002", NaturalEnc.class);
        refusedWith("FS-H002", UniqueIndex.class);
        refusedWith("FS-H002", EncId.class);
    }

    @Test
    void fsH002Version() {
        refusedWith("FS-H002", EncVersion.class);
    }

    // ---- FS-H003 --------------------------------------------------------------------------

    @Entity @FieldsealTable(T) public static class OrphanIndex {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "nope", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class StringIndex {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) String vIndex;
    }

    /** Spec §7.4: b = 16 is out of band for P = 100,000. */
    @Entity @FieldsealTable(T) public static class OutOfBand {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 16, projectedPopulation = 100_000) byte[] vIndex;
    }

    /** Spec §7.6: P below 2^10 without an override. */
    @Entity @FieldsealTable(T) public static class LowCardinality {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 4, projectedPopulation = 100) byte[] vIndex;
    }

    /** docs/09 §7.2: bucket needs its override. */
    @Entity @FieldsealTable(T) public static class BucketNoOverride {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
                truncateBits = 15, projectedPopulation = 100_000,
                onUnindexable = OnUnindexable.BUCKET) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class BadOverrideDate {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 4, projectedPopulation = 100,
                cardinalityOverride = @ReviewedOverride(reason = "r", approvedBy = "a",
                        date = "yesterday")) byte[] vIndex;
    }

    /** Spec 7.2 (#213): 0xFFEE is not a registered suite; the core refuses it, the adapter names it. */
    @Entity @FieldsealTable(T) public static class UnregisteredSuite {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFFEE, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15,
                projectedPopulation = 100_000) byte[] vIndex;
    }

    @Test
    void fsH003UnregisteredSuiteNamesTheAttribute() {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(UnregisteredSuite.class).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H003: UnregisteredSuite.vIndex:"),
                c.getMessage());
        assertTrue(c.getMessage().contains("suiteId 0xFFEE is not a registered suite"),
                c.getMessage());
    }

    @Test
    void fsH003() {
        refusedWith("FS-H003", OrphanIndex.class);
        refusedWith("FS-H003", StringIndex.class);
        refusedWith("FS-H003", OutOfBand.class);
        refusedWith("FS-H003", LowCardinality.class);
        refusedWith("FS-H003", BucketNoOverride.class);
        refusedWith("FS-H003", BadOverrideDate.class);
    }

    @Entity @FieldsealTable(T) public static class IndexNotUpdatable {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @Column(updatable = false)
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class IndexNotInsertable {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @Column(insertable = false)
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class SourceNotUpdatable {
        @Id UUID id;
        @Column(updatable = false)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Entity @FieldsealTable(T) public static class WrittenOnce {
        @Id UUID id;
        @Column(updatable = false)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @Column(updatable = false)
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    /**
     * An index that one statement leaves out and its source is in: before the check, the session
     * factory started, a changed value kept the old value's index, and a lookup of the new value
     * returned no rows.
     */
    @Test
    void fsH003WrittenByTheSameStatements() {
        refusedWith("FS-H003", IndexNotUpdatable.class);
        refusedWith("FS-H003", IndexNotInsertable.class);
        refusedWith("FS-H003", SourceNotUpdatable.class);
        TestSupport.sessionFactory(WrittenOnce.class).close();
    }

    // ---- FS-H004 --------------------------------------------------------------------------

    @Test
    void fsH004NoClient() {
        Map<String, Object> s = new HashMap<>(TestSupport.baseSettings());
        s.put(QuerySettings.SEMANTIC_QUERY_TRANSLATOR,
                FieldsealSqmTranslatorFactory.class.getName());
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.build(s, Patient.class).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H004:"), c.getMessage());
    }

    @Test
    void fsH004WrongType() {
        refusedWith("FS-H004", Map.of(FieldsealSettings.CLIENT, "a string"), Patient.class);
    }

    /** A prebuilt client with no indexes: the registry must match the declarations exactly. */
    @Test
    void fsH004RegistryMismatch() {
        refusedWith("FS-H004", Map.of(FieldsealSettings.CLIENT,
                TestSupport.independentClient()), Patient.class);
    }

    /** A configurer that replaces the declared indexes. */
    @Test
    void fsH004ReplacedIndexes() {
        FieldsealConfigurer c = b -> {
            TestSupport.configurer().configure(b);
            b.indexes(List.of());
        };
        refusedWith("FS-H004", Map.of(FieldsealSettings.CLIENT, c), Patient.class);
    }

    /**
     * Spec 7.2 (#213): the registry comparison is the core's whole ValidatedIndex, the declared
     * suite included. A client whose index has Patient's parameters under 0xFF02 is a mismatch.
     */
    @Test
    void fsH004SameParametersDifferentDeclaredSuite() {
        SessionFactory probe = TestSupport.sessionFactory(Patient.class);
        List<dev.fieldseal.core.IndexDeclaration> other = new java.util.ArrayList<>();
        for (var d : declared(probe)) {
            other.add(dev.fieldseal.core.IndexDeclaration.builder(d.tableUuid(), d.columnUuid())
                    .suiteId(0xFF02).indexId(d.indexId()).idf(d.idf()).normalize(d.normalize())
                    .truncateBits(d.truncateBits())
                    .projectedPopulation(d.projectedPopulation()).build());
        }
        probe.close();
        Fieldseal.Builder b = Fieldseal.builder();
        TestSupport.configurer().configure(b);
        b.indexes(other);
        Map<String, Object> s = Map.of(FieldsealSettings.CLIENT, b.build());
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(s, Patient.class).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H004:"), c.getMessage());
    }

    /** The matching prebuilt client is accepted. */
    @Test
    void aMatchingPrebuiltClientIsAccepted() {
        SessionFactory probe = TestSupport.sessionFactory(Patient.class);
        Fieldseal.Builder b = Fieldseal.builder();
        TestSupport.configurer().configure(b);
        b.indexes(declared(probe));
        probe.close();
        TestSupport.sessionFactory(Map.of(FieldsealSettings.CLIENT, b.build()), Patient.class)
                .close();
    }

    private static List<dev.fieldseal.core.IndexDeclaration> declared(SessionFactory sf) {
        FieldsealRuntime rt = ((FieldsealSqmTranslatorFactory) sf.unwrap(
                org.hibernate.engine.spi.SessionFactoryImplementor.class)
                .getSessionFactoryOptions().getCustomSqmTranslatorFactory()).runtime();
        List<dev.fieldseal.core.IndexDeclaration> out = new java.util.ArrayList<>();
        for (var p : rt.plans()) {
            for (IndexSpec i : p.indexes()) {
                out.add(i.declaration);
            }
        }
        return out;
    }

    // ---- FS-H005 --------------------------------------------------------------------------

    @Test
    void fsH005() {
        Map<String, Object> s = new HashMap<>(TestSupport.baseSettings());
        s.put(FieldsealSettings.CLIENT, TestSupport.configurer());
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.build(s, Patient.class).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H005:"), c.getMessage());
    }

    /** A session factory with no encrypted attribute needs no Fieldseal setting at all. */
    @Entity public static class Plain {
        @Id UUID id;
        String v;
    }

    @Test
    void anUnrelatedSessionFactoryIsLeftAlone() {
        TestSupport.build(new HashMap<>(TestSupport.baseSettings()), Plain.class).close();
    }

    // ---- FS-H006 .. FS-H009 ---------------------------------------------------------------

    @Entity @Cacheable @org.hibernate.annotations.Cache(
            usage = org.hibernate.annotations.CacheConcurrencyStrategy.READ_WRITE)
    @FieldsealTable(T) public static class Cached {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Test
    void fsH006() {
        refusedWith("FS-H006", Cached.class);
    }

    /**
     * The query cache stores decrypted results where no UserType hook runs (#238 review, finding
     * 1). The map-backed region factory is what lets a query cache be switched on at all here.
     */
    @Test
    void fsH010() {
        refusedWith("FS-H010", Map.of("hibernate.cache.use_query_cache", "true",
                "hibernate.cache.use_second_level_cache", "true",
                "hibernate.cache.region.factory_class", RecordingRegionFactory.class.getName()),
                Patient.class);
    }

    /**
     * FS-H010's premise (#238 review round 2): with the query cache setting off, a per-query
     * setCacheable(true) never reaches a cache region, so refusing the setting is enough. A
     * second-level cache and a region factory are present, so a region exists to be written; the
     * recording factory must see nothing. If a Hibernate upgrade let such a query cache its
     * results anyway, FS-H010 would stop being sufficient and this would go red.
     */
    @Test
    void withTheSettingOffACacheableQueryWritesNoRegion() {
        try (SessionFactory sf = TestSupport.sessionFactory(Map.of(
                "hibernate.cache.use_second_level_cache", "true",
                "hibernate.cache.region.factory_class", RecordingRegionFactory.class.getName()),
                Patient.class)) {
            sf.inTransaction(s -> s.persist(new Patient("cache-probe@example.com", "n", 1)));
            RecordingRegionFactory.PUTS.clear();
            for (int i = 0; i < 2; i++) {
                sf.inTransaction(s -> {
                    s.createSelectionQuery("select p.email from Patient p", String.class)
                            .setCacheable(true).getResultList();
                    s.createSelectionQuery("from Patient p", Patient.class)
                            .setCacheable(true).getResultList();
                });
            }
            assertEquals(List.of(), RecordingRegionFactory.PUTS);
        }
    }

    /**
     * FS-H010 is the adapter's entities' rule: a factory without them keeps its query cache. The
     * integrator is service-loaded, so it runs here too and returns early; an FS-H010 moved
     * above that return turns this red (bite_checks.py).
     */
    @Test
    void aQueryCacheOverAPlainEntityIsLeftAlone() {
        TestSupport.build(withQueryCache(), Plain.class).close();
    }

    private static Map<String, Object> withQueryCache() {
        Map<String, Object> s = new HashMap<>(TestSupport.baseSettings());
        s.put("hibernate.cache.use_query_cache", "true");
        s.put("hibernate.cache.use_second_level_cache", "true");
        s.put("hibernate.cache.region.factory_class", RecordingRegionFactory.class.getName());
        return s;
    }

    @Entity @DynamicUpdate @FieldsealTable(T) public static class Dynamic {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
        @BlindIndex(source = "v", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.IDENTITY,
                truncateBits = 15, projectedPopulation = 100_000) byte[] vIndex;
    }

    @Test
    void fsH007() {
        refusedWith("FS-H007", Dynamic.class);
    }

    // ---- FS-H011 (#482) --------------------------------------------------------------------

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.DIRTY)
    @FieldsealTable(T) public static class DirtyLocked {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @OptimisticLocking(type = OptimisticLockType.ALL)
    @FieldsealTable(T) public static class AllLocked {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.ALL)
    @FieldsealTable(T) public static class AllLockedDynamic {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @OptimisticLocking(type = OptimisticLockType.VERSION)
    @FieldsealTable(T) public static class VersionLocked {
        @Id UUID id;
        @Version Long version;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.NONE)
    @FieldsealTable(T) public static class Unlocked {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.DIRTY)
    @FieldsealTable(T) public static class DirtyLockedExcluded {
        @Id UUID id;
        @OptimisticLock(excluded = true)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.ALL)
    @FieldsealTable(T) public static class AllLockedExcluded {
        @Id UUID id;
        @OptimisticLock(excluded = true)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.DIRTY)
    @FieldsealTable(T) public static class DirtyLockedOneExcluded {
        @Id UUID id;
        @OptimisticLock(excluded = true)
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String note;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a3") String other;
        String status;
    }

    @Entity @DynamicUpdate @OptimisticLocking(type = OptimisticLockType.DIRTY)
    public static class PlainDirtyLocked {
        @Id UUID id;
        String status;
    }

    /**
     * DIRTY and ALL put each column's old value in the UPDATE's WHERE clause, and for an
     * encrypted attribute the snapshot holds the decrypted value, not the stored envelope. Before
     * #482 the factory started, and the binding guard refused the first update touching the
     * column (under ALL, every update of a row with a non-NULL encrypted value) with a message
     * about a query parameter.
     */
    @Test
    void fsH011() {
        refusedWith("FS-H011", DirtyLocked.class);
        refusedWith("FS-H011", AllLocked.class);
        refusedWith("FS-H011", AllLockedDynamic.class);
        refusedWith("FS-H011", DirtyLockedOneExcluded.class);
    }

    /**
     * {@code @OptimisticLock(excluded = true)} keeps an attribute out of the WHERE clause, so an
     * entity whose every encrypted attribute is excluded starts and updates (the review of
     * PR 509): every write of the encrypted value lands.
     */
    @Test
    void fsH011LeavesExcludedEncryptedAttributesAlone() {
        for (Class<?> c : List.of(DirtyLockedExcluded.class, AllLockedExcluded.class)) {
            try (SessionFactory sf = TestSupport.sessionFactory(c)) {
                UUID id = UUID.randomUUID();
                sf.inTransaction(s -> {
                    Object e = newLocked(c, id, "n1", "s1");
                    s.persist(e);
                });
                sf.inTransaction(s -> setLocked(s.find(c, id), "n2", "s2"));
                sf.inTransaction(s -> setLocked(s.find(c, id), "n3", "s2"));
                sf.inSession(s -> {
                    Object e = s.find(c, id);
                    assertEquals("n3", noteOf(e), c.getSimpleName());
                    assertEquals("s2", statusOf(e), c.getSimpleName());
                });
            }
        }
    }

    private static Object newLocked(Class<?> c, UUID id, String note, String status) {
        if (c == DirtyLockedExcluded.class) {
            var e = new DirtyLockedExcluded();
            e.id = id; e.note = note; e.status = status;
            return e;
        }
        var e = new AllLockedExcluded();
        e.id = id; e.note = note; e.status = status;
        return e;
    }

    private static void setLocked(Object o, String note, String status) {
        if (o instanceof DirtyLockedExcluded e) {
            e.note = note; e.status = status;
        } else if (o instanceof AllLockedExcluded e) {
            e.note = note; e.status = status;
        }
    }

    private static String noteOf(Object o) {
        return o instanceof DirtyLockedExcluded e ? e.note : ((AllLockedExcluded) o).note;
    }

    private static String statusOf(Object o) {
        return o instanceof DirtyLockedExcluded e ? e.status : ((AllLockedExcluded) o).status;
    }

    @Test
    void fsH011NamesTheEntityAndTheStyle() {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(DirtyLocked.class).close());
        String m = causeOf(e, FieldsealConfigurationException.class).getMessage();
        assertTrue(m.contains("DirtyLocked") && m.contains("DIRTY"), m);
        e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(AllLocked.class).close());
        m = causeOf(e, FieldsealConfigurationException.class).getMessage();
        assertTrue(m.contains("AllLocked") && m.contains("ALL"), m);
    }

    /** VERSION and NONE compare no encrypted column, and an entity with none is not the adapter's. */
    @Test
    void fsH011LeavesVersionNoneAndPlainEntitiesAlone() {
        TestSupport.sessionFactory(VersionLocked.class).close();
        TestSupport.sessionFactory(Unlocked.class).close();
        TestSupport.sessionFactory(PlainDirtyLocked.class, Patient.class).close();
    }

    @Embeddable public static class Address {
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a3") String street;
    }

    @Entity @FieldsealTable(T) public static class WithEmbedded {
        @Id UUID id;
        @Embedded Address address;
    }

    @Entity @FieldsealTable(T) public static class WithCollection {
        @Id UUID id;
        @ElementCollection
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a3") List<String> phones;
    }

    @Entity @Inheritance @FieldsealTable(T) public static class Base {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") String v;
    }

    @Entity public static class Derived extends Base {
        String extra;
    }

    @Test
    void fsH008() {
        refusedWith("FS-H008", WithEmbedded.class);
        refusedWith("FS-H008", Base.class, Derived.class);
    }

    @Test
    void fsH008Collection() {
        refusedWith("FS-H008", WithCollection.class);
    }

    @Entity @FieldsealTable(T) public static class Naive {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") LocalDateTime at;
    }

    @Entity @FieldsealTable(T) public static class Binary32 {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") float f;
    }

    @Entity @FieldsealTable(T) public static class Ident {
        @Id UUID id;
        @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000a2") UUID other;
    }

    @Test
    void fsH009() {
        refusedWith("FS-H009", Naive.class);
        refusedWith("FS-H009", Binary32.class);
        refusedWith("FS-H009", Ident.class);
    }

    /** The ids are distinct and each appears in docs/29 §5 exactly once. */
    @Test
    void everyIdIsDocumented() throws Exception {
        String doc = java.nio.file.Files.readString(TestSupport.VECTORS.resolve(
                "../docs/29-adapter-hibernate.md"));
        for (int i = 1; i <= 13; i++) {
            String id = String.format("| FS-H%03d |", i);
            assertEquals(1, doc.split(java.util.regex.Pattern.quote(id), -1).length - 1, id);
        }
    }
}
