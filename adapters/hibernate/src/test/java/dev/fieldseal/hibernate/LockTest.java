package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.TestSupport.causeOf;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.fixture.Rebuild;
import dev.fieldseal.hibernate.fixture.RebuildSwitched;
import dev.fieldseal.hibernate.fixture.Schemed;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.MappedSuperclass;
import jakarta.persistence.SecondaryTable;
import jakarta.persistence.Table;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.DriverManager;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.hibernate.SessionFactory;
import org.hibernate.boot.model.naming.PhysicalNamingStrategySnakeCaseImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * FS-H012, the declaration lockfile, and its command (docs/29 §12, #606). The cases are the
 * Prisma adapter's ({@code adapters/prisma/tests/lock.test.ts}) and the SQLAlchemy adapter's
 * ({@code adapters/sqlalchemy/tests/test_lock.py}).
 */
class LockTest {
    static final String T = "018f3c2e-7a1b-7c3d-8e4f-000000000201";
    static final String T2 = "018f3c2e-7a1b-7c3d-8e4f-000000000202";
    static final String EMAIL = "018f3c2e-7a1b-7c3d-8e4f-000000000203";
    static final String NOTE = "018f3c2e-7a1b-7c3d-8e4f-000000000204";
    static final String OTHER = "018f3c2e-7a1b-7c3d-8e4f-000000000205";
    static final String VALUE = "Ada@Example.com";

    // ---- the entities: one table, as it was and as an edit left it ----------------------------

    /** What the lock is written for in most tests. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class Person {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** The index's normalizer edited in place (#578). */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class Edited {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** The same edit, with the table renamed in it. */
    @Entity(name = "Person") @Table(name = "lk_people") @FieldsealTable(T)
    public static class EditedInRenamedTable {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** The same edit, with both columns renamed in it. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class EditedInRenamedColumns {
        @Id UUID id;
        @Column(name = "mail") @Encrypted(column = EMAIL) String email;
        @Column(name = "mail_index")
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    @Entity(name = "Person") @Table(name = "lk_people") @FieldsealTable(T)
    public static class RenamedTable {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class RenamedColumns {
        @Id UUID id;
        @Column(name = "mail") @Encrypted(column = EMAIL) String email;
        @Column(name = "mail_index")
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** Another class and other attributes, and the same physical names. */
    @Entity(name = "Customer") @Table(name = "lk_person") @FieldsealTable(T)
    public static class Customer {
        @Id UUID id;
        @Column(name = "email") @Encrypted(column = EMAIL) String address;
        @Column(name = "emailIndex")
        @BlindIndex(source = "address", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 120_000)
        byte[] addressIndex;
    }

    /** The index is gone, and its source is still encrypted (#579). */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class WithoutIndex {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
    }

    @Entity(name = "Person") @Table(name = "lk_people") @FieldsealTable(T)
    public static class RenamedWithoutIndex {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
    }

    /** The index brought back as building: a reindex run never rewrites a value that is there. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class RestoredBuilding {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000, building = true)
        byte[] emailIndex;
    }

    /** Another index id in the removed index's column. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class RestoredUnderAnotherId {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** The removed index's id in another column. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class RestoredInAnotherColumn {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] secondIndex;
    }

    /** A new index, under a new id and in a new column. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class NewIndex {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000, building = true)
        byte[] secondIndex;
    }

    /** The declarations are gone and the columns are still mapped. */
    @Entity(name = "Person") @Table(name = "lk_person")
    public static class Undeclared {
        @Id UUID id;
        byte[] email;
        byte[] emailIndex;
    }

    /** The two columns swap kinds. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class Swapped {
        @Id UUID id;
        @Column(name = "emailIndex") @Encrypted(column = EMAIL) String email;
        @Column(name = "email")
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** One more encrypted column. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class WithNote {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
        @Encrypted(column = NOTE, tenantBound = true) Long note;
        @BlindIndex(source = "note", suiteId = 0xFF01, idf = Idf.ARGON2ID, argon2TimeCost = 4,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] noteIndex;
    }

    /** {@link WithNote} with the first index repointed at the second column, and building there. */
    @Entity(name = "Person") @Table(name = "lk_person") @FieldsealTable(T)
    public static class Repointed {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "note", id = "other", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000, building = true)
        byte[] emailIndex;
        @Encrypted(column = NOTE, tenantBound = true) Long note;
        @BlindIndex(source = "note", suiteId = 0xFF01, idf = Idf.ARGON2ID, argon2TimeCost = 4,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] noteIndex;
    }

    @Entity(name = "Other") @Table(name = "lk_other") @FieldsealTable(T2)
    public static class Other {
        @Id UUID id;
        @Encrypted(column = OTHER) String name;
    }

    /** Gives every table under it one column UUID. */
    @MappedSuperclass
    public static class Shared {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
    }

    @Entity(name = "SharedKept") @Table(name = "lk_shared_kept") @FieldsealTable(T)
    public static class SharedKept extends Shared {}

    @Entity(name = "SharedOld") @Table(name = "lk_shared_old") @FieldsealTable(T2)
    public static class SharedOld extends Shared {}

    @Entity(name = "SharedNew") @Table(name = "lk_shared_new") @FieldsealTable(OTHER)
    public static class SharedNew extends Shared {}

    @Entity(name = "Nothing") @Table(name = "lk_nothing")
    public static class Nothing {
        @Id UUID id;
        String name;
    }

    @Entity(name = "NoId")
    public static class NoId {
        String name;
    }

    @Entity(name = "Spread") @Table(name = "lk_spread") @SecondaryTable(name = "lk_spread_more")
    @FieldsealTable(T)
    public static class Spread {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @Column(table = "lk_spread_more")
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    // ---- running it ---------------------------------------------------------------------------

    /** Named, because the lock records its class. */
    record Setup(Map<String, Object> settings, List<Class<?>> entities) implements BackfillSetup {
        Setup(Class<?>... entities) {
            this(TestSupport.baseSettings(), List.of(entities));
        }

        @Override
        public Bootstrap configure(Job job) {
            return new Bootstrap(settings, entities);
        }
    }

    @TempDir Path dir;
    Path path;
    final List<String> said = new ArrayList<>();

    @BeforeEach
    void path() {
        path = dir.resolve("fieldseal.lock.json");
    }

    private int run(BackfillSetup setup, String... more) {
        said.clear();
        List<String> args = new ArrayList<>(List.of("--lockfile", path.toString()));
        args.addAll(List.of(more));
        return FieldsealLock.run(args.toArray(String[]::new), setup, said::add);
    }

    private String said() {
        return String.join("\n", said);
    }

    private void lock(Class<?>... entities) {
        assertEquals(0, run(new Setup(entities)), this::said);
    }

    private String text() {
        try {
            return Files.readString(path);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private void edit(String from, String to) throws IOException {
        String text = text();
        assertTrue(text.contains(from), text);
        Files.writeString(path, text.replace(from, to));
    }

    private static Map<String, Object> locked(Object lockfile) {
        return Map.of(FieldsealSettings.LOCKFILE, lockfile);
    }

    private void starts(Class<?>... entities) {
        TestSupport.sessionFactory(locked(path.toString()), entities).close();
    }

    /** The message FS-H012 refuses {@code entities} with. */
    private String refused(Class<?>... entities) {
        return refused(locked(path.toString()), entities);
    }

    private static String refused(Map<String, Object> settings, Class<?>... entities) {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(settings, entities).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H012: "), c.getMessage());
        return c.getMessage();
    }

    /** Refused by the session factory and by the command, for the same reason, writing nothing. */
    private String refusedByBoth(Class<?>... entities) {
        String before = text();
        String startup = refused(entities);
        assertEquals(1, run(new Setup(entities)), this::said);
        // The session factory also names what the command would have added or recorded.
        String command = said().substring("error: ".length(),
                said().indexOf("\n\nThe lockfile was not written."));
        assertTrue(startup.startsWith("FS-H012: " + command), startup + "\n---\n" + said());
        assertEquals(before, text());
        return startup;
    }

    private static void contains(String text, String... parts) {
        assertAll(Stream.of(parts).map(p -> () -> assertTrue(text.contains(p),
                () -> "no \"" + p + "\" in: " + text)));
    }

    // ---- the file -----------------------------------------------------------------------------

    @Test
    void theFileAsWritten() {
        lock(WithNote.class, Schemed.class);
        assertEquals("""
                {
                  "version": 1,
                  "setup": "dev.fieldseal.hibernate.LockTest$Setup",
                  "tables": {
                    "bfschema.bf_schemed": {
                      "tableUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000076",
                      "columns": {
                        "secret": {
                          "kind": "encrypted",
                          "columnUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000077",
                          "valueType": "string",
                          "storage": "binary",
                          "tenantBound": false
                        }
                      }
                    },
                    "lk_person": {
                      "tableUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000201",
                      "columns": {
                        "email": {
                          "kind": "encrypted",
                          "columnUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000203",
                          "valueType": "string",
                          "storage": "binary",
                          "tenantBound": false
                        },
                        "emailIndex": {
                          "kind": "index",
                          "source": "email",
                          "sourceColumnUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000203",
                          "sourceTenantBound": false,
                          "indexId": "exact",
                          "suiteId": 65281,
                          "idf": "hmac-sha512",
                          "normalize": "nfc-casefold-v1",
                          "truncateBits": 15
                        },
                        "note": {
                          "kind": "encrypted",
                          "columnUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000204",
                          "valueType": "int",
                          "storage": "binary",
                          "tenantBound": true
                        },
                        "noteIndex": {
                          "kind": "index",
                          "source": "note",
                          "sourceColumnUuid": "018f3c2e-7a1b-7c3d-8e4f-000000000204",
                          "sourceTenantBound": true,
                          "indexId": "exact",
                          "suiteId": 65281,
                          "idf": "argon2id",
                          "normalize": "identity",
                          "truncateBits": 15,
                          "argon2": {
                            "timeCost": 4,
                            "memoryKib": 32768
                          }
                        }
                      }
                    }
                  }
                }
                """, text());
        starts(WithNote.class);
    }

    @Test
    void anUnchangedMappingLeavesTheFileAsItIs() throws IOException {
        lock(Person.class);
        assertTrue(said().startsWith("created " + path + ": 2 columns in 1 table"), said());
        Files.writeString(path, text().replace("\n", "\r\n").replace(EMAIL, EMAIL.toUpperCase()));
        String before = text();
        lock(Person.class);
        assertEquals(path + " is up to date", said());
        assertEquals(before, text(), "a lock that differs only in form is not rewritten");
        assertEquals(0, run(new Setup(Person.class), "--check"));
        starts(Person.class);
    }

    @Test
    void tablesAndColumnsAreKeyedByTheirPhysicalNames() {
        Map<String, Object> settings = TestSupport.baseSettings();
        settings.put("hibernate.physical_naming_strategy",
                PhysicalNamingStrategySnakeCaseImpl.class.getName());
        assertEquals(0, run(new Setup(settings, List.of(Person.class))), this::said);
        contains(text(), "\"email_index\": {");
        Map<String, Object> extra = new HashMap<>(locked(path));
        extra.put("hibernate.physical_naming_strategy", PhysicalNamingStrategySnakeCaseImpl.class
                .getName());
        TestSupport.sessionFactory(extra, Person.class).close();
        contains(refused(Person.class), "does not hold Person.emailIndex (lk_person.emailIndex)");
    }

    // ---- a changed declaration (#578) ---------------------------------------------------------

    /** What each edit of the lock's text stands for: the declaration as it was before. */
    static Stream<Arguments> changes() {
        return Stream.of(
                Arguments.of("\"valueType\": \"string\"", "\"valueType\": \"bytes\"",
                        "email", "the logical type changed from bytes to string"),
                Arguments.of("\"storage\": \"binary\"", "\"storage\": \"base64\"",
                        "email", "the storage changed from base64 to binary"),
                Arguments.of("\"tenantBound\": false", "\"tenantBound\": true",
                        "email", "tenantBound changed from true to false"),
                Arguments.of("\"columnUuid\": \"" + EMAIL, "\"columnUuid\": \"" + OTHER,
                        "email", "the column UUID changed from " + OTHER + " to " + EMAIL),
                Arguments.of("\"sourceColumnUuid\": \"" + EMAIL, "\"sourceColumnUuid\": \"" + OTHER,
                        "emailIndex", "its source's column UUID changed from " + OTHER
                                + " (email) to " + EMAIL + " (email)"),
                Arguments.of("\"sourceTenantBound\": false", "\"sourceTenantBound\": true",
                        "emailIndex", "its source's tenantBound changed from true to false"),
                Arguments.of("\"indexId\": \"exact\"", "\"indexId\": \"was\"",
                        "emailIndex", "id changed from was to exact"),
                Arguments.of("\"suiteId\": 65281", "\"suiteId\": 65282",
                        "emailIndex", "suiteId changed from 0xFF02 to 0xFF01"),
                Arguments.of("\"idf\": \"hmac-sha512\"", "\"idf\": \"other\"",
                        "emailIndex", "idf changed from other to hmac-sha512"),
                Arguments.of("\"normalize\": \"nfc-casefold-v1\"", "\"normalize\": \"identity\"",
                        "emailIndex", "normalize changed from identity to nfc-casefold-v1"),
                Arguments.of("\"truncateBits\": 15", "\"truncateBits\": 16",
                        "emailIndex", "truncateBits changed from 16 to 15"));
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @MethodSource("changes")
    void aChangedAttributeIsRefused(String now, String before, String column, String said)
            throws IOException {
        lock(Person.class);
        edit(now, before);
        String message = refusedByBoth(Person.class);
        contains(message, "1 declaration change refused", "Person." + column + " (lk_person."
                + column + "): " + said, "delete tables[\"lk_person\"].columns[\"" + column
                + "\"] from " + path);
        assertEquals(1, run(new Setup(Person.class), "--check"));
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @ValueSource(strings = {"timeCost\": 4|timeCost\": 5|argon2TimeCost changed from 5 to 4",
            "memoryKib\": 32768|memoryKib\": 65536|argon2MemoryKib changed from 65536 to 32768"})
    void aChangedArgon2CostIsRefused(String change) throws IOException {
        lock(WithNote.class);
        String[] c = change.split("\\|");
        edit(c[0], c[1]);
        contains(refusedByBoth(WithNote.class), "WithNote.noteIndex (lk_person.noteIndex): " + c[2]);
    }

    @Test
    void aChangedTableUuidIsRefusedOnceForTheTable() throws IOException {
        lock(Person.class);
        edit("\"tableUuid\": \"" + T, "\"tableUuid\": \"" + T2);
        contains(refusedByBoth(Person.class), "1 declaration change refused",
                "table lk_person: the table UUID changed from " + T2 + " to " + T,
                "delete tables[\"lk_person\"] from");
    }

    @Test
    void anEditedEntityIsRefusedWithTheRoute() {
        lock(Person.class);
        contains(refusedByBoth(Edited.class), "Edited.emailIndex (lk_person.emailIndex): normalize changed from nfc-casefold-v1 to identity",
                "The route is a new index column beside the old one, under a new id and declared "
                + "building = true", "FieldsealBackfill reindex ENTITY --setup CLASS --target "
                + "ATTRIBUTE=INDEX_ID", "PROCEDURE.md §13.4");
    }

    @Test
    void anIndexStaleWithItsSourceGetsNoReindexRoute() throws IOException {
        lock(Person.class);
        edit(EMAIL, OTHER);
        String message = refusedByBoth(Person.class);
        contains(message, "2 declaration changes refused", "re-encrypted by other means",
                "a reindex run does not repair them");
        assertFalse(message.contains("The route is a new index"), message);
    }

    @Test
    void anIndexRepointedAtAnotherSourceGetsTheRouteAndKeepsTheOldIndexApart() {
        lock(WithNote.class);
        String message = refusedByBoth(Repointed.class);
        contains(message, "its source's column UUID changed from " + EMAIL + " (email) to " + NOTE
                + " (note)", "its source's tenantBound changed from false to true",
                "The route is a new index column, under a new id",
                "the old index is not its sibling");
        assertFalse(message.contains("goes stale") || message.contains("go stale"), message);
    }

    @Test
    void anIndexMovedToASourceTheLockDidNotHoldSoIsReadAsStale() throws IOException {
        lock(WithNote.class);
        edit("\"tenantBound\": true", "\"tenantBound\": false");
        contains(refusedByBoth(Repointed.class), "a reindex run does not repair them",
                "cannot tell a column renamed or added in this edit");
    }

    @Test
    void aDeclarationRemovedFromAColumnThatIsStillMappedIsRefused() {
        lock(Person.class);
        contains(refusedByBoth(Undeclared.class), "1 declaration change refused",
                "Undeclared.email (lk_person.email): its declaration changed from @Encrypted to a "
                + "column without it");
    }

    @Test
    void aColumnThatChangesKindIsRefused() {
        lock(Person.class);
        contains(refusedByBoth(Swapped.class), "2 declaration changes refused",
                "its kind changed from an @Encrypted column to a @BlindIndex column",
                "its kind changed from a @BlindIndex column to an @Encrypted column");
    }

    // ---- a rename in the same edit (#578) -----------------------------------------------------

    @Test
    void aRenamedTableDoesNotHideAChangedIndex() {
        lock(Person.class);
        contains(refusedByBoth(EditedInRenamedTable.class), "(lk_person.emailIndex, now "
                + "lk_people.emailIndex): normalize changed",
                "delete tables[\"lk_person\"].columns[\"emailIndex\"]");
    }

    /** Read as a rename, which it may be, so it is refused; the message says what else it can be. */
    @Test
    void aTableReplacedByOneThatSharesItsColumnUuidIsRefusedWithTheWayOut() throws IOException {
        lock(SharedKept.class, SharedOld.class);
        contains(refusedByBoth(SharedKept.class, SharedNew.class), "1 declaration change refused",
                "table lk_shared_old, now lk_shared_new: the table UUID changed",
                "lk_shared_new is read as lk_shared_old renamed", "no stored value changed",
                "delete tables[\"lk_shared_old\"] and run");
        // The same edit in two steps passes.
        lock(SharedKept.class);
        lock(SharedKept.class, SharedNew.class);
        starts(SharedKept.class, SharedNew.class);
    }

    @Test
    void renamedColumnsDoNotHideAChangedIndex() {
        lock(Person.class);
        contains(refusedByBoth(EditedInRenamedColumns.class), "1 declaration change refused",
                "(lk_person.emailIndex, now lk_person.mail_index): normalize changed");
    }

    @Test
    void aRenameAloneIsRecordedByTheCommand() {
        for (Class<?> renamed : List.of(RenamedTable.class, RenamedColumns.class)) {
            path = dir.resolve(renamed.getSimpleName());
            lock(Person.class);
            contains(refused(renamed), "does not hold " + renamed.getSimpleName() + ".email (",
                    "commit the result");
            assertEquals(1, run(new Setup(renamed), "--check"));
            lock(renamed);
            contains(said(), "added: tables[\"", "dropped: tables[\"lk_person\"]");
            assertFalse(text().contains("retired"), text());
            starts(renamed);
        }
    }

    @Test
    void theEntryToDeleteAcceptsAChangeUnderItsOldName() throws IOException {
        lock(Person.class);
        dropEntry("lk_person", "columns", "emailIndex");
        lock(EditedInRenamedTable.class);
        starts(EditedInRenamedTable.class);
    }

    /** Deletes one entry of the lock, as its message says to. */
    private void dropEntry(String table, String held, String column) throws IOException {
        DeclarationLock lock = LockFile.read(path);
        DeclarationLock.TableEntry t = lock.tables().get(table);
        assertNotNull((held.equals("columns") ? t.columns() : t.retired()).remove(column));
        LockFile.write(path, lock);
    }

    // ---- an index removed and declared again (#579) -------------------------------------------

    @Test
    void aRemovalTheLockDoesNotRecordIsRefusedAtStartup() {
        lock(Person.class);
        contains(refused(WithoutIndex.class), "still holds the index lk_person.emailIndex, which "
                + "no entity declares any more");
        assertEquals(1, run(new Setup(WithoutIndex.class), "--check"));
        lock(WithoutIndex.class);
        contains(said(), "dropped: tables[\"lk_person\"].columns[\"emailIndex\"]",
                "added: tables[\"lk_person\"].retired[\"emailIndex\"]");
        starts(WithoutIndex.class);
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @ValueSource(classes = {Person.class, RestoredBuilding.class, RestoredUnderAnotherId.class,
        RestoredInAnotherColumn.class})
    void aRemovedIndexDeclaredAgainIsRefused(Class<?> restored) throws IOException {
        lock(Person.class);
        lock(WithoutIndex.class);
        contains(refusedByBoth(restored), "1 declaration change refused", "the index changed from "
                + "exact, removed earlier, to declared again", "set it to NULL in every row",
                "delete tables[\"lk_person\"].retired[\"emailIndex\"]");
        dropEntry("lk_person", "retired", "emailIndex");
        lock(restored);
        starts(restored);
    }

    @Test
    void aNewIndexInANewColumnLeavesTheRecord() {
        lock(Person.class);
        lock(WithoutIndex.class);
        lock(NewIndex.class);
        contains(text(), "\"retired\": {\n        \"emailIndex\": {");
        starts(NewIndex.class);
        contains(refusedByBoth(Person.class), "removed earlier");
    }

    @Test
    void theRecordFollowsARenamedTableAndGoesWithItsSource() {
        lock(Person.class);
        lock(RenamedWithoutIndex.class);
        contains(text(), "\"lk_people\": {", "\"retired\": {");
        contains(refusedByBoth(RenamedTable.class), "removed earlier");
        assertEquals(0, run(new Setup(Other.class)));
        assertFalse(text().contains("retired"), text());
    }

    // ---- what the check is for: rows, under each edit -----------------------------------------

    private interface Rows {
        void on(Map<String, Object> database) throws Exception;
    }

    /** A database that outlives the factories opened over it, created by {@code first}. */
    private static void database(Class<?> first, Rows rows) throws Exception {
        Map<String, Object> created = new HashMap<>(TestSupport.baseSettings());
        FieldsealSettings.apply(created, TestSupport.configurer());
        Map<String, Object> open = new HashMap<>(created);
        open.put("hibernate.hbm2ddl.auto", "none");
        try (SessionFactory f = TestSupport.build(created, first)) {
            assertNotNull(f);
            rows.on(open);
        }
    }

    private static void sql(Map<String, Object> database, String sql) {
        try (SessionFactory f = TestSupport.build(database)) {
            f.inTransaction(s -> s.createNativeMutationQuery(sql).executeUpdate());
        }
    }

    private static void insert(Map<String, Object> database, Class<?> entity) {
        try (SessionFactory f = TestSupport.build(database, entity)) {
            f.inTransaction(s -> {
                if (entity == Person.class) {
                    Person p = new Person();
                    p.id = UUID.randomUUID();
                    p.email = VALUE;
                    s.persist(p);
                } else {
                    WithoutIndex p = new WithoutIndex();
                    p.id = UUID.randomUUID();
                    p.email = VALUE;
                    s.persist(p);
                }
            });
        }
    }

    private static long found(Map<String, Object> database, Class<?> entity) {
        try (SessionFactory f = TestSupport.build(database, entity)) {
            return f.fromTransaction(s -> FieldsealQueries.of(s, entity)
                    .whereIndex("emailIndex", VALUE).count());
        }
    }

    private Map<String, Object> withLock(Map<String, Object> database) {
        Map<String, Object> s = new HashMap<>(database);
        s.put(FieldsealSettings.LOCKFILE, path.toString());
        return s;
    }

    private void refusedOver(Map<String, Object> database, Class<?> entity, String why) {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.build(withLock(database), entity).close());
        contains(causeOf(e, FieldsealConfigurationException.class).getMessage(),
                "FS-H012: 1 declaration change refused", why);
    }

    @Test
    void anEditedIndexWouldMissTheStoredRow() throws Exception {
        lock(Person.class);
        database(Person.class, db -> {
            insert(withLock(db), Person.class);
            assertEquals(1, found(withLock(db), Person.class));
            assertEquals(0, found(db, Edited.class), "without the lock the lookup misses the row");
            refusedOver(db, Edited.class, "normalize changed");
        });
    }

    @Test
    void anIndexEditedWithItsTableRenamedWouldMissTheStoredRow() throws Exception {
        lock(Person.class);
        database(Person.class, db -> {
            insert(db, Person.class);
            sql(db, "ALTER TABLE lk_person RENAME TO lk_people");
            try {
                assertEquals(1, found(db, RenamedTable.class));
                assertEquals(0, found(db, EditedInRenamedTable.class));
                refusedOver(db, EditedInRenamedTable.class, "normalize changed");
            } finally {
                sql(db, "ALTER TABLE lk_people RENAME TO lk_person");
            }
        });
    }

    @Test
    void aRestoredIndexWouldMissTheRowWrittenWithoutIt() throws Exception {
        lock(Person.class);
        lock(WithoutIndex.class);
        database(Person.class, db -> {
            insert(withLock(db), WithoutIndex.class);
            assertEquals(0, found(db, Person.class), "without the lock the lookup misses the row");
            refusedOver(db, Person.class, "removed earlier");
        });
    }

    @Test
    void theBackfillRefusesAChangedDeclarationToo() throws Exception {
        lock(Person.class);
        database(Person.class, db -> {
            List<String> err = new ArrayList<>();
            BackfillSetup setup = job -> new BackfillSetup.Bootstrap(withLock(db),
                    List.of(Edited.class));
            int status = FieldsealBackfill.run(new String[] {"init"}, setup,
                    new FieldsealBackfill.Env(err::add, err::add, BackfillLimits.Clock.MONOTONIC,
                            BackfillLimits.Sleep.REAL, BackfillLimits.Hooks.NONE));
            assertEquals(1, status);
            contains(String.join("\n", err), "error: FS-H012: 1 declaration change refused");
        });
    }

    // ---- let through --------------------------------------------------------------------------

    @Test
    void anotherEntityOverTheSameColumnsIsNoChange() {
        lock(Person.class);
        starts(Customer.class);
        assertEquals(0, run(new Setup(Customer.class), "--check"), this::said);
    }

    @Test
    void theSwitchIsNoChange() {
        lock(Rebuild.class);
        starts(RebuildSwitched.class);
        assertEquals(0, run(new Setup(RebuildSwitched.class), "--check"), this::said);
    }

    @Test
    void aRemovedTablePassesAndTheCommandDropsIt() {
        lock(Person.class, Other.class);
        starts(Person.class);
        assertEquals(1, run(new Setup(Person.class), "--check"));
        contains(said(), "is out of date", "dropped: tables[\"lk_other\"]");
        lock(Person.class);
        assertFalse(text().contains("lk_other"), text());
    }

    // ---- added columns, and the escape hatch --------------------------------------------------

    @Test
    void aColumnTheLockDoesNotHoldIsRefusedAtStartupAndAddedByTheCommand() {
        lock(Person.class);
        contains(refused(WithNote.class), "does not hold WithNote.note (lk_person.note), "
                + "WithNote.noteIndex (lk_person.noteIndex)", LockTest.class.getName() + "$Setup");
        assertEquals(1, run(new Setup(WithNote.class), "--check"));
        lock(WithNote.class);
        contains(said(), "updated ", "added: tables[\"lk_person\"].columns[\"note\"]");
        starts(WithNote.class);
    }

    @Test
    void aDeletedEntryIsRecordedAgain() throws IOException {
        lock(Person.class);
        dropEntry("lk_person", "columns", "emailIndex");
        contains(refused(Edited.class), "does not hold Edited.emailIndex");
        lock(Edited.class);
        starts(Edited.class);
        contains(refused(Person.class), "normalize changed from identity to nfc-casefold-v1");
    }

    @Test
    void aNullTableUuidIsNotHeld() throws IOException {
        lock(Person.class);
        edit("\"tableUuid\": \"" + T + "\"", "\"tableUuid\": null");
        contains(refused(Person.class), "does not hold lk_person (its table UUID)");
        lock(Person.class);
        contains(text(), "\"tableUuid\": \"" + T + "\"");
    }

    // ---- the setting --------------------------------------------------------------------------

    /** What the adapter logs while {@code action} runs. */
    private static List<String> logged(Runnable action) {
        List<String> out = new ArrayList<>();
        Handler h = new Handler() {
            @Override
            public void publish(LogRecord r) {
                out.add(r.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("dev.fieldseal.hibernate");
        logger.addHandler(h);
        try {
            action.run();
        } finally {
            logger.removeHandler(h);
        }
        return out;
    }

    @Test
    void withoutTheSettingTheFactoryStartsAndWarnsOnce() {
        assertEquals(List.of(LockCheck.NO_LOCKFILE),
                logged(() -> TestSupport.sessionFactory(Person.class, Other.class).close()));
        assertEquals(List.of(), logged(() -> TestSupport.build(TestSupport.baseSettings(),
                Nothing.class).close()), "nothing to guard, nothing to say");
        lock(Person.class);
        assertEquals(List.of(), logged(() -> starts(Person.class)));
    }

    @Test
    void aMissingLockIsRefusedAndNoneIsWritten() {
        contains(refused(Person.class), path + " does not exist");
        assertFalse(Files.exists(path));
        contains(refused(locked("classpath:no.such.lock.json"), Person.class),
                "classpath:no.such.lock.json does not exist");
    }

    @Test
    void aSettingThatNamesNoFileIsRefused() {
        contains(refused(locked("fieldseal.lock.json"), Person.class), "is not an absolute path",
                "classpath:fieldseal.lock.json");
        contains(refused(locked(""), Person.class), "is not an absolute path");
        contains(refused(locked("classpath:"), Person.class), "does not exist");
        contains(refused(locked(1), Person.class), "must be a String or a Path");
        contains(refused(locked(dir), Person.class), "cannot be read");
    }

    /** Starts {@code entity} with a class path of the given directories before the test's own. */
    private static void onClassPath(List<Path> dirs, Runnable action) throws IOException {
        List<URL> urls = new ArrayList<>();
        for (Path d : dirs) {
            urls.add(d.toUri().toURL());
        }
        Thread thread = Thread.currentThread();
        ClassLoader before = thread.getContextClassLoader();
        try (URLClassLoader loader = new URLClassLoader(urls.toArray(URL[]::new), before)) {
            thread.setContextClassLoader(loader);
            action.run();
        } finally {
            thread.setContextClassLoader(before);
        }
    }

    @Test
    void theLockIsFoundOnTheClassPath() throws IOException {
        lock(Person.class);
        onClassPath(List.of(dir), () -> {
            TestSupport.sessionFactory(locked("classpath:fieldseal.lock.json"), Person.class)
                    .close();
            TestSupport.sessionFactory(locked("classpath:/fieldseal.lock.json"), Person.class)
                    .close();
            contains(refused(locked("classpath:fieldseal.lock.json"), Edited.class),
                    "normalize changed", "from classpath:fieldseal.lock.json");
        });
    }

    @Test
    void twoDifferentLocksUnderOneNameAreRefused() throws IOException {
        Path a = Files.createDirectory(dir.resolve("a"));
        Path b = Files.createDirectory(dir.resolve("b"));
        path = a.resolve("fieldseal.lock.json");
        lock(Person.class);
        Files.copy(path, b.resolve("fieldseal.lock.json"));
        onClassPath(List.of(a, b), () -> TestSupport.sessionFactory(
                locked("classpath:fieldseal.lock.json"), Person.class).close());
        lock(Person.class, Other.class);
        onClassPath(List.of(a, b), () -> contains(refused(locked("classpath:fieldseal.lock.json"),
                Person.class), "two different resources named fieldseal.lock.json"));
    }

    @Test
    void takingTheLastDeclarationAwayIsNoWayOut() {
        lock(Person.class);
        contains(refused(locked(path), Undeclared.class), "Undeclared.email (lk_person.email)");
    }

    // ---- a lock that cannot be read ------------------------------------------------------------

    static Stream<Arguments> malformed() {
        return Stream.of(
                Arguments.of("\"version\": 1", "\"version\": 2", "version is 2"),
                Arguments.of("\"version\": 1", "\"version\": 1.0", "version is 1.0"),
                Arguments.of("\"version\": 1", "\"version\": 1, \"version\": 1", "not valid JSON"),
                Arguments.of("\"version\": 1", "<<<<<<< HEAD", "not valid JSON"),
                Arguments.of("\"version\": 1", "\"version\": 1, \"more\": 1",
                        "the top level has the unknown key \"more\""),
                Arguments.of("\"setup\": \"", "\"setup\": 1, \"x\": \"", "unknown key \"x\""),
                Arguments.of("\"tableUuid\": \"" + T + "\",", "", ".tableUuid is missing"),
                Arguments.of("\"tableUuid\": \"" + T, "\"tableUuid\": \"1-1-1-1-1",
                        ".tableUuid is not a UUID"),
                Arguments.of("\"columns\": {", "\"cols\": {", "unknown key \"cols\""),
                Arguments.of("\"kind\": \"index\"", "\"kind\": \"idx\"",
                        ".kind is not \"encrypted\" or \"index\""),
                Arguments.of("\"suiteId\": 65281", "\"suiteId\": \"0xFF01\"",
                        ".suiteId is not an integer"),
                Arguments.of("\"tenantBound\": false", "\"tenantBound\": 0",
                        ".tenantBound is not true or false"),
                Arguments.of("\"truncateBits\": 15", "\"truncateBits\": 15, \"argon2\": {}",
                        ".argon2 is present, and idf is not argon2id"),
                Arguments.of("\"idf\": \"hmac-sha512\"", "\"idf\": \"argon2id\"",
                        ".argon2 is not an object"),
                Arguments.of("\"columns\": {", "\"retired\": {\"x\": {\"kind\": \"encrypted\", "
                        + "\"columnUuid\": \"" + EMAIL + "\", \"valueType\": \"string\", "
                        + "\"storage\": \"binary\", \"tenantBound\": false}}, \"columns\": {",
                        ".kind is not \"index\""));
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @MethodSource("malformed")
    void aMalformedLockIsRefused(String from, String to, String why) throws IOException {
        lock(Person.class);
        edit(from, to);
        contains(refused(Person.class), "is malformed", why, "never treated as missing");
        String before = text();
        assertEquals(1, run(new Setup(Person.class)));
        contains(said(), why);
        assertEquals(before, text());
    }

    @Test
    void aLockThatIsNotTextIsRefused() throws IOException {
        Files.write(path, new byte[] {(byte) 0xff, 0});
        contains(refused(Person.class), "not UTF-8 text");
        Files.writeString(path, "[".repeat(200_000));
        contains(refused(Person.class), "nested too deeply");
    }

    @Test
    void aNameIsWrittenAsJsonAndReadBack() {
        String name = "a\"b\\c\n\u00e9\ud83d\ude00\ud800";
        DeclarationLock lock = LockFile.parse(LockFile.render(new DeclarationLock(name,
                new java.util.TreeMap<>())).getBytes(StandardCharsets.UTF_8), "x");
        assertEquals(name, lock.setup());
    }

    // ---- the command --------------------------------------------------------------------------

    @Test
    void checkWritesNothing() {
        assertEquals(1, run(new Setup(Person.class), "--check"));
        contains(said(), "does not exist", "--setup " + LockTest.class.getName() + "$Setup");
        assertFalse(Files.exists(path));
    }

    @Test
    void theCommandNeedsNoDatabaseAndNoKey() {
        for (String url : List.of("jdbc:postgresql://127.0.0.1:1/none", "jdbc:h2:tcp://127.0.0.1:1/x")) {
            Map<String, Object> settings = new HashMap<>();
            settings.put("hibernate.connection.url", url);
            settings.put("hibernate.hbm2ddl.auto", "create-drop");
            assertEquals(0, run(new Setup(settings, List.of(Person.class))), this::said);
            assertTrue(said().startsWith(Files.exists(path) && url.contains("h2")
                    ? path + " is up to date" : "created "), "no dialect changes the file");
        }
        starts(Person.class);
    }

    @Test
    void aSetupThatGivesOnlyADataSourceIsConnectedTo() throws Exception {
        database(Person.class, db -> {
            DataSource ds = (DataSource) Proxy.newProxyInstance(LockTest.class.getClassLoader(),
                    new Class<?>[] {DataSource.class}, (p, method, args) ->
                            DriverManager.getConnection((String) db.get("hibernate.connection.url"),
                                    (String) db.get("hibernate.connection.username"),
                                    (String) db.get("hibernate.connection.password")));
            Map<String, Object> settings = Map.of("hibernate.connection.datasource", ds);
            assertEquals(0, run(new Setup(settings, List.of(Person.class))), this::said);
            starts(Person.class);
        });
    }

    @Test
    void theDefaultSchemaIsNotPartOfTheKey() {
        Map<String, Object> settings = TestSupport.baseSettings();
        settings.put("hibernate.default_schema", "elsewhere");
        assertEquals(0, run(new Setup(settings, List.of(Person.class))), this::said);
        contains(text(), "\"lk_person\": {");
        starts(Person.class);
    }

    @Test
    void aLockOfAnotherSetupIsRefused() throws IOException {
        lock(Person.class);
        edit(LockTest.class.getName() + "$Setup", "com.acme.Backfill");
        assertEquals(1, run(new Setup(Person.class)));
        contains(said(), "belongs to com.acme.Backfill", "change \"setup\" in the lockfile");
        starts(Person.class);
    }

    @Test
    void aSetupThatListsNoEncryptedEntityDoesNotEmptyTheLock() {
        lock(Person.class);
        String before = text();
        assertEquals(1, run(new Setup(Nothing.class)));
        contains(said(), "have no encrypted attribute");
        assertEquals(before, text());
    }

    @Test
    void aDeclarationAnotherCheckRefusesIsNotRecorded() {
        assertEquals(1, run(new Setup(StartupChecksTest.OutOfBand.class)));
        contains(said(), "error: FS-H003: ");
        assertEquals(1, run(new Setup(Spread.class)));
        contains(said(), "Spread.emailIndex is in the table lk_spread_more and its source "
                + "Spread.email in lk_spread");
        assertFalse(Files.exists(path));
    }

    @Test
    void aSetupThatCannotBeUsedIsAUsageError() {
        BackfillSetup lambda = job -> new BackfillSetup.Bootstrap(TestSupport.baseSettings(),
                List.of(Person.class));
        assertEquals(2, run(lambda));
        contains(said(), "is not a named class");
        assertEquals(2, run(null));
        contains(said(), "--setup CLASS is required");
        assertEquals(2, run(null, "--setup", "no.such.Setup"));
        contains(said(), "no such class");
        assertEquals(2, run(new Setup(Person.class), "--setup", "x"));
        assertEquals(2, run(new Setup(Person.class), "--lockfile", "x"));
        contains(said(), "--lockfile is given more than once");
        assertEquals(2, run(new Setup(Person.class), "--chek"));
        contains(said(), "unknown argument --chek");
        assertEquals(2, run(new Setup(NoId.class)));
        contains(said(), "cannot be mapped");
        assertEquals(2, FieldsealLock.run(new String[] {"--lockfile=classpath:x"},
                new Setup(Person.class), said::add));
        assertFalse(Files.exists(path));
    }

    /** What {@code --setup} names. */
    public static final class Named implements BackfillSetup {
        @Override
        public Bootstrap configure(Job job) {
            return new Bootstrap(TestSupport.baseSettings(), List.of(Person.class));
        }
    }

    @Test
    void theSetupIsNamedOnTheCommandLine() {
        assertEquals(0, run(null, "--setup=" + Named.class.getName()), this::said);
        contains(text(), "\"setup\": \"" + Named.class.getName() + "\"");
        starts(Person.class);
    }

    @Test
    void aRewrittenLockKeepsItsLinkAndMode() throws IOException {
        assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null);
        lock(Person.class);
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-rw-r--"));
        Path real = path;
        path = Files.createSymbolicLink(dir.resolve("link.json"), Path.of("fieldseal.lock.json"));
        lock(Person.class, Other.class);
        assertTrue(Files.isSymbolicLink(path));
        assertTrue(Files.readString(real).contains("lk_other"));
        assertEquals("rw-rw-r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(real)));
        try (Stream<Path> left = Files.list(dir)) {
            assertEquals(2, left.count(), "no temporary file is left");
        }
    }

    @Test
    void aLockThatCannotBeWrittenIsReportedAndNoDirectoryIsMade() {
        path = dir.resolve("none/fieldseal.lock.json");
        assertEquals(1, run(new Setup(Person.class)));
        contains(said(), "cannot be written");
        assertFalse(Files.exists(dir.resolve("none")));
    }
}
