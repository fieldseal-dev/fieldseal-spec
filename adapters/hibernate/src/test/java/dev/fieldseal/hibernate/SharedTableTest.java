package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.TestSupport.causeOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** FS-H013: two entities over one table agree on its encrypted and index columns (docs/29 §9). */
class SharedTableTest {
    static final String T = "018f3c2e-7a1b-7c3d-8e4f-000000000211";
    static final String T2 = "018f3c2e-7a1b-7c3d-8e4f-000000000212";
    static final String EMAIL = "018f3c2e-7a1b-7c3d-8e4f-000000000213";
    static final String NOTE = "018f3c2e-7a1b-7c3d-8e4f-000000000214";

    @Entity(name = "Account") @Table(name = "sh_account") @FieldsealTable(T)
    public static class Account {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    /** The same declarations under other names, one column spelled in another case. */
    @Entity(name = "Alike") @Table(name = "SH_ACCOUNT") @FieldsealTable(T)
    public static class Alike {
        @Id UUID id;
        @Column(name = "EMAIL") @Encrypted(column = EMAIL) String address;
        @Column(name = "emailIndex")
        @BlindIndex(source = "address", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] addressIndex;
    }

    /** docs/29 §9's case: each serves lookups over the column under an id of its own. */
    @Entity(name = "OtherIndex") @Table(name = "sh_account") @FieldsealTable(T)
    public static class OtherIndex {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", id = "other", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] otherIndex;
    }

    @Entity(name = "NoIndex") @Table(name = "sh_account") @FieldsealTable(T)
    public static class NoIndex {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
    }

    @Entity(name = "IndexNotWritten") @Table(name = "sh_account") @FieldsealTable(T)
    public static class IndexNotWritten {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @Column(insertable = false, updatable = false) byte[] emailIndex;
    }

    @Entity(name = "OtherNormalizer") @Table(name = "sh_account") @FieldsealTable(T)
    public static class OtherNormalizer {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] emailIndex;
    }

    @Entity(name = "OtherColumnUuid") @Table(name = "sh_account") @FieldsealTable(T)
    public static class OtherColumnUuid {
        @Id UUID id;
        @Encrypted(column = NOTE) String email;
    }

    @Entity(name = "OtherTenancy") @Table(name = "sh_account") @FieldsealTable(T)
    public static class OtherTenancy {
        @Id UUID id;
        @Encrypted(column = EMAIL, tenantBound = true) String email;
    }

    @Entity(name = "OtherType") @Table(name = "sh_account") @FieldsealTable(T)
    public static class OtherType {
        @Id UUID id;
        @Encrypted(column = EMAIL) byte[] email;
    }

    @Entity(name = "OtherTableUuid") @Table(name = "sh_account") @FieldsealTable(T2)
    public static class OtherTableUuid {
        @Id UUID id;
        @Encrypted(column = NOTE) String note;
    }

    @Entity(name = "PlainValue") @Table(name = "sh_account")
    public static class PlainValue {
        @Id UUID id;
        byte[] email;
    }

    @Entity(name = "PlainIndex") @Table(name = "sh_account")
    public static class PlainIndex {
        @Id UUID id;
        byte[] emailIndex;
    }

    /** Reads the column and writes neither it nor its index. */
    @Entity(name = "Reader") @Table(name = "sh_account") @FieldsealTable(T)
    public static class Reader {
        @Id UUID id;
        @Column(insertable = false, updatable = false) @Encrypted(column = EMAIL) String email;
        String status;
    }

    @Entity(name = "RawReader") @Table(name = "sh_account")
    public static class RawReader {
        @Id UUID id;
        @Column(insertable = false, updatable = false) byte[] email;
        @Column(insertable = false, updatable = false) byte[] emailIndex;
    }

    /** Another encrypted column of the table, and none of Account's. */
    @Entity(name = "Elsewhere") @Table(name = "sh_account") @FieldsealTable(T)
    public static class Elsewhere {
        @Id UUID id;
        @Encrypted(column = NOTE) String note;
    }

    @Entity(name = "ServesOld") @Table(name = "sh_roles") @FieldsealTable(T)
    public static class ServesOld {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", id = "v1", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000)
        byte[] v1;
        @BlindIndex(source = "email", id = "v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000,
                building = true)
        byte[] v2;
    }

    @Entity(name = "ServesNew") @Table(name = "sh_roles") @FieldsealTable(T)
    public static class ServesNew {
        @Id UUID id;
        @Encrypted(column = EMAIL) String email;
        @BlindIndex(source = "email", id = "v1", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
                projectedPopulation = 100_000, building = true)
        byte[] v1;
        @BlindIndex(source = "email", id = "v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
                normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
        byte[] v2;
    }

    static String refused(Class<?>... entities) {
        var e = assertThrows(RuntimeException.class,
                () -> TestSupport.sessionFactory(entities).close());
        FieldsealConfigurationException c = causeOf(e, FieldsealConfigurationException.class);
        assertNotNull(c, e.toString());
        assertTrue(c.getMessage().startsWith("FS-H013: "), c.getMessage());
        return c.getMessage();
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @CsvSource({
        "OtherIndex, does not declare that index",
        "NoIndex, NoIndex.email writes the column Account.emailIndex is an index over",
        "IndexNotWritten, does not write its column",
        "OtherNormalizer, declare the index column emailIndex differently",
        "OtherColumnUuid, declare the column email differently",
        "OtherTenancy, declare the column email differently",
        "OtherType, declare the column email differently",
        "OtherTableUuid, different @FieldsealTable UUIDs",
        "PlainValue, PlainValue.email is not and writes it",
        "PlainIndex, PlainIndex.emailIndex is not and writes it"})
    void entitiesThatDisagreeAreRefusedInEitherOrder(String other, String why) throws Exception {
        Class<?> c = Class.forName(SharedTableTest.class.getName() + "$" + other);
        for (String message : new String[] {refused(Account.class, c), refused(c, Account.class)}) {
            assertTrue(message.contains(" are both mapped to the table sh_account, and "), message);
        }
        String message = refused(Account.class, c);
        assertTrue(message.contains(why) || refused(c, Account.class).contains(why), message);
    }

    @ParameterizedTest(name = "{displayName}[{index}] {0}")
    @ValueSource(classes = {Reader.class, RawReader.class, Elsewhere.class})
    void anEntityThatWritesNeitherIsServed(Class<?> reader) {
        TestSupport.sessionFactory(Account.class, reader).close();
    }

    @Test
    void aReadingEntityLeavesTheValueAndItsIndexAlone() {
        UUID id = UUID.randomUUID();
        try (SessionFactory f = TestSupport.sessionFactory(Account.class, Reader.class)) {
            f.inTransaction(s -> {
                Account a = new Account();
                a.id = id;
                a.email = "ada@example.com";
                s.persist(a);
            });
            f.inTransaction(s -> {
                Reader r = s.find(Reader.class, id);
                assertEquals("ada@example.com", r.email);
                r.email = "eve@example.com";
                r.status = "seen";
            });
            f.inTransaction(s -> {
                assertEquals("seen", s.find(Reader.class, id).status);
                assertEquals("ada@example.com", s.find(Account.class, id).email);
                assertEquals(1, FieldsealQueries.of(s, Account.class)
                        .whereIndex("emailIndex", "ada@example.com").count());
            });
        }
    }

    @Test
    void theRolesMayDiffer() {
        TestSupport.sessionFactory(ServesOld.class, ServesNew.class).close();
    }

    @Test
    void entitiesThatAgreeFindEachOthersRows() {
        try (SessionFactory f = TestSupport.sessionFactory(Account.class, Alike.class)) {
            f.inTransaction(s -> {
                Account a = new Account();
                a.id = UUID.randomUUID();
                a.email = "ada@example.com";
                s.persist(a);
                Alike b = new Alike();
                b.id = UUID.randomUUID();
                b.address = "Ada@Example.com";
                s.persist(b);
            });
            f.inTransaction(s -> {
                assertEquals(2, FieldsealQueries.of(s, Account.class)
                        .whereIndex("emailIndex", "ADA@example.com").count());
                assertEquals(2, FieldsealQueries.of(s, Alike.class)
                        .whereIndex("addressIndex", "ADA@example.com").count());
            });
        }
    }
}
