package dev.fieldseal.hibernate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.errors.CommitmentInvalidError;
import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.keyprovider.EnvelopeHeader;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.hibernate.fixture.Member;
import dev.fieldseal.hibernate.fixture.Pal;
import dev.fieldseal.hibernate.fixture.ScopedMember;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.hibernate.StatelessSession;
import org.junit.jupiter.api.Test;

/**
 * A lookup on a tenant-bound attribute needs the application's tenant filter (#556, docs/29 §3.1).
 *
 * <p>Another tenant's row can share the looked-up value's index value, and cannot be decrypted
 * under the session's tenant. The collision here is a real one: values of A are tried until one
 * shares its index value with a row of B, under fixed keys, so the same one does on every run.
 */
class TenantLookupTest {
    private static final int B_ROWS = 400;
    private static final String CAUSE = "another tenant's row";
    private static final String FILTER = "filter on your own plaintext tenant attribute";
    private static final String OWN_KEY = "a key of the session's tenant is not available";

    private static String ofB(int i) {
        return "b-" + i + "@example.com";
    }

    private static byte[] index(SessionFactory sf, String table, String column, String tenant,
            String value) {
        Fieldseal client = FieldsealHibernate.client(sf);
        return client.blindIndex(value.getBytes(StandardCharsets.UTF_8),
                FieldContext.of(TestSupport.hex(table), TestSupport.hex(column))
                        .withTenant(tenant.getBytes(StandardCharsets.UTF_8)).forIndex("exact"));
    }

    /** A value {@code prefix-N} whose index value under A is that of one of B's rows. */
    private static String colliding(SessionFactory sf, String prefix, String ids) {
        String table = "018f3c2e7a1b7c3d8e4f0000005560" + ids + "1";
        String column = "018f3c2e7a1b7c3d8e4f0000005560" + ids + "2";
        Set<String> held = new HashSet<>();
        for (int i = 0; i < B_ROWS; i++) {
            held.add(Arrays.toString(index(sf, table, column, "b", ofB(i))));
        }
        for (int i = 0;; i++) {
            String value = prefix + "-" + i + "@example.com";
            if (held.contains(Arrays.toString(index(sf, table, column, "a", value)))) {
                return value;
            }
        }
    }

    private static <R> R as(SessionFactory sf, String tenant, Function<Session, R> work) {
        try (Session s = sf.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            var tx = s.beginTransaction();
            try {
                R result = work.apply(s);
                tx.commit();
                return result;
            } catch (RuntimeException e) {
                tx.rollback();
                throw e;
            }
        }
    }

    private static void store(SessionFactory sf, Function<String, Function<String, Object>> make,
            String value) {
        as(sf, "b", s -> {
            for (int i = 0; i < B_ROWS; i++) {
                s.persist(make.apply("b").apply(ofB(i)));
            }
            return null;
        });
        as(sf, "a", s -> {
            s.persist(make.apply("a").apply(value));
            s.persist(make.apply("a").apply("other@example.com"));
            return null;
        });
    }

    private static void assertNamed(FieldsealError e) {
        String message = e.getMessage();
        int filter = message.indexOf(FILTER);
        assertTrue(filter > 0, message);
        assertEquals(filter, message.lastIndexOf(FILTER));
        assertTrue(message.contains("@TenantId"), message);
        assertFalse(message.contains("@example.com"), message);
        // Another tenant's row is blamed on a condition the reader can check, since the query may
        // already have the filter; a missing key of the tenant's own comes before it.
        assertTrue(message.indexOf(CAUSE) > filter, message);
        int ownKey = message.indexOf(OWN_KEY);
        if (e instanceof KeyUnavailableError) {
            assertTrue(ownKey > 0 && ownKey < filter, message);
        } else {
            assertEquals(-1, ownKey, message);
        }
        // It points at the read, as the core's error does.
        assertFalse(e.getStackTrace()[0].getClassName().endsWith("TenantLookup"));
    }

    @Test
    void theErrorNamesTheTenantFilterAndTheFilterReturnsTheRow() {
        try (SessionFactory sf = TestSupport.sessionFactory(Member.class)) {
            String value = colliding(sf, "a", "0");
            store(sf, t -> v -> new Member(t, v), value);
            Map<String, Consumer<FieldsealQueries<Member>>> reads = Map.of(
                    "list", FieldsealQueries::list, "count", FieldsealQueries::count,
                    "first", FieldsealQueries::first, "exists", FieldsealQueries::exists,
                    "candidates", q -> q.candidates().list());
            reads.forEach((name, read) -> {
                CommitmentInvalidError e = assertThrows(CommitmentInvalidError.class,
                        () -> as(sf, "a", s -> {
                            read.accept(FieldsealQueries.of(s, Member.class)
                                    .whereIndex("emailIndex", value));
                            return null;
                        }), name);
                assertEquals("COMMITMENT_INVALID", e.code());
                assertNamed(e);
            });
            assertNamed(assertThrows(CommitmentInvalidError.class, () -> as(sf, "a",
                    s -> FieldsealQueries.of(s, Member.class)
                            .whereIndexIn("emailIndex", List.of(value)).list())));
            try (StatelessSession s = sf.withStatelessOptions()
                    .tenantIdentifier((Object) "a").openStatelessSession()) {
                assertNamed(assertThrows(CommitmentInvalidError.class,
                        () -> FieldsealQueries.of(s, Member.class)
                                .whereIndex("emailIndex", value).list()));
            }

            List<Member> rows = as(sf, "a", s -> FieldsealQueries.of(s, Member.class)
                    .whereIndex("emailIndex", value).where("tenantId", "a").list());
            assertEquals(1, rows.size());
            assertEquals(value, rows.get(0).email);
        }
    }

    /** The lookup finds nothing with the filter, and raises without it. */
    @Test
    void aValueNobodyHasFailsTheSameWay() {
        try (SessionFactory sf = TestSupport.sessionFactory(Member.class)) {
            store(sf, t -> v -> new Member(t, v), "ada@example.com");
            String absent = colliding(sf, "nobody", "0");
            assertNamed(assertThrows(CommitmentInvalidError.class, () -> as(sf, "a",
                    s -> FieldsealQueries.of(s, Member.class)
                            .whereIndex("emailIndex", absent).exists())));
            boolean found = as(sf, "a", s -> FieldsealQueries.of(s, Member.class)
                    .whereIndex("emailIndex", absent).where("tenantId", "a").exists());
            assertFalse(found);
        }
    }

    /** {@code @TenantId} puts the filter in the finder's own statement: nothing to write. */
    @Test
    void aTenantIdAttributeFiltersTheFinderItself() {
        try (SessionFactory sf = TestSupport.sessionFactory(ScopedMember.class)) {
            String value = colliding(sf, "a", "1");
            store(sf, t -> v -> new ScopedMember(t, v), value);
            TestSupport.clearSql();
            List<ScopedMember> rows = as(sf, "a", s -> FieldsealQueries.of(s, ScopedMember.class)
                    .whereIndex("emailIndex", value).list());
            assertEquals(1, rows.size());
            assertEquals(value, rows.get(0).email);
            String sql = TestSupport.sql("select").get(0);
            assertTrue(sql.substring(sql.indexOf(" where ")).contains("tenantId"), sql);
        }
    }

    /** The hint is the lookup's: a plain read across tenants keeps the core's error. */
    @Test
    void aReadThatIsNotSuchALookupSaysNothing() {
        try (SessionFactory sf = TestSupport.sessionFactory(Member.class)) {
            store(sf, t -> v -> new Member(t, v), "ada@example.com");
            CommitmentInvalidError e = assertThrows(CommitmentInvalidError.class,
                    () -> as(sf, "a", s -> s.createSelectionQuery("from Member", Member.class)
                            .getResultList()));
            assertFalse(e.getMessage().contains(FILTER), e.getMessage());
        }
    }

    private static Pal pal(Session s, String index, String value) {
        return FieldsealQueries.of(s, Pal.class).whereIndex(index, value).where("tenantId", "a")
                .first().orElseThrow();
    }

    /** Neither the lookup nor the damaged column need be tenant-bound for a read to fail. */
    @Test
    void aLookupOrAColumnThatIsNotTenantBoundSaysNothing() {
        try (SessionFactory sf = TestSupport.sessionFactory(Pal.class)) {
            as(sf, "b", s -> {
                s.persist(new Pal("b0", "b", "b@example.com", "shared"));
                return null;
            });
            as(sf, "a", s -> {
                s.persist(new Pal("a0", "a", "a@example.com", "mine"));
                return null;
            });
            CommitmentInvalidError lookup = assertThrows(CommitmentInvalidError.class,
                    () -> as(sf, "a", s -> FieldsealQueries.of(s, Pal.class)
                            .whereIndex("nicknameIndex", "shared").list()));
            assertFalse(lookup.getMessage().contains(FILTER), lookup.getMessage());

            as(sf, "a", s -> {
                byte[] sealed = s.createNativeQuery(
                        "select nickname from Pal where id = 'a0'", byte[].class).getSingleResult();
                sealed[sealed.length - 1] ^= 1;
                return s.createNativeMutationQuery("update Pal set nickname = :v where id = 'a0'")
                        .setParameter("v", sealed).executeUpdate();
            });
            CommitmentInvalidError column = assertThrows(CommitmentInvalidError.class,
                    () -> as(sf, "a", s -> pal(s, "emailIndex", "a@example.com")));
            assertFalse(column.getMessage().contains(FILTER), column.getMessage());
        }
    }

    /** The matched row is the tenant's own and the filter is written; its association is not. */
    @Test
    void aRelatedRowOfAnotherTenantIsNamedAsOne() {
        try (SessionFactory sf = TestSupport.sessionFactory(Pal.class)) {
            as(sf, "b", s -> {
                s.persist(new Pal("b0", "b", "b@example.com", "theirs"));
                return null;
            });
            as(sf, "a", s -> {
                s.persist(new Pal("a0", "a", "a@example.com", "mine"));
                return null;
            });
            assertEquals("a0", as(sf, "a", s -> pal(s, "emailIndex", "a@example.com")).id);
            as(sf, "a", s -> s.createNativeMutationQuery(
                    "update Pal set friend_id = 'b0' where id = 'a0'").executeUpdate());
            CommitmentInvalidError e = assertThrows(CommitmentInvalidError.class,
                    () -> as(sf, "a", s -> pal(s, "emailIndex", "a@example.com")));
            assertNamed(e);
            assertTrue(e.getMessage().contains("A related row loaded with it"), e.getMessage());
        }
    }

    /**
     * Each tenant's own DEK, found by the envelope's key id, as a key service does; one the
     * process has not loaded is missing. The shipped envelope provider takes its candidates from
     * the tenant in scope instead, so it raises {@code COMMITMENT_INVALID} for the same row.
     */
    private static final class ByKeyId implements KeyProvider {
        final Set<String> loaded = new HashSet<>(Set.of("a", "b"));
        RuntimeException down;

        private static byte[] of(String tenant, int length, int salt) {
            byte[] b = new byte[length];
            Arrays.fill(b, (byte) (tenant.charAt(0) + salt));
            return b;
        }

        private byte[] require(String tenant, int salt) {
            if (!loaded.contains(tenant)) {
                throw new KeyUnavailableError("the key is not loaded");
            }
            return of(tenant, 32, salt);
        }

        private static String tenant(KeyRequest request) {
            return new String(request.tenantId(), StandardCharsets.UTF_8);
        }

        @Override
        public KeyMaterial encryptionKey(KeyRequest request) {
            String t = tenant(request);
            return new KeyMaterial(require(t, 0), of(t, 16, 0));
        }

        @Override
        public List<byte[]> decryptionKeys(EnvelopeHeader header) {
            if (down != null) {
                throw down;
            }
            return List.of(require(String.valueOf((char) header.keyId()[0]), 0));
        }

        @Override
        public byte[] indexKey(KeyRequest request, int version) {
            return of(tenant(request), 32, 1);
        }
    }

    @Test
    void anUnloadedTenantsKeyNamesTheFilterToo() {
        ByKeyId keys = new ByKeyId();
        Map<String, Object> settings = new HashMap<>(TestSupport.baseSettings());
        FieldsealSettings.apply(settings, (FieldsealConfigurer) b -> b.keyProvider(keys).allowedSuites(Set.of(0xFF01))
                .writeSuite(0xFF01).armProvisionalSuites(true).onWarning(w -> {}));
        try (SessionFactory sf = TestSupport.build(settings, Member.class)) {
            String value = colliding(sf, "a", "0");
            store(sf, t -> v -> new Member(t, v), value);
            keys.loaded.remove("b");
            KeyUnavailableError e = assertThrows(KeyUnavailableError.class, () -> as(sf, "a",
                    s -> FieldsealQueries.of(s, Member.class)
                            .whereIndex("emailIndex", value).list()));
            assertEquals("KEY_UNAVAILABLE", e.code());
            assertNamed(e);
            assertEquals(value, as(sf, "a", s -> FieldsealQueries.of(s, Member.class)
                    .whereIndex("emailIndex", value).where("tenantId", "a").list()).get(0).email);

            // The finder flushes first. A key missing for that write is not about a matched row.
            KeyUnavailableError write = assertThrows(KeyUnavailableError.class, () -> as(sf, "b",
                    s -> {
                        s.persist(new Member("b", "new@example.com"));
                        return FieldsealQueries.of(s, Member.class)
                                .whereIndex("emailIndex", "absent@example.com").list();
                    }));
            assertFalse(write.getMessage().contains(FILTER), write.getMessage());
        }
    }

    /** A caller that asks why a key was missing finds the provider's exception where it was. */
    @Test
    void theKeyProvidersOwnExceptionStaysTheCause() {
        ByKeyId keys = new ByKeyId();
        Map<String, Object> settings = new HashMap<>(TestSupport.baseSettings());
        FieldsealSettings.apply(settings, (FieldsealConfigurer) b -> b.keyProvider(keys).allowedSuites(Set.of(0xFF01))
                .writeSuite(0xFF01).armProvisionalSuites(true).onWarning(w -> {}));
        try (SessionFactory sf = TestSupport.build(settings, Member.class)) {
            as(sf, "a", s -> {
                s.persist(new Member("a", "ada@example.com"));
                return null;
            });
            keys.down = new IllegalStateException("the key service is down");
            KeyUnavailableError plain = assertThrows(KeyUnavailableError.class, () -> as(sf, "a",
                    s -> s.createSelectionQuery("from Member", Member.class).getResultList()));
            assertSame(keys.down, plain.getCause());
            assertFalse(plain.getMessage().contains(FILTER), plain.getMessage());
            KeyUnavailableError lookup = assertThrows(KeyUnavailableError.class, () -> as(sf, "a",
                    s -> FieldsealQueries.of(s, Member.class).whereIndex("emailIndex", "ada@example.com")
                            .where("tenantId", "a").list()));
            assertSame(keys.down, lookup.getCause());
            assertNamed(lookup);
        }
    }
}
