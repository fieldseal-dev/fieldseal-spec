package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.BackfillCatalogTest.cat;
import static dev.fieldseal.hibernate.BackfillCatalogTest.config;
import static dev.fieldseal.hibernate.BackfillCatalogTest.cursor;
import static dev.fieldseal.hibernate.BackfillCatalogTest.eachOnce;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ACK;
import static dev.fieldseal.hibernate.BackfillEncryptTest.init;
import static dev.fieldseal.hibernate.BackfillEncryptTest.legacy;
import static dev.fieldseal.hibernate.BackfillEncryptTest.ok;
import static dev.fieldseal.hibernate.BackfillEncryptTest.two;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.hibernate.fixture.Converted;
import dev.fieldseal.hibernate.fixture.Ledger;
import dev.fieldseal.hibernate.fixture.Typed;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.hibernate.engine.jdbc.connections.spi.ConnectionProvider;
import org.junit.jupiter.api.Test;

/**
 * How a row's values and tenant are read (PROCEDURE §5.5, §7.4): which read failures are the
 * value's and which are not, the order of the checks, each tenant type, a {@code String} key that
 * the database stores as a uuid, and a transaction whose commit stands when the connection's
 * reset afterwards fails.
 */
class BackfillReadTest {
    static final String CODE = "018f3c2e7a1b7c3d8e4f000000000079";
    static final String TYPED_SECRET = "018f3c2e7a1b7c3d8e4f000000000075";

    // --- §7.4: RENDERING_REFUSED is a value the read path cannot convert -------------------

    @Test
    void onlyAConversionFailureIsRenderingRefusedAndATenantIsCheckedFirst() {
        try (BackfillHarness h = new BackfillHarness(Converted.class)) {
            String ins = "INSERT INTO bf_converted (id, tenant, codeLegacy) VALUES (?, ?, ?)";
            h.exec(ins, 1L, "t1", "good");
            h.exec(ins, 2L, "t1", "bad value");
            h.exec(ins, 3L, "t1", "boom");
            h.exec(ins, 4L, "t1", "nil");
            // No tenant and a value the converter refuses: the tenant decides, as in Django and
            // Prisma.
            h.exec("INSERT INTO bf_converted (id, codeLegacy) VALUES (?, ?)", 5L, "bad value");
            init(h);
            BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Converted", "--source",
                    "code=codeLegacy", "--tenant", "tenant", ACK);
            ok(r);
            String id = r.runId();
            assertEquals(Map.of("[\"2\"]", "RENDERING_REFUSED", "[\"3\"]", "INTERNAL",
                    "[\"4\"]", "RENDERING_REFUSED", "[\"5\"]", "CONTEXT_UNAVAILABLE"),
                    h.failures(id, CODE));
            assertEquals(1L, h.runCount(id, "values_written"));
            assertEquals(4L, h.runCount(id, "values_failed"));
            for (long i = 2; i <= 5; i++) {
                assertNull(h.one("SELECT code FROM bf_converted WHERE id = ?", i));
            }
            assertFalse(r.all().contains("bad value"), "BF-16: the value appears in no output");
            assertFalse(r.all().contains("lookup table"), "nor the converter's message");
        }
    }

    @Test
    void conversionFailuresAreClassifiedByKind() {
        assertTrue(BackfillRunner.isConversionFailure(new SQLException("x", "22P02")));
        assertTrue(BackfillRunner.isConversionFailure(new NumberFormatException()));
        assertTrue(BackfillRunner.isConversionFailure(new java.time.DateTimeException("x")));
        assertTrue(BackfillRunner.isConversionFailure(
                new org.hibernate.type.descriptor.java.CoercionException("x")));
        assertTrue(BackfillRunner.isConversionFailure(new jakarta.persistence.PersistenceException(
                "Error attempting to apply AttributeConverter", new IllegalArgumentException())));
        assertFalse(BackfillRunner.isConversionFailure(new SQLException("x", "08006")));
        assertFalse(BackfillRunner.isConversionFailure(new NullPointerException()));
        assertFalse(BackfillRunner.isConversionFailure(new ClassCastException()));
        assertFalse(BackfillRunner.isConversionFailure(new jakarta.persistence.PersistenceException(
                "Error attempting to apply AttributeConverter", new IllegalStateException())));
        assertFalse(BackfillRunner.isConversionFailure(new jakarta.persistence.PersistenceException(
                "something else", new IllegalArgumentException())));
    }

    // --- §5.5's tenant types, and a String key stored as a uuid ------------------------------

    @Test
    void eachTenantTypeBindsTheRowsOwnTenantAndAStringUuidKeyIsAUuidKey() {
        UUID tenantUuid = UUID.fromString("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        byte[] tenantBin = {0, 1, (byte) 0xFE, 0x7F};
        record Kind(String attribute, String type, Object stored, byte[] tenantId) {}
        List<Kind> kinds = List.of(
                new Kind("tenantInt", "int", 42, "42".getBytes(StandardCharsets.UTF_8)),
                new Kind("tenantUuid", "uuid", tenantUuid,
                        tenantUuid.toString().getBytes(StandardCharsets.UTF_8)),
                new Kind("tenantBin", "binary", tenantBin, tenantBin));
        Fieldseal c = BackfillEncryptTest.client();
        byte[] table = TestSupport.hex("018f3c2e7a1b7c3d8e4f000000000074");
        byte[] column = TestSupport.hex(TYPED_SECRET);
        for (Kind k : kinds) {
            try (BackfillHarness h = new BackfillHarness(Typed.class)) {
                for (int i = 1; i <= 5; i++) {
                    h.exec("INSERT INTO bf_typed (id, " + k.attribute() + ", secretLegacy) VALUES "
                            + "(?, ?, ?)", UUID.fromString(key(i)), k.stored(), "secret " + i);
                }
                // A row with no tenant.
                h.exec("INSERT INTO bf_typed (id, secretLegacy) VALUES (?, ?)",
                        UUID.fromString(key(6)), "secret 6");
                init(h);
                BackfillHarness.Result r = h.run(h.setup(), "encrypt", "Typed", "--source",
                        "secret=secretLegacy", "--tenant", k.attribute(), ACK, "--batch-size", "2");
                ok(r);
                String id = r.runId();
                assertEquals("complete", h.runRow(id).get("status"), k.type());
                assertEquals(List.of(List.of(cat("id"), "uuid")), cursor(h, id));
                eachOnce(h, 6);
                assertEquals(5L, h.runCount(id, "values_written"), k.type());
                assertEquals(Map.of("[\"" + key(6) + "\"]", "CONTEXT_UNAVAILABLE"),
                        h.failures(id, TYPED_SECRET));
                @SuppressWarnings("unchecked")
                Map<String, Object> tenant = (Map<String, Object>) BackfillHarness.columnOf(
                        config(h, id), TYPED_SECRET).get("tenant");
                assertEquals(Map.of("column", cat(k.attribute()), "type", k.type()), tenant);
                for (int i = 1; i <= 5; i++) {
                    byte[] stored = (byte[]) h.one("SELECT secret FROM bf_typed WHERE id = ?",
                            UUID.fromString(key(i)));
                    assertEquals("secret " + i, new String(c.decrypt(stored, FieldContext.of(
                            table, column).withTenant(k.tenantId())), StandardCharsets.UTF_8));
                    assertThrows(RuntimeException.class, () -> c.decrypt(stored,
                            FieldContext.of(table, column).withTenant(new byte[] {9})));
                }
            }
        }
    }

    /** The i-th key: a uuid, as text, in key order. */
    static String key(int i) {
        return String.format("00000000-0000-4000-8000-%012d", i);
    }

    // --- a commit that stands -----------------------------------------------------------------

    /**
     * Connections whose reset after a commit fails: {@code setAutoCommit(true)} after a commit
     * throws. Counts the connections the frontend discards.
     */
    static final class ResetFails implements ConnectionProvider {
        private static final long serialVersionUID = 1L;
        final String url;
        final String user;
        final String password;
        volatile boolean armed;
        final AtomicInteger refused = new AtomicInteger();
        final AtomicInteger aborted = new AtomicInteger();

        ResetFails(Map<String, Object> settings) {
            url = (String) settings.get("hibernate.connection.url");
            user = (String) settings.get("hibernate.connection.username");
            password = (String) settings.get("hibernate.connection.password");
        }

        @Override
        public Connection getConnection() throws SQLException {
            Connection real = user == null ? DriverManager.getConnection(url)
                    : DriverManager.getConnection(url, user, password);
            boolean[] committed = {false};
            return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {Connection.class}, (proxy, m, a) -> {
                        switch (m.getName()) {
                            case "commit" -> committed[0] = true;
                            case "setAutoCommit" -> {
                                if (armed && committed[0] && Boolean.TRUE.equals(a[0])) {
                                    committed[0] = false;
                                    refused.incrementAndGet();
                                    throw new SQLException("reset refused", "08006");
                                }
                            }
                            case "abort" -> aborted.incrementAndGet();
                            default -> { }
                        }
                        try {
                            return m.invoke(real, a);
                        } catch (InvocationTargetException e) {
                            throw e.getCause();
                        }
                    });
        }

        @Override
        public void closeConnection(Connection c) throws SQLException {
            c.close();
        }

        @Override
        public boolean supportsAggressiveRelease() {
            return false;
        }

        @Override
        public boolean isUnwrappableAs(Class<?> type) {
            return false;
        }

        @Override
        public <T> T unwrap(Class<T> type) {
            return null;
        }
    }

    @Test
    void aCommitStandsWhenTheConnectionsResetFailsAfterIt() {
        try (BackfillHarness h = new BackfillHarness(Ledger.class)) {
            legacy(h, 1, 6);
            init(h);
            Map<String, Object> s = h.settings(ReadMode.STRICT);
            ResetFails provider = new ResetFails(s);
            s.put("hibernate.connection.provider_class", provider);
            BackfillSetup setup = job -> new BackfillSetup.Bootstrap(s, h.entities);
            provider.armed = true;
            BackfillHarness.Result r = h.run(setup, two("--batch-size", "2"));
            ok(r);
            assertTrue(provider.refused.get() > 0, "no reset failed");
            assertEquals(provider.refused.get(), provider.aborted.get(),
                    "each connection whose reset failed is discarded");
            String id = r.runId();
            assertEquals("complete", h.runRow(id).get("status"));
            assertEquals(12L, h.runCount(id, "values_written"));
            assertFalse(r.all().contains("Nothing was written"), r.all());
            for (long i = 1; i <= 6; i++) {
                assertEquals(BackfillEncryptTest.email(i), BackfillEncryptTest.load(h, i).email);
            }
        }
    }
}
