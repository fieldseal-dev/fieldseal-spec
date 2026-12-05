package dev.fieldseal.hibernate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.hibernate.fixture.Patient;
import dev.fieldseal.hibernate.fixture.Rebuild;
import dev.fieldseal.hibernate.fixture.TenantDoc;
import java.nio.charset.StandardCharsets;
import java.sql.PreparedStatement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The backfill frontend's groundwork (docs/29 §11.5): one sealing and one read, shared with the
 * write and read paths, the runtime reachable in the package, and the AD-1 exclusion's two
 * functions (§11.2). No job is built yet; these hold the pieces the jobs will stand on.
 */
class BackfillGroundworkTest {
    static SessionFactory sf;
    static SessionFactory permissive;

    @BeforeAll
    static void start() {
        sf = TestSupport.sessionFactory(Patient.class, Rebuild.class, TenantDoc.class);
        Map<String, Object> settings = new HashMap<>(TestSupport.baseSettings());
        FieldsealSettings.apply(settings, TestSupport.configurer(ReadMode.PERMISSIVE));
        permissive = TestSupport.build(settings, Patient.class);
    }

    @AfterAll
    static void stop() {
        sf.close();
        permissive.close();
    }

    static FieldsealRuntime.EntityPlan plan(SessionFactory f, Class<?> entity) {
        return FieldsealHibernate.runtime(f).plan(entity.getName());
    }

    // --- §11.5 item 3: the runtime, to the package ------------------------------------------

    @Test
    void theRuntimeIsTheOneTheIntegratorBuilt() {
        FieldsealRuntime runtime = FieldsealHibernate.runtime(sf);
        assertSame(FieldsealHibernate.client(sf), runtime.client);
        FieldsealRuntime.EntityPlan rebuild = runtime.plan(Rebuild.class.getName());
        ColumnSpec email = rebuild.column("email");
        assertEquals(List.of("emailIndex", "emailIndexV2"),
                rebuild.indexesOn(email).stream().map(i -> i.attribute).toList(),
                "every index declared on the column, the building one included, in order");
        assertEquals("emailIndex", rebuild.serving(email).attribute);
        assertTrue(rebuild.index("emailIndexV2").building);
    }

    // --- §11.5 item 1: one sealing, shared --------------------------------------------------

    /**
     * What the frontend's encrypt write will store is what the write path stores: the same index
     * bytes, building ones included, and an envelope over the same rendering.
     */
    @Test
    void sealingMakesWhatTheWritePathStores() {
        Rebuild r = new Rebuild("Ada@Example.com", "Code-7");
        sf.inTransaction(s -> s.persist(r));
        FieldsealRuntime.EntityPlan plan = plan(sf, Rebuild.class);
        Fieldseal client = FieldsealHibernate.runtime(sf).client;
        for (String attribute : List.of("email", "code")) {
            ColumnSpec col = plan.column(attribute);
            List<IndexSpec> on = plan.indexesOn(col);
            Object value = attribute.equals("email") ? r.email : r.code;
            Sealing.Column sealed = Sealing.seal(client, plan, col, value, null,
                    Sealing.Reuse.NONE);
            sf.inTransaction(s -> {
                for (int i = 0; i < on.size(); i++) {
                    assertArrayEquals(raw(s, "fs_rebuild", on.get(i).attribute, r.id),
                            sealed.indexes().get(i), on.get(i).label);
                }
                byte[] stored = raw(s, "fs_rebuild", attribute, r.id);
                assertFalse(java.util.Arrays.equals(stored, sealed.sealed().envelope()),
                        "a fresh nonce on every encryption (spec §3.1)");
                assertEquals(value, col.read(client, sealed.sealed().envelope(),
                        col.context((Object) null)));
                assertEquals(value, col.read(client, stored, col.context((Object) null)));
            });
        }
    }

    /** A tenant-bound column seals under the tenant passed in, as the session's would bind it. */
    @Test
    void sealingBindsTheTenantPassedIn() {
        TenantDoc d = new TenantDoc("body", "Handle@Example.com");
        try (Session s = sf.withOptions().tenantIdentifier((Object) "tenant-0007").openSession()) {
            s.beginTransaction();
            s.persist(d);
            s.getTransaction().commit();
        }
        FieldsealRuntime.EntityPlan plan = plan(sf, TenantDoc.class);
        Fieldseal client = FieldsealHibernate.runtime(sf).client;
        ColumnSpec handle = plan.column("handle");
        FieldContext ctx = handle.context((Object) "tenant-0007");
        Sealing.Column sealed = Sealing.seal(client, plan, handle, d.handle, "tenant-0007",
                Sealing.Reuse.NONE);
        sf.inTransaction(s -> {
            assertArrayEquals(raw(s, "TenantDoc", "handleIndex", d.id), sealed.indexes().get(0));
            assertEquals(d.handle, handle.read(client, raw(s, "TenantDoc", "handle", d.id), ctx));
        });
        assertNotEquals(java.util.Arrays.toString(sealed.indexes().get(0)),
                java.util.Arrays.toString(Sealing.seal(client, plan, handle, d.handle,
                        "tenant-0008", Sealing.Reuse.NONE).indexes().get(0)),
                "another tenant, another index key");
    }

    @Test
    void sealingKeepsWhatTheReuseRuleReturnsAndAnEnvelopeAlreadySealed() {
        FieldsealRuntime.EntityPlan plan = plan(sf, Patient.class);
        Fieldseal client = FieldsealHibernate.runtime(sf).client;
        ColumnSpec email = plan.column("email");
        byte[] kept = {1, 2};
        Sealing.Column first = Sealing.seal(client, plan, email, "a@example.com", null,
                (ix, rendered) -> {
                    assertArrayEquals("a@example.com".getBytes(StandardCharsets.UTF_8), rendered);
                    return kept;
                });
        assertArrayEquals(kept, first.indexes().get(0));
        Sealing.Column again = Sealing.seal(client, plan, email, first.sealed(), null,
                Sealing.Reuse.NONE);
        assertSame(first.sealed(), again.sealed(), "an envelope already sealed is kept");
        assertEquals(1, again.indexes().size());
    }

    @Test
    void sealingRefusesANullValueAnotherEntitysColumnAndAnotherColumnsEnvelope() {
        FieldsealRuntime.EntityPlan plan = plan(sf, Rebuild.class);
        Fieldseal client = FieldsealHibernate.runtime(sf).client;
        ColumnSpec email = plan.column("email");
        ColumnSpec code = plan.column("code");
        assertThrows(IllegalArgumentException.class, () -> Sealing.seal(client, plan, email,
                null, null, Sealing.Reuse.NONE));
        assertThrows(IllegalArgumentException.class, () -> Sealing.seal(client, plan,
                plan(sf, Patient.class).column("email"), "x", null, Sealing.Reuse.NONE));
        Sealing.Column sealedCode = Sealing.seal(client, plan, code, "c", null,
                Sealing.Reuse.NONE);
        assertThrows(IllegalArgumentException.class, () -> Sealing.seal(client, plan, email,
                sealedCode.sealed(), null, Sealing.Reuse.NONE));
    }

    /**
     * Every column is sealed before the listener writes anything, so a value an index refuses
     * leaves the entity as the application gave it: no sibling of an earlier column is filled
     * (docs/29 §11.5 item 1).
     */
    @Test
    void aValueAnIndexRefusesLeavesTheEntityUntouched() {
        FieldsealRuntime.EntityPlan plan = plan(sf, Rebuild.class);
        assertEquals(List.of("code", "email"),
                plan.columns().stream().map(c -> c.attribute).toList(),
                "Hibernate orders the columns by name, so code is sealed before email");
        Rebuild r = new Rebuild("x\u0378@example.com", "Code-7");
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> sf.inTransaction(s -> s.persist(r)));
        Throwable c = e;
        while (c != null && !(c instanceof FieldsealUnindexableException)) {
            c = c.getCause();
        }
        assertNotNull(c, e.toString());
        assertNull(r.codeIndex, "code's index, sealed before email's refused, was not written");
        assertNull(r.emailIndex);
        assertNull(r.emailIndexV2);
        assertEquals("Code-7", r.code);
    }

    // --- §11.5 item 2: one read, shared -----------------------------------------------------

    /** Under permissive, legacy bytes read as the entity load reads them (docs/29 §11.1). */
    @Test
    void theSharedReadIsTheEntityLoadsUnderPermissive() {
        Patient p = new Patient("legacy@example.com", "n", 4);
        permissive.inTransaction(s -> s.persist(p));
        permissive.inTransaction(s -> s.doWork(c -> {
            try (PreparedStatement ps =
                    c.prepareStatement("update Patient set note = ? where id = ?")) {
                ps.setBytes(1, "legacy".getBytes(StandardCharsets.UTF_8));
                ps.setObject(2, p.id);
                assertEquals(1, ps.executeUpdate());
            }
        }));
        FieldsealRuntime.EntityPlan plan = plan(permissive, Patient.class);
        Fieldseal client = FieldsealHibernate.runtime(permissive).client;
        ColumnSpec note = plan.column("note");
        ColumnSpec email = plan.column("email");
        permissive.inTransaction(s -> {
            Patient loaded = s.find(Patient.class, p.id);
            assertEquals("legacy", loaded.note);
            assertEquals(loaded.note, note.read(client, raw(s, "Patient", "note", p.id),
                    note.context((Object) null)));
            assertEquals(loaded.email, email.read(client, raw(s, "Patient", "email", p.id),
                    email.context((Object) null)));
        });
    }

    // --- §11.2: the AD-1 exclusion ----------------------------------------------------------

    @Test
    void theConfigHashIsSha256InLowercaseHex() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                BackfillConfigHash.sha256Hex(new byte[0]));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                BackfillConfigHash.sha256Hex("abc".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void aRunIdIsAFreshVersion4Uuid() {
        String a = BackfillConfigHash.newRunId();
        String b = BackfillConfigHash.newRunId();
        assertNotNull(a);
        assertTrue(a.matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
                a);
        assertEquals(a, UUID.fromString(a).toString());
        assertNotEquals(a, b);
    }

    static byte[] raw(Session s, String table, String column, UUID id) {
        return ValuePathTest.raw(s, table, column, id);
    }
}
