package dev.fieldseal.hibernate;

import static dev.fieldseal.hibernate.TestSupport.clearSql;
import static dev.fieldseal.hibernate.TestSupport.sql;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import dev.fieldseal.hibernate.fixture.Attachment;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * #465: an in-place edit of an encrypted {@code byte[]} after an earlier flush in the same session.
 *
 * <p>The state array the listener seals becomes the dirty-checking snapshot, and {@link
 * EncryptedType#deepCopy} keeps a {@link Sealed} as it is. Had the {@code Sealed} held the entity's
 * own array, an edit to that array would edit the snapshot too: the dirty check would see nothing
 * (the edit lost, cases A and C), or the listener would see an unchanged source and keep the old
 * index (a stale index, case B). Each case reloads in a fresh session and checks the value, the
 * UPDATE count, and that the index finds the row by its stored value and not by the old one.
 */
class InPlaceEditTest {
    static SessionFactory sf;

    @BeforeAll
    static void start() {
        sf = TestSupport.sessionFactory(Attachment.class);
    }

    @AfterAll
    static void stop() {
        sf.close();
    }

    /** A value unique to this run: {@code head}, then 16 random bytes, so tests share no row. */
    private static byte[] v(int... head) {
        byte[] tag = TestSupport.hex(UUID.randomUUID().toString().replace("-", ""));
        byte[] out = new byte[head.length + tag.length];
        for (int i = 0; i < head.length; i++) {
            out[i] = (byte) head[i];
        }
        System.arraycopy(tag, 0, out, head.length, tag.length);
        return out;
    }

    /** {@code value} with its first byte set to 9: the in-place edit, made on a copy. */
    private static byte[] edited(byte[] value) {
        byte[] out = value.clone();
        out[0] = 9;
        return out;
    }

    private static UUID persist(byte[] data) {
        Attachment a = new Attachment(data, "a");
        sf.inTransaction(s -> s.persist(a));
        return a.id;
    }

    private static void edit(UUID id, Consumer<Attachment> first, Consumer<Attachment> second) {
        clearSql();
        sf.inTransaction(s -> {
            Attachment a = s.find(Attachment.class, id);
            first.accept(a);
            s.flush();
            second.accept(a);
        });
    }

    private static long updates() {
        return sql("update").stream().filter(q -> q.toLowerCase().contains("attachment")).count();
    }

    private static List<UUID> found(byte[] value) {
        return sf.fromTransaction(s -> FieldsealQueries.of(s, Attachment.class)
                .whereIndex("dataIndex", value).list().stream().map(a -> a.id).toList());
    }

    /** The stored value is {@code expected}, and its index finds the row; {@code old}'s does not. */
    private static void assertStored(UUID id, byte[] expected, byte[] old) {
        byte[] stored = sf.fromTransaction((Session s) -> s.find(Attachment.class, id).data);
        assertArrayEquals(expected, stored);
        assertEquals(List.of(id), found(expected), "the index finds the row by its stored value");
        assertEquals(List.of(), found(old), "the index no longer finds the row by the old value");
    }

    /** The control: one in-place edit in a fresh session, which was never affected. */
    @Test
    void anInPlaceEditInAFreshSessionIsWritten() {
        byte[] first = v(1, 2, 3);
        UUID id = persist(first.clone());
        edit(id, a -> a.data[0] = 9, a -> { });
        assertEquals(1, updates(), TestSupport.SQL.toString());
        assertStored(id, edited(first), first);
    }

    /** Case A: a new array, a flush, then an in-place edit of that array. */
    @Test
    void anInPlaceEditAfterAssigningANewArrayIsWritten() {
        UUID id = persist(v(1, 2, 3));
        byte[] second = v(4, 5, 6);
        edit(id, a -> a.data = second.clone(), a -> a.data[0] = 9);
        assertEquals(2, updates(), TestSupport.SQL.toString());
        assertStored(id, edited(second), second);
    }

    /** Case B: as A, with a plain attribute changed too, so the second UPDATE ran regardless. */
    @Test
    void anInPlaceEditAlongsideAnotherChangeGetsAFreshIndex() {
        UUID id = persist(v(1, 2, 3));
        byte[] second = v(4, 5, 6);
        edit(id, a -> a.data = second.clone(), a -> {
            a.data[0] = 9;
            a.status = "b";
        });
        assertEquals(2, updates(), TestSupport.SQL.toString());
        assertStored(id, edited(second), second);
    }

    /** Case C: any earlier UPDATE of the entity, here of a plain attribute, then an in-place edit. */
    @Test
    void anInPlaceEditAfterAnUnrelatedUpdateIsWritten() {
        byte[] first = v(1, 2, 3);
        UUID id = persist(first.clone());
        edit(id, a -> a.status = "z", a -> a.data[0] = 9);
        assertEquals(2, updates(), TestSupport.SQL.toString());
        assertStored(id, edited(first), first);
    }

    /** After an INSERT in the same session, an in-place edit is written too. */
    @Test
    void anInPlaceEditAfterTheInsertIsWritten() {
        byte[] first = v(1, 2, 3);
        Attachment a = new Attachment(first.clone(), "a");
        clearSql();
        sf.inTransaction(s -> {
            s.persist(a);
            s.flush();
            a.data[0] = 9;
        });
        assertEquals(1, updates(), TestSupport.SQL.toString());
        assertStored(a.id, edited(first), first);
    }

    /** The entity keeps its own array: sealing copies it rather than taking it over. */
    @Test
    void theEntityKeepsItsOwnArray() {
        UUID id = persist(v(1, 2, 3));
        sf.inTransaction(s -> {
            Attachment a = s.find(Attachment.class, id);
            byte[] mine = v(4, 5, 6);
            a.data = mine;
            s.flush();
            assertEquals(mine, a.data);
            Object[] snapshot = s.unwrap(org.hibernate.engine.spi.SessionImplementor.class)
                    .getPersistenceContextInternal().getEntry(a).getLoadedState();
            int slot = List.of(s.getSessionFactory().unwrap(
                    org.hibernate.engine.spi.SessionFactoryImplementor.class)
                    .getMappingMetamodel().getEntityDescriptor(Attachment.class)
                    .getPropertyNames()).indexOf("data");
            assertNotSame(mine, ((Sealed) snapshot[slot]).plaintext,
                    "the snapshot must not hold the entity's array");
        });
    }
}
