package dev.fieldseal.hibernate;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import java.util.List;

/**
 * Sealing one encrypted column's value: its spec §3.6 rendering, the envelope encrypted from that
 * rendering, and every blind index declared on the column, derived from the same rendering.
 *
 * <p>The one function that makes a stored value, shared by the write path ({@link
 * SealingListener}) and the backfill frontend's {@code encrypt} write (docs/29 §11.4, §11.5 item
 * 1), so that the two cannot differ: one rendering, one derivation ({@link Indexing#derive}), one
 * encryption. What is the listener's own stays in the listener: the state array, and keeping a
 * stored index whose source did not change.
 */
final class Sealing {
    private Sealing() {}

    /**
     * A stored index the caller may keep in place of a fresh derivation, given the index and the
     * value's rendering; null to derive it. The listener keeps the loaded bytes when its source's
     * rendering is unchanged (docs/29 §2.1); the backfill frontend keeps nothing.
     */
    @FunctionalInterface
    interface Reuse {
        Reuse NONE = (ix, rendered) -> null;

        byte[] stored(IndexSpec ix, byte[] rendered);
    }

    /**
     * One column's sealed value and its indexes.
     *
     * @param sealed the plaintext with its envelope
     * @param indexes the index bytes, in the order of the {@code indexes} argument
     */
    record Column(Sealed sealed, List<byte[]> indexes) {
        Column {
            indexes = List.copyOf(indexes);
        }
    }

    /**
     * Seals {@code value}, a non-null value of {@code column}'s Java type or a value the listener
     * already sealed, under {@code context}, the column's context with the row's tenant. Each of
     * {@code indexes} must be declared on {@code column}, building ones included (spec §7.8:
     * derived on every write); each is derived under {@code context.forIndex(indexId)}, which is
     * what {@link IndexSpec#context} builds.
     *
     * <p>Every index is derived before anything is encrypted, so a value an index refuses ({@link
     * FieldsealUnindexableException}) costs no encryption and produces nothing. A value already
     * {@link Sealed} keeps its envelope: the listener may meet one in a state array it sealed
     * before.
     */
    static Column seal(Fieldseal client, ColumnSpec column, List<IndexSpec> indexes,
            Object value, FieldContext context, Reuse reuse) {
        if (value == null) {
            throw new IllegalArgumentException(column.label + ": a NULL value is not sealed; its "
                    + "column and every index on it are NULL (spec §10.2)");
        }
        Sealed already = value instanceof Sealed s ? s : null;
        if (already != null && already.spec != column) {
            throw new IllegalArgumentException(already.spec.label + "'s sealed value was given "
                    + "to " + column.label);
        }
        Object plain = already != null ? already.plaintext : value;
        byte[] rendered = column.codec.render(plain);

        byte[][] derived = new byte[indexes.size()][];
        for (int i = 0; i < derived.length; i++) {
            IndexSpec ix = indexes.get(i);
            if (ix.source != column) {
                throw new IllegalArgumentException(ix.label + " is declared on "
                        + ix.source.label + ", not on " + column.label);
            }
            byte[] kept = reuse.stored(ix, rendered);
            derived[i] = kept != null ? kept.clone()
                    : Indexing.derive(client, ix, rendered, context.forIndex(ix.indexId));
        }

        Sealed sealed = already != null ? already
                : new Sealed(column, plain, client.encrypt(rendered, context));
        return new Column(sealed, java.util.Arrays.asList(derived));
    }
}
