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
     * @param indexes the index bytes, in {@code EntityPlan.indexesOn(column)}'s order
     */
    record Column(Sealed sealed, List<byte[]> indexes) {
        Column {
            indexes = List.copyOf(indexes);
        }
    }

    /**
     * Seals {@code value}, a non-null value of {@code column}'s Java type or a value the listener
     * already sealed, for a row of {@code plan}'s entity whose tenant is {@code tenant} (null when
     * there is none). The caller names the entity, the column and the tenant, and nothing else:
     * which indexes are derived ({@link FieldsealRuntime.EntityPlan#indexesOn}, every index on the
     * column, building ones included, spec §7.8) and under which context ({@link
     * ColumnSpec#context(Object)}, each index under {@code forIndex(indexId)}) are this function's,
     * so no caller can pass a subset or another column's context and drift from the write path
     * (docs/29 §11.5 item 1).
     *
     * <p>Every index is derived before anything is encrypted, so a value an index refuses ({@link
     * FieldsealUnindexableException}) costs no encryption and produces nothing. A value already
     * {@link Sealed} keeps its envelope: the listener may meet one in a state array it sealed
     * before.
     *
     * @return the sealed value and its indexes, in {@code plan.indexesOn(column)}'s order
     */
    static Column seal(Fieldseal client, FieldsealRuntime.EntityPlan plan, ColumnSpec column,
            Object value, Object tenant, Reuse reuse) {
        if (!plan.columns().contains(column)) {
            throw new IllegalArgumentException(column.label + " is not an encrypted column of "
                    + plan.entityName());
        }
        if (value == null) {
            throw new IllegalArgumentException(column.label + ": a NULL value is not sealed; its "
                    + "column and every index on it are NULL (spec §10.2)");
        }
        Sealed already = value instanceof Sealed s ? s : null;
        if (already != null && already.spec != column) {
            throw new IllegalArgumentException(already.spec.label + "'s sealed value was given "
                    + "to " + column.label);
        }
        FieldContext context = column.context(tenant);
        List<IndexSpec> indexes = plan.indexesOn(column);
        // A Sealed outlives the statement as Hibernate's dirty-checking snapshot, and
        // EncryptedType#deepCopy keeps it as it is, so it must not hold the entity's own array:
        // an in-place edit would edit the snapshot too, and be lost or keep a stale index (#465).
        Object plain = already != null ? already.plaintext
                : value instanceof byte[] b ? b.clone() : value;
        byte[] rendered = column.codec.render(plain);

        byte[][] derived = new byte[indexes.size()][];
        for (int i = 0; i < derived.length; i++) {
            IndexSpec ix = indexes.get(i);
            byte[] kept = reuse.stored(ix, rendered);
            derived[i] = kept != null ? kept.clone()
                    : Indexing.derive(client, ix, rendered, context.forIndex(ix.indexId));
        }

        Sealed sealed = already != null ? already
                : new Sealed(column, plain, client.encrypt(rendered, context));
        return new Column(sealed, java.util.Arrays.asList(derived));
    }
}
