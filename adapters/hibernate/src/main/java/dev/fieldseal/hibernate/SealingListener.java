package dev.fieldseal.hibernate;

import dev.fieldseal.core.Fieldseal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.event.spi.PreInsertEvent;
import org.hibernate.event.spi.PreInsertEventListener;
import org.hibernate.event.spi.PreUpdateEvent;
import org.hibernate.event.spi.PreUpdateEventListener;
import org.hibernate.event.spi.PreUpsertEvent;
import org.hibernate.event.spi.PreUpsertEventListener;
import org.hibernate.persister.entity.EntityPersister;

/**
 * The write path (docs/29 §2.1). Before Hibernate binds an {@code INSERT}, {@code UPDATE} or
 * upsert, this replaces each encrypted attribute's state entry with a {@link Sealed} value and
 * writes each blind index, to the state entry and to the entity. The state array is the one the
 * statement binds and the one Hibernate keeps as its dirty-checking snapshot, which the adapter's
 * tests pin ({@code HibernateBehaviourTest}); the entity keeps its plaintext.
 */
final class SealingListener
        implements PreInsertEventListener, PreUpdateEventListener, PreUpsertEventListener {
    private static final long serialVersionUID = 1L;

    private final transient FieldsealRuntime runtime;
    /** Property positions per entity, resolved from the persister on first use. */
    private final transient Map<String, Slots> slots = new ConcurrentHashMap<>();

    /**
     * Property positions per entity: each encrypted column's, and for each column the indexes
     * declared on it with theirs.
     */
    private record Slots(int[] columns, List<List<IndexSpec>> indexes, int[][] indexSlots) {}

    SealingListener(FieldsealRuntime runtime) {
        this.runtime = runtime;
    }

    @Override
    public boolean onPreInsert(PreInsertEvent event) {
        seal(event.getPersister(), event.getEntity(), event.getState(), null,
                event.getSession());
        return false;
    }

    @Override
    public boolean onPreUpdate(PreUpdateEvent event) {
        seal(event.getPersister(), event.getEntity(), event.getState(), event.getOldState(),
                event.getSession());
        return false;
    }

    @Override
    public boolean onPreUpsert(PreUpsertEvent event) {
        seal(event.getPersister(), event.getEntity(), event.getState(), null, event.getSession());
        return false;
    }

    private void seal(EntityPersister persister, Object entity, Object[] state, Object[] old,
            SharedSessionContractImplementor session) {
        FieldsealRuntime.EntityPlan plan = runtime.plan(persister.getEntityName());
        if (plan == null) {
            return;
        }
        Slots s = slots.computeIfAbsent(plan.entityName(), n -> resolve(plan, persister));
        Fieldseal client = runtime.client;

        // Seal every column before touching the state array, so that a value an index refuses
        // leaves the state as Hibernate gave it. Each column's envelope and indexes come from one
        // rendering, by the function the backfill frontend shares (docs/29 §11.5 item 1).
        Object tenant = session == null ? null : session.getTenantIdentifierValue();
        Sealing.Column[] sealed = new Sealing.Column[plan.columns().size()];
        for (int c = 0; c < sealed.length; c++) {
            ColumnSpec col = plan.columns().get(c);
            Object value = state[s.columns[c]];
            if (value == null) {
                continue; // spec §10.2: the sibling is NULL exactly when its source is
            }
            sealed[c] = Sealing.seal(client, plan, col, value, tenant,
                    reuse(old, s.indexes.get(c), s.indexSlots[c], s.columns[c], col));
        }

        for (int c = 0; c < sealed.length; c++) {
            int[] ixSlots = s.indexSlots[c];
            Sealing.Column r = sealed[c];
            for (int i = 0; i < ixSlots.length; i++) {
                byte[] index = r == null ? null : r.indexes().get(i);
                state[ixSlots[i]] = index;
                persister.setValue(entity, ixSlots[i], index == null ? null : index.clone());
            }
            if (r != null) {
                state[s.columns[c]] = r.sealed();
            }
        }
    }

    /**
     * The listener's reuse rule (docs/29 §2.1): on an update, an index whose stored bytes are
     * non-null and whose source renders as it did when loaded keeps those bytes, rather than pay
     * Argon2id again. This also undoes an assignment the application made to the sibling itself.
     */
    private static Sealing.Reuse reuse(Object[] old, List<IndexSpec> indexes, int[] ixSlots,
            int sourceSlot, ColumnSpec col) {
        if (old == null) {
            return Sealing.Reuse.NONE;
        }
        Object before = plain(old[sourceSlot]);
        return (ix, rendered) -> {
            Object stored = old[ixSlots[indexes.indexOf(ix)]];
            if (stored == null || before == null
                    || !Arrays.equals(rendered, col.codec.render(before))) {
                return null;
            }
            return (byte[]) stored;
        };
    }

    private static Object plain(Object v) {
        return v instanceof Sealed s ? s.plaintext : v;
    }

    private static Slots resolve(FieldsealRuntime.EntityPlan plan, EntityPersister persister) {
        String[] names = persister.getPropertyNames();
        int n = plan.columns().size();
        int[] columns = new int[n];
        List<List<IndexSpec>> indexes = new ArrayList<>(n);
        int[][] indexSlots = new int[n][];
        for (int c = 0; c < n; c++) {
            ColumnSpec col = plan.columns().get(c);
            columns[c] = position(names, col.attribute, plan.entityName());
            List<IndexSpec> on = plan.indexesOn(col);
            indexes.add(on);
            indexSlots[c] = new int[on.size()];
            for (int i = 0; i < on.size(); i++) {
                indexSlots[c][i] = position(names, on.get(i).attribute, plan.entityName());
            }
        }
        return new Slots(columns, List.copyOf(indexes), indexSlots);
    }

    private static int position(String[] names, String attribute, String entity) {
        for (int i = 0; i < names.length; i++) {
            if (names[i].equals(attribute)) {
                return i;
            }
        }
        throw new IllegalStateException(entity + " has no property " + attribute);
    }
}
