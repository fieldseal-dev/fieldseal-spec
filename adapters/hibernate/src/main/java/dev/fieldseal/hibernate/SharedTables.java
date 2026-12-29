package dev.fieldseal.hibernate;

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.hibernate.boot.Metadata;
import org.hibernate.mapping.Column;
import org.hibernate.mapping.PersistentClass;
import org.hibernate.mapping.Property;
import org.hibernate.mapping.Selectable;
import org.hibernate.mapping.Table;

/**
 * FS-H013 (docs/29 §5, §9): two entities over one table have to agree on its encrypted and index
 * columns. Each entity's listener derives the indexes that entity declares, so a row written
 * through one that does not declare the other's index is missed by the other's lookups, with
 * nothing raised. It needs no lockfile, because both declarations are in the mapping.
 *
 * <p>An entity that does not write a column has nothing to agree on: {@code @Column(insertable =
 * false, updatable = false)} is the way to map a second, reading entity.
 */
final class SharedTables {
    private SharedTables() {}

    /** A column of an entity's mapping: where it is, and what maps it. */
    private record Mapped(PersistentClass entity, Property property, Table table, Column column) {
        boolean inserts() {
            return property.isInsertable();
        }

        boolean updates() {
            return property.isUpdatable() && entity.isMutable();
        }

        String label() {
            return simpleName(entity) + "." + property.getName();
        }
    }

    static void check(Metadata metadata, Collection<FieldsealRuntime.EntityPlan> plans) {
        Map<String, FieldsealRuntime.EntityPlan> byName = new HashMap<>();
        plans.forEach(p -> byName.put(p.entityName(), p));
        for (FieldsealRuntime.EntityPlan plan : plans) {
            PersistentClass entity = metadata.getEntityBinding(plan.entityName());
            for (PersistentClass other : metadata.getEntityBindings()) {
                if (other != entity) {
                    check(entity, plan, other, byName.get(other.getEntityName()));
                }
            }
        }
    }

    private static void check(PersistentClass entity, FieldsealRuntime.EntityPlan plan,
            PersistentClass other, FieldsealRuntime.EntityPlan otherPlan) {
        for (ColumnSpec c : plan.columns()) {
            Mapped mine = mapped(entity, c.attribute);
            Mapped theirs = at(other, mine);
            if (otherPlan != null && !mine.table().isSubselect()) {
                for (ColumnSpec o : otherPlan.columns()) {
                    if (mapped(other, o.attribute).table().equals(mine.table())
                            && !Arrays.equals(o.tableUuid(), c.tableUuid())) {
                        throw refused(mine, other, "give it different @FieldsealTable UUIDs, and "
                                + "spec §6.1 gives a table one");
                    }
                }
            }
            if (theirs == null) {
                continue;
            }
            ColumnSpec o = otherPlan == null ? null
                    : otherPlan.column(theirs.property().getName());
            if (o == null && (theirs.inserts() || theirs.updates())) {
                throw refused(mine, other, "map the column " + mine.column().getName()
                        + " differently: " + mine.label() + " is @Encrypted, and " + theirs.label()
                        + " is not and writes it, so it would store a value that is not an "
                        + "envelope");
            }
            if (o != null && !(Arrays.equals(o.columnUuid(), c.columnUuid())
                    && o.codec.type == c.codec.type && o.tenantBound == c.tenantBound)) {
                throw refused(mine, other, "declare the column " + mine.column().getName()
                        + " differently, as " + mine.label() + " and " + theirs.label() + ": its "
                        + "column UUID, its logical type and tenantBound have to be the same, or "
                        + "neither reads what the other wrote (spec §6, §3.6)");
            }
        }
        for (IndexSpec i : plan.indexes()) {
            Mapped mine = mapped(entity, i.attribute);
            Mapped theirs = at(other, mine);
            IndexSpec o = theirs == null || otherPlan == null ? null
                    : otherPlan.index(theirs.property().getName());
            if (o != null && !(o.declaration.equals(i.declaration)
                    && o.source.tenantBound == i.source.tenantBound)) {
                throw refused(mine, other, "declare the index column " + mine.column().getName()
                        + " differently, as " + i.label + " and " + o.label + ": each writes its "
                        + "own value there, and the other's lookups miss it. Only building may "
                        + "differ");
            }
            if (o == null && theirs != null && (theirs.inserts() || theirs.updates())) {
                throw refused(mine, other, "map the column " + mine.column().getName()
                        + " differently: " + i.label + " is a @BlindIndex, and " + theirs.label()
                        + " is not and writes it");
            }
            Mapped source = at(other, mapped(entity, i.source.attribute));
            if (source != null && ((source.inserts() && (theirs == null || !theirs.inserts()))
                    || (source.updates() && (theirs == null || !theirs.updates())))) {
                throw refused(mine, other, "do not write the same indexes: " + source.label()
                        + " writes the column " + i.label + " is an index over, and "
                        + simpleName(other) + (theirs == null ? " does not declare that index"
                        : " does not write its column") + ". A row written through "
                        + simpleName(other) + " has no value of it, or a stale one, and a lookup "
                        + "through " + i.label + " misses the row with nothing raised");
            }
        }
    }

    private static FieldsealConfigurationException refused(Mapped mine, PersistentClass other,
            String why) {
        return new FieldsealConfigurationException("FS-H013: " + simpleName(mine.entity()) + " and "
                + simpleName(other) + " are both mapped to the table "
                + DeclarationLock.key(mine.table()) + ", and " + why + ". Declare the encrypted and "
                + "index columns alike in both, or map them @Column(insertable = false, updatable = "
                + "false) in the entity that only reads them (docs/29 §5)");
    }

    static String simpleName(PersistentClass pc) {
        return pc.getMappedClass() == null ? pc.getEntityName()
                : pc.getMappedClass().getSimpleName();
    }

    private static Mapped mapped(PersistentClass pc, String attribute) {
        Property p = pc.getProperty(attribute);
        return new Mapped(pc, p, p.getValue().getTable(), p.getValue().getColumns().get(0));
    }

    /** What maps {@code place}'s column in {@code pc}, or null when nothing does. */
    private static Mapped at(PersistentClass pc, Mapped place) {
        if (place.table().isSubselect()) {
            return null;  // a query, not a table: two of them have no name to compare
        }
        for (Property p : pc.getPropertyClosure()) {
            if (!place.table().equals(p.getValue().getTable())) {
                continue;
            }
            List<Selectable> selectables = p.getValue().getSelectables();
            for (Selectable s : selectables) {
                if (s instanceof Column c && c.equals(place.column())) {
                    return new Mapped(pc, p, place.table(), c);
                }
            }
        }
        return null;
    }
}
