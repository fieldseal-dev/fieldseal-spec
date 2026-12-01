package dev.fieldseal.hibernate;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.IndexDeclaration;
import org.hibernate.engine.spi.SharedSessionContractImplementor;

/** One {@link BlindIndex} attribute, as the integrator resolved it. Immutable. */
final class IndexSpec {
    final String attribute;
    /** {@code Entity.attribute}, for messages. */
    final String label;
    final ColumnSpec source;
    final String indexId;
    final IndexDeclaration declaration;
    /**
     * Derived on every write and never queried, while a rebuild fills it (spec §7.8, docs/29
     * §2.3). Otherwise it serves its source's lookups.
     */
    final boolean building;

    IndexSpec(String attribute, String label, ColumnSpec source, IndexDeclaration declaration,
            boolean building) {
        this.attribute = attribute;
        this.label = label;
        this.source = source;
        this.indexId = declaration.indexId();
        this.declaration = declaration;
        this.building = building;
    }

    FieldContext context(SharedSessionContractImplementor session) {
        return source.context(session).forIndex(indexId);
    }

    FieldContext context(Object tenant) {
        return source.context(tenant).forIndex(indexId);
    }
}
