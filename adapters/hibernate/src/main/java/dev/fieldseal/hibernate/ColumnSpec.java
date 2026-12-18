package dev.fieldseal.hibernate;

import dev.fieldseal.core.FieldContext;
import dev.fieldseal.core.Fieldseal;
import java.nio.charset.StandardCharsets;
import org.hibernate.engine.spi.SharedSessionContractImplementor;

/**
 * One encrypted attribute, as the integrator resolved it: its context's fixed half, and its
 * codec. Immutable.
 */
final class ColumnSpec {
    final String entityName;
    final String attribute;
    /** {@code Entity.attribute}, for messages. */
    final String label;
    private final byte[] tableUuid;
    private final byte[] columnUuid;
    final boolean tenantBound;
    final Codec codec;

    ColumnSpec(String entityName, String attribute, String label, byte[] tableUuid,
            byte[] columnUuid, boolean tenantBound, Codec codec) {
        this.entityName = entityName;
        this.attribute = attribute;
        this.label = label;
        this.tableUuid = tableUuid.clone();
        this.columnUuid = columnUuid.clone();
        this.tenantBound = tenantBound;
        this.codec = codec;
    }

    byte[] tableUuid() {
        return tableUuid.clone();
    }

    byte[] columnUuid() {
        return columnUuid.clone();
    }

    /**
     * The value {@code stored} holds, as an entity load reads it: {@code decrypt} under {@code
     * context}, then the codec's {@code parse}. The one read, shared by {@link
     * EncryptedType#nullSafeGet} and the backfill frontend (docs/29 §11.5 item 2), so that the
     * frontend reads a value exactly as the application would. Under {@code permissive} the core
     * returns legacy bytes as they are, and they parse as this column's rendering. {@code stored}
     * is non-null: a NULL column is a null value, which the caller decides.
     */
    Object read(Fieldseal client, byte[] stored, FieldContext context) {
        return codec.parse(client.decrypt(stored, context));
    }

    /** The context for this column in {@code session}: the tenant is the session's (docs/29 §4). */
    FieldContext context(SharedSessionContractImplementor session) {
        FieldContext ctx = FieldContext.of(tableUuid, columnUuid);
        if (!tenantBound) {
            return ctx;
        }
        return ctx.withTenant(tenantBytes(session == null ? null
                : session.getTenantIdentifierValue()));
    }

    /** The context with an explicit tenant, for {@code warm} and {@link Sealing#seal}. */
    FieldContext context(Object tenant) {
        FieldContext ctx = FieldContext.of(tableUuid, columnUuid);
        return tenantBound ? ctx.withTenant(tenantBytes(tenant)) : ctx;
    }

    private byte[] tenantBytes(Object tenant) {
        if (tenant == null) {
            throw new FieldsealConfigurationException(label + " is declared tenantBound and the "
                    + "session has no tenant identifier. Open the session with "
                    + "SessionBuilder.tenantIdentifier(...) or configure a "
                    + "CurrentTenantIdentifierResolver; the adapter never falls back to a "
                    + "tenantless context for a tenant-bound column (docs/29 §4)");
        }
        byte[] bytes = null;
        if (tenant instanceof String s) {
            bytes = s.getBytes(StandardCharsets.UTF_8);
        } else if (tenant instanceof byte[] b) {
            bytes = b.clone();
        }
        if (bytes != null) {
            // #484. Spec §6.2 keeps an empty tenant apart from none, and the core accepts it,
            // but no application means "" as a tenant. The shipped Java providers keep it apart
            // from no tenant (the Python and TypeScript cores' providers do not); either way,
            // every session whose tenant lookup fell back would share the one tenant "".
            if (bytes.length == 0) {
                throw new FieldsealConfigurationException(label + " is tenant-bound, and the "
                        + "tenant is empty. This adapter refuses an empty tenant (#484): it is what "
                        + "a tenant lookup returns when it falls back (a missing header, an unset "
                        + "variable), and binding it would write every such session's rows under "
                        + "one shared key, with nothing raised. Bind the real tenant. Rows an "
                        + "earlier version wrote under an empty tenant cannot be read through the "
                        + "adapter or the backfill tool; read them through the core with "
                        + "FieldContext.of(table, column).withTenant(new byte[0]) and write them "
                        + "again under their real tenant (docs/29 §4)");
            }
            return bytes;
        }
        throw new FieldsealConfigurationException(label + " is tenant-bound, and the session's "
                + "tenant identifier is a " + tenant.getClass().getName() + "; this adapter "
                + "binds a String (as its UTF-8 bytes) or a byte[] (docs/29 §4)");
    }
}
