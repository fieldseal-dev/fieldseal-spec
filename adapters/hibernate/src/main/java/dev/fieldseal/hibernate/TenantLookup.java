package dev.fieldseal.hibernate;

import dev.fieldseal.core.errors.CommitmentInvalidError;
import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.errors.KeyUnavailableError;

/**
 * The likely cause, in the error of a lookup that met another tenant's row (docs/29 §3.1, #556).
 *
 * <p>A {@code tenantBound} attribute's index is derived under the tenant, but it is only {@code
 * truncateBits} long (spec §7.4), so another tenant's row can hold the same index value. The
 * database returns it, and it cannot be decrypted under the session's tenant: {@code
 * COMMITMENT_INVALID}, or {@code KEY_UNAVAILABLE} from a key provider that looks the key up by
 * the envelope's key id and does not hold that tenant's. Neither message says what to do.
 *
 * <p>The row is not skipped. A damaged row, or one whose key is not loaded, raises the same two
 * errors, and skipping would turn it into "not found".
 */
final class TenantLookup {
    private TenantLookup() {}

    static final String HINT = " -- raised while decrypting a row that a lookup on a tenantBound "
            + "attribute matched. The likely cause is another tenant's row: its blind-index value "
            + "can equal the one looked up by chance (spec §7.4), and it cannot be decrypted "
            + "under the session's tenant. Map your plaintext tenant attribute with @TenantId, "
            + "which adds the filter to the lookup itself, or write it, as in "
            + ".where(\"tenantId\", tenant). If the query is already filtered, the row is damaged "
            + "or its key is not available, which look the same from here (docs/29 §3.1)";

    /**
     * {@code e} with the hint added to its message: the same final class, so the same code, with
     * {@code e} as its cause. The core's errors take their message at construction only.
     */
    static FieldsealError named(FieldsealError e) {
        FieldsealError named = switch (e) {
            case CommitmentInvalidError c -> new CommitmentInvalidError(c.getMessage() + HINT);
            case KeyUnavailableError k -> new KeyUnavailableError(k.getMessage() + HINT);
            default -> null;
        };
        if (named == null) {
            return e;
        }
        named.initCause(e);
        return named;
    }
}
