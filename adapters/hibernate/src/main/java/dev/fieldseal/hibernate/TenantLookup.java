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
 * <p>The row is not skipped. A damaged row, or one whose key is not loaded, can raise the same two
 * errors, and skipping would turn it into "not found". For the same reason the hint is conditional:
 * it blames another tenant's row only for a query without the filter, and names what else it can
 * be. The failing row may also be a related one, loaded with the row the lookup matched.
 */
final class TenantLookup {
    private TenantLookup() {}

    private static final String LOOKUP =
            " -- raised by a query that looks up a tenantBound attribute. ";
    private static final String ROW = "another tenant's row: its blind-index value can equal the "
            + "one looked up by chance (spec §7.4), and it cannot be decrypted under the session's "
            + "tenant. If the filter is missing, map that attribute with @TenantId, which adds it "
            + "to the lookup itself, or write it, as in .where(\"tenantId\", tenant). A related row "
            + "loaded with it can be another tenant's too, and needs its own filter. If every table "
            + "the query reads is filtered, ";
    private static final String COMMITMENT_INVALID = LOOKUP + "If that query does not filter on "
            + "your own plaintext tenant attribute, the likely cause is " + ROW + "the row is "
            + "damaged or was written under another key (docs/29 §3.1)";
    private static final String KEY_UNAVAILABLE = LOOKUP + "Either a key of the session's tenant "
            + "is not available, or that query does not filter on your own plaintext tenant "
            + "attribute and met " + ROW + "it is the key, or a damaged row (docs/29 §3.1)";

    /**
     * {@code e} with the hint after its message: the same final class, so the same code, and with
     * {@code e}'s own cause, stack and suppressed errors. It is a new error because the core's take
     * their message at construction only. A key provider's own exception therefore stays the
     * cause, as it is on a read that is not a lookup.
     */
    static FieldsealError named(FieldsealError e) {
        FieldsealError named = switch (e) {
            case CommitmentInvalidError c ->
                    new CommitmentInvalidError(c.getMessage() + COMMITMENT_INVALID);
            case KeyUnavailableError k ->
                    new KeyUnavailableError(k.getMessage() + KEY_UNAVAILABLE);
            default -> null;
        };
        if (named == null) {
            return e;
        }
        if (e.getCause() != null) {
            named.initCause(e.getCause());
        }
        named.setStackTrace(e.getStackTrace());
        for (Throwable suppressed : e.getSuppressed()) {
            named.addSuppressed(suppressed);
        }
        return named;
    }
}
