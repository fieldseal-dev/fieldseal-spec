package dev.fieldseal.core.errors;

/**
 * spec §9 (G14, #43; spec §6.1): a context's {@code tenant_id} or {@code row_id} is longer than
 * the spec §6.1 bound of 4,096 bytes. Raised at the API boundary of {@code encrypt}, {@code
 * decrypt}, {@code rotate} and {@code blindIndex}, before any key acquisition and any
 * cryptographic processing, on the same terms as {@code LENGTH_EXCEEDED} (spec §3.5), and a
 * distinct code from it.
 *
 * <p>The message names the field, its length and the bound, never the identifier's bytes (spec
 * §9: no sensitive values in messages).
 */
public final class ContextLengthExceededError extends FieldsealError {

    private static final long serialVersionUID = 1L;

    /** spec §6.1: the most bytes {@code tenant_id} and {@code row_id} may each hold. */
    public static final int MAX_CONTEXT_FIELD_LEN = 4096;

    /**
     * @param field {@code "tenant_id"} or {@code "row_id"}
     * @param length the offending length, which is not the identifier
     */
    public ContextLengthExceededError(String field, long length) {
        super(field + " of " + length + " bytes exceeds the spec §6.1 bound of "
                + MAX_CONTEXT_FIELD_LEN + " bytes");
    }

    @Override
    public String code() {
        return "CONTEXT_LENGTH_EXCEEDED";
    }
}
