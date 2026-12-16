package dev.fieldseal.core;

/**
 * The client's metrics hook (docs/09 §2; docs/27 §4): two counters a deployment exports to its
 * own metrics backend. Passed to {@link Fieldseal.Builder#metrics}; a client built without one
 * counts nothing.
 *
 * <p><b>{@link #plaintextRead()}</b> is called once for every {@code decrypt} that returns its
 * operand as-is because it is not an envelope: spec §10.3's pass-through, in {@code permissive}
 * and {@code readonly} only. {@code strict} never calls it, since it refuses that input with
 * {@code NOT_CIPHERTEXT}. Spec §10.3 asks for this metric, and {@code tools/backfill/PROCEDURE.md}
 * §8 gates the switch to {@code strict} on it reading zero.
 *
 * <p><b>{@link #decryptError(String)}</b> is called once for every {@link
 * dev.fieldseal.core.errors.FieldsealError} that leaves {@code decrypt}, with its spec §9 code,
 * and for every one raised by {@code rotate}'s decrypt half, from the allow-list check on. It is
 * not called for {@code INVALID_ARGUMENT} or {@code CONFIGURATION_ERROR}, the two codes outside
 * spec §9 (docs/09 §9): those are a caller's mistake, not a fact about stored data. It is not
 * called for {@code encrypt}, {@code blindIndex}, or {@code rotate}'s own refusals before it
 * decrypts.
 *
 * <p><b>What a count means.</b> Both count calls, not rows: a row read twice is counted twice,
 * and a backfill's own reads count. They are per client, so per process; a deployment-wide gate
 * needs them summed over every process that reads the columns.
 *
 * <p><b>Contract for an implementation.</b> Each method is called on the caller's thread, inside
 * the value path, after the outcome is fixed; it must be cheap and safe to call from many threads
 * at once, because the client does no locking for it. It is handed no value, context, key or
 * message. A {@code RuntimeException} or {@code LinkageError} it throws is contained: the read
 * still returns its value or raises its own error, and the client reports the first failure of
 * each method through its warning sink ({@link Fieldseal.Builder#onWarning}), naming the
 * exception's class only. A {@code LinkageError} is contained because the likely way a hook
 * fails is a metrics library missing or mismatched at run time. Every other {@code Error}
 * propagates and replaces the operation's outcome. A failure leaves the count short for as long
 * as it lasts, and a {@code LinkageError} usually lasts for the life of the process; after the
 * first report of a method, its failures are not reported again. Both methods are
 * abstract on purpose, so that an implementation states what it does with each, and a method
 * added later does not compile into a silent no-op.
 */
public interface FieldsealMetrics {

    /** One plaintext read: a non-envelope returned as-is by {@code decrypt} (spec §10.3). */
    void plaintextRead();

    /**
     * One decrypt failure, by its spec §9 code (for example {@code "COMMITMENT_INVALID"}).
     *
     * @param code the code, as {@link dev.fieldseal.core.errors.FieldsealError#code()} returns it
     */
    void decryptError(String code);
}
