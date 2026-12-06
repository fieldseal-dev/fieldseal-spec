package dev.fieldseal.hibernate;

/**
 * A refusal or a stop the operator has to act on (tools/backfill/PROCEDURE.md).
 *
 * <p>The message is this frontend's own text. It never carries a database or core error
 * message, because either can quote a value (PROCEDURE.md §9 item 5).
 */
final class BackfillError extends RuntimeException {
    private static final long serialVersionUID = 1L;

    BackfillError(String message) {
        super(message, null, false, false);
    }
}
