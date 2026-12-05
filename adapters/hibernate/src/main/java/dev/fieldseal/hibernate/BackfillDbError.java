package dev.fieldseal.hibernate;

import java.sql.SQLException;

/**
 * A database error inside a batch or a state statement (PROCEDURE.md §5.4): the batch rolls
 * back and is retried. Carries the driver's exception, whose message is never printed, since a
 * database message can quote a value (§9 item 5); only its SQLState is.
 */
final class BackfillDbError extends RuntimeException {
    private static final long serialVersionUID = 1L;

    BackfillDbError(SQLException cause) {
        super("database error, SQLState " + cause.getSQLState(), cause);
    }

    String sqlState() {
        return ((SQLException) getCause()).getSQLState();
    }
}
