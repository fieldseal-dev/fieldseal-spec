package dev.fieldseal.hibernate;

import java.sql.Connection;
import java.sql.SQLException;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
import org.hibernate.engine.spi.SharedSessionContractImplementor;

/**
 * The frontend's transactions (docs/29 §11.6): each is one JDBC transaction on the connection of
 * a session the frontend opens and loads no entity in ({@code Session.doWork}), with autocommit
 * off and {@code READ COMMITTED} set explicitly before it begins, on both databases, because a
 * pool or {@code hibernate.connection.isolation} can set another. Every statement in it is
 * native SQL with bound parameters. The connection's autocommit and isolation are put back as
 * they were before the session closes.
 */
final class BackfillDb {
    /** The work of one transaction. */
    @FunctionalInterface
    interface Work<T> {
        T run(Connection connection, SharedSessionContractImplementor session) throws SQLException;
    }

    final SessionFactory factory;
    /** {@code Bootstrap.sessionTenant}: the identifier the sessions open with, or null. */
    final Object sessionTenant;
    final boolean postgres;

    BackfillDb(SessionFactory factory, Object sessionTenant, boolean postgres) {
        this.factory = factory;
        this.sessionTenant = sessionTenant;
        this.postgres = postgres;
    }

    private Session open() {
        return sessionTenant == null ? factory.openSession()
                : factory.withOptions().tenantIdentifier(sessionTenant).openSession();
    }

    /**
     * Runs {@code work} in one transaction and commits it. An {@link SQLException} rolls it
     * back and is thrown as a {@link BackfillDbError}; any other exception rolls it back and is
     * thrown as it is.
     */
    <T> T inTransaction(Work<T> work) {
        return inTransaction(work, false);
    }

    /**
     * As {@link #inTransaction(Work)}, with the connection marked read-only for the transaction
     * ({@link Connection#setReadOnly}), for work that only selects, such as {@code verify}'s.
     */
    <T> T inReadOnlyTransaction(Work<T> work) {
        return inTransaction(work, true);
    }

    private <T> T inTransaction(Work<T> work, boolean readOnly) {
        try (Session session = open()) {
            SharedSessionContractImplementor s = (SharedSessionContractImplementor) session;
            return session.doReturningWork(c -> run(c, s, work, readOnly));
        }
    }

    private static <T> T run(Connection c, SharedSessionContractImplementor s, Work<T> work,
            boolean readOnly) {
        boolean autoCommit;
        int isolation;
        boolean wasReadOnly;
        try {
            autoCommit = c.getAutoCommit();
            isolation = c.getTransactionIsolation();
            wasReadOnly = c.isReadOnly();
            if (!autoCommit) {
                // Whatever the pool left open is not ours to keep.
                c.rollback();
            }
            // Set while no transaction is open, which pgjdbc requires.
            c.setReadOnly(readOnly);
            c.setAutoCommit(false);
            c.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        } catch (SQLException e) {
            throw new BackfillDbError(e);
        }
        boolean done = false;
        try {
            T out = work.run(c, s);
            c.commit();
            done = true;
            return out;
        } catch (SQLException e) {
            throw new BackfillDbError(e);
        } finally {
            try {
                if (!done) {
                    c.rollback();
                }
                c.setTransactionIsolation(isolation);
                c.setAutoCommit(autoCommit);
                c.setReadOnly(wasReadOnly);
            } catch (SQLException e) {
                if (done) {
                    // The commit stands, and its result is returned: a reset that fails after it
                    // must not report the transaction as rolled back.
                    // The connection cannot be trusted back in the pool, so it is discarded.
                    discard(c);
                }
            }
        }
    }

    /**
     * Ends the physical connection ({@link Connection#abort}), so no pool hands it out again
     * with this transaction's settings; a pool that is told it is closed drops it.
     */
    private static void discard(Connection c) {
        try {
            c.abort(Runnable::run);
        } catch (SQLException | RuntimeException abortFailed) {
            try {
                c.close();
            } catch (SQLException | RuntimeException ignored) {
                // Nothing more can be done for this connection.
            }
        }
    }
}
