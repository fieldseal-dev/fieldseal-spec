package dev.fieldseal.hibernate;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;

/**
 * The operator settings (PROCEDURE.md §5.3, §7.4), the clock and sleep a run uses, its token
 * bucket, and the points a test stops or interleaves a run at. None is stored or hashed, and each
 * can change on resume.
 *
 * @param batchSize the most rows in one batch: the cap on §5.2's {@code n}
 * @param rowsPerSecond the token bucket's rate; its capacity is {@code batchSize} rows
 * @param maxFailures stop, leaving the run {@code running}, once this process has recorded this
 *     many failures (§7.4)
 * @param batchSeconds the hold target: seconds a batch should hold its locks (§5.3)
 */
record BackfillLimits(long batchSize, double rowsPerSecond, long maxFailures,
        double batchSeconds) {

    static final BackfillLimits DEFAULT = new BackfillLimits(200, 200, 100, 1);

    /** Refuses what Django refuses, in Django's words. */
    BackfillLimits {
        if (batchSize < 1) {
            throw new BackfillError("--batch-size must be at least 1");
        }
        if (!(Double.isFinite(batchSeconds) && batchSeconds > 0)) {
            throw new BackfillError("--batch-seconds must be a finite number greater than 0: it "
                    + "is the time a batch should hold its locks, and sizes every batch "
                    + "(PROCEDURE §5.3).");
        }
        // Infinity is refused with zero and NaN: the bucket would refill to full on every call,
        // which is the unlimited setting by another name.
        if (!(rowsPerSecond > 0 && Double.isFinite(rowsPerSecond))) {
            throw new BackfillError("--rows-per-second must be greater than 0. There is always a "
                    + "limit (PROCEDURE §5.3).");
        }
        if (maxFailures < 1) {
            throw new BackfillError("--max-failures must be at least 1");
        }
    }

    /** Seconds on a monotonic clock. */
    @FunctionalInterface
    interface Clock {
        double seconds();

        Clock MONOTONIC = () -> System.nanoTime() / 1e9;
    }

    /** Waits {@code seconds}. */
    @FunctionalInterface
    interface Sleep {
        void sleep(double seconds);

        Sleep REAL = seconds -> {
            long millis = (long) Math.ceil(Math.max(0, seconds) * 1000);
            try {
                Thread.sleep(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new BackfillError("interrupted while waiting. The run is still `running`; "
                        + "resume it.");
            }
        };
    }

    /** Points a test stops or interleaves a run at. Unused in production. */
    interface Hooks {
        Hooks NONE = new Hooks() {};

        /** Before each attempt at a batch, with the size it asks for. */
        default void beforeBatch(long n) {}

        /** After a batch's select, inside its transaction, with the keys it returned. */
        default void afterSelect(List<List<String>> keys) {}

        /** After a batch's record, before its commit: a throw here is a kill inside the batch. */
        default void beforeCommit(long batchSeq, Connection c) throws SQLException {}

        /** After a start's run row is inserted, before the comparison, in the same transaction. */
        default void afterRunInsert(Connection c) throws SQLException {}

        /** After a committed batch: a throw here is a kill between batches. */
        default void betweenBatches(long batchSeq) {}

        /** After each row a batch takes (§5.2 step 6), so a fake clock can price a row. */
        default void afterRow(List<String> key) {}

        /**
         * A new {@code clear} run's plan, before its run row: a test returns a copy whose
         * prefilter matches more or fewer rows (BF-50, BF-51), as Django's and Prisma's tests
         * replace theirs. The default returns it unchanged.
         */
        default BackfillPlan planned(BackfillPlan plan) {
            return plan;
        }

        /** After {@code verify}'s pass, before its sample reads any row again (BF-61). */
        default void afterVerifyPass() {}
    }

    /** Rows per second, refilled continuously, holding at most one batch (§5.3). */
    static final class TokenBucket {
        private final double rate;
        private final double capacity;
        private final Clock clock;
        private final Sleep sleep;
        private double tokens;
        private double at;

        TokenBucket(double rowsPerSecond, double capacity, Clock clock, Sleep sleep) {
            this.rate = rowsPerSecond;
            this.capacity = capacity;
            this.clock = clock;
            this.sleep = sleep;
            this.tokens = capacity;
            this.at = clock.seconds();
        }

        /** Blocks until {@code rows} tokens are available, then spends them. */
        void take(double rows) {
            for (;;) {
                double now = clock.seconds();
                tokens = Math.min(capacity, tokens + (now - at) * rate);
                at = now;
                // The tolerance is for rounding: a wait computed to bring the bucket to exactly
                // `rows` can land a hair short.
                if (tokens >= rows - 1e-6) {
                    tokens -= rows;
                    return;
                }
                sleep.sleep((rows - tokens) / rate);
            }
        }
    }
}
