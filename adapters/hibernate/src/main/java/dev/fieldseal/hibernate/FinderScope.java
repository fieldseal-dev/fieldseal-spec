package dev.fieldseal.hibernate;

import dev.fieldseal.core.errors.FieldsealError;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The permission {@link FieldsealQueries} gives its own query, and no other (docs/29 §3.1).
 *
 * <p>The permission is the <em>statement's</em>, not the thread's. Each finder call opens a
 * scope with a token of its own and sets that token as its query's comment, which the translator
 * receives in {@code QueryOptions}; {@link RefusalWalker} lets an index predicate through only
 * for a statement whose comment is a token open on the translating thread. A thread-wide flag was
 * the first design, and was wrong (the #238 review): {@code getResultList()} materializes
 * entities, so application code ({@code @PostLoad}, an interceptor, an event listener) runs on
 * the same thread inside the window, and any query it issued was translated with the permission.
 * Such a query carries no token, so it is refused like any other.
 *
 * <p>The finder also turns off plan caching for its query, so a translation carrying the
 * permission is never reused. The token is a counter, not a secret: this guards against code that
 * runs by accident inside the window, not against code that forges a comment on purpose, which
 * would be the application bypassing its own adapter.
 */
final class FinderScope implements AutoCloseable {
    private static final ThreadLocal<Deque<FinderScope>> OPEN =
            ThreadLocal.withInitial(ArrayDeque::new);
    private static final AtomicLong NEXT = new AtomicLong();

    private final String token;
    /** The last error a tenant-bound column's read raised while this scope was the innermost. */
    private FieldsealError failedRead;

    private FinderScope() {
        this.token = "fieldseal-finder-" + NEXT.incrementAndGet();
    }

    static FinderScope enter() {
        FinderScope scope = new FinderScope();
        OPEN.get().push(scope);
        return scope;
    }

    /** The comment the finder puts on its query. */
    String token() {
        return token;
    }

    /** Whether a statement with this comment is a finder's own, open on this thread. */
    static boolean permits(String comment) {
        return comment != null
                && OPEN.get().stream().anyMatch(scope -> scope.token.equals(comment));
    }

    /**
     * Tells the finder running on this thread, if any, that decrypting a stored value of a
     * tenant-bound column raised {@code e}. Everything else {@code getResultList()} does can raise
     * the same errors (it flushes first, which encrypts), and those are not about a row the lookup
     * matched (#556).
     */
    static void readFailed(FieldsealError e) {
        FinderScope scope = OPEN.get().peek();
        if (scope == null) {
            OPEN.remove();
        } else {
            scope.failedRead = e;
        }
    }

    /** Whether {@code e} is the error {@link #readFailed} last recorded for this scope. */
    boolean isFailedRead(FieldsealError e) {
        return failedRead == e;
    }

    @Override
    public void close() {
        Deque<FinderScope> open = OPEN.get();
        open.remove(this);
        if (open.isEmpty()) {
            OPEN.remove();
        }
    }
}
