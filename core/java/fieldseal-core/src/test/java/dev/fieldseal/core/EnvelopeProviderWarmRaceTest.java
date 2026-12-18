package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import dev.fieldseal.core.errors.CommitmentInvalidError;
import dev.fieldseal.core.internal.cache.DekCache;
import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.core.keyprovider.WrappedKeyStore;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * #471: two warms of one slot that overlap must leave the slot on the newer key list. Before the
 * fix, warm A read the list before a rotation and warm B after it; B finished first, and A then
 * retained and activated its stale list over B's. That rolled writes back to an older version,
 * restored a revoked one, or dropped an index-key version a declaration names.
 *
 * <p>Each test is deterministic. A store wrapper parks warm A just after it has read its list,
 * the test changes the list and starts warm B on a thread of its own, and A is let go only once B
 * has either finished (the unserialised order, which reproduced #471) or is parked waiting for
 * the slot (the serialised one). Nothing here sleeps for a fixed time.
 */
class EnvelopeProviderWarmRaceTest {

    private static final byte[] PT = {1, 2, 3};
    private static final CachePolicy POLICY = new CachePolicy(Duration.ofMinutes(5), 1000, 100);
    private static final long TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(10);

    private final Wrappers.Identity kms = new Wrappers.Identity();
    private final Wrappers.Store store = new Wrappers.Store(kms);
    /** Every thread a warm ran on, in the order the warms were started. */
    private final List<Thread> warmThreads = new CopyOnWriteArrayList<>();
    /** A thread per warm, so the two warms of a race never queue on one executor thread. */
    private final Executor threadPerWarm = task -> {
        Thread t = new Thread(task, "warm-race-" + warmThreads.size());
        t.setDaemon(true);
        warmThreads.add(t);
        t.start();
    };
    private final Parking parking = new Parking();
    private final EnvelopeProvider keys = new EnvelopeProvider(kms, parking,
            new DekCache(POLICY.toLimits(), System::nanoTime), threadPerWarm);

    /**
     * The test's store: the shared {@link Wrappers.Store}, except that the next lookup after
     * {@link #parkNext} reads its list and then waits on {@link #release} before returning it.
     */
    private final class Parking implements WrappedKeyStore {
        private final AtomicReference<CountDownLatch> armed = new AtomicReference<>();
        final CountDownLatch parked = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);

        void parkNext() {
            armed.set(new CountDownLatch(0));
        }

        private <T> T maybePark(T list) {
            if (armed.getAndSet(null) != null) {
                parked.countDown();
                try {
                    if (!release.await(10, TimeUnit.SECONDS)) {
                        throw new AssertionError("warm A was never released");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
            }
            return list;
        }

        @Override
        public List<WrappedKey> keys(KeyRequest r) {
            return maybePark(store.keys(r));
        }

        @Override
        public List<WrappedIndexKey> indexKeys(KeyRequest r) {
            return maybePark(store.indexKeys(r));
        }
    }

    /**
     * Warm A with the store's list as it stands, then {@code rotate} the store, then warm B; A
     * resumes once B has finished or is waiting for the slot. Both warms must succeed.
     */
    private void race(KeyRequest r, Runnable rotate) throws Exception {
        parking.parkNext();
        CompletableFuture<Void> a = keys.warm(List.of(r));
        if (!parking.parked.await(10, TimeUnit.SECONDS)) {
            fail("warm A never reached the store");
        }
        rotate.run();
        CompletableFuture<Void> b = keys.warm(List.of(r));
        Thread bThread = warmThreads.get(warmThreads.size() - 1);
        long deadline = System.nanoTime() + TIMEOUT_NANOS;
        while (!b.isDone() && bThread.getState() != Thread.State.WAITING) {
            if (System.nanoTime() > deadline) {
                fail("warm B neither finished nor waited for the slot: " + bThread.getState());
            }
            Thread.onSpinWait();
        }
        parking.release.countDown();
        a.get(10, TimeUnit.SECONDS);
        b.get(10, TimeUnit.SECONDS);
    }

    private static KeyRequest dekRequest() {
        return new KeyRequest(Fixtures.TABLE, Fixtures.COLUMN, Fixtures.TENANT, null, "encrypt");
    }

    private static KeyRequest indexRequest() {
        return new KeyRequest(Fixtures.TABLE, Fixtures.COLUMN, Fixtures.TENANT, null,
                "index:email-eq");
    }

    private byte[] writtenUnder(byte[] dek, byte[] keyId) {
        return builder(KeyProviders.staticKeys(dek, Fixtures.INDEX_KEY, keyId)).build()
                .encrypt(PT, ctx());
    }

    private static byte[] keyIdOf(byte[] envelope) {
        return Arrays.copyOfRange(envelope, 3, 19);
    }

    /**
     * Rotation: the store goes from [v1, v0] to [v2, v1, v0]. Writes must go out under v2, and a
     * v2 envelope must decrypt. Unserialised, writes went out under v1 and the v2 envelope failed
     * with COMMITMENT_INVALID, a "corrupt" error for what was a missing key.
     */
    @Test
    void aStaleWarmDoesNotRollTheActiveVersionBack() throws Exception {
        Fieldseal fs = builder(keys).build();
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(store.v1Id, keyIdOf(fs.encrypt(PT, ctx())));
        race(dekRequest(), () -> store.deks = List.of(store.version(store.v2Id, store.v2),
                store.version(store.v1Id, store.v1), store.version(store.v0Id, store.v0)));
        assertArrayEquals(store.v2Id, keyIdOf(fs.encrypt(PT, ctx())),
                "after both warms, writes went out under an older version");
        assertArrayEquals(PT, fs.decrypt(writtenUnder(store.v2, store.v2Id), ctx()),
                "a v2 envelope did not decrypt after both warms");
        assertArrayEquals(PT, fs.decrypt(writtenUnder(store.v1, store.v1Id), ctx()),
                "v1 is still listed, so it still decrypts");
    }

    /**
     * Revocation: the store goes from [v1] to [v2], so v1 is revoked. Writes must go out under v2
     * and v1 must no longer decrypt. Unserialised, writes went out under v1, a key the store no
     * longer listed, and the next warm then evicted it under the rows just written.
     */
    @Test
    void aStaleWarmDoesNotRestoreARevokedVersion() throws Exception {
        store.deks = List.of(store.version(store.v1Id, store.v1));
        Fieldseal fs = builder(keys).build();
        fs.warm(List.of(ctx())).join();
        byte[] old = fs.encrypt(PT, ctx());
        assertArrayEquals(store.v1Id, keyIdOf(old));
        race(dekRequest(), () -> store.deks = List.of(store.version(store.v2Id, store.v2)));
        assertArrayEquals(store.v2Id, keyIdOf(fs.encrypt(PT, ctx())),
                "after both warms, writes went out under the revoked version");
        assertThrows(CommitmentInvalidError.class, () -> fs.decrypt(old, ctx()),
                "the revoked version still decrypts after both warms");
    }

    /**
     * Index keys: the store goes from [1] to [1, 2]. Version 2 must be served afterwards.
     * Unserialised, the stale warm retained [1] alone, so a declaration on index-key version 2
     * failed with "no index key version 2 is registered" until the next warm.
     */
    @Test
    void aStaleIndexWarmDoesNotDropANewerIndexKeyVersion() throws Exception {
        KeyRequest r = indexRequest();
        keys.warm(List.of(r)).join();
        assertArrayEquals(store.index, keys.indexKey(r, 1));
        race(r, () -> store.indexKeys = List.of(store.indexVersion(1, store.index),
                store.indexVersion(2, store.index2)));
        assertArrayEquals(store.index2, keys.indexKey(r, 2),
                "after both warms, index-key version 2 was not served");
        assertArrayEquals(store.index, keys.indexKey(r, 1));
    }

    /**
     * The serialisation is per slot. While a warm of one tenant's slot is parked inside the store,
     * a warm of another tenant's slot runs to the end. (Slots can share a lock stripe; these two
     * do not, which the test checks, so a stripe collision cannot make it pass or fail.)
     */
    @Test
    void aParkedWarmDoesNotHoldUpAnotherTenantsSlot() throws Exception {
        KeyRequest parked = dekRequest();
        KeyRequest other = new KeyRequest(Fixtures.TABLE, Fixtures.COLUMN,
                otherTenantOnAnotherStripe(), null, "encrypt");
        parking.parkNext();
        CompletableFuture<Void> a = keys.warm(List.of(parked));
        try {
            assertTrue(parking.parked.await(10, TimeUnit.SECONDS), "warm A never parked");
            keys.warm(List.of(other)).get(10, TimeUnit.SECONDS);
            assertArrayEquals(store.v1Id, keys.encryptionKey(other).keyId());
        } finally {
            parking.release.countDown();
        }
        a.get(10, TimeUnit.SECONDS);
    }

    /** A tenant whose DEK slot falls on a different warm-lock stripe from {@link Fixtures#TENANT}. */
    private static byte[] otherTenantOnAnotherStripe() {
        int taken = EnvelopeProvider.warmStripe(dekRequest());
        for (int i = 0; ; i++) {
            byte[] t = ("tenant-other-" + i).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            if (EnvelopeProvider.warmStripe(new KeyRequest(Fixtures.TABLE, Fixtures.COLUMN, t,
                    null, "encrypt")) != taken) {
                return t;
            }
        }
    }
}
