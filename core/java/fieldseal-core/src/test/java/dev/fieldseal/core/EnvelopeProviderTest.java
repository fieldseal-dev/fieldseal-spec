package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.internal.cache.DekCache;
import dev.fieldseal.core.internal.kdf.KeyDerivation;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * The envelope provider bound to a client's cache (docs/09 §8.2): the value path reads the cache
 * only, a miss fails closed, and the spec §5.5 limits evict.
 */
class EnvelopeProviderTest {

    private static final byte[] PT = {1, 2, 3};
    private static final CachePolicy POLICY = new CachePolicy(Duration.ofMinutes(5), 1000, 100);

    private final Wrappers.Identity kms = new Wrappers.Identity();
    private final Wrappers.Store store = new Wrappers.Store(kms);
    private final AtomicLong now = new AtomicLong();

    private Fieldseal client(long maxUses, Duration maxAge, IndexDeclaration... indexes) {
        return builder(KeyProviders.envelopeWithClock(kms, store,
                new CachePolicy(maxAge, maxUses, 100), EnvelopeProvider.WARM_POOL, now::get))
                .indexes(List.of(indexes)).build();
    }

    @Test
    void failsClosedUntilWarmedAndNeverTouchesTheKmsOnTheValuePath() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()));
        fs.warm(List.of(ctx())).join();
        int lookups = store.lookups.get();
        int unwraps = kms.unwraps.get();
        assertEquals(2, unwraps, "both valid versions unwrapped");
        for (int i = 0; i < 10; i++) {
            assertArrayEquals(PT, fs.decrypt(fs.encrypt(PT, ctx()), ctx()));
        }
        assertEquals(lookups, store.lookups.get(), "the value path called the key store");
        assertEquals(unwraps, kms.unwraps.get(), "the value path called the KMS");
    }

    /** Writes use the active version; reads find an older valid one by the envelope's key_id. */
    @Test
    void writesUseTheActiveVersionAndReadsFindOlderOnes() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        fs.warm(List.of(ctx())).join();
        byte[] env = fs.encrypt(PT, ctx());
        assertArrayEquals(store.v1Id, java.util.Arrays.copyOfRange(env, 3, 19));
        Fieldseal v0Writer = builder(KeyProviders.staticKeys(store.v0, Fixtures.INDEX_KEY,
                store.v0Id)).build();
        byte[] old = v0Writer.encrypt(PT, ctx());
        assertArrayEquals(PT, fs.decrypt(old, ctx()));
    }

    /** spec §5.5 max-uses counts encryptions only (docs/09 §8.1), and the last one evicts. */
    @Test
    void maxUsesCountsEncryptionsOnly() {
        Fieldseal fs = client(2, Duration.ofMinutes(5));
        fs.warm(List.of(ctx())).join();
        byte[] env = fs.encrypt(PT, ctx());
        for (int i = 0; i < 5; i++) {
            fs.decrypt(env, ctx());
        }
        fs.encrypt(PT, ctx());
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()), "third use");
        fs.warm(List.of(ctx())).join();
        fs.encrypt(PT, ctx());
    }

    /**
     * #212 / #221, end to end: under maxUses = 2, a blind index derived maxUses + 1 times still
     * finds its index key, which max-age then retires; the DEK beside it is still use-evicted.
     */
    @Test
    void theIndexRoleHasNoUseBudget() {
        Fieldseal fs = client(2, Duration.ofSeconds(10), Fixtures.emailIndex().build());
        FieldContext ix = ctx().forIndex("email-eq");
        fs.warm(List.of(ctx())).join();
        byte[] first = fs.blindIndex("ada@example.com", ix);
        for (int i = 0; i < 2; i++) {
            assertArrayEquals(first, fs.blindIndex("ada@example.com", ix),
                    "derivation " + (i + 2));
        }
        fs.encrypt(PT, ctx());
        fs.encrypt(PT, ctx());
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()),
                "the DEK's third use");
        assertArrayEquals(first, fs.blindIndex("ada@example.com", ix),
                "after the DEK's use eviction");
        now.addAndGet(Duration.ofSeconds(10).toNanos() + 1);
        KeyUnavailableError aged = assertThrows(KeyUnavailableError.class,
                () -> fs.blindIndex("ada@example.com", ix), "max-age still retires the index key");
        assertTrue(!aged.getMessage().contains("budget"),
                "an index key has no budget to have used up: " + aged.getMessage());
    }

    @Test
    void maxAgeExpires() {
        Fieldseal fs = client(1000, Duration.ofSeconds(10));
        fs.warm(List.of(ctx())).join();
        byte[] env = fs.encrypt(PT, ctx());
        now.addAndGet(Duration.ofSeconds(10).toNanos());
        fs.encrypt(PT, ctx());
        now.addAndGet(1);
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()));
        assertThrows(KeyUnavailableError.class, () -> fs.decrypt(env, ctx()));
    }

    /** docs/09 §3.6: a failed warm is reported and poisons nothing. */
    @Test
    void aFailedWarmIsReportedAndPoisonsNothing() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        kms.failWith = new IllegalStateException("kms down");
        CompletionException e = assertThrows(CompletionException.class,
                () -> fs.warm(List.of(ctx())).join());
        assertTrue(e.getCause() instanceof IllegalStateException, "" + e.getCause());
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()));
        kms.failWith = null;
        fs.warm(List.of(ctx())).join();
        fs.encrypt(PT, ctx());
    }

    /** Review of #190: a version the store stops listing must stop decrypting. */
    @Test
    void aVersionTheStoreDropsStopsDecryptingAtTheNextWarm() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        fs.warm(List.of(ctx())).join();
        byte[] old = builder(KeyProviders.staticKeys(store.v0, Fixtures.INDEX_KEY, store.v0Id))
                .build().encrypt(PT, ctx());
        assertArrayEquals(PT, fs.decrypt(old, ctx()));
        store.deks = List.of(store.version(store.v1Id, store.v1));
        fs.warm(List.of(ctx())).join();
        // v0 is gone. The slot's remaining valid version is still a candidate (docs/09 §8.1: all
        // currently-valid versions), so the refusal is its commitment failing, not an empty list.
        assertThrows(dev.fieldseal.core.errors.CommitmentInvalidError.class,
                () -> fs.decrypt(old, ctx()));
        store.deks = List.of();
        fs.warm(List.of(ctx())).join();
        assertThrows(KeyUnavailableError.class, () -> fs.encrypt(PT, ctx()), "slot emptied");
    }

    /** Review of #190: a failed warm must not change which key writes go out under. */
    @Test
    void aFailedWarmKeepsTheActiveVersion() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        fs.warm(List.of(ctx())).join();
        var v2 = store.version(store.v2Id, store.v2);
        var v1 = store.version(store.v1Id, store.v1);
        store.deks = List.of(v2, v1);
        kms.failOnBlob = v1.blob();
        assertThrows(CompletionException.class, () -> fs.warm(List.of(ctx())).join());
        byte[] env = fs.encrypt(PT, ctx());
        assertArrayEquals(store.v1Id, java.util.Arrays.copyOfRange(env, 3, 19),
                "a failed warm switched writes to v2");
        kms.failOnBlob = null;
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(store.v2Id,
                java.util.Arrays.copyOfRange(fs.encrypt(PT, ctx()), 3, 19));
    }

    /** Review of #190: a warm before expiry refreshes, so a schedule shorter than maxAge works. */
    @Test
    void aWarmBeforeExpiryRestartsTheAgeAndTheBudget() {
        Fieldseal fs = client(2, Duration.ofSeconds(10));
        fs.warm(List.of(ctx())).join();
        fs.encrypt(PT, ctx());
        now.addAndGet(Duration.ofSeconds(8).toNanos());
        fs.warm(List.of(ctx())).join();
        now.addAndGet(Duration.ofSeconds(8).toNanos());
        fs.encrypt(PT, ctx());
        fs.encrypt(PT, ctx());
    }

    /** Review of #190: warm reports every failure through its future and throws none. */
    @Test
    void warmNeverThrows() {
        Fieldseal fs = client(1000, Duration.ofMinutes(5));
        assertThrows(CompletionException.class, () -> fs.warm(null).join());
        java.util.List<FieldContext> withNull = new java.util.ArrayList<>();
        withNull.add(null);
        assertThrows(CompletionException.class, () -> fs.warm(withNull).join());
        fs.warm(List.of()).join();
    }

    // --- #332: index-key versions, independent of DEK versions ---------------------------------

    private static dev.fieldseal.core.keyprovider.KeyRequest indexRequest() {
        return new dev.fieldseal.core.keyprovider.KeyRequest(Fixtures.TABLE, Fixtures.COLUMN,
                Fixtures.TENANT, null, "index:email-eq");
    }

    /**
     * The regression #332 fixes (spec §5.6): promoting a new DEK version to active, and retiring
     * the old one, leaves every blind index and every index key as it was. Before #332 nothing in
     * the SPI said which index key a blind index used, and a provider that kept one beside each
     * DEK version served the active one's.
     */
    @Test
    void promotingADekVersionLeavesEveryBlindIndexUnchanged() {
        var keys = KeyProviders.envelopeWithClock(kms, store, POLICY, EnvelopeProvider.WARM_POOL,
                now::get);
        Fieldseal fs = builder(keys).indexes(List.of(Fixtures.emailIndex().build())).build();
        FieldContext ix = ctx().forIndex("email-eq");
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(store.v1Id, java.util.Arrays.copyOfRange(fs.encrypt(PT, ctx()), 3, 19));
        byte[] before = fs.blindIndex("ada@example.com", ix);
        byte[] keyBefore = keys.indexKey(indexRequest(), 1);
        store.deks = List.of(store.version(store.v2Id, store.v2),
                store.version(store.v1Id, store.v1));
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(store.v2Id, java.util.Arrays.copyOfRange(fs.encrypt(PT, ctx()), 3, 19),
                "the new DEK version is active");
        assertArrayEquals(before, fs.blindIndex("ada@example.com", ix));
        assertArrayEquals(keyBefore, keys.indexKey(indexRequest(), 1));
        store.deks = List.of(store.version(store.v2Id, store.v2));
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(before, fs.blindIndex("ada@example.com", ix), "after retiring v1");
        assertArrayEquals(store.index, keyBefore, "version 1 is the store's version 1");
    }

    @Test
    void indexKeyVersionsAreServedByNumberAndNoOtherIsSubstituted() {
        store.indexKeys = List.of(store.indexVersion(2, store.index2),
                store.indexVersion(1, store.index));
        var keys = KeyProviders.envelope(kms, store, POLICY);
        var r = indexRequest();
        KeyUnavailableError cold = assertThrows(KeyUnavailableError.class,
                () -> keys.indexKey(r, 1), "listed by the store but never warmed");
        assertTrue(cold.getMessage().contains("warm"), cold.getMessage());
        keys.warm(List.of(r)).join();
        assertArrayEquals(store.index, keys.indexKey(r, 1), "the first listed is not active");
        assertArrayEquals(store.index2, keys.indexKey(r, 2));
        KeyUnavailableError missing = assertThrows(KeyUnavailableError.class,
                () -> keys.indexKey(r, 3));
        assertTrue(missing.getMessage().contains("no index key version 3 is registered"),
                missing.getMessage());
        // The store drops version 1: it is no longer registered, and version 2 still serves.
        store.indexKeys = List.of(store.indexVersion(2, store.index2));
        keys.warm(List.of(r)).join();
        assertThrows(KeyUnavailableError.class, () -> keys.indexKey(r, 1));
        assertArrayEquals(store.index2, keys.indexKey(r, 2));
    }

    /** Through the client: two indexes of one scope naming different versions (spec §5.6). */
    @Test
    void twoIndexesOfOneScopeMayNameDifferentVersions() {
        store.indexKeys = List.of(store.indexVersion(1, store.index),
                store.indexVersion(2, store.index2));
        Fieldseal fs = client(1000, Duration.ofMinutes(5), Fixtures.emailIndex().build(),
                Fixtures.emailIndex().indexId("email-v2").indexKeyVersion(2).build());
        fs.warm(List.of(ctx())).join();
        byte[] v1 = fs.blindIndex("ada@example.com", ctx().forIndex("email-eq"));
        byte[] v2 = fs.blindIndex("ada@example.com", ctx().forIndex("email-v2"));
        Fieldseal reference = builder(KeyProviders.staticKeys(Fixtures.DEK,
                java.util.Map.of(1, store.index, 2, store.index2), Fixtures.KEY_ID))
                .indexes(List.of(Fixtures.emailIndex().build(),
                        Fixtures.emailIndex().indexId("email-v2").indexKeyVersion(2).build()))
                .build();
        assertArrayEquals(reference.blindIndex("ada@example.com", ctx().forIndex("email-eq")), v1);
        assertArrayEquals(reference.blindIndex("ada@example.com", ctx().forIndex("email-v2")), v2);
        store.indexKeys = List.of(store.indexVersion(1, store.index));
        fs.warm(List.of(ctx())).join();
        assertArrayEquals(v1, fs.blindIndex("ada@example.com", ctx().forIndex("email-eq")));
        assertThrows(KeyUnavailableError.class,
                () -> fs.blindIndex("ada@example.com", ctx().forIndex("email-v2")),
                "a scope without the declared version is KEY_UNAVAILABLE");
    }

    /** A malformed index-key list fails the warm and leaves the slot as it was. */
    @Test
    void aMalformedIndexKeyListFailsTheWarmAndChangesNothing() {
        var keys = KeyProviders.envelope(kms, store, POLICY);
        var r = indexRequest();
        keys.warm(List.of(r)).join();
        for (var bad : List.of(
                List.of(store.indexVersion(1, store.index), store.indexVersion(1, store.index2)),
                List.of(store.indexVersion(0, store.index2)),
                List.of(new dev.fieldseal.core.keyprovider.WrappedKeyStore.WrappedIndexKey(2,
                        null)))) {
            store.indexKeys = bad;
            assertThrows(CompletionException.class, () -> keys.warm(List.of(r)).join(), "" + bad);
            assertArrayEquals(store.index, keys.indexKey(r, 1));
        }
    }

    /**
     * #347 review, point 2: {@code indexKeys} has no default, so a key store written to the
     * shape before #332, which listed index keys through {@code keys}, does not compile against
     * this interface, as a provider without {@code indexKey} does not. A default would let it
     * compile, list no index key, and fail every blind index at run time.
     */
    @Test
    void aKeyStoreMustDeclareItsIndexKeys() throws NoSuchMethodException {
        var m = dev.fieldseal.core.keyprovider.WrappedKeyStore.class.getMethod("indexKeys",
                dev.fieldseal.core.keyprovider.KeyRequest.class);
        assertTrue(java.lang.reflect.Modifier.isAbstract(m.getModifiers()), "indexKeys is abstract");
        assertTrue(!m.isDefault(), "indexKeys has no default");
    }

    /** A store that lists no index keys serves none. */
    @Test
    void aStoreWithoutIndexKeysServesNone() {
        store.indexKeys = List.of();
        var keys = KeyProviders.envelope(kms, store, POLICY);
        keys.warm(List.of(indexRequest())).join();
        assertThrows(KeyUnavailableError.class, () -> keys.indexKey(indexRequest(), 1));
    }

    /**
     * #347 review, point 7: a version the store stops listing is evicted from the cache and its
     * key erased, not only refused. Refusing alone would leave the key in memory until it aged
     * out, past the moment the deployment retired it.
     */
    @Test
    void anIndexKeyVersionNoLongerListedIsEvictedFromTheCache() {
        DekCache own = new DekCache(POLICY.toLimits(), now::get);
        var keys = new EnvelopeProvider(kms, store, own, EnvelopeProvider.WARM_POOL);
        var r = indexRequest();
        store.indexKeys = List.of(store.indexVersion(1, store.index),
                store.indexVersion(2, store.index2));
        keys.warm(List.of(r)).join();
        int cached = own.size();
        long retired = own.evictions(DekCache.Cause.RETIRED);
        store.indexKeys = List.of(store.indexVersion(2, store.index2));
        keys.warm(List.of(r)).join();
        assertEquals(retired + 1, own.evictions(DekCache.Cause.RETIRED), "version 1 retired");
        assertEquals(cached - 1, own.size());
        assertArrayEquals(store.index2, keys.indexKey(r, 2));
    }

    /**
     * #192 item 3: the provider {@code KeyProviders.envelope} returns is bound to its own cache
     * when it is made, so called directly it works. It used to refuse every call until a client
     * bound a copy of it.
     */
    @Test
    void theEnvelopeProviderWorksWhenCalledDirectly() {
        var keys = KeyProviders.envelope(kms, store, POLICY);
        var request = new dev.fieldseal.core.keyprovider.KeyRequest(Fixtures.TABLE,
                Fixtures.COLUMN, null, null, "encrypt");
        assertThrows(KeyUnavailableError.class, () -> keys.encryptionKey(request));
        keys.warm(List.of(request)).join();
        assertArrayEquals(store.v1Id, keys.encryptionKey(request).keyId());
    }

    /**
     * #192 item 3: clients built from one provider share its cache, so a key is unwrapped once
     * however many clients use it. Each used to bind a cache of its own.
     */
    @Test
    void clientsBuiltFromOneProviderShareItsCache() {
        var keys = KeyProviders.envelope(kms, store, POLICY);
        Fieldseal a = builder(keys).build();
        Fieldseal b = builder(keys).build();
        a.warm(List.of(ctx())).join();
        int unwraps = kms.unwraps.get();
        assertArrayEquals(PT, a.decrypt(b.encrypt(PT, ctx()), ctx()), "b did not see a's warm");
        assertEquals(unwraps, kms.unwraps.get());
    }

    private static FieldContext tenant(String t) {
        return FieldContext.of(Fixtures.TABLE, Fixtures.COLUMN)
                .withTenant(t.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    /** Review of #201: a key's max-uses budget counts every client's encryptions. */
    @Test
    void clientsSharingAProviderShareEachKeysUseBudget() {
        var keys = KeyProviders.envelope(kms, store,
                new CachePolicy(Duration.ofMinutes(5), 1, 100));
        Fieldseal a = builder(keys).build();
        Fieldseal b = builder(keys).build();
        a.warm(List.of(ctx())).join();
        a.encrypt(PT, ctx());
        assertThrows(KeyUnavailableError.class, () -> b.encrypt(PT, ctx()), "a spent it");
    }

    /** Review of #201: a client built with a provider of its own does not see another's warm. */
    @Test
    void aClientWithItsOwnProviderSeesNoOtherWarm() {
        Fieldseal a = builder(KeyProviders.envelope(kms, store, POLICY)).build();
        Fieldseal b = builder(KeyProviders.envelope(kms, store, POLICY)).build();
        a.warm(List.of(ctx())).join();
        assertThrows(KeyUnavailableError.class, () -> b.encrypt(PT, ctx()));
    }

    /**
     * Review of #201: in a shared cache, one client's warms can evict another's keys at capacity,
     * and the refusal says so rather than blaming age or uses.
     */
    @Test
    void anotherClientsWarmsCanEvictAKeyAndTheRefusalSaysSo() {
        var keys = KeyProviders.envelope(kms, store,
                new CachePolicy(Duration.ofMinutes(5), 1000, 2));
        Fieldseal a = builder(keys).build();
        Fieldseal b = builder(keys).build();
        a.warm(List.of(tenant("t1"))).join();
        a.encrypt(PT, tenant("t1"));
        b.warm(List.of(tenant("t2"))).join();
        var e = assertThrows(KeyUnavailableError.class, () -> a.encrypt(PT, tenant("t1")));
        assertTrue(String.valueOf(e.getMessage()).contains("evicted"), e.getMessage());
    }

    /** Review of #201: called directly, warm fails its future for an Error or a null collection. */
    @Test
    void aDirectWarmNeverThrows() {
        var request = new dev.fieldseal.core.keyprovider.KeyRequest(Fixtures.TABLE,
                Fixtures.COLUMN, null, null, "encrypt");
        var erroring = KeyProviders.envelope(kms, store, POLICY, r -> {
            throw new StackOverflowError("simulated");
        });
        var f = erroring.warm(List.of(request));
        CompletionException e = assertThrows(CompletionException.class, f::join);
        assertTrue(e.getCause() instanceof StackOverflowError, "" + e.getCause());
        var keys = KeyProviders.envelope(kms, store, POLICY);
        assertThrows(CompletionException.class, () -> keys.warm(null).join());
    }

    /** Review of #201: the seam every envelope provider is built through checks what it needs. */
    @Test
    void theEnvelopeSeamRefusesANullExecutorOrClock() {
        assertThrows(dev.fieldseal.core.errors.ConfigurationError.class,
                () -> KeyProviders.envelopeWithClock(kms, store, POLICY, null, now::get));
        assertThrows(dev.fieldseal.core.errors.ConfigurationError.class,
                () -> KeyProviders.envelopeWithClock(kms, store, POLICY,
                        EnvelopeProvider.WARM_POOL, null));
    }

    @Test
    void theEnvelopeFactoryRefusesMissingParts() {
        List<org.junit.jupiter.api.function.Executable> bad = List.of(
                () -> KeyProviders.envelope(null, store, POLICY),
                () -> KeyProviders.envelope(kms, null, POLICY),
                () -> KeyProviders.envelope(kms, store, null),
                () -> KeyProviders.envelope(kms, store, POLICY, null));
        for (var call : bad) {
            assertThrows(dev.fieldseal.core.errors.ConfigurationError.class, call);
        }
    }

    /** #192: {@code warm} runs its key-store and KMS calls on the executor it is given. */
    @Test
    void warmRunsOnTheGivenExecutor() {
        var tasks = new java.util.concurrent.atomic.AtomicInteger();
        Fieldseal fs = builder(KeyProviders.envelope(kms, store, POLICY, r -> {
            tasks.incrementAndGet();
            r.run();
        })).build();
        fs.warm(List.of(ctx())).join();
        assertEquals(1, tasks.get());
        assertEquals(1, store.lookups.get());
    }

    /**
     * #192: by default {@code warm} blocks on the KMS on a thread of the core's daemon pool, not
     * on the ForkJoin common pool, whose threads the application's other async work needs.
     */
    @Test
    void warmDefaultsToTheDaemonPoolNotTheCommonPool() {
        java.util.concurrent.atomic.AtomicReference<Thread> ran =
                new java.util.concurrent.atomic.AtomicReference<>();
        Fieldseal fs = builder(KeyProviders.envelope(kms,
                new dev.fieldseal.core.keyprovider.WrappedKeyStore() {
                    @Override
                    public List<dev.fieldseal.core.keyprovider.WrappedKeyStore.WrappedKey> keys(
                            dev.fieldseal.core.keyprovider.KeyRequest r) {
                        ran.set(Thread.currentThread());
                        return store.keys(r);
                    }

                    @Override
                    public List<dev.fieldseal.core.keyprovider.WrappedKeyStore.WrappedIndexKey>
                            indexKeys(dev.fieldseal.core.keyprovider.KeyRequest r) {
                        return store.indexKeys(r);
                    }
                }, POLICY)).build();
        fs.warm(List.of(ctx())).join();
        Thread t = ran.get();
        assertTrue(!(t instanceof java.util.concurrent.ForkJoinWorkerThread), t.getName());
        assertTrue(t.isDaemon(), t.getName() + " would keep the JVM from exiting");
        assertTrue(t.getName().startsWith("fieldseal-warm"), t.getName());
    }

    /** An executor that refuses the task fails {@code warm}'s future; {@code warm} never throws. */
    @Test
    void aRejectingExecutorFailsTheFuture() {
        var keys = KeyProviders.envelope(kms, store, POLICY, r -> {
            throw new java.util.concurrent.RejectedExecutionException("full");
        });
        var viaClient = builder(keys).build().warm(List.of(ctx()));
        var direct = keys.warm(List.of(new dev.fieldseal.core.keyprovider.KeyRequest(
                Fixtures.TABLE, Fixtures.COLUMN, null, null, "encrypt")));
        for (var f : List.of(viaClient, direct)) {
            CompletionException e = assertThrows(CompletionException.class, f::join);
            assertTrue(e.getCause() instanceof java.util.concurrent.RejectedExecutionException,
                    "" + e.getCause());
        }
        assertEquals(0, store.lookups.get());
    }

    /**
     * Review of #199: the default pool is bounded, and every envelope provider shares its bound.
     * Two clients, each with a provider of its own, start twice the bound's worth of warms, each
     * of its own tenant, against a store that blocks; no more than the bound are ever inside it at
     * once.
     */
    @Test
    void theDefaultPoolIsBoundedAndSharedByEveryProvider() throws Exception {
        int bound = EnvelopeProvider.WARM_THREADS;
        var release = new java.util.concurrent.CountDownLatch(1);
        var inside = new java.util.concurrent.atomic.AtomicInteger();
        var peak = new java.util.concurrent.atomic.AtomicInteger();
        dev.fieldseal.core.keyprovider.WrappedKeyStore blocking =
                new dev.fieldseal.core.keyprovider.WrappedKeyStore() {
                    @Override
                    public List<dev.fieldseal.core.keyprovider.WrappedKeyStore.WrappedKey> keys(
                            dev.fieldseal.core.keyprovider.KeyRequest r) {
                        peak.accumulateAndGet(inside.incrementAndGet(), Math::max);
                        try {
                            release.await(5, java.util.concurrent.TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        } finally {
                            inside.decrementAndGet();
                        }
                        return store.keys(r);
                    }

                    @Override
                    public List<dev.fieldseal.core.keyprovider.WrappedKeyStore.WrappedIndexKey>
                            indexKeys(dev.fieldseal.core.keyprovider.KeyRequest r) {
                        return store.indexKeys(r);
                    }
                };
        List<Fieldseal> clients = List.of(blockingClient(blocking), blockingClient(blocking));
        var warms = new java.util.ArrayList<java.util.concurrent.CompletableFuture<Void>>();
        List<byte[]> tenants = tenantsOnDistinctStripes(2 * bound);
        try {
            for (int i = 0; i < 2 * bound; i++) {
                // A tenant per warm, each on a lock stripe of its own: since #471 two warms of
                // one slot, or of two slots on one stripe, run one at a time.
                warms.add(clients.get(i % 2).warm(List.of(FieldContext.of(Fixtures.TABLE,
                        Fixtures.COLUMN).withTenant(tenants.get(i)))));
            }
            long deadline = System.nanoTime() + 5_000_000_000L;
            while (inside.get() < bound && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            Thread.sleep(100);
            assertEquals(bound, peak.get(), "warms inside the store at once");
        } finally {
            release.countDown();
        }
        for (var w : warms) {
            w.get(5, java.util.concurrent.TimeUnit.SECONDS);
        }
    }

    /**
     * Review of #199: a warm thread is a daemon and does not inherit the creating thread's
     * inheritable thread-locals. A fresh pool, because the shared one's threads may predate the
     * thread-local this test sets.
     */
    @Test
    void theDefaultPoolsThreadsAreDaemonsAndInheritNoThreadLocals() throws Exception {
        var requestContext = new InheritableThreadLocal<String>();
        requestContext.set("request-scoped");
        try {
            var seen = new java.util.concurrent.CompletableFuture<Thread>();
            var value = new java.util.concurrent.atomic.AtomicReference<String>("unset");
            EnvelopeProvider.warmPool().execute(() -> {
                value.set(requestContext.get());
                seen.complete(Thread.currentThread());
            });
            Thread t = seen.get(5, java.util.concurrent.TimeUnit.SECONDS);
            assertTrue(t.isDaemon(), t.getName());
            assertEquals(null, value.get(), "the warm thread inherited the caller's context");
        } finally {
            requestContext.remove();
        }
    }

    // --- #200: a read copies the key it tries, and erases it ----------------------------------

    private final java.util.concurrent.atomic.AtomicInteger callsUntilAgeOut =
            new java.util.concurrent.atomic.AtomicInteger(-1);
    /** A clock that jumps past max-age on the call {@link #callsUntilAgeOut} counts down to. */
    private final DekCache cache = new DekCache(POLICY.toLimits(), () -> {
        if (callsUntilAgeOut.getAndDecrement() == 0) {
            now.addAndGet(POLICY.maxAge().toNanos() + 1);
        }
        return now.get();
    });
    private final List<byte[]> deksSeen = new java.util.ArrayList<>();

    /** A client over {@link #cache}, whose record-key seam keeps every DEK a read derives from. */
    private Fieldseal cachedClient() {
        return builder(new EnvelopeProvider(kms, store, cache, EnvelopeProvider.WARM_POOL))
                .recordKeys((suite, dek, keyId, seed, cc) -> {
                    deksSeen.add(dek);
                    return KeyDerivation.recordKey(suite, dek, keyId, seed, cc);
                }).build();
    }

    private byte[] writtenUnder(byte[] dek, byte[] keyId) {
        return builder(KeyProviders.staticKeys(dek, Fixtures.INDEX_KEY, keyId)).build()
                .encrypt(PT, ctx());
    }

    private void threeVersions() {
        store.deks = List.of(store.version(store.v2Id, store.v2),
                store.version(store.v1Id, store.v1), store.version(store.v0Id, store.v0));
    }

    /**
     * #200: with three versions cached, a read copies one key out of the cache, not three, both
     * when the envelope names the active version and when it names an older one. The copy count
     * is the cache's own; before #200 every read took one per cached version.
     */
    @Test
    void aReadCopiesOneKeyNotOneForEveryCachedVersion() {
        threeVersions();
        Fieldseal fs = cachedClient();
        fs.warm(List.of(ctx())).join();
        byte[] current = fs.encrypt(PT, ctx());
        byte[] oldest = writtenUnder(store.v0, store.v0Id);
        for (byte[] env : List.of(current, oldest)) {
            long before = cache.copies();
            assertArrayEquals(PT, fs.decrypt(env, ctx()));
            assertEquals(1, cache.copies() - before, "key copies taken by one read");
        }
    }

    /**
     * #200: the copy a read derives from is erased when the read ends, whichever way it ends:
     * plaintext, a commitment that verifies under no candidate, or a tag that fails under a key
     * whose commitment verified. Before #200 the copies were left to the garbage collector.
     */
    @Test
    void theKeyCopyAReadUsedIsErasedOnEveryExit() {
        threeVersions();
        Fieldseal fs = cachedClient();
        fs.warm(List.of(ctx())).join();
        byte[] env = fs.encrypt(PT, ctx());
        byte[] tampered = env.clone();
        tampered[63] ^= 1; // the first ciphertext byte: the commitment still verifies
        byte[] otherKey = writtenUnder(Fixtures.bytes(32, 0x77), store.v0Id);
        List<Runnable> reads = List.of(
                () -> assertArrayEquals(PT, fs.decrypt(env, ctx())),
                () -> assertThrows(dev.fieldseal.core.errors.CommitmentInvalidError.class,
                        () -> fs.decrypt(otherKey, ctx())),
                () -> assertThrows(dev.fieldseal.core.errors.TagInvalidError.class,
                        () -> fs.decrypt(tampered, ctx())));
        for (Runnable read : reads) {
            deksSeen.clear();
            read.run();
            assertTrue(!deksSeen.isEmpty(), "no key was tried");
            for (byte[] dek : deksSeen) {
                assertArrayEquals(new byte[dek.length], dek, "a DEK copy outlived its read");
            }
        }
    }

    /**
     * spec §8 (docs/02: "decryption_keys MUST return keys for all currently-valid versions") and
     * §3.1's opaque key_id: an envelope whose key_id names no cached version still opens under a
     * cached version holding its key material, after the named and the active ones. Nothing
     * pinned this before #200 (its review: the other reads find their key as candidate one).
     */
    @Test
    void aReadFallsBackToAVersionItsKeyIdDoesNotName() {
        threeVersions();
        Fieldseal fs = cachedClient();
        fs.warm(List.of(ctx())).join();
        byte[] relabelled = writtenUnder(store.v0, Fixtures.bytes(16, 9));
        assertArrayEquals(PT, fs.decrypt(relabelled, ctx()));
    }

    /**
     * #200's use-after-zero guard: a version that ages out between the read's listing of the
     * slot and its copy of that key is skipped, never read as the zeroes eviction leaves, so the
     * read fails as one with no key does, not with a commitment failure.
     */
    @Test
    void aKeyThatLeavesMidReadIsSkippedNotReadAsZeroes() {
        store.deks = List.of(store.version(store.v1Id, store.v1));
        Fieldseal fs = cachedClient();
        fs.warm(List.of(ctx())).join();
        byte[] env = fs.encrypt(PT, ctx());
        deksSeen.clear();
        // The read's listing checks the version's age (the first call), its copy again (the
        // second), and the clock jumps on the second.
        callsUntilAgeOut.set(1);
        KeyUnavailableError e =
                assertThrows(KeyUnavailableError.class, () -> fs.decrypt(env, ctx()));
        // Only the mid-read branch says this; a key that aged out at the listing instead reads
        // as "has no key for this envelope", so this pins the test to the path it is named for.
        assertTrue(e.getMessage().contains("left the provider's cache"), e.getMessage());
        assertTrue(deksSeen.isEmpty(), "a key was read after its eviction");
    }

    /** {@code n} tenants whose DEK slots fall on {@code n} different warm-lock stripes (#471). */
    private static List<byte[]> tenantsOnDistinctStripes(int n) {
        var out = new java.util.ArrayList<byte[]>();
        var stripes = new java.util.HashSet<Integer>();
        for (int i = 0; out.size() < n; i++) {
            byte[] t = ("tenant-" + i).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            if (stripes.add(EnvelopeProvider.warmStripe(new dev.fieldseal.core.keyprovider
                    .KeyRequest(Fixtures.TABLE, Fixtures.COLUMN, t, null, "encrypt")))) {
                out.add(t);
            }
        }
        return out;
    }

    private Fieldseal blockingClient(dev.fieldseal.core.keyprovider.WrappedKeyStore s) {
        return builder(KeyProviders.envelope(kms, s, POLICY)).build();
    }
}
