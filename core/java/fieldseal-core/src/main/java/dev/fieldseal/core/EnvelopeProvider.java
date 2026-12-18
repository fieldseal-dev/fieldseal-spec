package dev.fieldseal.core;

import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.internal.cache.DekCache;
import dev.fieldseal.core.keyprovider.EnvelopeHeader;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.core.keyprovider.WrappedKeyStore;
import dev.fieldseal.core.keyprovider.Wrapper;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * The envelope provider, bound to a {@link DekCache} of its own when {@link KeyProviders#envelope}
 * makes it (docs/09 §8.2; #192); every client built with it shares that cache. The value path
 * reads the cache and nothing else; {@link #warm} is the only place {@link WrappedKeyStore} and
 * {@link Wrapper} are called.
 *
 * <p>Two version lines per tenant (spec §5.6; #332): DEK versions, from {@link
 * WrappedKeyStore#keys}, in the {@link DekCache.Role#DEK} slot, with one active for writes; and
 * index-key versions, from {@link WrappedKeyStore#indexKeys}, in the {@link DekCache.Role#INDEX}
 * slot, cached under their version number and with no active version. Nothing on the index path
 * reads {@link #activeVersion}, so promoting a DEK version changes no blind index.
 *
 * <p>What a warm records about a slot, the active DEK version or the listed index-key versions,
 * is kept as the slot's note in the cache (#486), not in maps of this provider's own: a note
 * leaves with its slot's last cached key, so what this provider remembers is bounded by the
 * cache's capacity, not by how many tenants it has ever warmed.
 */
final class EnvelopeProvider implements KeyProvider {

    /**
     * The default warm pool's bound (review of #199). Fixed, not the common pool's CPU count minus
     * one: a warm waits on the KMS, not the CPU, and a documented number should not depend on the
     * machine. It raises concurrency on one or two CPUs and lowers it on many; a caller who needs
     * more passes a warm executor to {@link KeyProviders#envelope}.
     */
    static final int WARM_THREADS = 4;

    /**
     * The default for {@code warm} (#192): at most {@value #WARM_THREADS} threads, shared by every
     * envelope provider in the process, so they share one thread budget and a warm beyond it waits
     * its turn; it is never refused. Daemon threads, so an application need not shut the pool
     * down, and each exits after a minute idle. They do not inherit the creating thread's
     * inheritable thread-locals, so a request's context is not handed to a {@code Wrapper} that
     * did not ask for it. Not the ForkJoin common pool, whose threads the application's other async
     * work needs (on two CPUs or fewer, {@code CompletableFuture} skips that pool and starts a
     * thread per task). The pool holds no provider's or client's state or configuration (docs/09
     * §10; docs/27 §5.5).
     */
    static final Executor WARM_POOL = warmPool();

    /** A new pool configured as {@link #WARM_POOL} is. Package-private, for a test. */
    static Executor warmPool() {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(WARM_THREADS, WARM_THREADS,
                1, TimeUnit.MINUTES, new LinkedBlockingQueue<>(),
                Thread.ofPlatform().daemon().name("fieldseal-warm-", 1)
                        .inheritInheritableThreadLocals(false).factory());
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    private static final String SCOPE = "envelope";
    private static final HexFormat HEX = HexFormat.of();

    private final Wrapper wrapper;
    private final WrappedKeyStore store;
    private final DekCache cache;
    private final Executor warmExecutor;

    /** How many locks {@link #warmLocks} stripes the slots over. A power of two. */
    static final int WARM_STRIPES = 64;

    /**
     * #471: one slot's warm runs from its key-store lookup to its {@code retain}, which sets the
     * slot's note (#486), holding its slot's stripe, so two warms of one slot never overlap.
     * Unserialised, a warm that read the list before a rotation could finish after one that read
     * it after, and retain and activate its stale list over the newer one: writes rolled back to
     * an older version, or to a revoked one, and an index-key version the store had added stopped
     * being served. A generation check that skipped the stale commit would not be enough, since
     * the stale warm's loads have already re-cached versions the newer warm dropped.
     *
     * <p>Striped rather than one lock per slot, so the locks do not grow with the tenants
     * warmed (#486 was that growth, in the per-slot maps this provider used to keep). Two slots on one stripe take turns,
     * which costs time and nothing else: a warm holds one stripe at a time, and the only future
     * it waits on while holding it is a load of its own slot's key, which no other warm can be
     * running. {@code ReentrantLock} rather than {@code synchronized}, so a warm executor of
     * virtual threads is not pinned to its carrier while a KMS call blocks (JDK 21).
     */
    private final ReentrantLock[] warmLocks = new ReentrantLock[WARM_STRIPES];

    EnvelopeProvider(Wrapper wrapper, WrappedKeyStore store, DekCache cache,
            Executor warmExecutor) {
        this.wrapper = wrapper;
        this.store = store;
        this.cache = cache;
        this.warmExecutor = warmExecutor;
        for (int i = 0; i < WARM_STRIPES; i++) {
            warmLocks[i] = new ReentrantLock();
        }
    }

    /** The stripe of {@link #warmLocks} that {@code r}'s slot's warm holds. For a test too. */
    static int warmStripe(KeyRequest r) {
        int h = slot(r).hashCode();
        return (h ^ (h >>> 16)) & (WARM_STRIPES - 1);
    }

    private static DekCache.Slot slot(KeyRequest r) {
        byte[] t = r.tenantId();
        return new DekCache.Slot(SCOPE, t == null ? "-" : "t" + HEX.formatHex(t),
                r.isIndex() ? DekCache.Role.INDEX : DekCache.Role.DEK);
    }

    /** The cache's version string for index-key version {@code v}: never a hex key_id. */
    private static String indexVersion(int v) {
        return "index-v" + v;
    }

    /**
     * The DEK slot's note (#486): the version {@code warm} last found active-for-write, or null
     * when the slot was never warmed, its store listed nothing, or every key it held has left the
     * cache since.
     */
    private String activeVersion(DekCache.Slot slot) {
        return cache.note(slot) instanceof String v ? v : null;
    }

    /**
     * The index slot's note (#486): the index-key versions the store listed at the slot's last
     * successful {@code warm}, what tells "not registered" from "not cached" on the value path
     * (#332); or null, as for {@link #activeVersion}.
     */
    @SuppressWarnings("unchecked")
    private java.util.Set<Integer> indexListed(DekCache.Slot slot) {
        return cache.note(slot) instanceof java.util.Set<?> s ? (java.util.Set<Integer>) s : null;
    }

    @Override
    public KeyMaterial encryptionKey(KeyRequest request) {
        KeyProviders.refuseIndexPurpose(request);
        DekCache.Slot slot = slot(request);
        String version = activeVersion(slot);
        if (version == null) {
            throw cold("no key is cached for " + request, slot.role());
        }
        byte[][] hit = cache.takeForEncrypt(new DekCache.Key(slot, version)).orElseThrow(
                () -> gone("the cached key for " + request, slot.role()));
        return new KeyMaterial(hit[0], hit[1]);
    }

    /** The refusal for a cached key that has left the cache since it was warmed. */
    private static KeyUnavailableError gone(String what, DekCache.Role role) {
        return new KeyUnavailableError(what + " is gone: it" + whyKeysLeave(role)
                + "; warm it again (spec §5.5, §8.1)");
    }

    /**
     * The refusal for a slot with nothing recorded (#486): never warmed, warmed while its store
     * listed nothing, or warmed and since emptied, since what a warm records about a slot leaves
     * with the slot's last key. Which of these it is cannot be told without remembering every
     * tenant ever warmed, so the message names them all.
     */
    private static KeyUnavailableError cold(String what, DekCache.Role role) {
        return new KeyUnavailableError(what + ": it was never warmed, its store listed none at"
                + " its last warm, or every key warmed for it has left the cache (a key"
                + whyKeysLeave(role) + "); the envelope provider fails closed on a cache miss:"
                + " call warm() first (spec §5.5, §8.1)");
    }

    /** How a warmed key leaves the cache, for {@code role}: the spec §5.5 limits. */
    private static String whyKeysLeave(DekCache.Role role) {
        return (role == DekCache.Role.DEK
                        ? " aged out, used up its budget,"
                        // docs/09 §8.3: an index key has no use budget to use up.
                        : " aged out")
                + " or was evicted to make room for other keys, which every client"
                + " sharing this provider's cache can cause";
    }

    /**
     * Index-key version {@code version} of the request's tenant, from the cache (spec §5.6, §8;
     * #332): exactly that version, with no active version consulted and none substituted. Not
     * registered (the store did not list it at the slot's last warm) and not cached (never
     * warmed, aged out or evicted) are both {@code KEY_UNAVAILABLE}, and the message says which.
     * An index key has no use budget (docs/09 §8.3), so the fetch counts none.
     */
    @Override
    public byte[] indexKey(KeyRequest request, int version) {
        KeyProviders.requireIndexPurpose(request);
        DekCache.Slot slot = slot(request);
        java.util.Set<Integer> listed = indexListed(slot);
        if (listed == null) {
            throw cold("no index key is cached for " + request, slot.role());
        }
        if (!listed.contains(version)) {
            throw new KeyUnavailableError("no index key version " + version + " is registered"
                    + " for this scope: the key store listed " + new java.util.TreeSet<>(listed)
                    + " for " + request + " (spec §5.6)");
        }
        byte[][] hit = cache.takeForEncrypt(new DekCache.Key(slot, indexVersion(version)))
                .orElseThrow(() -> gone("the cached index key version " + version + " for "
                        + request, slot.role()));
        return hit[0];
    }

    /**
     * The envelope's version first, then the active one, then any other fresh version: a fresh
     * copy of each. The client does not call this (#200): it reads through {@link
     * #candidateVersions} and {@link #withCandidate}, which copy only the keys it tries. It stays
     * for any other caller of the SPI, which spec §8 has return every currently valid version.
     */
    @Override
    public List<byte[]> decryptionKeys(EnvelopeHeader header) {
        DekCache.Slot slot = slot(header.context());
        Map<String, byte[]> fresh = cache.candidates(slot);
        List<byte[]> out = new ArrayList<>();
        for (String v : order(header, slot, List.copyOf(fresh.keySet()))) {
            out.add(fresh.get(v));
        }
        return out;
    }

    /**
     * The client's read path (#200): the versions {@link #decryptionKeys} would return keys for,
     * in its order, with no key copied. The client then takes them one at a time through {@link
     * #withCandidate}, and in the usual case the first, the version the envelope names, opens it.
     */
    List<String> candidateVersions(EnvelopeHeader header) {
        DekCache.Slot slot = slot(header.context());
        return order(header, slot, cache.freshVersions(slot));
    }

    /**
     * Calls {@code use} with a copy of {@code version}'s key, which this provider erases when
     * {@code use} returns or throws (docs/09 §8.1: a provider that wants its material erased
     * erases it itself). False, without calling {@code use}, when the version has left the cache
     * since {@link #candidateVersions} listed it.
     */
    boolean withCandidate(EnvelopeHeader header, String version, Consumer<byte[]> use) {
        return cache.withKey(new DekCache.Key(slot(header.context()), version), use);
    }

    /** The envelope's version first, then the active one, then the rest in {@code fresh}'s order. */
    private List<String> order(EnvelopeHeader header, DekCache.Slot slot, List<String> fresh) {
        List<String> out = new ArrayList<>(fresh.size());
        for (String v : new String[] {HEX.formatHex(header.keyId()), activeVersion(slot)}) {
            if (v != null && fresh.contains(v) && !out.contains(v)) {
                out.add(v);
            }
        }
        for (String v : fresh) {
            if (!out.contains(v)) {
                out.add(v);
            }
        }
        return out;
    }

    /**
     * For each request, in order: every version the store lists is unwrapped (once, however many
     * callers ask at the same time) and cached, replacing an entry it already had, which restarts
     * that key's age and use budget. Only when the whole list has loaded does the slot change:
     * versions the store no longer lists are evicted and erased, so a version dropped from the
     * store stops decrypting, and the first version listed becomes active for writes. A slot the
     * store lists nothing for is emptied. An index request asks {@link WrappedKeyStore#indexKeys}
     * instead, and the same holds except that no version becomes active (#332).
     *
     * <p><b>On failure</b> the future completes exceptionally. Slots completed before the failure
     * keep their new state. The failing slot keeps its active version and every version it had,
     * so a failed warm never changes which key writes go out under; versions it did unwrap stay
     * cached, as the store listed them as valid.
     *
     * <p><b>Concurrent warms of one slot</b> (#471) run one at a time, from the key-store lookup
     * to the slot's last change, so the slot always ends on the list of the warm that looked it
     * up last, and a warm that read the list before a rotation cannot undo one that read it
     * after. A warm waiting its turn holds its executor thread while it waits; warms of different
     * slots do not wait for each other, unless their slots share one of {@value #WARM_STRIPES}
     * lock stripes.
     */
    @Override
    public CompletableFuture<Void> warm(Collection<KeyRequest> requests) {
        try {
            List<KeyRequest> todo = List.copyOf(requests);
            return CompletableFuture.runAsync(() -> {
                for (KeyRequest r : todo) {
                    warmSlot(r);
                }
            }, warmExecutor);
        } catch (Throwable t) {
            // Throwable, as in DekCache.load: called directly rather than through a client, an
            // executor that rejects the task or throws an Error, or a null collection, still
            // fails the future rather than throwing.
            return CompletableFuture.failedFuture(t);
        }
    }

    private void warmSlot(KeyRequest r) {
        ReentrantLock lock = warmLocks[warmStripe(r)];
        lock.lock();
        try {
            if (r.isIndex()) {
                warmIndexSlot(r);
            } else {
                warmDekSlot(r);
            }
        } finally {
            lock.unlock();
        }
    }

    /** The DEK role's warm. Called holding the slot's stripe of {@link #warmLocks} (#471). */
    private void warmDekSlot(KeyRequest r) {
        DekCache.Slot slot = slot(r);
        List<WrappedKeyStore.WrappedKey> versions = store.keys(r);
        if (versions == null) {
            throw new KeyUnavailableError("the key store returned no list for " + r);
        }
        java.util.Set<String> listed = new java.util.LinkedHashSet<>();
        for (WrappedKeyStore.WrappedKey w : versions) {
            if (w == null || w.keyId() == null || w.keyId().length != KeyMaterial.KEY_ID_LEN
                    || w.blob() == null) {
                throw new KeyUnavailableError("the key store returned a malformed wrapped key"
                        + " for " + r);
            }
            listed.add(HEX.formatHex(w.keyId()));
        }
        for (WrappedKeyStore.WrappedKey w : versions) {
            cache.load(new DekCache.Key(slot, HEX.formatHex(w.keyId())), w.keyId(),
                    () -> wrapper.unwrap(w.blob())).join();
        }
        // #486: the active version is the slot's note, which leaves with its last key; a list
        // of none leaves the slot empty and so with no note.
        cache.retain(slot, listed, listed.isEmpty() ? null : listed.iterator().next());
    }

    /**
     * The index role's warm (#332): every index-key version the store lists for the tenant is
     * unwrapped and cached under its version number, then the slot keeps exactly those. No
     * version is made active: {@link #indexKey} serves the version it is asked for. The list is
     * checked whole before anything is unwrapped. On a failure the slot keeps the versions it
     * listed before; versions this warm did unwrap stay cached, as for a DEK slot. Called holding
     * the slot's stripe of {@link #warmLocks} (#471).
     */
    private void warmIndexSlot(KeyRequest r) {
        DekCache.Slot slot = slot(r);
        List<WrappedKeyStore.WrappedIndexKey> versions = store.indexKeys(r);
        if (versions == null) {
            throw new KeyUnavailableError("the key store returned no index-key list for " + r);
        }
        java.util.Set<Integer> numbers = new java.util.LinkedHashSet<>();
        for (WrappedKeyStore.WrappedIndexKey w : versions) {
            if (w == null || w.blob() == null || w.version() < 1) {
                throw new KeyUnavailableError("the key store returned a malformed wrapped index"
                        + " key for " + r + ": a version must be from 1 to 2^31-1, with a blob"
                        + " (spec §5.6)");
            }
            if (!numbers.add(w.version())) {
                throw new KeyUnavailableError("the key store listed index-key version "
                        + w.version() + " twice for " + r + " (spec §5.6)");
            }
        }
        java.util.Set<String> cached = new java.util.HashSet<>();
        for (WrappedKeyStore.WrappedIndexKey w : versions) {
            String v = indexVersion(w.version());
            cached.add(v);
            // An index key has no key_id (it writes no envelope): the cache keeps an empty one.
            cache.load(new DekCache.Key(slot, v), new byte[0], () -> wrapper.unwrap(w.blob()))
                    .join();
        }
        // #486: the listed versions are the slot's note, set with the retain in one turn of the
        // cache's lock, and gone with the slot's last key.
        cache.retain(slot, java.util.Set.copyOf(cached), java.util.Set.copyOf(numbers));
    }
}
