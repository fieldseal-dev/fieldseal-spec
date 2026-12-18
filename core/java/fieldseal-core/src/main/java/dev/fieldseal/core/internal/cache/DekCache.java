package dev.fieldseal.core.internal.cache;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * The DEK cache (spec §5.5; docs/09 §8.3). Unwrapped keys are held here, and only here, between
 * {@code warm} and the value path.
 *
 * <ul>
 *   <li><b>Three limits:</b> max-age and capacity with least-recently-used eviction for every
 *       key, and max-uses (a {@code long}, at most 2³²) for a {@link Role#DEK} key only. An entry
 *       past its age, or a DEK out of uses, is evicted when next touched; a DEK's last permitted
 *       use evicts it immediately.
 *   <li><b>Uses are encryptions.</b> {@link #takeForEncrypt} counts one for a {@link Role#DEK}
 *       key; the read paths, {@link #candidates} and {@link #freshVersions} with {@link
 *       #withKey}, count none (docs/09 §8.1). An {@link
 *       Role#INDEX} key has no use budget at all (docs/09 §8.3, #212): it is never AEAD key
 *       material and draws no nonce, so spec §5.5's ceiling does not reach it. The role is read
 *       from the key, so no caller can forget it. Max-age and capacity apply to both roles. Every
 *       one of these methods marks the keys it looks at recently used.
 *   <li><b>One lock, held per slot's worth of work.</b> Entries are indexed by slot, so a read
 *       or a {@link #retain} touches its own slot's versions and no other tenant's (#192). The
 *       lock is still the whole cache's, so tenants still take turns for it; that falls short
 *       of docs/09 §8.3's "lock-free or fine-grained-locked reads", and docs/27 §5.5 says so.
 *   <li><b>Single-flight.</b> Concurrent {@link #load}s of one key share one unwrap; a failed
 *       load caches nothing and leaves no marker behind, so it cannot poison the cache (docs/09
 *       §3.6). Unwraps run outside the lock, so the value path never waits on another key's
 *       refresh.
 *   <li><b>Erasure.</b> The cache holds its own copy of each key and zeroes it on eviction.
 *       Callers get copies. The cache erases the copy {@link #withKey} hands out once the
 *       caller is done; the copies the other methods return are the caller's. What that
 *       achieves on a JVM is limited, and docs/27 §5.4 says how.
 *   <li><b>A note per slot, bounded by the cache</b> (#486). The owner may leave one note on a
 *       slot at {@link #retain}: the envelope provider's active DEK version, or the index-key
 *       versions its store listed. A note lives exactly as long as its slot holds a key, and
 *       leaves with the slot's last key, whatever evicts it, so there are never more notes than
 *       {@link Limits#capacity} however many tenants are warmed. Kept in the owner's own maps,
 *       those grew with every tenant ever warmed.
 * </ul>
 *
 * <p>Keys are {@link Key}s: a {@link Slot} (provider scope, tenant, role) and a key version.
 */
public final class DekCache {

    /** What a cached key is for (docs/09 §8.3). */
    public enum Role { DEK, INDEX }

    /** Why an entry left the cache. {@code RETIRED}: its store no longer lists it. */
    public enum Cause { AGE, USES, CAPACITY, RETIRED }

    /** One tenant's key for one role, under one provider scope; versions share a slot. */
    public record Slot(String scope, String tenant, Role role) {}

    /**
     * One key version in a slot. {@code version} is, for a {@link Role#DEK} key, the hex of its
     * {@code key_id}; for a {@link Role#INDEX} key, its tenant index-key version (spec §5.6,
     * #332), which is independent of every DEK version and has no {@code key_id}.
     */
    public record Key(Slot slot, String version) {}

    /**
     * The spec §5.5 limits, validated here as preconditions: the public {@code CachePolicy}
     * refuses bad values first, with a configuration error.
     */
    public record Limits(long maxAgeNanos, long maxUses, int capacity) {

        public static final long MAX_USES_BOUND = 1L << 32;

        public Limits {
            if (maxAgeNanos <= 0 || maxUses < 1 || maxUses > MAX_USES_BOUND || capacity < 1) {
                throw new IllegalArgumentException("cache limits outside spec §5.5: maxAge "
                        + maxAgeNanos + " ns, maxUses " + maxUses + ", capacity " + capacity);
            }
        }
    }

    private static final class Entry {
        final byte[] key;
        final byte[] keyId;
        final long loadedAt;
        long uses;

        Entry(byte[] key, byte[] keyId, long loadedAt) {
            this.key = key;
            this.keyId = keyId;
            this.loadedAt = loadedAt;
        }
    }

    private final Limits limits;
    private final LongSupplier clock;
    private final Map<Cause, AtomicLong> evictions = new EnumMap<>(Cause.class);
    private final ConcurrentHashMap<Key, CompletableFuture<Void>> inFlight =
            new ConcurrentHashMap<>();
    /** Access-ordered, so the eldest entry is the least recently used. Guarded by itself. */
    private final LinkedHashMap<Key, Entry> entries = new LinkedHashMap<>(16, 0.75f, true);
    /** The keys of {@link #entries}, by slot, so a slot's work is its own size. Same lock. */
    private final Map<Slot, Set<Key>> bySlot = new HashMap<>();
    /**
     * The owner's note on each slot that holds a key (#486); a slot is a key of {@link #notes}
     * only while it is one of {@link #bySlot}. Written only under the lock, together with {@link
     * #bySlot}, so a note never outlives its slot's last key; read without it, so a note lookup
     * adds no turn for the lock to the value path. A read that races an eviction can see a note
     * whose keys have just gone, as it could already see a key listed that has just gone.
     */
    private final ConcurrentHashMap<Slot, Object> notes = new ConcurrentHashMap<>();
    /** How many keys the last walk of a slot examined. Same lock. For a test only. */
    private int lastWalked;
    /** Copies of key material handed out so far (docs/27 §5.4). */
    private final AtomicLong copies = new AtomicLong();

    public DekCache(Limits limits, LongSupplier nanoClock) {
        this.limits = limits;
        this.clock = nanoClock;
        for (Cause c : Cause.values()) {
            evictions.put(c, new AtomicLong());
        }
    }

    /**
     * Unwraps {@code key} and caches it, replacing any entry it already has, so that a refresh
     * ahead of expiry restarts the key's age and use budget (docs/09 §3.6). A concurrent load of
     * the same key joins the one in flight rather than unwrapping again. The unwrapped array is
     * copied; the copy is the cache's own.
     *
     * @return a future that completes when the key is cached, or with whatever the unwrap threw,
     *     {@code Error}s included: a joiner is never left waiting
     */
    public CompletableFuture<Void> load(Key key, byte[] keyId, Supplier<byte[]> unwrap) {
        CompletableFuture<Void> mine = new CompletableFuture<>();
        CompletableFuture<Void> running = inFlight.putIfAbsent(key, mine);
        if (running != null) {
            return running;
        }
        try {
            byte[] material = unwrap.get();
            if (material == null || material.length == 0) {
                throw new IllegalStateException("the unwrap returned no key material");
            }
            put(key, material.clone(), keyId.clone());
            mine.complete(null);
        } catch (Throwable t) {
            // Throwable, not RuntimeException: an Error, or a checked exception a Wrapper threw
            // sneakily, must still complete the future every concurrent joiner is waiting on.
            mine.completeExceptionally(t);
        } finally {
            inFlight.remove(key, mine);
        }
        return mine;
    }

    /**
     * For the value path's {@code encryption_key} and, for an {@link Role#INDEX} key, its {@code
     * index_key} (#332): copies of the key and its {@code key_id} (empty for an index key). A
     * {@link Role#DEK} key counts one use, an encryption; an {@link Role#INDEX} key counts none
     * (docs/09 §8.3). Empty when the key is not cached, too old, or, for a DEK, out of uses; the
     * last two are evicted and erased.
     */
    public Optional<byte[][]> takeForEncrypt(Key key) {
        synchronized (entries) {
            Entry e = entries.get(key);
            if (e == null || !fresh(key, e)) {
                return Optional.empty();
            }
            byte[][] out = {e.key.clone(), e.keyId.clone()};
            copies.incrementAndGet();
            // The count is its own statement, so no reordering of a condition can make an
            // index-role fetch count (#224 review).
            if (key.slot().role() == Role.DEK) {
                e.uses++;
                if (e.uses >= limits.maxUses()) {
                    evict(key, Cause.USES);
                }
            }
            return Optional.of(out);
        }
    }

    /**
     * For a read: a copy of every fresh key in {@code slot}, by version. Counts no use, but marks
     * each key recently used, so a key that only decrypts is not the first to go at capacity.
     * Touches {@code slot}'s entries only.
     */
    public Map<String, byte[]> candidates(Slot slot) {
        Map<String, byte[]> out = new LinkedHashMap<>();
        synchronized (entries) {
            lastWalked = 0;
            for (Key k : keysOf(slot)) {
                lastWalked++;
                Entry e = entries.get(k);
                if (e != null && fresh(k, e)) {
                    out.put(k.version(), e.key.clone());
                    copies.incrementAndGet();
                }
            }
        }
        return out;
    }

    /**
     * Evicts and erases every entry in {@code slot} whose version is not in {@code versions}: the
     * versions its store no longer lists, which must stop decrypting (docs/09 §8.1, "all
     * currently-valid versions").
     */
    public void retain(Slot slot, Set<String> versions) {
        synchronized (entries) {
            for (Key k : keysOf(slot)) {
                if (!versions.contains(k.version())) {
                    evict(k, Cause.RETIRED);
                }
            }
        }
    }

    /**
     * {@link #retain}, then, in the same turn of the lock, {@code note} becomes {@code slot}'s
     * note (#486). A slot that holds no key afterwards keeps no note, so {@code note} is dropped,
     * and so is a null {@code note}: what the owner would have kept for a slot the cache has
     * emptied is what grew without bound.
     */
    public void retain(Slot slot, Set<String> versions, Object note) {
        synchronized (entries) {
            retain(slot, versions);
            if (note != null && bySlot.containsKey(slot)) {
                notes.put(slot, note);
            } else {
                notes.remove(slot);
            }
        }
    }

    /**
     * {@code slot}'s note from its last {@link #retain}, or null when the slot has none: it was
     * never given one, or every key it held has left the cache since (#486). Takes no lock.
     */
    public Object note(Slot slot) {
        return notes.get(slot);
    }

    /** How many slots hold a note: never more than the slots that hold a key (#486). */
    public int notes() {
        return notes.size();
    }

    /** Evictions so far for {@code cause}, for the metrics docs/09 §8.3 asks for. */
    public long evictions(Cause cause) {
        return evictions.get(cause).get();
    }

    /**
     * For a read that takes its keys one at a time (#200): the versions in {@code slot} that are
     * fresh now, with no key copied, in the slot walk order {@link #candidates} uses. Counts
     * no use, and marks each key recently used, as {@link #candidates} does. Touches {@code
     * slot}'s entries only.
     */
    public List<String> freshVersions(Slot slot) {
        List<String> out = new ArrayList<>();
        synchronized (entries) {
            lastWalked = 0;
            for (Key k : keysOf(slot)) {
                lastWalked++;
                Entry e = entries.get(k);
                if (e != null && fresh(k, e)) {
                    out.add(k.version());
                }
            }
        }
        return out;
    }

    /**
     * For a read that takes its keys one at a time (#200): calls {@code use} with a copy of
     * {@code key}'s material and erases that copy when {@code use} returns or throws. The copy is
     * taken under the lock, so an eviction cannot erase the entry between the freshness check and
     * the copy; {@code use} runs outside it. Counts no use, and marks the key recently used.
     *
     * @return false, without calling {@code use}, when the key is not cached or is too old (and
     *     so evicted now): a key that left after {@link #freshVersions} listed it is skipped,
     *     never read as the zeroes its eviction left
     */
    public boolean withKey(Key key, Consumer<byte[]> use) {
        byte[] copy;
        synchronized (entries) {
            Entry e = entries.get(key);
            if (e == null || !fresh(key, e)) {
                return false;
            }
            copy = e.key.clone();
            copies.incrementAndGet();
        }
        try {
            use.accept(copy);
        } finally {
            Arrays.fill(copy, (byte) 0);
        }
        return true;
    }

    /**
     * Copies of key material the cache has handed out so far: one per {@link #takeForEncrypt}
     * hit, one per key {@link #candidates} returns, and one per {@link #withKey} that found its
     * key. docs/27 §5.4 counts them, and #200's tests read the count.
     */
    public long copies() {
        return copies.get();
    }

    public int size() {
        synchronized (entries) {
            return entries.size();
        }
    }

    /**
     * How many keys the last {@link #candidates} or {@link #freshVersions} examined.
     * Package-private, for a test.
     */
    int lastWalked() {
        synchronized (entries) {
            return lastWalked;
        }
    }

    /**
     * The cache's own array for {@code key}, not a copy, or null. Package-private: it exists so
     * that a test can hold the array across an eviction and see it zeroed.
     */
    byte[] heldArray(Key key) {
        synchronized (entries) {
            Entry e = entries.get(key);
            return e == null ? null : e.key;
        }
    }

    /** Whether {@code e} is within its age; if not, it is evicted. Caller holds the lock. */
    private boolean fresh(Key key, Entry e) {
        if (clock.getAsLong() - e.loadedAt > limits.maxAgeNanos()) {
            evict(key, Cause.AGE);
            return false;
        }
        return true;
    }

    /** A snapshot of {@code slot}'s keys, in no promised order. Caller holds the lock. */
    private List<Key> keysOf(Slot slot) {
        Set<Key> keys = bySlot.get(slot);
        return keys == null ? List.of() : List.copyOf(keys);
    }

    private void put(Key key, byte[] material, byte[] keyId) {
        synchronized (entries) {
            Entry old = entries.put(key, new Entry(material, keyId, clock.getAsLong()));
            if (old != null) {
                Arrays.fill(old.key, (byte) 0);
            } else {
                bySlot.computeIfAbsent(key.slot(), s -> new HashSet<>()).add(key);
            }
            while (entries.size() > limits.capacity()) {
                evict(entries.keySet().iterator().next(), Cause.CAPACITY);
            }
        }
    }

    /** Removes and erases one entry. Caller holds the lock. */
    private void evict(Key key, Cause cause) {
        Entry e = entries.remove(key);
        if (e != null) {
            Set<Key> keys = bySlot.get(key.slot());
            if (keys != null && keys.remove(key) && keys.isEmpty()) {
                bySlot.remove(key.slot());
                // #486: the slot's note leaves with its last key.
                notes.remove(key.slot());
            }
            Arrays.fill(e.key, (byte) 0);
            evictions.get(cause).incrementAndGet();
        }
    }
}
