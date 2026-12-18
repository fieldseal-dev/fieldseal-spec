package dev.fieldseal.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.internal.cache.DekCache;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

/**
 * #486: what the envelope provider keeps about the slots it has warmed is bounded by its cache's
 * capacity, not by how many tenants it has ever warmed.
 */
class EnvelopeProviderBoundsTest {

    private static final CachePolicy POLICY = new CachePolicy(Duration.ofMinutes(5), 1000, 100);

    private final Wrappers.Identity kms = new Wrappers.Identity();
    private final Wrappers.Store store = new Wrappers.Store(kms);
    private final AtomicLong now = new AtomicLong();

    private static dev.fieldseal.core.keyprovider.KeyRequest tenantRequest(int t,
            String purpose) {
        return new dev.fieldseal.core.keyprovider.KeyRequest(Fixtures.TABLE, Fixtures.COLUMN,
                ("tenant-" + t).getBytes(java.nio.charset.StandardCharsets.US_ASCII), null,
                purpose);
    }

    /**
     * Every map or collection the provider holds in a field of its own, with its size. Read by
     * reflection, so a per-slot map added later is counted without this test naming it (#486,
     * and the warning on #471 against adding another).
     */
    private static java.util.Map<String, Integer> perSlotState(EnvelopeProvider p)
            throws IllegalAccessException {
        java.util.Map<String, Integer> out = new java.util.TreeMap<>();
        for (java.lang.reflect.Field f : EnvelopeProvider.class.getDeclaredFields()) {
            if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) {
                continue;
            }
            f.setAccessible(true);
            Object v = f.get(p);
            if (v instanceof java.util.Map<?, ?> m) {
                out.put(f.getName(), m.size());
            } else if (v instanceof java.util.Collection<?> c) {
                out.put(f.getName(), c.size());
            }
        }
        return out;
    }

    /**
     * #486, as the issue measured it: 2,000 tenants warmed through a cache of capacity 100, for
     * both roles, and then 2,000 more whose store lists no index key. Before the fix the provider
     * kept an active version for every DEK slot and a listed set for every index slot it had
     * ever warmed, so its two maps held 2,000 and 4,000 entries here; now what it keeps about a
     * slot is the cache's note, which leaves with the slot's last key.
     */
    @Test
    void whatTheProviderKeepsPerTenantIsBoundedByItsCache() throws Exception {
        DekCache own = new DekCache(POLICY.toLimits(), now::get);
        var keys = new EnvelopeProvider(kms, store, own, Runnable::run);
        for (int t = 0; t < 2_000; t++) {
            keys.warm(List.of(tenantRequest(t, "encrypt"), tenantRequest(t, "index:email-eq")))
                    .join();
        }
        store.indexKeys = List.of();
        for (int t = 2_000; t < 4_000; t++) {
            keys.warm(List.of(tenantRequest(t, "index:email-eq"))).join();
        }
        int capacity = POLICY.capacity();
        assertTrue(own.size() <= capacity);
        assertTrue(own.notes() <= own.size(), own.notes() + " notes for " + own.size() + " keys");
        perSlotState(keys).forEach((field, size) -> assertTrue(size <= capacity,
                "the provider's " + field + " holds " + size + " entries for a cache of "
                        + capacity));
        // The most recently warmed tenant with both roles listed is still served.
        assertArrayEquals(store.v1Id, keys.encryptionKey(tenantRequest(1_999, "encrypt")).keyId());
        assertArrayEquals(store.index, keys.indexKey(tenantRequest(1_999, "index:email-eq"), 1));
    }

    /**
     * #486: once every key of a slot has left the cache, the provider no longer knows the slot was
     * warmed. The refusal is still {@code KEY_UNAVAILABLE}, names every way a slot can come to
     * hold nothing (eviction by another tenant's warm among them), and a warm serves it again.
     */
    @Test
    void aSlotEmptiedByOtherTenantsIsRefusedAsColdAndWarmsAgain() {
        DekCache own = new DekCache(new CachePolicy(Duration.ofMinutes(5), 1000, 3).toLimits(),
                now::get);
        var keys = new EnvelopeProvider(kms, store, own, Runnable::run);
        var dek = tenantRequest(0, "encrypt");
        var ix = tenantRequest(0, "index:email-eq");
        keys.warm(List.of(dek, ix)).join();
        keys.warm(List.of(tenantRequest(1, "encrypt"), tenantRequest(1, "index:email-eq")))
                .join();
        KeyUnavailableError d = assertThrows(KeyUnavailableError.class,
                () -> keys.encryptionKey(dek));
        assertTrue(d.getMessage().contains("evicted") && d.getMessage().contains("warm()"),
                d.getMessage());
        KeyUnavailableError i = assertThrows(KeyUnavailableError.class,
                () -> keys.indexKey(ix, 1));
        assertTrue(i.getMessage().contains("evicted") && !i.getMessage().contains("budget"),
                "an index key has no budget to have used up: " + i.getMessage());
        keys.warm(List.of(dek)).join();
        assertArrayEquals(store.v1Id, keys.encryptionKey(dek).keyId());
    }
}
