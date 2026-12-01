package dev.fieldseal.core;

import dev.fieldseal.core.errors.ConfigurationError;
import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.internal.cache.DekCache;
import dev.fieldseal.core.internal.kdf.Hkdf;
import dev.fieldseal.core.keyprovider.EnvelopeHeader;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.core.keyprovider.WrappedKeyStore;
import dev.fieldseal.core.keyprovider.Wrapper;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executor;
import java.util.function.LongSupplier;

/**
 * The three key providers spec §8 requires every implementation to ship (docs/09 §8.2).
 *
 * <p>They are built here, in the api package, rather than in {@code keyprovider}: docs/09 §1 lets
 * {@code keyprovider} depend on {@code errors} only, and the derived provider needs {@code kdf}
 * while the envelope provider needs {@code cache}. The api package may depend on everything, so it
 * assembles them, and {@code keyprovider} keeps the SPI (docs/07 §7, 2026-09-25). The envelope
 * provider is built bound to a cache of its own (#192, which revised the 2026-09-25 decision to
 * bind it per client).
 *
 * <p>Each returns a fresh copy of its key material on every call (docs/09 §8.1). Each serves the
 * tenant index key through {@link KeyProvider#indexKey} only, in the version asked for, and
 * refuses an index purpose on {@link KeyProvider#encryptionKey} with {@code KEY_UNAVAILABLE}
 * (spec §5.6, §8; #332).
 */
public final class KeyProviders {

    private KeyProviders() {}

    /**
     * A fixed DEK and a fixed index key under one {@code key_id}. <b>For tests and development
     * only</b> (spec §8): a client built with it warns through its {@code onWarning} hook unless
     * {@code FIELDSEAL_TEST_MODE=1}.
     *
     * <p>Two keys, not one, because spec §8 forbids returning the DEK for an index purpose: the
     * index key is the DEK's sibling (spec §5.2), and they must differ. {@code indexKey} is
     * index-key version 1 (spec §5.6, #332), the version a declaration that names none derives
     * under; asked for any other version, the provider answers {@code KEY_UNAVAILABLE}.
     *
     * @throws ConfigurationError if a key is empty, the keys are equal, or {@code keyId} is not
     *     16 bytes
     */
    public static KeyProvider staticKeys(byte[] dek, byte[] indexKey, byte[] keyId) {
        if (indexKey == null) {
            throw new ConfigurationError("the static provider needs a DEK and an index key");
        }
        return new StaticProvider(dek, Map.of(1, indexKey), keyId);
    }

    /**
     * {@link #staticKeys(byte[], byte[], byte[])} with several tenant index-key versions (spec
     * §5.6, #332), by version number. <b>For tests and development only</b>, as that one is.
     *
     * @param indexKeys at least one version; each version from 1 to 2³¹ − 1, each key non-empty,
     *     none equal to the DEK or to another version's key
     * @throws ConfigurationError if a key is empty or null, a version is below 1, two keys are
     *     equal, an index key equals the DEK, or {@code keyId} is not 16 bytes
     */
    public static KeyProvider staticKeys(byte[] dek, Map<Integer, byte[]> indexKeys,
            byte[] keyId) {
        return new StaticProvider(dek, indexKeys, keyId);
    }

    /**
     * Keys derived per tenant from one root secret, by HKDF-SHA-512 (spec §8: "an approved KDF";
     * docs/09 §8.2). The DEK, the index key and the {@code key_id} each take their own salt, so
     * the index key is a sibling of the DEK and never equal to it (spec §5.2). No I/O. There is
     * one DEK version per tenant; rotating the root secret is a new provider.
     *
     * <p>Every index-key version from 1 to 2³¹ − 1 exists (spec §5.6, #332), since the provider
     * holds the root. Version 1 is the index key this provider derived before #332, byte for
     * byte. Version 2 and above are derived from the root under a salt of their own with {@code
     * u32be(version) ‖ scope} as the info, never from version 1's key (spec §5.4).
     *
     * @throws ConfigurationError if {@code rootSecret} is shorter than 32 bytes
     */
    public static KeyProvider derived(byte[] rootSecret) {
        return new DerivedProvider(rootSecret);
    }

    /**
     * KMS-wrapped keys, the production path (spec §8). {@code store} lists each tenant's
     * wrapped keys and {@code wrapper} unwraps them, both from {@code warm} only, on the shared
     * default warm pool. The value path reads this provider's DEK cache, built from {@code policy},
     * and never waits on the KMS: a key that was not warmed, or has aged out or, for a DEK, used
     * up its budget, is {@code KEY_UNAVAILABLE} until the next {@code warm}. That is the
     * fail-closed degradation mode (spec §8.1). {@code maxUses} bounds encryptions under a DEK
     * only: an index key has no use budget, since it is never AEAD key material (docs/09 §8.3),
     * so blind-index traffic needs no allowance in it.
     *
     * <p>Each {@code warm} of a slot refreshes every version the store lists, evicts the versions it
     * no longer lists, and makes the first listed version active for writes, in that order and only
     * once the whole list has loaded. A failed warm never changes which key writes go out under,
     * and a version dropped from the store stops decrypting at the next successful warm of its
     * slot.
     *
     * <p><b>Index keys</b> (spec §5.6, §8; #332) come from {@link WrappedKeyStore#indexKeys},
     * never from {@link WrappedKeyStore#keys}, and their versions are independent of the DEK's:
     * promoting a DEK version changes no index key. A {@code warm} of an index request loads and
     * refreshes every index-key version the store lists for the tenant and evicts the ones it no
     * longer lists, once the whole list has loaded. There is no active index-key version: {@code
     * indexKey(request, v)} serves version {@code v} from the cache or is {@code
     * KEY_UNAVAILABLE}, naming whether the store listed no such version or it was not warmed.
     *
     * <p><b>The cache belongs to the provider</b> (#192). Every client built with this provider
     * shares it, as docs/09 §8.3 keys the cache by provider scope: a key is unwrapped once
     * however many clients use it, a DEK's max-uses budget counts every client's encryptions, and
     * its capacity is shared too, so one client's warms can evict another client's keys. Size
     * {@code capacity} for every tenant the sharing clients serve. A client that needs a cache of
     * its own is built with a provider of its own. Called directly, the provider works as it does
     * inside a client.
     *
     * @throws ConfigurationError if any argument is null: the cache limits are security parameters
     *     with no default (spec §5.5)
     */
    public static KeyProvider envelope(Wrapper wrapper, WrappedKeyStore store, CachePolicy policy) {
        return envelopeWithClock(wrapper, store, policy, EnvelopeProvider.WARM_POOL,
                System::nanoTime);
    }

    /**
     * {@link #envelope(Wrapper, WrappedKeyStore, CachePolicy)}, with {@code warm}'s key-store and
     * KMS calls, which block, run on {@code warmExecutor} rather than the shared default pool of
     * four daemon threads. Pass one to size it or to isolate this provider. A same-thread executor
     * ({@code Runnable::run}) makes {@code warm} block its caller until the keys are loaded; its
     * failures still arrive through the returned future. Null is refused rather than taken as the
     * default: a null executor is more likely a caller's bug than a request for the shared pool.
     *
     * @throws ConfigurationError if any argument is null
     */
    public static KeyProvider envelope(Wrapper wrapper, WrappedKeyStore store, CachePolicy policy,
            Executor warmExecutor) {
        return envelopeWithClock(wrapper, store, policy, warmExecutor, System::nanoTime);
    }

    /** Test seam: the cache's clock. */
    static KeyProvider envelopeWithClock(Wrapper wrapper, WrappedKeyStore store,
            CachePolicy policy, Executor warmExecutor, LongSupplier nanoClock) {
        if (wrapper == null || store == null) {
            throw new ConfigurationError("the envelope provider needs a Wrapper and a"
                    + " WrappedKeyStore");
        }
        if (policy == null) {
            throw new ConfigurationError("the envelope provider needs a CachePolicy: max-age,"
                    + " max-uses and capacity are security parameters with no default (spec §5.5)");
        }
        if (warmExecutor == null) {
            throw new ConfigurationError("the envelope provider's warmExecutor may not be null;"
                    + " use the three-argument envelope() for the default");
        }
        if (nanoClock == null) {
            throw new ConfigurationError("the envelope provider's cache needs a clock");
        }
        return new EnvelopeProvider(wrapper, store, new DekCache(policy.toLimits(), nanoClock),
                warmExecutor);
    }

    static final class StaticProvider implements KeyProvider {
        private final byte[] dek;
        private final Map<Integer, byte[]> indexKeys;
        private final byte[] keyId;

        StaticProvider(byte[] dek, Map<Integer, byte[]> indexKeys, byte[] keyId) {
            if (dek == null || dek.length == 0 || indexKeys == null || indexKeys.isEmpty()) {
                throw new ConfigurationError("the static provider needs a DEK and an index key");
            }
            Map<Integer, byte[]> copies = new TreeMap<>();
            for (Map.Entry<Integer, byte[]> e : indexKeys.entrySet()) {
                Integer version = e.getKey();
                byte[] key = e.getValue();
                if (version == null || version < 1) {
                    throw new ConfigurationError("an index-key version must be from 1 to 2^31-1,"
                            + " got " + version + " (spec §5.6)");
                }
                if (key == null || key.length == 0) {
                    throw new ConfigurationError("the static provider needs a DEK and an index"
                            + " key; index-key version " + version + " is empty");
                }
                if (Arrays.equals(dek, key)) {
                    throw new ConfigurationError("the index key must differ from the DEK (spec §8,"
                            + " §5.2); index-key version " + version + " does not");
                }
                for (Map.Entry<Integer, byte[]> seen : copies.entrySet()) {
                    if (Arrays.equals(seen.getValue(), key)) {
                        throw new ConfigurationError("index-key versions " + seen.getKey()
                                + " and " + version + " are the same key: each version is"
                                + " generated fresh (spec §5.6)");
                    }
                }
                copies.put(version, key.clone());
            }
            if (keyId == null || keyId.length != KeyMaterial.KEY_ID_LEN) {
                throw new ConfigurationError("keyId must be 16 bytes (spec §3.1)");
            }
            this.dek = dek.clone();
            this.indexKeys = copies;
            this.keyId = keyId.clone();
        }

        @Override
        public KeyMaterial encryptionKey(KeyRequest request) {
            refuseIndexPurpose(request);
            return new KeyMaterial(dek.clone(), keyId.clone());
        }

        @Override
        public List<byte[]> decryptionKeys(EnvelopeHeader header) {
            return Arrays.equals(header.keyId(), keyId) ? List.of(dek.clone()) : List.of();
        }

        @Override
        public byte[] indexKey(KeyRequest request, int version) {
            requireIndexPurpose(request);
            byte[] key = indexKeys.get(version);
            if (key == null) {
                throw new KeyUnavailableError("the static provider holds no index key version "
                        + version + " (it holds " + indexKeys.keySet() + "; spec §5.6)");
            }
            return key.clone();
        }
    }

    static final class DerivedProvider implements KeyProvider {
        static final int MIN_ROOT = 32;
        private static final byte[] DEK_SALT = ascii("fieldseal-derived-dek-v1");
        private static final byte[] INDEX_SALT = ascii("fieldseal-derived-index-v1");
        /**
         * Index-key versions from 2 (#332): a salt of their own, so no version 2 or above can
         * coincide with version 1's derivation, which keeps {@link #INDEX_SALT} and its bytes.
         */
        private static final byte[] INDEX_VERSION_SALT =
                ascii("fieldseal-derived-index-version-v1");
        private static final byte[] KEY_ID_SALT = ascii("fieldseal-derived-key-id-v1");
        private final byte[] root;

        DerivedProvider(byte[] rootSecret) {
            if (rootSecret == null || rootSecret.length < MIN_ROOT) {
                throw new ConfigurationError("the derived provider's root secret must be at"
                        + " least " + MIN_ROOT + " bytes");
            }
            this.root = rootSecret.clone();
        }

        /** {@code 0x00} for no tenant, {@code 0x01 ‖ tenant} otherwise: injective. */
        private static byte[] scope(byte[] tenant) {
            if (tenant == null) {
                return new byte[] {0};
            }
            byte[] s = new byte[tenant.length + 1];
            s[0] = 1;
            System.arraycopy(tenant, 0, s, 1, tenant.length);
            return s;
        }

        private byte[] keyId(byte[] scope) {
            return Hkdf.derive(root, KEY_ID_SALT.clone(), scope, KeyMaterial.KEY_ID_LEN);
        }

        @Override
        public KeyMaterial encryptionKey(KeyRequest request) {
            refuseIndexPurpose(request);
            byte[] scope = scope(request.tenantId());
            return new KeyMaterial(Hkdf.derive(root, DEK_SALT.clone(), scope, 32), keyId(scope));
        }

        /**
         * Version 1: {@code HKDF(root, INDEX_SALT, scope)}, the bytes this provider served before
         * #332. Version {@code v >= 2}: {@code HKDF(root, INDEX_VERSION_SALT, u32be(v) ‖ scope)}.
         * The version is a fixed-width prefix, so the info stays injective in (version, scope).
         */
        @Override
        public byte[] indexKey(KeyRequest request, int version) {
            requireIndexPurpose(request);
            if (version < 1) {
                throw new KeyUnavailableError("index-key version " + version + " is outside"
                        + " 1..2^31-1 (spec §5.6)");
            }
            byte[] scope = scope(request.tenantId());
            if (version == 1) {
                return Hkdf.derive(root, INDEX_SALT.clone(), scope, 32);
            }
            byte[] info = new byte[4 + scope.length];
            info[0] = (byte) (version >>> 24);
            info[1] = (byte) (version >>> 16);
            info[2] = (byte) (version >>> 8);
            info[3] = (byte) version;
            System.arraycopy(scope, 0, info, 4, scope.length);
            return Hkdf.derive(root, INDEX_VERSION_SALT.clone(), info, 32);
        }

        @Override
        public List<byte[]> decryptionKeys(EnvelopeHeader header) {
            byte[] scope = scope(header.context().tenantId());
            if (!Arrays.equals(keyId(scope), header.keyId())) {
                return List.of();
            }
            return List.of(Hkdf.derive(root, DEK_SALT.clone(), scope, 32));
        }
    }

    /**
     * spec §8 (#332): the core asks {@code encryptionKey} for {@code "encrypt"} only, and a
     * provider may refuse an index purpose. The shipped ones do, so that a caller still on the
     * earlier interface fails loudly rather than being handed a key of the wrong role.
     */
    static void refuseIndexPurpose(KeyRequest request) {
        if (request.isIndex()) {
            throw new KeyUnavailableError("encryptionKey serves the DEK, for purpose \"encrypt\","
                    + " only; the index key for " + request + " comes from indexKey(request,"
                    + " version) (spec §8, #332)");
        }
    }

    /** {@code indexKey} serves an index purpose only (spec §8): never the DEK's role. */
    static void requireIndexPurpose(KeyRequest request) {
        if (!request.isIndex()) {
            throw new KeyUnavailableError("indexKey serves an index purpose (\"index:<id>\")"
                    + " only; " + request + " asks for the DEK's (spec §8, #332)");
        }
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }
}
