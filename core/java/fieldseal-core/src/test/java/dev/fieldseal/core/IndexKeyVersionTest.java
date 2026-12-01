package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.COLUMN;
import static dev.fieldseal.core.Fixtures.TABLE;
import static dev.fieldseal.core.Fixtures.TENANT;
import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.ConfigurationError;
import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.internal.blindindex.Idf;
import dev.fieldseal.core.internal.context.CanonicalContext;
import dev.fieldseal.core.internal.context.ContextFields;
import dev.fieldseal.core.internal.kdf.Hkdf;
import dev.fieldseal.core.internal.kdf.KeyDerivation;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * spec §5.6, §7.2, §8 (#332): an index declaration names the version of the tenant index key it
 * derives under, absent meaning 1, and the core obtains that key through {@link
 * KeyProvider#indexKey} in that version only. The static and derived providers serve index-key
 * versions by number and refuse an index purpose on {@code encryptionKey}. The envelope
 * provider's versions are tested in {@link EnvelopeProviderTest}.
 */
class IndexKeyVersionTest {

    private static final String PLAINTEXT = "alice@example.com";
    private static final byte[] INDEX_KEY_2 = Fixtures.bytes(32, 0x44);
    private static final HexFormat HEX = HexFormat.of();

    private static KeyProvider twoVersions() {
        return KeyProviders.staticKeys(Fixtures.DEK, Map.of(1, Fixtures.INDEX_KEY, 2, INDEX_KEY_2),
                Fixtures.KEY_ID);
    }

    private static Fieldseal client(KeyProvider p, IndexDeclaration d) {
        return builder(p).indexes(List.of(d)).build();
    }

    /** The {@code email-eq} index bytes derived independently from {@code tenantIndexKey}. */
    private static byte[] expected(byte[] tenantIndexKey) {
        byte[] key = KeyDerivation.indexKey(tenantIndexKey, CanonicalContext.encodeForIndexKey(
                new ContextFields(0xFF01, TABLE, COLUMN, TENANT, null, "index:email-eq")));
        return Idf.blindIndex(new Idf.Params.HmacSha512(), key,
                PLAINTEXT.getBytes(StandardCharsets.UTF_8), 15, Hkdf::derive);
    }

    private static KeyRequest request(byte[] tenant, String purpose) {
        return new KeyRequest(TABLE, COLUMN, tenant, null, purpose);
    }

    // --- the declaration -------------------------------------------------------------------------

    @Test
    void anAbsentVersionIsOneAndAnExplicitOneIsTheSameIndex() {
        IndexDeclaration absent = Fixtures.emailIndex().build();
        assertNull(absent.indexKeyVersion(), "absent is representable, as for suiteId");
        ValidatedIndex v = Fieldseal.validateIndexDeclaration(absent);
        assertEquals(1, v.indexKeyVersion());
        ValidatedIndex one = Fieldseal.validateIndexDeclaration(
                Fixtures.emailIndex().indexKeyVersion(1).build());
        assertEquals(v, one, "resolved, absent and 1 are the same index");
        assertArrayEquals(client(twoVersions(), absent).blindIndex(PLAINTEXT, ix()),
                client(twoVersions(), Fixtures.emailIndex().indexKeyVersion(1).build())
                        .blindIndex(PLAINTEXT, ix()));
    }

    @Test
    void anExplicitVersionIsAcceptedReflectedAndPartOfEquality() {
        Fieldseal fs = client(twoVersions(), Fixtures.emailIndex().indexKeyVersion(2).build());
        ValidatedIndex v = fs.indexes().get(Fieldseal.indexRegistryKey(TABLE, COLUMN, "email-eq"));
        assertEquals(2, v.indexKeyVersion());
        assertTrue(v.toString().contains("indexKeyVersion=2"), v.toString());
        ValidatedIndex v1 = Fieldseal.validateIndexDeclaration(Fixtures.emailIndex().build());
        assertNotEquals(v1, v, "declarations differing only in key version are different indexes");
        assertNotEquals(v1.hashCode(), v.hashCode());
        IndexDeclaration d2 = Fixtures.emailIndex().indexKeyVersion(2).build();
        assertEquals(2, d2.indexKeyVersion());
        assertNotEquals(Fixtures.emailIndex().build(), d2);
        assertTrue(d2.toString().contains("indexKeyVersion=2"), d2.toString());
        assertEquals(Integer.MAX_VALUE, Fieldseal.validateIndexDeclaration(
                Fixtures.emailIndex().indexKeyVersion(Integer.MAX_VALUE).build())
                .indexKeyVersion(), "2^31 - 1 is the top of the range");
    }

    /**
     * 0 and below are refused when the index is declared. 2^31 and a non-integer cannot be
     * expressed: the member is an {@code Integer} and the builder takes an {@code int}.
     */
    @Test
    void aVersionOutsideTheRangeIsRefusedAtDeclaration() {
        for (int bad : new int[] {0, -1, Integer.MIN_VALUE}) {
            IndexDeclaration d = Fixtures.emailIndex().indexKeyVersion(bad).build();
            ConfigurationError e = assertThrows(ConfigurationError.class,
                    () -> Fieldseal.validateIndexDeclaration(d), String.valueOf(bad));
            assertTrue(e.getMessage().contains("indexKeyVersion"), e.getMessage());
            assertThrows(ConfigurationError.class,
                    () -> client(new Fixtures.SpyProvider(), d), String.valueOf(bad));
        }
    }

    // --- the client's derivation -----------------------------------------------------------------

    @Test
    void aDeclarationNamingVersionTwoDerivesUnderTheVersionTwoKey() {
        byte[] v1 = client(twoVersions(), Fixtures.emailIndex().build()).blindIndex(PLAINTEXT,
                ix());
        byte[] v2 = client(twoVersions(), Fixtures.emailIndex().indexKeyVersion(2).build())
                .blindIndex(PLAINTEXT, ix());
        assertArrayEquals(expected(Fixtures.INDEX_KEY), v1);
        assertArrayEquals(expected(INDEX_KEY_2), v2);
        assertNotEquals(HEX.formatHex(v1), HEX.formatHex(v2));
        Fieldseal marker = client(twoVersions(), Fixtures.emailIndex().indexKeyVersion(2).build());
        assertFalse(Arrays.equals(marker.unindexableMarker(ix()),
                client(twoVersions(), Fixtures.emailIndex().build()).unindexableMarker(ix())),
                "the marker follows the version too");
    }

    /** The client asks indexKey for the declared version; the spy fails if encryptionKey is. */
    @Test
    void theClientAsksIndexKeyForTheDeclaredVersionOnly() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        Fieldseal fs = client(p, Fixtures.emailIndex().build());
        fs.blindIndex(PLAINTEXT, ix());
        fs.blindIndex(PLAINTEXT.getBytes(StandardCharsets.UTF_8), ix());
        fs.unindexableMarker(ix());
        assertEquals(List.of(1, 1, 1), p.indexVersions);
        Fixtures.SpyProvider q = new Fixtures.SpyProvider();
        Fieldseal v2 = client(q, Fixtures.emailIndex().indexKeyVersion(2).build());
        assertThrows(KeyUnavailableError.class, () -> v2.blindIndex(PLAINTEXT, ix()),
                "a provider without the version is KEY_UNAVAILABLE, not another version");
        assertEquals(List.of(2), q.indexVersions);
    }

    @Test
    void aProviderFailureOrEmptyIndexKeyIsKeyUnavailable() {
        IllegalStateException boom = new IllegalStateException("kms down");
        Fixtures.SpyProvider failing = new Fixtures.SpyProvider();
        failing.failWith = boom;
        Fieldseal fs = client(failing, Fixtures.emailIndex().build());
        assertEquals(boom, assertThrows(KeyUnavailableError.class,
                () -> fs.blindIndex(PLAINTEXT, ix())).getCause());
        Fixtures.SpyProvider empty = new Fixtures.SpyProvider() {
            @Override
            public byte[] indexKey(KeyRequest request, int version) {
                return new byte[0];
            }
        };
        assertThrows(KeyUnavailableError.class,
                () -> client(empty, Fixtures.emailIndex().build()).blindIndex(PLAINTEXT, ix()));
    }

    // --- the static provider ---------------------------------------------------------------------

    @Test
    void theStaticProviderServesEachVersionByNumber() {
        KeyProvider p = twoVersions();
        KeyRequest r = request(TENANT, "index:email-eq");
        assertArrayEquals(Fixtures.INDEX_KEY, p.indexKey(r, 1));
        assertArrayEquals(INDEX_KEY_2, p.indexKey(r, 2));
        for (int missing : new int[] {3, 0, -1, Integer.MAX_VALUE}) {
            assertThrows(KeyUnavailableError.class, () -> p.indexKey(r, missing),
                    String.valueOf(missing));
        }
        byte[] copy = p.indexKey(r, 2);
        copy[0] ^= 1;
        assertArrayEquals(INDEX_KEY_2, p.indexKey(r, 2), "a fresh copy per call");
        KeyProvider single = KeyProviders.staticKeys(Fixtures.DEK, Fixtures.INDEX_KEY,
                Fixtures.KEY_ID);
        assertArrayEquals(Fixtures.INDEX_KEY, single.indexKey(r, 1), "the index key is version 1");
        assertThrows(KeyUnavailableError.class, () -> single.indexKey(r, 2));
    }

    @Test
    void theStaticProviderRefusesBadVersions() {
        byte[] dek = Fixtures.DEK;
        byte[] id = Fixtures.KEY_ID;
        Map<Integer, byte[]> withNull = new HashMap<>();
        withNull.put(1, null);
        Map<Integer, byte[]> nullVersion = new HashMap<>();
        nullVersion.put(null, Fixtures.INDEX_KEY);
        List<org.junit.jupiter.api.function.Executable> bad = List.of(
                () -> KeyProviders.staticKeys(dek, Map.of(1, Fixtures.INDEX_KEY,
                        2, Fixtures.INDEX_KEY.clone()), id),
                () -> KeyProviders.staticKeys(dek, Map.of(1, Fixtures.INDEX_KEY, 2, dek.clone()),
                        id),
                () -> KeyProviders.staticKeys(dek, Map.of(0, Fixtures.INDEX_KEY), id),
                () -> KeyProviders.staticKeys(dek, Map.of(-1, Fixtures.INDEX_KEY), id),
                () -> KeyProviders.staticKeys(dek, Map.of(1, new byte[0]), id),
                () -> KeyProviders.staticKeys(dek, withNull, id),
                () -> KeyProviders.staticKeys(dek, nullVersion, id),
                () -> KeyProviders.staticKeys(dek, Map.<Integer, byte[]>of(), id),
                () -> KeyProviders.staticKeys(dek, (Map<Integer, byte[]>) null, id),
                () -> KeyProviders.staticKeys(dek, (byte[]) null, id),
                () -> KeyProviders.staticKeys(dek, Map.of(1, Fixtures.INDEX_KEY), new byte[15]));
        for (var call : bad) {
            assertThrows(ConfigurationError.class, call);
        }
    }

    // --- the derived provider --------------------------------------------------------------------

    /**
     * Version 1 is the index key this provider derived before #332: HKDF-SHA-512(root, salt
     * "fieldseal-derived-index-v1", info 0x01 ‖ tenant), pinned from an independent computation
     * (Python's hmac and hashlib, RFC 5869). Version 2 is HKDF-SHA-512(root, salt
     * "fieldseal-derived-index-version-v1", info u32be(2) ‖ 0x01 ‖ tenant), pinned the same way.
     */
    @Test
    void theDerivedProvidersVersionOneIsUnchangedAndVersionTwoIsItsOwn() {
        KeyProvider p = KeyProviders.derived(Fixtures.bytes(32, 9));
        KeyRequest r = request(TENANT, "index:email-eq");
        byte[] v1 = p.indexKey(r, 1);
        byte[] v2 = p.indexKey(r, 2);
        assertEquals("e62d2d4b1349e1a7087c8452566d7c86add32331bdf027574b20ccc5d05ab8ff",
                HEX.formatHex(v1));
        assertEquals("582effe6ef9b93a81274b78b8d9af4d0c4dc0138c9331b54770c9aa0698eb691",
                HEX.formatHex(v2));
        assertArrayEquals(v1, p.indexKey(r, 1), "stable");
        assertArrayEquals(v2, p.indexKey(request(TENANT, "index:other"), 2),
                "the version is the tenant's, whatever index asks");
        assertFalse(Arrays.equals(v2, p.indexKey(r, 3)));
        assertFalse(Arrays.equals(v2, p.indexKey(request(new byte[] {1}, "index:email-eq"), 2)),
                "per tenant");
        assertFalse(Arrays.equals(p.encryptionKey(request(TENANT, "encrypt")).key(), v1));
        p.indexKey(r, Integer.MAX_VALUE);
        assertThrows(KeyUnavailableError.class, () -> p.indexKey(r, 0));
    }

    // --- every shipped provider ------------------------------------------------------------------

    /** spec §8 (#332): encryptionKey serves "encrypt" only; indexKey serves an index purpose only. */
    @Test
    void theShippedProvidersKeepTheTwoRolesApart() {
        Wrappers.Identity kms = new Wrappers.Identity();
        KeyProvider envelope = KeyProviders.envelope(kms, new Wrappers.Store(kms),
                new CachePolicy(java.time.Duration.ofMinutes(5), 1000, 100));
        // Warmed for the DEK role, so the envelope provider's refusal below can only come from
        // its purpose check: without it, the DEK slot is warm and the refusal would read "no
        // index key has been warmed" instead.
        envelope.warm(List.of(request(TENANT, "encrypt"))).join();
        for (KeyProvider p : List.of(twoVersions(), KeyProviders.derived(Fixtures.bytes(32, 9)),
                envelope)) {
            KeyUnavailableError e = assertThrows(KeyUnavailableError.class,
                    () -> p.encryptionKey(request(TENANT, "index:email-eq")), p.toString());
            assertTrue(e.getMessage().contains("indexKey"), e.getMessage());
            KeyUnavailableError d = assertThrows(KeyUnavailableError.class,
                    () -> p.indexKey(request(TENANT, "encrypt"), 1), p.toString());
            assertTrue(d.getMessage().contains("serves an index purpose"), d.getMessage());
        }
    }

    private static FieldContext ix() {
        return ctx().forIndex("email-eq");
    }
}
