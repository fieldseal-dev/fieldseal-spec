package dev.fieldseal.core.keyprovider;

import java.util.Collection;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * The key-provider SPI (spec §8; docs/09 §8.1), which callers implement. The three shipped
 * providers come from {@code dev.fieldseal.core.KeyProviders}.
 *
 * <p><b>No network I/O on the value path.</b> {@link #encryptionKey}, {@link #decryptionKeys} and
 * {@link #indexKey} run inside {@code encrypt}, {@code decrypt}, {@code rotate}, {@code
 * blindIndex} and {@code unindexableMarker}, which spec §11.1 makes synchronous and I/O-free. All
 * fetching belongs in {@link #warm} or in the provider's own background refresh (docs/09 §3.6).
 *
 * <p><b>Ownership (docs/09 §8.1, normative).</b> What these methods return is owned by the
 * provider. The core never writes to it, never erases it, and keeps no reference to it past the
 * call that obtained it. A provider that wants its material erased erases it itself. Returning a
 * fresh copy is the safe default, and is what the shipped providers do.
 *
 * <p><b>Failures.</b> Any exception a provider throws from these three methods reaches the caller
 * as {@code KEY_UNAVAILABLE}, with the provider's exception as its cause. So does returning
 * nothing, an empty key, or a {@code key_id} that is not 16 bytes.
 *
 * <p><b>Index keys (spec §5.6, §8; #332).</b> {@link #indexKey} is abstract on purpose: a provider
 * written to the earlier SPI, which served the tenant index key from {@link #encryptionKey} with
 * no version, does not compile against this one, rather than compiling and serving the wrong key.
 */
public interface KeyProvider {

    /**
     * The key for a write (spec §8): for purpose {@code "encrypt"}, the tenant DEK in its
     * active-for-write version. The core never asks it for an index purpose ({@code
     * "index:<id>"}): the index key comes from {@link #indexKey} (spec §8, #332). A provider may
     * refuse an index purpose, and the shipped ones do, with {@code KEY_UNAVAILABLE}.
     */
    KeyMaterial encryptionKey(KeyRequest request);

    /**
     * Candidate DEKs for a read, in preference order: every currently valid version, active
     * first (spec §8, §5.6). An empty list is {@code KEY_UNAVAILABLE}. Calls here are reads of
     * what the provider holds and never count as uses of a key (docs/09 §8.1).
     */
    List<byte[]> decryptionKeys(EnvelopeHeader header);

    /**
     * The context's scope's tenant index key in exactly {@code version} (spec §5.6, §7.2, §8;
     * #332). {@code request}'s purpose is {@code "index:<id>"} and its {@code rowId} is null;
     * {@code version} is the index declaration's {@code indexKeyVersion}, from 1 to 2³¹ − 1.
     *
     * <p>Never the tenant DEK, never another version, and never a version chosen as the one
     * active for DEK writes: there is no active index-key version (spec §5.6), so promoting or
     * retiring a DEK version must not change what this returns. A scope that does not hold {@code
     * version} is {@code KEY_UNAVAILABLE}; throw {@code KeyUnavailableError}, and never substitute
     * another version. The returned array is the provider's, as above.
     */
    byte[] indexKey(KeyRequest request, int version);

    /**
     * Fetches and caches key material for {@code requests} ahead of the value path (docs/09
     * §3.6). A failure is reported through the future and leaves the provider as it was: it must
     * not poison a cache. The default does nothing, for a provider that holds its keys already.
     */
    default CompletableFuture<Void> warm(Collection<KeyRequest> requests) {
        return CompletableFuture.completedFuture(null);
    }
}
