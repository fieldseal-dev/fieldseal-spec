package dev.fieldseal.core.keyprovider;

import java.util.List;

/**
 * Where the envelope provider finds wrapped keys: the deployment's table of KMS-wrapped DEKs and
 * index keys, per tenant and version. The provider calls it only from {@code warm}, so it may do
 * I/O.
 *
 * <p><b>Two independent version lines (spec §5.6; #332).</b> A tenant's DEK versions, from {@link
 * #keys}, carry a {@code key_id} and have one active-for-write version. Its index-key versions,
 * from {@link #indexKeys}, are numbered, have no active version, and are not tied to any DEK
 * version: promoting or retiring a DEK version leaves every index-key version as it was.
 */
public interface WrappedKeyStore {

    /**
     * Every currently valid version of the tenant DEK {@code request} names, active-for-write
     * first (spec §5.6). Asked for purpose {@code "encrypt"} only: the envelope provider asks
     * {@link #indexKeys} for an index purpose, never this. Empty when the tenant has none.
     *
     * <p><b>An empty list is an answer, not a failure.</b> The envelope provider treats it as
     * "this tenant has no valid keys": it evicts every cached version for the slot and stops
     * writing under it until a later warm lists one. A store that cannot reach its backend MUST
     * throw instead, which fails the warm and leaves the slot as it was.
     */
    List<WrappedKey> keys(KeyRequest request);

    /**
     * Every index-key version the tenant {@code request} names holds (spec §5.6, §8; #332), in no
     * required order: there is no active one. {@code request}'s purpose is {@code
     * "index:<id>"}, but the versions are the tenant's, shared by every index over it. Each
     * version appears once. Empty when the tenant holds none, and by default, for a store that
     * keeps no index keys.
     *
     * <p>As for {@link #keys}, an empty list is an answer: the envelope provider evicts every
     * cached index-key version for the tenant. A store that cannot reach its backend MUST throw.
     */
    default List<WrappedIndexKey> indexKeys(KeyRequest request) {
        return List.of();
    }

    /**
     * One wrapped DEK version. A handle, like {@link KeyMaterial}: {@code equals} compares the
     * arrays by identity, and the core never compares one.
     *
     * @param keyId the 16-byte {@code key_id} envelopes written under it carry
     * @param blob what {@link Wrapper#wrap} produced
     */
    record WrappedKey(byte[] keyId, byte[] blob) {}

    /**
     * One wrapped tenant index-key version (spec §5.6; #332). A handle, like {@link WrappedKey}.
     *
     * @param version the {@code index_key_version} an index declaration names it by, from 1 to
     *     2³¹ − 1
     * @param blob what {@link Wrapper#wrap} produced for that version's key
     */
    record WrappedIndexKey(int version, byte[] blob) {}
}
