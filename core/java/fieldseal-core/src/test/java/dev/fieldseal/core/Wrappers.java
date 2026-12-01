package dev.fieldseal.core;

import dev.fieldseal.core.keyprovider.KeyRequest;
import dev.fieldseal.core.keyprovider.WrappedKeyStore;
import dev.fieldseal.core.keyprovider.Wrapper;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/** A counting stand-in KMS for the envelope provider's tests. */
final class Wrappers {

    private Wrappers() {}

    /** "Wraps" by XOR with 0x5A, and counts unwraps. */
    static final class Identity implements Wrapper {
        final AtomicInteger unwraps = new AtomicInteger();
        volatile RuntimeException failWith;
        /** When set, unwrapping exactly this blob fails. */
        volatile byte[] failOnBlob;

        @Override
        public byte[] wrap(byte[] dek) {
            byte[] out = dek.clone();
            for (int i = 0; i < out.length; i++) {
                out[i] ^= 0x5A;
            }
            return out;
        }

        @Override
        public byte[] unwrap(byte[] blob) {
            unwraps.incrementAndGet();
            if (failWith != null) {
                throw failWith;
            }
            if (failOnBlob != null && java.util.Arrays.equals(failOnBlob, blob)) {
                throw new IllegalStateException("kms refused this blob");
            }
            return wrap(blob);
        }
    }

    /**
     * One tenant-agnostic store: by default DEK version 1 active and version 0 still valid, and
     * index-key version 1 alone. Either list can be replaced between warms, and lookups of both
     * are counted.
     */
    static final class Store implements WrappedKeyStore {
        final AtomicInteger lookups = new AtomicInteger();
        final Identity kms;
        final byte[] v2Id = Fixtures.bytes(16, 2);
        final byte[] v1Id = Fixtures.bytes(16, 1);
        final byte[] v0Id = Fixtures.bytes(16, 0);
        final byte[] v2 = Fixtures.bytes(32, 0x32);
        final byte[] v1 = Fixtures.bytes(32, 0x31);
        final byte[] v0 = Fixtures.bytes(32, 0x30);
        final byte[] index = Fixtures.bytes(32, 0x49);
        final byte[] index2 = Fixtures.bytes(32, 0x4A);
        volatile List<WrappedKey> deks;
        volatile List<WrappedIndexKey> indexKeys;

        Store(Identity kms) {
            this.kms = kms;
            this.deks = List.of(version(v1Id, v1), version(v0Id, v0));
            this.indexKeys = List.of(indexVersion(1, index));
        }

        WrappedKey version(byte[] id, byte[] key) {
            return new WrappedKey(id, kms.wrap(key));
        }

        WrappedIndexKey indexVersion(int v, byte[] key) {
            return new WrappedIndexKey(v, kms.wrap(key));
        }

        /** The DEK role only (#332): asked for an index purpose, the warm fails. */
        @Override
        public List<WrappedKey> keys(KeyRequest request) {
            lookups.incrementAndGet();
            if (request.isIndex()) {
                throw new AssertionError("keys() asked for an index purpose: " + request);
            }
            return deks;
        }

        @Override
        public List<WrappedIndexKey> indexKeys(KeyRequest request) {
            lookups.incrementAndGet();
            if (!request.isIndex()) {
                throw new AssertionError("indexKeys() asked for the DEK role: " + request);
            }
            return indexKeys;
        }
    }
}
