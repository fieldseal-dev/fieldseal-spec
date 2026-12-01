package dev.fieldseal.core;

import dev.fieldseal.core.errors.InvalidArgumentError;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * What {@link Fieldseal#readHeader} reports (docs/09 §4, §12; #241): an envelope's {@code
 * suite_id} and {@code key_id}, read from its first 19 bytes (spec §3.1). Nothing else: no {@code
 * fmt_ver}, which is always {@code 0x01} when there is a value, no {@code msg_seed}, no nonce and
 * no offsets. It is not the provider SPI's {@link dev.fieldseal.core.keyprovider.EnvelopeHeader},
 * which carries a decrypt call's context as well.
 *
 * <p><b>Unauthenticated.</b> These are the bytes as stored. Only a {@code decrypt} of the same
 * bytes that succeeds verifies them ({@code key_id} enters the record-key salt and the AAD, and
 * {@code suite_id} the canonical context), so a caller uses them to classify and count, never as
 * evidence that a value is sound.
 *
 * <p><b>No aliasing</b> (docs/09 §4). The constructor copies {@code keyId} in and {@link #keyId()}
 * copies it out, so neither the operand nor this record changes when the other's array is
 * written. Equality, the hash and the string form are by the key id's content, not by the
 * array's identity, which is what a record with an array component would otherwise give.
 *
 * @param suiteId the big-endian u16 at bytes 1–2
 * @param keyId the 16 bytes at 3–18, opaque to the core
 */
public record HeaderFields(int suiteId, byte[] keyId) {

    /** spec §3.1: {@code key_id} is 16 bytes. */
    private static final int KEY_ID_LEN = 16;

    /**
     * @throws InvalidArgumentError if {@code suiteId} is not a u16, or {@code keyId} is null or
     *     not 16 bytes
     */
    public HeaderFields {
        if (suiteId < 0 || suiteId > 0xFFFF) {
            throw new InvalidArgumentError("suite_id is a u16: " + suiteId);
        }
        if (keyId == null || keyId.length != KEY_ID_LEN) {
            throw new InvalidArgumentError("key_id is 16 bytes");
        }
        keyId = keyId.clone();
    }

    /** A copy: writing to it changes neither this record nor anything the core holds. */
    @Override
    public byte[] keyId() {
        return keyId.clone();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof HeaderFields h && suiteId == h.suiteId
                && Arrays.equals(keyId, h.keyId);
    }

    @Override
    public int hashCode() {
        return 31 * suiteId + Arrays.hashCode(keyId);
    }

    @Override
    public String toString() {
        return String.format("HeaderFields[suite=0x%04X, key_id=%s]", suiteId,
                HexFormat.of().formatHex(keyId));
    }
}
