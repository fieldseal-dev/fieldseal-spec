package dev.fieldseal.hibernate;

import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;

/**
 * The two things the backfill frontend takes from the JDK's security providers: the SHA-256 of
 * its configuration document, and a random run id.
 *
 * <p>The one file under {@code src/main} that imports from the JDK's security package or draws a
 * random UUID, and it holds nothing else. {@code tools/backfill/PROCEDURE.md} §4 calls the
 * configuration hash a change detector over public configuration, not cryptographic code in
 * AD-1's sense (spec §11.3). The run id is minted here too, so that this is the only file under
 * the exclusion (docs/29 §11.2, the AD-1 paragraph). CI's AD-1 grep skips this file by name and
 * checks that it stays this small: one import from that package, of {@code MessageDigest}, and
 * two methods.
 */
final class BackfillConfigHash {
    private BackfillConfigHash() {}

    /** {@code PROCEDURE.md} §4's {@code config_hash}: the SHA-256 of {@code data}, lowercase hex. */
    static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            // Every JDK provides SHA-256 (MessageDigest's own documentation requires it).
            throw new IllegalStateException("this JDK provides no SHA-256", e);
        }
    }

    /** A new run id: a random (version 4) UUID, in its canonical lowercase form. */
    static String newRunId() {
        return UUID.randomUUID().toString();
    }
}
