package dev.fieldseal.core.testing;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import java.util.Arrays;
import java.util.Optional;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * docs/27 §7 item 6's first half, "works with no client constructed" (docs/09 §4; #241, from the
 * #364 review): {@code ReadHeaderTest} builds a client at class initialization, so the accessor is
 * never called there in a JVM that has none. The {@code freshJvmTest} task forks a process per
 * class, so this class runs in a JVM where nothing has built a {@code Fieldseal} client. Nothing
 * here may build one, or call {@link FieldsealTesting}, before the calls below.
 *
 * <p>Expected values are restated from spec §3.1 (bytes 1–2 and 3–18) and §3.4 (the {@code 0xFF01}
 * minimum of 111 bytes; the reserved floor of 111 for {@code fmt_ver 0x02}).
 */
@Tag("fresh")
class FreshJvmReadHeaderTest {

    @Test
    void readHeaderAnswersInAJvmThatNeverBuiltAClient() {
        byte[] keyId = new byte[16];
        for (int i = 0; i < keyId.length; i++) {
            keyId[i] = (byte) (0xA0 + i);
        }
        byte[] envelope = new byte[111];
        envelope[0] = 0x01;
        envelope[1] = (byte) 0xFF;
        envelope[2] = 0x01;
        System.arraycopy(keyId, 0, envelope, 3, 16);

        Optional<HeaderFields> h = Fieldseal.readHeader(envelope);
        assertTrue(h.isPresent(), "a complete 0xFF01 header at the suite minimum is an envelope");
        assertEquals(0xFF01, h.get().suiteId());
        assertArrayEquals(keyId, h.get().keyId());

        byte[] short1 = Arrays.copyOf(envelope, 110);
        assertEquals(Optional.empty(), Fieldseal.readHeader(short1), "one byte under the minimum");

        byte[] reserved = envelope.clone();
        reserved[0] = 0x02;
        assertEquals(Optional.empty(), Fieldseal.readHeader(reserved), "reserved version, 111 B");

        assertEquals(Optional.empty(), Fieldseal.readHeader(null));
    }
}
