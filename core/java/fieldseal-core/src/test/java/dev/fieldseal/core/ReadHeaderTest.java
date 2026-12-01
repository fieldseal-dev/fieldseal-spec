package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.InvalidArgumentError;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import org.junit.jupiter.api.Test;

/**
 * The header accessor (docs/09 §4, §12; #241), against docs/27 §7's plan. No vector can observe
 * an accessor, so these tests are its whole executable obligation (the G18 pattern). Items 1–9
 * are here; the pinned-vector fixtures for item 1 and item 10, a caller outside the module, are
 * {@code ReadHeaderVectorsTest} in the testing module.
 *
 * <p>Expected values are restated from spec §3.1 and §3.4 (bytes 1–2 and 3–18; the per-suite
 * minimums 111 and 123; the reserved floor 111), never read back from the codec, so a wrong
 * registry row or offset moves only one side.
 */
class ReadHeaderTest {

    private static final List<ReadMode> MODES =
            List.of(ReadMode.STRICT, ReadMode.PERMISSIVE, ReadMode.READONLY);

    private static final byte[] KEY_ID = {0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xAB,
        (byte) 0xCD, (byte) 0xEF, 0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xAB, (byte) 0xCD,
        (byte) 0xEF};

    /** {@code fmt_ver}, {@code suite_id}, the 16-byte {@code key_id}, then zeros to {@code len}. */
    private static byte[] headed(int fmtVer, int suiteId, byte[] keyId, int len) {
        byte[] b = new byte[len];
        byte[] head = new byte[19];
        head[0] = (byte) fmtVer;
        head[1] = (byte) (suiteId >>> 8);
        head[2] = (byte) suiteId;
        System.arraycopy(keyId, 0, head, 3, 16);
        System.arraycopy(head, 0, b, 0, Math.min(len, 19));
        return b;
    }

    /** spec §3.4 row one, restated: the minimum per registered suite, -1 for any other. */
    private static int specMinimum(int suiteId) {
        return switch (suiteId) {
            case 0xFF01 -> 111; // 51 + 12 + 16 + 32
            case 0xFF02 -> 123; // 51 + 24 + 16 + 32
            default -> -1;
        };
    }

    private static void assertReports(int suiteId, byte[] keyId, byte[] value) {
        HeaderFields h = Fieldseal.readHeader(value).orElseThrow(
                () -> new AssertionError("no header for " + value.length + " bytes"));
        assertEquals(suiteId, h.suiteId());
        assertArrayEquals(keyId, h.keyId());
        assertEquals(new HeaderFields(suiteId, keyId), h);
    }

    // ---- 1. Valid envelopes --------------------------------------------------------------

    /**
     * A real {@code 0xFF01} envelope, written by a client whose provider hands out {@link
     * Fixtures#KEY_ID}: the accessor reports that id and suite, as bytes 1–2 and 3–18 hold them.
     */
    @Test
    void anFf01EnvelopeGivesItsSuiteAndKeyId() {
        byte[] env = builder(new Fixtures.SpyProvider()).build()
                .encrypt("x".getBytes(StandardCharsets.UTF_8), ctx());
        assertReports(0xFF01, Fixtures.KEY_ID, env);
        assertEquals(0xFF01, ((env[1] & 0xFF) << 8) | (env[2] & 0xFF));
        assertArrayEquals(Arrays.copyOfRange(env, 3, 19), Fieldseal.readHeader(env)
                .orElseThrow().keyId());
    }

    /**
     * spec §3.4: recognition is the registry's, so a {@code 0xFF02} envelope at its minimum is
     * reported although no client can be configured for that suite (docs/27 §4,
     * {@code unimplemented-registered-suite}).
     */
    @Test
    void anFf02EnvelopeIsReportedThoughNoClientCanAllowIt() {
        assertReports(0xFF02, KEY_ID, headed(1, 0xFF02, KEY_ID, 123));
        assertThrows(dev.fieldseal.core.errors.ConfigurationError.class,
                () -> builder(new Fixtures.SpyProvider()).allowedSuites(java.util.Set.of(0xFF01,
                        0xFF02)).build());
    }

    // ---- 2. Non-envelopes ----------------------------------------------------------------

    @Test
    void nonEnvelopesAreEmpty() {
        List<byte[]> none = new ArrayList<>(List.of(
                new byte[0], new byte[] {1}, new byte[] {1, (byte) 0xFF},
                headed(1, 0xFF01, KEY_ID, 110), // one under 0xFF01's minimum
                headed(1, 0xFF02, KEY_ID, 122), // one under 0xFF02's minimum
                headed(1, 0xFF02, KEY_ID, 111), // 0xFF01's minimum is not 0xFF02's
                headed(1, 0x0001, KEY_ID, 200), // unregistered
                headed(1, 0xFF03, KEY_ID, 200),
                headed(1, 0x0000, KEY_ID, 200),
                headed(1, 0xFFFF, KEY_ID, 200),
                "plain ASCII text that is long enough to be anything at all, if only it had a header"
                        .repeat(2).getBytes(StandardCharsets.US_ASCII)));
        for (int v : new int[] {0x00, 0x03, 0xFF}) {
            none.add(headed(v, 0xFF01, KEY_ID, 111));
            none.add(headed(v, 0xFF01, KEY_ID, 300));
        }
        for (byte[] b : none) {
            assertEquals(Optional.empty(), Fieldseal.readHeader(b), Arrays.toString(
                    Arrays.copyOf(b, Math.min(b.length, 3))) + " at " + b.length);
        }
        // The contrast: exactly at each minimum, with a valid header, is a value.
        assertReports(0xFF01, KEY_ID, headed(1, 0xFF01, KEY_ID, 111));
        assertReports(0xFF02, KEY_ID, headed(1, 0xFF02, KEY_ID, 123));
    }

    // ---- 3. Reserved version -------------------------------------------------------------

    /**
     * {@code fmt_ver 0x02} is not-an-envelope, not {@code UNKNOWN_FORMAT_VERSION}, on both sides
     * of the 111-byte floor. 111 is the case no vector covers (docs/28 J-04); {@code decrypt}
     * refuses the same bytes, which shows they are reserved-version input and not merely short.
     */
    @Test
    void reservedVersionInputIsEmptyAndDoesNotRaise() {
        Fieldseal fs = builder(new Fixtures.SpyProvider()).build();
        for (int len : new int[] {110, 111, 112, 120, 500}) {
            byte[] b = headed(2, 0xFF01, KEY_ID, len);
            assertEquals(Optional.empty(), Fieldseal.readHeader(b), "fmt_ver 0x02 at " + len);
            if (len >= 111) {
                assertEquals("UNKNOWN_FORMAT_VERSION", assertThrows(
                        dev.fieldseal.core.errors.FieldsealError.class,
                        () -> fs.decrypt(b, ctx())).code(), "decrypt at " + len);
            }
        }
    }

    // ---- 4. The invariant, and 5. totality -----------------------------------------------

    /** Lengths around 0–3, 110–112 and 122–124, first bytes from {0, 1, 2, 3, 0xFF}. */
    @Provide
    Arbitrary<byte[]> headerish() {
        Arbitrary<Integer> lengths = Arbitraries.oneOf(
                Arbitraries.of(0, 1, 2, 3, 110, 111, 112, 122, 123, 124),
                Arbitraries.integers().between(0, 300));
        Arbitrary<Integer> first = Arbitraries.of(0x00, 0x01, 0x02, 0x03, 0xFF);
        Arbitrary<Integer> suite = Arbitraries.oneOf(Arbitraries.of(0xFF01, 0xFF02),
                Arbitraries.integers().between(0, 0xFFFF));
        Arbitrary<byte[]> fill = Arbitraries.bytes().array(byte[].class).ofSize(300);
        return Combinators.combine(lengths, first, suite, fill).as((len, v, s, f) -> {
            byte[] b = Arrays.copyOf(f, len);
            if (len > 0) {
                b[0] = (byte) (int) v;
            }
            if (len > 2) {
                b[1] = (byte) (s >>> 8);
                b[2] = (byte) (int) s;
            }
            return b;
        });
    }

    /**
     * docs/09 §4: a value exactly when {@code isCiphertext} is true, never a throw, and, when
     * there is a value, the spec's bytes. {@code isCiphertext} is checked against spec §3.4 too,
     * so the two cannot agree by sharing a bug.
     */
    @Property(tries = 2000)
    void aValueExactlyWhenIsCiphertext(@ForAll("headerish") byte[] b) {
        Fieldseal fs = CLIENT;
        Optional<HeaderFields> h = Fieldseal.readHeader(b);
        boolean recognized = b.length >= 3 && b[0] == 1
                && specMinimum(((b[1] & 0xFF) << 8) | (b[2] & 0xFF)) > 0
                && b.length >= specMinimum(((b[1] & 0xFF) << 8) | (b[2] & 0xFF));
        assertEquals(recognized, fs.isCiphertext(b));
        assertEquals(fs.isCiphertext(b), h.isPresent());
        h.ifPresent(f -> {
            assertEquals(((b[1] & 0xFF) << 8) | (b[2] & 0xFF), f.suiteId());
            assertArrayEquals(Arrays.copyOfRange(b, 3, 19), f.keyId());
        });
    }

    /** Arbitrary bytes, with no shaping at all. */
    @Property(tries = 1000)
    void totalOverArbitraryBytes(@ForAll byte[] b) {
        assertEquals(CLIENT.isCiphertext(b), Fieldseal.readHeader(b).isPresent());
    }

    private static final Fieldseal CLIENT = builder(new Fixtures.SpyProvider()).build();

    /** {@code byte[]} is the one operand type, so null is the one wrong-typed operand. */
    @Test
    void nullIsEmptyAndAgreesWithIsCiphertext() {
        assertEquals(Optional.empty(), Fieldseal.readHeader(null));
        assertEquals(false, CLIENT.isCiphertext(null));
    }

    // ---- 6. No key, no client; 7. allow-list independence --------------------------------

    /**
     * No provider call in any read mode, armed or not, on an envelope, a reserved-version input
     * and a non-envelope; and the same answer whatever mode a coexisting client has. The
     * provider here fails if it is touched, so a call would raise as well as be recorded.
     */
    @Test
    void noKeyNoClientNoReadMode() {
        byte[] env = builder(new Fixtures.SpyProvider()).build()
                .encrypt(new byte[] {1, 2, 3}, ctx());
        byte[][] operands = {env, headed(2, 0xFF01, KEY_ID, 120), new byte[] {1, 2, 3},
            headed(1, 0xFF02, KEY_ID, 123)};
        List<Optional<HeaderFields>> alone = new ArrayList<>();
        for (byte[] b : operands) {
            alone.add(Fieldseal.readHeader(b));
        }
        for (ReadMode mode : MODES) {
            for (boolean armed : new boolean[] {true, false}) {
                Fixtures.SpyProvider p = new Fixtures.SpyProvider();
                p.failWith = new IllegalStateException("the key provider was touched");
                Fieldseal fs = builder(p).readMode(mode).armProvisionalSuites(armed).build();
                for (int i = 0; i < operands.length; i++) {
                    assertEquals(alone.get(i), Fieldseal.readHeader(operands[i]),
                            mode + ", armed " + armed);
                    assertEquals(fs.isCiphertext(operands[i]), alone.get(i).isPresent());
                }
                assertEquals(List.of(), p.calls, mode + ", armed " + armed);
            }
        }
    }

    /**
     * spec §3.4: recognition is independent of the allow-list. The client here allows only
     * {@code 0xFF01}, and its {@code decrypt} refuses the {@code 0xFF02} envelope with {@code
     * SUITE_NOT_ALLOWED}; the accessor reports it.
     */
    @Test
    void anEnvelopeNoClientAllowsIsStillReported() {
        byte[] ff02 = headed(1, 0xFF02, KEY_ID, 123);
        assertEquals("SUITE_NOT_ALLOWED", assertThrows(
                dev.fieldseal.core.errors.FieldsealError.class,
                () -> CLIENT.decrypt(ff02, ctx())).code());
        assertReports(0xFF02, KEY_ID, ff02);
    }

    // ---- 8. No aliasing ------------------------------------------------------------------

    @Test
    void theKeyIdIsACopyBothWays() {
        byte[] env = headed(1, 0xFF01, KEY_ID, 111);
        byte[] before = env.clone();
        HeaderFields h = Fieldseal.readHeader(env).orElseThrow();

        byte[] out = h.keyId();
        Arrays.fill(out, (byte) 0x5A);
        assertArrayEquals(before, env, "writing the returned key id changed the operand");
        assertArrayEquals(KEY_ID, h.keyId(), "writing the returned key id changed the record");
        assertNotSame(h.keyId(), h.keyId());
        assertEquals(h, Fieldseal.readHeader(env).orElseThrow());

        Arrays.fill(env, 3, 19, (byte) 0x77);
        assertArrayEquals(KEY_ID, h.keyId(), "writing the operand changed the returned key id");
    }

    /** The record's own contract: copied in, compared and hashed by content, refused if wrong. */
    @Test
    void headerFieldsIsAValueByContent() {
        byte[] id = KEY_ID.clone();
        HeaderFields h = new HeaderFields(0xFF01, id);
        Arrays.fill(id, (byte) 0);
        assertArrayEquals(KEY_ID, h.keyId(), "the constructor kept the caller's array");

        HeaderFields same = new HeaderFields(0xFF01, KEY_ID.clone());
        assertEquals(same, h);
        assertEquals(same.hashCode(), h.hashCode());
        assertNotEquals(new HeaderFields(0xFF02, KEY_ID), h);
        assertNotEquals(new HeaderFields(0xFF01, new byte[16]), h);
        assertEquals("HeaderFields[suite=0xFF01, key_id=0123456789abcdef0123456789abcdef]",
                h.toString());

        for (Runnable bad : List.<Runnable>of(
                () -> new HeaderFields(0xFF01, null),
                () -> new HeaderFields(0xFF01, new byte[15]),
                () -> new HeaderFields(0xFF01, new byte[17]),
                () -> new HeaderFields(-1, KEY_ID),
                () -> new HeaderFields(0x10000, KEY_ID))) {
            assertEquals("INVALID_ARGUMENT",
                    assertThrows(InvalidArgumentError.class, bad::run).code());
        }
    }

    // ---- 9. Nothing to leak --------------------------------------------------------------

    /**
     * It raises nothing, so this guards a future change: over hostile operands, nothing reaches
     * stdout, stderr or a coexisting client's warning sink.
     */
    @Test
    void nothingIsPrintedOrWarned() {
        List<String> warnings = new ArrayList<>();
        Fieldseal fs = builder(new Fixtures.SpyProvider()).onWarning(warnings::add).build();
        int built = warnings.size();
        PrintStream out = System.out;
        PrintStream err = System.err;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        PrintStream sink = new PrintStream(captured, true, StandardCharsets.UTF_8);
        try {
            System.setOut(sink);
            System.setErr(sink);
            byte[] secretish = "SSN 078-05-1120 in the clear".getBytes(StandardCharsets.UTF_8);
            for (byte[] b : new byte[][] {secretish, headed(2, 0xFF01, KEY_ID, 200),
                headed(1, 0xFF01, KEY_ID, 110), null, new byte[0]}) {
                assertTrue(Fieldseal.readHeader(b).isEmpty());
            }
            assertEquals(fs.isCiphertext(secretish), Fieldseal.readHeader(secretish).isPresent());
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
        assertEquals(0, captured.size(), captured.toString(StandardCharsets.UTF_8));
        assertEquals(built, warnings.size(), "a warning was raised: " + warnings);
    }
}
