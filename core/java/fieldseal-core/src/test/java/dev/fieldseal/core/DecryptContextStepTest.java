package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.COLUMN;
import static dev.fieldseal.core.Fixtures.TABLE;
import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.errors.InvalidArgumentError;
import dev.fieldseal.core.internal.envelope.BufferLimits;
import dev.fieldseal.core.internal.envelope.SyntheticOperand;
import dev.fieldseal.core.internal.registry.Registry;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Where {@code decrypt} refuses a bad field context, and with which code: measured, not read
 * (#279, declare-only part 1; the {@code decrypt-order} key, docs/14 §4). This core checks the
 * context after the allow-list and before key acquisition (docs/27 §4); docs/09 §3.2 leaves the
 * position open (G5), and these tests pin where it is, not where it should be.
 *
 * <p>A bad context, at the decrypt boundary, is a null one or one that names a blind index
 * (spec §6.1: a value is encrypted under purpose {@code "encrypt"} only); both are {@code
 * INVALID_ARGUMENT}. A malformed one (a UUID that is not 16 bytes, an index id outside the §6.1
 * grammar) cannot reach {@code decrypt} at all: {@link FieldContext}'s constructor refuses it. A
 * well-formed context that is not the envelope's passes the step and surfaces later as {@code
 * COMMITMENT_INVALID} ({@code ApiBoundaryOrderTest}).
 */
class DecryptContextStepTest {

    private static final byte[] PLAIN = {'x'};

    private static final List<ReadMode> MODES =
            List.of(ReadMode.STRICT, ReadMode.PERMISSIVE, ReadMode.READONLY);

    /** The two bad contexts a caller can hand {@code decrypt}. */
    private static final FieldContext[] BAD = {null, ctx().forIndex("email-eq")};

    private static byte[] reserved() {
        byte[] r = new byte[111];
        r[0] = 0x02;
        return r;
    }

    /** A recognized 0xFF02 envelope: registered, never on this core's allow-list (G7). */
    private static byte[] ff02() {
        return Arrays.copyOf(SyntheticOperand.header(Registry.FF02),
                (int) BufferLimits.fixedOverhead(Registry.FF02));
    }

    private static FieldsealError expect(String code, Fixtures.SpyProvider p,
            boolean providerReached, Executable call) {
        FieldsealError e = assertThrows(FieldsealError.class, call);
        assertEquals(code, e.code(), e.getMessage());
        assertEquals(providerReached, !p.calls.isEmpty(), "provider reached: " + p.calls);
        p.calls.clear();
        return e;
    }

    /** An envelope this client can open, written by a strict client on the same provider. */
    private static byte[] envelope(Fixtures.SpyProvider p) {
        byte[] env = builder(p).build().encrypt(PLAIN, ctx());
        p.calls.clear();
        return env;
    }

    /**
     * (a) A valid, allow-listed envelope with a context that names an index: INVALID_ARGUMENT in
     * every read mode, before key acquisition, even when the key lookup would itself fail.
     */
    @Test
    void anIndexContextIsInvalidArgumentBeforeKeyAcquisition() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = envelope(p);
            Fieldseal fs = builder(p).readMode(mode).build();
            FieldsealError e = expect("INVALID_ARGUMENT", p, false,
                    () -> fs.decrypt(env, ctx().forIndex("email-eq")));
            assertTrue(e.getMessage().contains("names index"), e.getMessage());
            byte[] otherKeyId = env.clone();
            otherKeyId[3] ^= 1;
            expect("INVALID_ARGUMENT", p, false,
                    () -> fs.decrypt(otherKeyId, ctx().forIndex("email-eq")));
            expect("KEY_UNAVAILABLE", p, true, () -> fs.decrypt(otherKeyId, ctx()));
        }
    }

    /** (b) The same envelope with a null context: INVALID_ARGUMENT in every read mode. */
    @Test
    void aNullContextIsInvalidArgumentBeforeKeyAcquisition() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = envelope(p);
            Fieldseal fs = builder(p).readMode(mode).build();
            FieldsealError e = expect("INVALID_ARGUMENT", p, false, () -> fs.decrypt(env, null));
            assertTrue(e.getMessage().contains("field context is null"), e.getMessage());
        }
    }

    /**
     * (c) Recognition comes before the context. A non-envelope with a bad context is
     * NOT_CIPHERTEXT in strict and returned as-is, the same array, in permissive and readonly;
     * the reserved fmt_ver is UNKNOWN_FORMAT_VERSION and an over-long envelope LENGTH_EXCEEDED in
     * every mode. None reaches the provider.
     */
    @Test
    void recognitionAndTheLengthGuardPrecedeTheContext() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            Fieldseal fs = builder(p).readMode(mode).build();
            for (FieldContext bad : BAD) {
                for (byte[] nonEnvelope : new byte[][] {PLAIN, new byte[0], new byte[110]}) {
                    if (mode == ReadMode.STRICT) {
                        expect("NOT_CIPHERTEXT", p, false, () -> fs.decrypt(nonEnvelope, bad));
                    } else {
                        assertSame(nonEnvelope, fs.decrypt(nonEnvelope, bad), mode + " " + bad);
                        assertEquals(List.of(), p.calls);
                    }
                }
                expect("UNKNOWN_FORMAT_VERSION", p, false, () -> fs.decrypt(reserved(), bad));
                expect("LENGTH_EXCEEDED", p, false, () -> fs.decrypt(SyntheticOperand.strict(
                        BufferLimits.fixedOverhead(Registry.FF01) + (1L << 31),
                        SyntheticOperand.ff01Header()), bad));
            }
        }
    }

    /** (d) A recognized envelope whose suite is not allowed, with a bad context: SUITE_NOT_ALLOWED. */
    @Test
    void theAllowListPrecedesTheContext() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            Fieldseal fs = builder(p).readMode(mode).build();
            for (FieldContext bad : BAD) {
                expect("SUITE_NOT_ALLOWED", p, false, () -> fs.decrypt(ff02(), bad));
            }
        }
    }

    /**
     * A malformed context is refused when it is built, with INVALID_ARGUMENT, so no decrypt call
     * can carry one: the context step sees only null, an index context, or a well-formed value
     * context.
     */
    @Test
    void aMalformedContextIsRefusedWhenItIsBuilt() {
        for (Executable build : List.<Executable>of(
                () -> FieldContext.of(new byte[15], COLUMN),
                () -> FieldContext.of(TABLE, new byte[17]),
                () -> FieldContext.of(null, COLUMN),
                () -> new FieldContext(TABLE, COLUMN, null, null, "Not-In-Grammar"),
                () -> ctx().forIndex(""))) {
            InvalidArgumentError e = assertThrows(InvalidArgumentError.class, build);
            assertEquals("INVALID_ARGUMENT", e.code());
        }
    }
}
