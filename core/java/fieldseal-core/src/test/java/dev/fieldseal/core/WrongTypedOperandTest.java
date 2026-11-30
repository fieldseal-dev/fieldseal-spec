package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.IndexDeclaration.OnUnindexable;
import dev.fieldseal.core.IndexDeclaration.ReviewedOverride;
import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.errors.InvalidArgumentError;
import dev.fieldseal.core.internal.envelope.EnvelopeCodec;
import dev.fieldseal.core.internal.envelope.Operand;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The {@code wrong-typed-operand} pin (docs/14 §4; docs/09 §3.1–3.5; #254 to-do 3), which the
 * conformance report runs. In this binding bytes are a non-null {@code byte[]}, and text for
 * {@code blindIndex} is a {@code String} (docs/27 §4), so the one wrong-typed operand the type
 * system lets through is {@code null}:
 *
 * <ul>
 *   <li>{@code encrypt}, {@code decrypt}, {@code rotate} and {@code blindIndex} refuse it with
 *       {@code INVALID_ARGUMENT} in every read mode, without reaching the key provider;
 *   <li>configuration first: on {@code encrypt} and {@code rotate}, {@code MODE_VIOLATION} and
 *       then {@code SUITE_PROVISIONAL} precede it; {@code decrypt} has no such gate, so it is
 *       first there; on {@code blindIndex} it precedes the context and the declaration;
 *   <li>{@code on_unindexable = bucket} never files it under the marker;
 *   <li>{@code isCiphertext(null)} is {@code false} and does not throw (docs/09 §3.4);
 *   <li>{@code rotate(null)} is {@code INVALID_ARGUMENT}, not {@code NOT_CIPHERTEXT}: outside spec
 *       §11.1's bytes domain, not non-envelope input (docs/09 §3.5, a reading).
 * </ul>
 */
class WrongTypedOperandTest {

    private static final ReviewedOverride REVIEWED =
            new ReviewedOverride("a reviewed reason", "security", LocalDate.of(2026, 11, 29));

    private static final List<ReadMode> MODES =
            List.of(ReadMode.STRICT, ReadMode.PERMISSIVE, ReadMode.READONLY);

    /** Asserts {@code code}, that the message names {@code operand}, and no provider call. */
    private static void expect(String code, String named, Fixtures.SpyProvider p,
            Executable call) {
        FieldsealError e = assertThrows(FieldsealError.class, call);
        assertEquals(code, e.code(), e.getMessage());
        if (named != null) {
            assertTrue(e.getMessage().contains(named), "names " + named + ": " + e.getMessage());
        }
        assertEquals(List.of(), p.calls, "the provider was reached");
    }

    /**
     * docs/09 §3.4: the predicate never raises, and a null answers false. Through the public
     * client in every read mode, armed and unarmed (neither gates it), and through the codec.
     */
    @Test
    void isCiphertextOfNullIsFalseAndNeverThrows() {
        for (ReadMode mode : MODES) {
            for (boolean armed : new boolean[] {true, false}) {
                Fixtures.SpyProvider p = new Fixtures.SpyProvider();
                Fieldseal fs = builder(p).readMode(mode).armProvisionalSuites(armed).build();
                assertFalse(fs.isCiphertext(null), mode + ", armed " + armed);
                assertEquals(List.of(), p.calls);
            }
        }
        assertFalse(EnvelopeCodec.isCiphertext(null));
    }

    /**
     * The fix above is the predicate's alone: the length seam still refuses a null for the
     * operations, and the public operations still refuse it before the seam is built.
     */
    @Test
    void theOperandSeamStillRefusesNull() {
        InvalidArgumentError e = assertThrows(InvalidArgumentError.class, () -> Operand.of(null));
        assertEquals("INVALID_ARGUMENT", e.code());
    }

    /**
     * A null operand with a valid context, in every read mode: INVALID_ARGUMENT on all four
     * operations, except that readonly's MODE_VIOLATION precedes it on encrypt and rotate. The
     * message names the operand, so it is the operand step that refused, not a later one.
     */
    @Test
    void nullIsInvalidArgumentOnEveryOperationInEveryReadMode() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            Fieldseal fs = builder(p).readMode(mode).indexes(List.of(Fixtures.emailIndex().build()))
                    .build();
            FieldContext ix = ctx().forIndex("email-eq");
            String write = mode == ReadMode.READONLY ? "MODE_VIOLATION" : "INVALID_ARGUMENT";
            boolean ro = mode == ReadMode.READONLY;
            expect(write, ro ? null : "plaintext is null", p,
                    () -> fs.encrypt((byte[]) null, ctx()));
            expect(write, ro ? null : "envelope is null", p,
                    () -> fs.rotate((byte[]) null, ctx()));
            expect("INVALID_ARGUMENT", "envelope is null", p,
                    () -> fs.decrypt((byte[]) null, ctx()));
            expect("INVALID_ARGUMENT", "value to index is null", p,
                    () -> fs.blindIndex((String) null, ix));
            expect("INVALID_ARGUMENT", "value to index is null", p,
                    () -> fs.blindIndex((byte[]) null, ix));
        }
    }

    /**
     * Configuration first (docs/09 §3.1, D-04): on encrypt and rotate a null operand is answered
     * by MODE_VIOLATION in readonly and by SUITE_PROVISIONAL when unarmed, whatever the context;
     * decrypt and blindIndex have neither gate, so the operand is first there, ahead even of a
     * null context.
     */
    @Test
    void configurationRefusalsPrecedeTheOperandAndTheOperandPrecedesTheContext() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        Fieldseal readonlyUnarmed = builder(p).readMode(ReadMode.READONLY)
                .armProvisionalSuites(false).indexes(List.of(Fixtures.emailIndex().build()))
                .build();
        Fieldseal unarmed = builder(p).armProvisionalSuites(false).build();
        Fieldseal fs = builder(p).build();

        for (FieldContext c : new FieldContext[] {null, ctx()}) {
            expect("MODE_VIOLATION", null, p, () -> readonlyUnarmed.encrypt((byte[]) null, c));
            expect("MODE_VIOLATION", null, p, () -> readonlyUnarmed.rotate((byte[]) null, c));
            expect("SUITE_PROVISIONAL", null, p, () -> unarmed.encrypt((byte[]) null, c));
            expect("SUITE_PROVISIONAL", null, p, () -> unarmed.rotate((byte[]) null, c));
        }
        expect("INVALID_ARGUMENT", "plaintext is null", p, () -> fs.encrypt((byte[]) null, null));
        expect("INVALID_ARGUMENT", "envelope is null", p, () -> fs.rotate((byte[]) null, null));
        for (Fieldseal any : new Fieldseal[] {readonlyUnarmed, unarmed, fs}) {
            expect("INVALID_ARGUMENT", "envelope is null", p,
                    () -> any.decrypt((byte[]) null, null));
        }
        expect("INVALID_ARGUMENT", "value to index is null", p,
                () -> readonlyUnarmed.blindIndex((String) null, null));
        expect("INVALID_ARGUMENT", "value to index is null", p,
                () -> readonlyUnarmed.blindIndex((byte[]) null, ctx().forIndex("undeclared")));
    }

    /**
     * docs/09 §3.3: on_unindexable = bucket catches what the normalizer refuses, never a null.
     * The control: the same index does bucket a refused value.
     */
    @Test
    void bucketNeverCatchesANull() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            Fieldseal fs = builder(p).readMode(mode).indexes(List.of(Fixtures.emailIndex()
                    .onUnindexable(OnUnindexable.BUCKET).unindexableOverride(REVIEWED).build()))
                    .build();
            FieldContext ix = ctx().forIndex("email-eq");
            expect("INVALID_ARGUMENT", "value to index is null", p,
                    () -> fs.blindIndex((String) null, ix));
            expect("INVALID_ARGUMENT", "value to index is null", p,
                    () -> fs.blindIndex((byte[]) null, ix));
            assertArrayEquals(fs.unindexableMarker(ix), fs.blindIndex("a͸", ix),
                    "the control: a refused value is bucketed");
        }
    }

    /**
     * docs/09 §3.5's reading of spec §11.1: rotate(null) is outside the bytes domain, so
     * INVALID_ARGUMENT, while bytes that are not an envelope stay NOT_CIPHERTEXT in every mode
     * that may rotate.
     */
    @Test
    void rotateOfNullIsOutsideTheDomainNotNonEnvelopeInput() {
        for (ReadMode mode : List.of(ReadMode.STRICT, ReadMode.PERMISSIVE)) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            Fieldseal fs = builder(p).readMode(mode).build();
            expect("INVALID_ARGUMENT", "envelope is null", p,
                    () -> fs.rotate((byte[]) null, ctx()));
            expect("NOT_CIPHERTEXT", null, p, () -> fs.rotate(new byte[] {'x'}, ctx()));
            expect("NOT_CIPHERTEXT", null, p, () -> fs.rotate(new byte[0], ctx()));
        }
    }
}
