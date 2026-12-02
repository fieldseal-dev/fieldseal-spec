package dev.fieldseal.core.harness;

import static dev.fieldseal.core.capabilities.SuiteFiles.files;
import static dev.fieldseal.core.capabilities.SuiteFiles.hex;
import static dev.fieldseal.core.capabilities.SuiteFiles.slug;
import static dev.fieldseal.core.capabilities.SuiteFiles.vectors;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.HeaderFields;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * The header accessor (docs/09 §4; #241) over the pinned suite, from a caller outside the core
 * module: docs/27 §7's item 1 with fixtures no code under test computed, and item 10, public
 * reachability. This class names no {@code internal} package, only {@link Fieldseal} and {@link
 * HeaderFields} in the exported api package; ModuleDescriptorTest pins that export list, which
 * this change leaves as it was.
 *
 * <p>No vector exercises an accessor (docs/09 §4: "not observable through vectors"). These are
 * vectors written for other operations, read for what they already say about their bytes:
 *
 * <ul>
 *   <li>{@code envelope/}: every expected envelope gives the vector's own {@code suite_id} and
 *       {@code key_id};
 *   <li>{@code errors/}, {@code is_ciphertext}: a value exactly when the vector expects true;
 *   <li>{@code errors/}, {@code decrypt} and {@code rotate}: empty where the vector expects
 *       {@code NOT_CIPHERTEXT}, {@code UNKNOWN_FORMAT_VERSION} or the input back (a non-envelope
 *       passed through); a value where it expects an outcome that only a recognized envelope can
 *       reach ({@code SUITE_NOT_ALLOWED}, {@code KEY_UNAVAILABLE}, {@code TAG_INVALID}, {@code
 *       COMMITMENT_INVALID}, or a plaintext). Configuration refusals ({@code MODE_VIOLATION},
 *       {@code SUITE_PROVISIONAL}) say nothing about the bytes and are skipped, as is {@code
 *       CONTEXT_LENGTH_EXCEEDED} (G14), a refusal of the caller's context whose place relative
 *       to recognition spec §6.1 leaves open.
 * </ul>
 */
class ReadHeaderVectorsTest {

    private static final Set<String> NOT_AN_ENVELOPE =
            Set.of("NOT_CIPHERTEXT", "UNKNOWN_FORMAT_VERSION");
    private static final Set<String> RECOGNIZED =
            Set.of("SUITE_NOT_ALLOWED", "KEY_UNAVAILABLE", "TAG_INVALID", "COMMITMENT_INVALID");

    private static Stream<JsonNode> family(String family) {
        return files().stream().filter(f -> f.path().startsWith(family + "/"))
                .flatMap(f -> vectors(f.path()).stream());
    }

    /** spec §3.1: the u16 at bytes 1–2 and the 16 bytes at 3–18, sliced here, not by the core. */
    private static void assertHeaderOf(byte[] value, HeaderFields h) {
        assertEquals(((value[1] & 0xFF) << 8) | (value[2] & 0xFF), h.suiteId());
        assertArrayEquals(Arrays.copyOfRange(value, 3, 19), h.keyId());
    }

    @TestFactory
    Stream<DynamicTest> everyPinnedEnvelopeGivesItsVectorsSuiteAndKeyId() {
        return family("envelope").map(v -> DynamicTest.dynamicTest(slug(v), () -> {
            byte[] env = hex(v.path("expected").path("envelope"));
            HeaderFields h = Fieldseal.readHeader(env).orElseThrow();
            assertEquals(Integer.decode(v.path("suite_id").asText()), h.suiteId());
            assertArrayEquals(hex(v.path("key_id")), h.keyId());
            assertHeaderOf(env, h);
        }));
    }

    /**
     * What a vector of {@code errors/} says about its bytes: true for a recognized envelope,
     * false for not-an-envelope, null when its expectation says nothing about them.
     */
    private static Boolean recognized(JsonNode v) {
        String op = v.path("operation").asText();
        JsonNode expected = v.path("expected");
        if (op.equals("is_ciphertext")) {
            return expected.path("is_ciphertext").asBoolean();
        }
        if (!op.equals("decrypt") && !op.equals("rotate")) {
            return null;
        }
        if (expected.has("error")) {
            String code = expected.path("error").asText();
            return NOT_AN_ENVELOPE.contains(code) ? Boolean.FALSE
                    : RECOGNIZED.contains(code) ? Boolean.TRUE : null;
        }
        if (expected.has("value")) {
            return false;
        }
        return expected.has("plaintext") ? Boolean.TRUE : null;
    }

    @TestFactory
    Stream<DynamicTest> theErrorsFamilyAgreesWithWhatEachVectorSaysOfItsBytes() {
        return family("errors").filter(v -> recognized(v) != null)
                .map(v -> DynamicTest.dynamicTest(slug(v), () -> {
                    byte[] input = hex(v.path("input"));
                    Optional<HeaderFields> h = Fieldseal.readHeader(input);
                    assertEquals(recognized(v), h.isPresent());
                    h.ifPresent(f -> assertHeaderOf(input, f));
                }));
    }

    /**
     * Not vacuous: the envelope family's ten (since suite 0.12.0, G14), and at least the 62 errors vectors that say
     * something about their bytes at suite 0.11.0, both outcomes among them, are what the two
     * factories above run.
     */
    @Test
    void theFixturesAreNotEmpty() {
        assertEquals(10, family("envelope").count());
        long yes = family("errors").filter(v -> Boolean.TRUE.equals(recognized(v))).count();
        long no = family("errors").filter(v -> Boolean.FALSE.equals(recognized(v))).count();
        assertTrue(yes + no >= 62, "only " + (yes + no) + " errors vectors classified");
        assertTrue(yes >= 10 && no >= 10, yes + " recognized, " + no + " not");
    }
}
