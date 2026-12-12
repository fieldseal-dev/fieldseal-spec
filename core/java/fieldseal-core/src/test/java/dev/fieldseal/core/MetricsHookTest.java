package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.builder;
import static dev.fieldseal.core.Fixtures.ctx;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.internal.envelope.BufferLimits;
import dev.fieldseal.core.internal.envelope.SyntheticOperand;
import dev.fieldseal.core.internal.registry.Registry;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyRequest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * docs/09 §2's metrics hook, as docs/27 §4 binds it ({@link FieldsealMetrics}): what is counted,
 * what is not, and that a hook which throws never changes an outcome.
 */
class MetricsHookTest {

    private static final byte[] PLAIN = {'x'};
    private static final byte[] LEGACY = "legacy plaintext".getBytes(
            java.nio.charset.StandardCharsets.US_ASCII);
    private static final List<ReadMode> PASS_THROUGH =
            List.of(ReadMode.PERMISSIVE, ReadMode.READONLY);
    private static final List<ReadMode> MODES =
            List.of(ReadMode.STRICT, ReadMode.PERMISSIVE, ReadMode.READONLY);

    /** Records every call, in order: {@code "read"}, or the code it was given. */
    static final class Recorder implements FieldsealMetrics {
        final List<String> calls = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void plaintextRead() {
            calls.add("read");
        }

        @Override
        public void decryptError(String code) {
            calls.add(code);
        }

        List<String> take() {
            List<String> out = List.copyOf(calls);
            calls.clear();
            return out;
        }
    }

    private static byte[] envelope(Fixtures.SpyProvider p) {
        byte[] env = builder(p).build().encrypt(PLAIN, ctx());
        p.calls.clear();
        return env;
    }

    private static byte[] reserved() {
        byte[] r = new byte[111];
        r[0] = 0x02;
        return r;
    }

    private static byte[] ff02() {
        return Arrays.copyOf(SyntheticOperand.header(Registry.FF02),
                (int) BufferLimits.fixedOverhead(Registry.FF02));
    }

    private static void expect(String code, Executable call) {
        FieldsealError e = assertThrows(FieldsealError.class, call);
        assertEquals(code, e.code(), e.getMessage());
    }

    // ---- plaintext reads -------------------------------------------------------------------

    /**
     * spec §10.3: in permissive and readonly a non-envelope is returned as-is, the same array,
     * and counted once per call. Two reads of one value count twice: the hook counts reads.
     */
    @Test
    void aPassedThroughReadIsCountedOncePerCall() {
        for (ReadMode mode : PASS_THROUGH) {
            Recorder r = new Recorder();
            Fieldseal fs = builder(new Fixtures.SpyProvider()).readMode(mode).metrics(r).build();
            assertSame(LEGACY, fs.decrypt(LEGACY, ctx()));
            assertSame(LEGACY, fs.decrypt(LEGACY, ctx()));
            assertSame(PLAIN, fs.decrypt(PLAIN, ctx()));
            assertEquals(List.of("read", "read", "read"), r.take(), mode.name());
        }
    }

    /** A read mode never changes what an envelope decrypts to, and an envelope is never counted. */
    @Test
    void aSuccessfulDecryptCountsNothing() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = envelope(p);
            Recorder r = new Recorder();
            Fieldseal fs = builder(p).readMode(mode).metrics(r).build();
            assertArrayEquals(PLAIN, fs.decrypt(env, ctx()));
            assertTrue(r.take().isEmpty(), mode.name());
        }
    }

    /** strict refuses the same input: NOT_CIPHERTEXT, counted as an error and never as a read. */
    @Test
    void strictCountsNoPlaintextRead() {
        Recorder r = new Recorder();
        Fieldseal fs = builder(new Fixtures.SpyProvider()).metrics(r).build();
        expect("NOT_CIPHERTEXT", () -> fs.decrypt(LEGACY, ctx()));
        assertEquals(List.of("NOT_CIPHERTEXT"), r.take());
    }

    // ---- decrypt errors --------------------------------------------------------------------

    /** Every spec §9 code decrypt can raise reaches decryptError, with that code, exactly once. */
    @Test
    void everySpecCodeOutOfDecryptIsCounted() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = envelope(p);
            Recorder r = new Recorder();
            Fieldseal fs = builder(p).readMode(mode).metrics(r).build();

            expect("UNKNOWN_FORMAT_VERSION", () -> fs.decrypt(reserved(), ctx()));
            assertEquals(List.of("UNKNOWN_FORMAT_VERSION"), r.take(), mode.name());

            expect("LENGTH_EXCEEDED", () -> fs.decrypt(SyntheticOperand.strict(
                    BufferLimits.fixedOverhead(Registry.FF01) + (1L << 31),
                    SyntheticOperand.ff01Header()), ctx()));
            assertEquals(List.of("LENGTH_EXCEEDED"), r.take(), mode.name());

            expect("SUITE_NOT_ALLOWED", () -> fs.decrypt(ff02(), ctx()));
            assertEquals(List.of("SUITE_NOT_ALLOWED"), r.take(), mode.name());

            FieldContext tooLong = ctx().withRow(new byte[4097]);
            expect("CONTEXT_LENGTH_EXCEEDED", () -> fs.decrypt(env, tooLong));
            assertEquals(List.of("CONTEXT_LENGTH_EXCEEDED"), r.take(), mode.name());

            FieldContext other = ctx().withRow("row-2".getBytes(
                    java.nio.charset.StandardCharsets.US_ASCII));
            expect("COMMITMENT_INVALID", () -> fs.decrypt(env, other));
            assertEquals(List.of("COMMITMENT_INVALID"), r.take(), mode.name());

            byte[] flipped = env.clone();
            flipped[63] ^= 1; // the first ciphertext byte: the commitment still verifies
            expect("TAG_INVALID", () -> fs.decrypt(flipped, ctx()));
            assertEquals(List.of("TAG_INVALID"), r.take(), mode.name());

            byte[] unknownKey = env.clone();
            unknownKey[3] ^= 1; // key_id: the spy holds no key for it
            expect("KEY_UNAVAILABLE", () -> fs.decrypt(unknownKey, ctx()));
            assertEquals(List.of("KEY_UNAVAILABLE"), r.take(), mode.name());
        }
    }

    /** A provider that throws is KEY_UNAVAILABLE at the client's boundary, and counted as such. */
    @Test
    void aFailingProviderIsCountedAsKeyUnavailable() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        Recorder r = new Recorder();
        Fieldseal fs = builder(p).metrics(r).build();
        p.failWith = new IllegalStateException("the KMS is down");
        expect("KEY_UNAVAILABLE", () -> fs.decrypt(env, ctx()));
        assertEquals(List.of("KEY_UNAVAILABLE"), r.take());
    }

    /**
     * INVALID_ARGUMENT is outside spec §9 (docs/09 §9): a null operand, a null context and a
     * context naming an index are the caller's mistake, not a fact about stored data.
     */
    @Test
    void anArgumentErrorIsNotCounted() {
        for (ReadMode mode : MODES) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = envelope(p);
            Recorder r = new Recorder();
            Fieldseal fs = builder(p).readMode(mode).metrics(r).build();
            expect("INVALID_ARGUMENT", () -> fs.decrypt((byte[]) null, ctx()));
            expect("INVALID_ARGUMENT", () -> fs.decrypt(env, null));
            expect("INVALID_ARGUMENT", () -> fs.decrypt(env, ctx().forIndex("email-eq")));
            assertTrue(r.take().isEmpty(), mode.name());
        }
    }

    /**
     * rotate: its decrypt half is counted as decrypt is, from the allow-list on; its own
     * refusals before it decrypts are not, and it never counts a plaintext read, because it
     * refuses a non-envelope in every mode (spec §11.1).
     */
    @Test
    void rotateCountsItsDecryptHalfOnly() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        for (ReadMode mode : List.of(ReadMode.STRICT, ReadMode.PERMISSIVE)) {
            Recorder r = new Recorder();
            Fieldseal fs = builder(p).readMode(mode).metrics(r).build();
            assertFalse(Arrays.equals(env, fs.rotate(env, ctx())));
            expect("NOT_CIPHERTEXT", () -> fs.rotate(LEGACY, ctx()));
            expect("UNKNOWN_FORMAT_VERSION", () -> fs.rotate(reserved(), ctx()));
            expect("INVALID_ARGUMENT", () -> fs.rotate((byte[]) null, ctx()));
            assertTrue(r.take().isEmpty(), mode.name());

            FieldContext other = ctx().withRow("row-2".getBytes(
                    java.nio.charset.StandardCharsets.US_ASCII));
            expect("COMMITMENT_INVALID", () -> fs.rotate(env, other));
            expect("SUITE_NOT_ALLOWED", () -> fs.rotate(ff02(), ctx()));
            assertEquals(List.of("COMMITMENT_INVALID", "SUITE_NOT_ALLOWED"), r.take(),
                    mode.name());
        }
        Recorder r = new Recorder();
        Fieldseal readonly = builder(p).readMode(ReadMode.READONLY).metrics(r).build();
        expect("MODE_VIOLATION", () -> readonly.rotate(env, ctx()));
        assertTrue(r.take().isEmpty());

        // The re-encrypt half: the envelope opened, so a key that cannot be had to seal the
        // new one is KEY_UNAVAILABLE out of rotate, and still not a decrypt error.
        AtomicBoolean sealBroken = new AtomicBoolean();
        Fixtures.SpyProvider sealFails = new Fixtures.SpyProvider() {
            @Override
            public KeyMaterial encryptionKey(KeyRequest request) {
                if (sealBroken.get()) {
                    throw new IllegalStateException("no key to seal with");
                }
                return super.encryptionKey(request);
            }
        };
        byte[] sealable = envelope(sealFails);
        Recorder sealRecorder = new Recorder();
        Fieldseal fs = builder(sealFails).metrics(sealRecorder).build();
        sealBroken.set(true);
        expect("KEY_UNAVAILABLE", () -> fs.rotate(sealable, ctx()));
        assertTrue(sealRecorder.take().isEmpty(), "a failure to seal is not a decrypt error");
    }

    /** encrypt and blindIndex are not decrypts: their refusals are never counted. */
    @Test
    void writeAndIndexRefusalsAreNotCounted() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        Recorder r = new Recorder();
        Fieldseal readonly = builder(p).readMode(ReadMode.READONLY).metrics(r).build();
        expect("MODE_VIOLATION", () -> readonly.encrypt(PLAIN, ctx()));
        p.failWith = new IllegalStateException("the KMS is down");
        Fieldseal indexed = builder(p).indexes(List.of(Fixtures.emailIndex().build()))
                .metrics(r).build();
        expect("KEY_UNAVAILABLE", () -> indexed.encrypt(PLAIN, ctx()));
        expect("KEY_UNAVAILABLE", () -> indexed.blindIndex("a@b.example",
                ctx().forIndex("email-eq")));
        assertTrue(r.take().isEmpty());
    }

    // ---- a hook that throws ----------------------------------------------------------------

    /** Throws from both methods, counting each attempt. */
    static final class Broken implements FieldsealMetrics {
        final AtomicLong attempts = new AtomicLong();

        @Override
        public void plaintextRead() {
            attempts.incrementAndGet();
            throw new IllegalStateException("backend down: secret-looking text");
        }

        @Override
        public void decryptError(String code) {
            attempts.incrementAndGet();
            throw new UnsupportedOperationException("backend down");
        }
    }

    /**
     * A hook that throws changes no outcome: the passed-through value is still returned and the
     * spec §9 code is still the one raised. Each method's first failure is reported once,
     * through the warning sink, by class name only; later failures are not reported again.
     */
    @Test
    void aThrowingHookChangesNoOutcomeAndIsReportedOncePerMethod() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        Broken hook = new Broken();
        List<String> warnings = new ArrayList<>();
        Fieldseal fs = builder(p).readMode(ReadMode.PERMISSIVE).onWarning(warnings::add)
                .metrics(hook).build();
        warnings.clear(); // the permissive-mode warning at construction
        FieldContext other = ctx().withRow("row-2".getBytes(
                java.nio.charset.StandardCharsets.US_ASCII));
        for (int i = 0; i < 3; i++) {
            assertSame(LEGACY, fs.decrypt(LEGACY, ctx()));
            expect("COMMITMENT_INVALID", () -> fs.decrypt(env, other));
            assertArrayEquals(PLAIN, fs.decrypt(env, ctx()));
        }
        assertEquals(6, hook.attempts.get(), "the hook is still called after it fails");
        assertEquals(2, warnings.size(), warnings.toString());
        assertTrue(warnings.get(0).contains("plaintextRead()")
                && warnings.get(0).contains("java.lang.IllegalStateException"), warnings.get(0));
        assertTrue(warnings.get(1).contains("decryptError()")
                && warnings.get(1).contains("java.lang.UnsupportedOperationException"),
                warnings.get(1));
        for (String w : warnings) {
            assertFalse(w.contains("secret-looking") || w.contains("backend down"), w);
        }
    }

    /**
     * A warning sink that throws when it is told of a failing hook is contained too: on the
     * value path nothing the embedder supplied can replace an outcome.
     */
    @Test
    void aThrowingSinkOnTheValuePathChangesNoOutcome() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        // Armed after build: permissive warns once at construction, where a throwing sink
        // fails the build by design (Builder.onWarning).
        AtomicBoolean armed = new AtomicBoolean();
        AtomicLong reports = new AtomicLong();
        Fieldseal fs = builder(p).readMode(ReadMode.PERMISSIVE).onWarning(w -> {
            if (armed.get()) {
                reports.incrementAndGet();
                throw new IllegalStateException("escalate");
            }
        }).metrics(new Broken()).build();
        armed.set(true);
        FieldContext other = ctx().withRow("row-2".getBytes(
                java.nio.charset.StandardCharsets.US_ASCII));
        // Each method's first failure reaches the sink, which throws; neither outcome changes.
        expect("COMMITMENT_INVALID", () -> fs.decrypt(env, other));
        assertSame(LEGACY, fs.decrypt(LEGACY, ctx()));
        assertEquals(2, reports.get(), "both methods' failures reached the throwing sink");
    }

    /**
     * A LinkageError is contained as a RuntimeException is: a metrics library missing or
     * mismatched at run time is the likely way a hook fails, and it must not fail every read.
     * The sink's own LinkageError is contained too.
     */
    @Test
    void aLinkageErrorFromTheHookOrTheSinkChangesNoOutcome() {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        AtomicBoolean armed = new AtomicBoolean();
        List<String> warnings = Collections.synchronizedList(new ArrayList<>());
        FieldsealMetrics linkage = new FieldsealMetrics() {
            @Override
            public void plaintextRead() {
                throw new NoClassDefFoundError("io/metrics/Counter");
            }

            @Override
            public void decryptError(String code) {
                throw new ExceptionInInitializerError("static setup failed");
            }
        };
        Fieldseal fs = builder(p).readMode(ReadMode.PERMISSIVE).onWarning(w -> {
            if (armed.get()) {
                warnings.add(w);
            }
        }).metrics(linkage).build();
        armed.set(true);
        FieldContext other = ctx().withRow("row-2".getBytes(
                java.nio.charset.StandardCharsets.US_ASCII));
        for (int i = 0; i < 2; i++) {
            assertSame(LEGACY, fs.decrypt(LEGACY, ctx()));
            expect("COMMITMENT_INVALID", () -> fs.decrypt(env, other));
        }
        assertEquals(2, warnings.size(), warnings.toString());
        assertTrue(warnings.get(0).contains("java.lang.NoClassDefFoundError"), warnings.get(0));
        assertTrue(warnings.get(1).contains("java.lang.ExceptionInInitializerError"),
                warnings.get(1));

        AtomicBoolean sinkArmed = new AtomicBoolean();
        Fieldseal sinkFails = builder(p).readMode(ReadMode.PERMISSIVE).onWarning(w -> {
            if (sinkArmed.get()) {
                throw new NoClassDefFoundError("org/logging/Sink");
            }
        }).metrics(linkage).build();
        sinkArmed.set(true);
        assertSame(LEGACY, sinkFails.decrypt(LEGACY, ctx()));
        expect("COMMITMENT_INVALID", () -> sinkFails.decrypt(env, other));
    }

    /** Any other Error is not a hook failure to contain: it propagates, as it would anywhere else. */
    @Test
    void anErrorFromTheHookPropagates() {
        Fieldseal fs = builder(new Fixtures.SpyProvider()).readMode(ReadMode.PERMISSIVE)
                .metrics(new FieldsealMetrics() {
                    @Override
                    public void plaintextRead() {
                        throw new AssertionError("an Error, not an Exception");
                    }

                    @Override
                    public void decryptError(String code) {}
                }).build();
        assertThrows(AssertionError.class, () -> fs.decrypt(LEGACY, ctx()));
    }

    // ---- concurrency -----------------------------------------------------------------------

    /** The client does no locking for the hook; a thread-safe hook sees every call. */
    @Test
    void everyCallIsSeenFromManyThreads() throws Exception {
        AtomicLong reads = new AtomicLong();
        AtomicLong errors = new AtomicLong();
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        byte[] env = envelope(p);
        Fieldseal fs = builder(p).readMode(ReadMode.PERMISSIVE).metrics(new FieldsealMetrics() {
            @Override
            public void plaintextRead() {
                reads.incrementAndGet();
            }

            @Override
            public void decryptError(String code) {
                errors.incrementAndGet();
            }
        }).build();
        FieldContext other = ctx().withRow("row-2".getBytes(
                java.nio.charset.StandardCharsets.US_ASCII));
        int threads = 8;
        int each = 500;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                done.add(pool.submit(() -> {
                    for (int i = 0; i < each; i++) {
                        fs.decrypt(LEGACY, ctx());
                        try {
                            fs.decrypt(env, other);
                        } catch (FieldsealError expected) {
                            // counted
                        }
                    }
                }));
            }
            for (Future<?> f : done) {
                f.get(60, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals((long) threads * each, reads.get());
        assertEquals((long) threads * each, errors.get());
    }
}
