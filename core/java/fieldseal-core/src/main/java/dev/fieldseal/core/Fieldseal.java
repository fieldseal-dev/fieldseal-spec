package dev.fieldseal.core;

import dev.fieldseal.core.errors.CommitmentInvalidError;
import dev.fieldseal.core.errors.ConfigurationError;
import dev.fieldseal.core.errors.ContextLengthExceededError;
import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.errors.InvalidArgumentError;
import dev.fieldseal.core.errors.KeyUnavailableError;
import dev.fieldseal.core.errors.ModeViolationError;
import dev.fieldseal.core.errors.NotCiphertextError;
import dev.fieldseal.core.errors.SuiteNotAllowedError;
import dev.fieldseal.core.errors.SuiteProvisionalError;
import dev.fieldseal.core.errors.TagInvalidError;
import dev.fieldseal.core.errors.UnknownFormatVersionError;
import dev.fieldseal.core.internal.aead.Aead;
import dev.fieldseal.core.internal.blindindex.Idf;
import dev.fieldseal.core.internal.blindindex.Normalizers;
import dev.fieldseal.core.internal.commitment.Commitment;
import dev.fieldseal.core.internal.context.CanonicalContext;
import dev.fieldseal.core.internal.context.ContextFields;
import dev.fieldseal.core.internal.context.Purpose;
import dev.fieldseal.core.internal.envelope.BufferLimits;
import dev.fieldseal.core.internal.envelope.DecryptFront;
import dev.fieldseal.core.internal.envelope.EnvelopeCodec;
import dev.fieldseal.core.internal.envelope.Operand;
import dev.fieldseal.core.internal.envelope.ParsedEnvelope;
import dev.fieldseal.core.internal.envelope.Recognition;
import dev.fieldseal.core.internal.kdf.Hkdf;
import dev.fieldseal.core.internal.kdf.KeyDerivation;
import dev.fieldseal.core.internal.registry.AllowList;
import dev.fieldseal.core.internal.registry.Registry;
import dev.fieldseal.core.internal.registry.Suite;
import dev.fieldseal.core.internal.testing.MaterialsSeam;
import dev.fieldseal.core.keyprovider.EnvelopeHeader;
import dev.fieldseal.core.keyprovider.KeyMaterial;
import dev.fieldseal.core.keyprovider.KeyProvider;
import dev.fieldseal.core.keyprovider.KeyRequest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The Fieldseal client (docs/09 §2; docs/27 §4): one immutable, validated configuration, and the
 * spec §11.1 operations over it. Bytes in, bytes out. Every operation is synchronous, performs no
 * I/O, and is safe to call from any number of threads (docs/09 §10).
 *
 * <p><b>Order at the API boundary</b> ({@code api-boundary-order}, pinned and tested): on {@code
 * encrypt}, {@code MODE_VIOLATION}, then {@code SUITE_PROVISIONAL}, then the operand (a null one
 * is {@code INVALID_ARGUMENT}; an over-long one {@code LENGTH_EXCEEDED}), then the context, then key
 * acquisition. On {@code rotate}, the same first two, then the operand as {@code decrypt} reads it,
 * except that a non-envelope is {@code NOT_CIPHERTEXT} in every mode (spec §11.1).
 *
 * <p><b>The context step</b>, in every operation: a null context is {@code INVALID_ARGUMENT}; a
 * {@code tenant_id} or {@code row_id} longer than 4,096 bytes is {@code CONTEXT_LENGTH_EXCEEDED}
 * (spec §6.1, §9; G14, #43); on a value operation, a context naming an index is {@code
 * INVALID_ARGUMENT}. It always precedes key acquisition; where it sits among the other boundary
 * refusals is this core's, and spec §6.1 does not pin it. On {@code decrypt} it follows
 * recognition, so a non-envelope passed through in {@code permissive} or {@code readonly} never
 * reaches it: spec §6.1 pins that pass-through whatever the context holds (§10.3).
 *
 * <p><b>Order on {@code decrypt}</b> ({@code decrypt-order}): recognition ({@code
 * UNKNOWN_FORMAT_VERSION}; a non-envelope is {@code NOT_CIPHERTEXT} in {@code strict} and returned
 * as-is otherwise), then {@code LENGTH_EXCEEDED}, then {@code SUITE_NOT_ALLOWED}, then the context,
 * then {@code KEY_UNAVAILABLE}, then per candidate key: the commitment, and only once it verifies,
 * the tag ({@code TAG_INVALID}). No candidate verifying is {@code COMMITMENT_INVALID}; this core
 * never raises {@code AAD_MISMATCH}, because under spec §6.3's dual binding a wrong context and a
 * wrong key cannot be told apart (docs/09 §3.2 step 7, G5).
 *
 * <p><b>Order on {@code blindIndex}</b>: the value (null: {@code INVALID_ARGUMENT}), then the
 * context (null, or naming no index: {@code INVALID_ARGUMENT}), then the declaration (none for the
 * context's column and index: a {@link ConfigurationError}, never a default IDF; docs/09 §3.3 step
 * 2), then key acquisition through {@link KeyProvider#indexKey}, in the declaration's index-key
 * version ({@code KEY_UNAVAILABLE}; spec §5.6, §8), then normalization (a refused value is {@code
 * INVALID_ARGUMENT}, or the reserved marker under {@code bucket}). Neither the read mode nor the
 * spec §4.8 arming gates it: an index computed for a query is not a write (spec §10.3).
 *
 * <p><b>Metrics</b> (docs/09 §2): a {@link FieldsealMetrics} given to the builder is told of
 * every plaintext read on {@code decrypt} and of every spec §9 error {@code decrypt} raises, and
 * {@code rotate}'s decrypt half from the allow-list on. A hook that throws never changes an
 * outcome. See {@link FieldsealMetrics}.
 */
public final class Fieldseal {

    /** The Unicode version {@code nfc-casefold-v1} is pinned to (docs/09 §7.1, §12). */
    public static final String UNICODE_VERSION = "17.0.0";

    /** The in-code arming form spec §4.8 asks each binding to name. */
    static final String IN_CODE_ARMING = "Fieldseal.builder().armProvisionalSuites(true)";

    /** docs/08 §6's test-configuration gate; the static provider warns outside it. */
    static final String TEST_MODE_VARIABLE = "FIELDSEAL_TEST_MODE";

    private static final Commitment.Kdf KDF = Hkdf::derive;
    private static final Idf.Kdf IDF_KDF = Hkdf::derive;
    private static final HexFormat HEX = HexFormat.of();

    static {
        // docs/08 §6: the one route by which fixed materials reach seal(), armed only by
        // FIELDSEAL_TEST_MODE=1 (MaterialsSeam; the testing module's encrypt_with_materials).
        MaterialsSeam.install(Fieldseal.class, FieldContext.class, Fieldseal::encryptWithMaterials);
    }

    /**
     * Where an envelope's {@code msg_seed} and nonce come from: the client's CSPRNG on every
     * public path, and a caller's fixed values on {@link #encryptWithMaterials} only.
     */
    @FunctionalInterface
    private interface Entropy {
        void fill(byte[] msgSeed, byte[] nonce);
    }

    /** How a record key is derived: {@link KeyDerivation#recordKey}, or a test's recorder. */
    @FunctionalInterface
    interface RecordKeys {
        byte[] derive(Suite suite, byte[] dek, byte[] keyId, byte[] msgSeed, byte[] cc);
    }

    private final KeyProvider provider;
    private final ReadMode readMode;
    private final Suite writeSuite;
    private final AllowList allowed;
    private final boolean armed;
    private final RecordKeys recordKeys;
    /** By {@link #indexRegistryKey}; unmodifiable, and the values are immutable. */
    private final Map<String, ValidatedIndex> indexes;
    /** docs/09 §2's metrics hook, or null when the builder was given none. */
    private final FieldsealMetrics metrics;
    /** Where a failing metrics hook is reported: the builder's warning sink, or the logger. */
    private final Consumer<String> warn;
    private final AtomicBoolean plaintextReadFailureReported = new AtomicBoolean();
    private final AtomicBoolean decryptErrorFailureReported = new AtomicBoolean();
    private final SecureRandom random = new SecureRandom();
    private final Entropy csprng = (msgSeed, nonce) -> {
        random.nextBytes(msgSeed);
        random.nextBytes(nonce);
    };

    private Fieldseal(Builder b, KeyProvider provider, Suite writeSuite, AllowList allowed,
            boolean armed, Map<String, ValidatedIndex> indexes, Consumer<String> warn) {
        this.provider = provider;
        this.readMode = b.readMode;
        this.writeSuite = writeSuite;
        this.allowed = allowed;
        this.armed = armed;
        this.recordKeys = b.recordKeys;
        this.indexes = Collections.unmodifiableMap(indexes);
        this.metrics = b.metrics;
        this.warn = warn;
    }

    public static Builder builder() {
        return new Builder();
    }

    // ----------------------------------------------------------------------------------------
    // The operations. Each public one builds the operand once (docs/27 §6.2) and enters the
    // package-private pipeline the seam tests drive.

    /** Encrypts {@code plaintext} under the write suite, bound to {@code ctx} (spec §11.1). */
    public byte[] encrypt(byte[] plaintext, FieldContext ctx) {
        return encrypt(plaintext == null ? null : Operand.of(plaintext), ctx);
    }

    /**
     * Decrypts {@code envelope} under {@code ctx}. In {@code permissive} and {@code readonly}, an
     * input that is not an envelope is returned as-is: the same array (spec §10.3).
     */
    public byte[] decrypt(byte[] envelope, FieldContext ctx) {
        return decrypt(envelope == null ? null : Operand.of(envelope), ctx);
    }

    /**
     * Re-encrypts {@code envelope} under the current write suite and key, with a fresh seed and
     * nonce: ciphertext to ciphertext in every mode (spec §11.1).
     */
    public byte[] rotate(byte[] envelope, FieldContext ctx) {
        return rotate(envelope == null ? null : Operand.of(envelope), ctx);
    }

    /**
     * Whether {@code bytes} is an envelope under a registered suite (spec §3.4). Independent of
     * this client's allow-list; never decrypts. Never throws: a null is not an envelope, so it
     * answers {@code false} (docs/09 §3.4).
     */
    public boolean isCiphertext(byte[] bytes) {
        return EnvelopeCodec.isCiphertext(bytes);
    }

    /**
     * The blind index of {@code value} for the index {@code ctx} names ({@link
     * FieldContext#forIndex}): spec §7.2's {@code truncate(IDF(index_key, normalize(value)), b)},
     * with every parameter from that index's declaration. The result is the stored form, exactly
     * {@code ⌈b/8⌉} bytes (spec §7.11). Text is the preferred form (docs/09 §7.1).
     *
     * @throws InvalidArgumentError if the normalizer refuses the value and the index is declared
     *     {@code refuse}
     * @throws ConfigurationError if the client declares no such index on the column
     */
    public byte[] blindIndex(String value, FieldContext ctx) {
        if (value == null) {
            throw new InvalidArgumentError("the value to index is null");
        }
        return blindIndex(ctx, v -> Normalizers.apply(v.normalize().impl(), value));
    }

    /**
     * As {@link #blindIndex(String, FieldContext)}, over bytes. {@code nfc-casefold-v1} decodes
     * them as strict UTF-8 first, and malformed input is refused, never replaced (docs/09 §7.1
     * clause 5); {@code identity} and {@code digits-only-v1} are defined on bytes.
     */
    public byte[] blindIndex(byte[] value, FieldContext ctx) {
        if (value == null) {
            throw new InvalidArgumentError("the value to index is null");
        }
        return blindIndex(ctx, v -> Normalizers.apply(v.normalize().impl(), value));
    }

    /**
     * The reserved marker of the index {@code ctx} names (docs/09 §7.2): {@code
     * truncate(IDF(index_key, 0xFF || "fieldseal-unindexable-v1"), b)}, the value a {@code bucket}
     * index derives for a value its normalizer refuses. It looks like any other index value.
     */
    public byte[] unindexableMarker(FieldContext ctx) {
        return blindIndex(ctx, v -> new Normalizers.Result.Value(Normalizers.reservedPreimage()));
    }

    private byte[] blindIndex(FieldContext ctx, Function<ValidatedIndex, Normalizers.Result> in) {
        FieldContext c = requireAnyContext(ctx);
        if (c.indexId() == null) {
            throw new InvalidArgumentError("the context names no index: pass"
                    + " ctx.forIndex(indexId) (spec §6.1)");
        }
        ValidatedIndex v = indexes.get(indexRegistryKey(c.tableUuid(), c.columnUuid(),
                c.indexId()));
        if (v == null) {
            throw new ConfigurationError("this client declares no index '" + c.indexId()
                    + "' on table " + HEX.formatHex(c.tableUuid()) + ", column "
                    + HEX.formatHex(c.columnUuid()) + " (docs/09 §3.3 step 2)");
        }
        // spec §5.6, §7.2, §8 (#332): the tenant index key in the version the declaration names,
        // through indexKey, never encryptionKey and never a version active for DEK writes.
        byte[] tenantIndexKey = indexKey(indexRequest(c, v), v.indexKeyVersion());
        // spec §7.2 (#213): the context's suite_id is the index's declared suite, never the write
        // suite or an envelope's. Nothing on this path reads writeSuite.
        byte[] indexKey = KeyDerivation.indexKey(tenantIndexKey, CanonicalContext.encodeForIndexKey(
                fields(c, v.suiteId(), v.purpose())));
        byte[] normalized = null;
        try {
            normalized = switch (in.apply(v)) {
                case Normalizers.Result.Value val -> val.bytes();
                case Normalizers.Result.Refused r -> {
                    if (v.onUnindexable() != IndexDeclaration.OnUnindexable.BUCKET) {
                        throw new InvalidArgumentError(r.reason() + "; index '" + v.indexId()
                                + "' is declared on_unindexable = refuse (docs/09 §7.2)");
                    }
                    yield Normalizers.reservedPreimage();
                }
            };
            return Idf.blindIndex(IndexValidation.params(v), indexKey, normalized,
                    v.truncateBits(), IDF_KDF);
        } finally {
            Arrays.fill(indexKey, (byte) 0);
            if (normalized != null) {
                Arrays.fill(normalized, (byte) 0);
            }
        }
    }

    /**
     * Fetches key material for {@code contexts} ahead of the value path (docs/09 §3.6): the only
     * place a key provider may do I/O. Call it on a schedule shorter than the cache's max age: it
     * refreshes keys that are still cached, restarting their age and use budget. Each context
     * warms its column's DEK and, for every index declared on the column, the index key; a
     * context that names an index warms the same.
     *
     * <p>Every failure, including a null collection or a null context, completes the returned
     * future exceptionally; none is thrown. What a failure leaves cached is the provider's
     * contract (for the envelope provider: {@link KeyProviders#envelope}). An empty collection
     * completes at once.
     */
    public CompletableFuture<Void> warm(Collection<FieldContext> contexts) {
        try {
            if (contexts == null) {
                throw new InvalidArgumentError("the contexts to warm are null");
            }
            // One request per distinct key: N contexts on one column would otherwise cost the
            // provider N identical unwraps, each a KMS call for the envelope provider.
            Set<KeyRequest> requests = new LinkedHashSet<>();
            for (FieldContext c : contexts) {
                requests.add(request(requireAnyContext(c), Purpose.ENCRYPT));
                // The index role too, for every index declared on the column (docs/27 §8, S5).
                for (ValidatedIndex v : indexes.values()) {
                    if (Arrays.equals(v.tableUuid(), c.tableUuid())
                            && Arrays.equals(v.columnUuid(), c.columnUuid())) {
                        requests.add(indexRequest(c, v));
                    }
                }
            }
            CompletableFuture<Void> f = provider.warm(List.copyOf(requests));
            return f != null ? f : CompletableFuture.failedFuture(
                    new KeyUnavailableError("the key provider's warm returned no future"));
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    byte[] encrypt(Operand plaintext, FieldContext ctx) {
        return encrypt(plaintext, ctx, csprng);
    }

    private byte[] encrypt(Operand plaintext, FieldContext ctx, Entropy entropy) {
        refuseInReadonly("encrypt");
        requireArmed();
        if (plaintext == null) {
            throw new InvalidArgumentError("the plaintext is null");
        }
        BufferLimits.requirePlaintextWithinBound(plaintext);
        FieldContext c = requireContext(ctx);
        return seal(bytes(plaintext), c, entropy);
    }

    byte[] decrypt(Operand envelope, FieldContext ctx) {
        try {
            if (envelope == null) {
                throw new InvalidArgumentError("the envelope is null");
            }
            return switch (EnvelopeCodec.frontOfDecrypt(envelope)) {
                case DecryptFront.ReservedVersion r -> throw reservedVersion();
                case DecryptFront.NonEnvelope n -> {
                    if (readMode == ReadMode.STRICT) {
                        throw new NotCiphertextError("not a recognizable envelope, in strict"
                                + " mode (spec §3.4, §10.3)");
                    }
                    // spec §10.3's plaintext read: the one place it is counted, once the value
                    // to return is in hand.
                    byte[] passedThrough = bytes(envelope);
                    countPlaintextRead();
                    yield passedThrough;
                }
                case DecryptFront.Ready r -> open(r.envelope(), envelope, ctx);
            };
        } catch (FieldsealError e) {
            countDecryptError(e);
            throw e;
        }
    }

    byte[] rotate(Operand envelope, FieldContext ctx) {
        refuseInReadonly("rotate");
        requireArmed();
        if (envelope == null) {
            throw new InvalidArgumentError("the envelope is null");
        }
        byte[] plaintext = switch (EnvelopeCodec.frontOfDecrypt(envelope)) {
            case DecryptFront.ReservedVersion r -> throw reservedVersion();
            case DecryptFront.NonEnvelope n -> throw new NotCiphertextError("rotate takes an"
                    + " envelope in every read mode (spec §11.1)");
            case DecryptFront.Ready r -> openCounted(r.envelope(), envelope, ctx);
        };
        try {
            BufferLimits.requirePlaintextWithinBound(Operand.of(plaintext));
            return seal(plaintext, ctx, csprng);
        } finally {
            // An intermediate plaintext the core produced and the caller never sees (docs/09 §3).
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * {@code rotate}'s decrypt half, counted as {@code decrypt} is: a stored envelope that fails
     * to open is the same fact about the data whichever operation met it. {@code rotate}'s own
     * refusals before this point are not decrypt errors and are not counted.
     */
    private byte[] openCounted(ParsedEnvelope p, Operand operand, FieldContext ctx) {
        try {
            return open(p, operand, ctx);
        } catch (FieldsealError e) {
            countDecryptError(e);
            throw e;
        }
    }

    // ----------------------------------------------------------------------------------------
    // docs/09 §2's metrics hook. Called once the outcome is fixed; a hook that throws a
    // RuntimeException or a LinkageError is contained, so it can neither turn a read into a
    // failure nor replace a spec §9 code (hookFailed says why those two).

    private void countPlaintextRead() {
        FieldsealMetrics m = metrics;
        if (m == null) {
            return;
        }
        try {
            m.plaintextRead();
        } catch (RuntimeException | LinkageError e) {
            hookFailed("plaintextRead", e, plaintextReadFailureReported);
        }
    }

    private void countDecryptError(FieldsealError e) {
        FieldsealMetrics m = metrics;
        if (m == null || e instanceof InvalidArgumentError || e instanceof ConfigurationError) {
            return;
        }
        try {
            m.decryptError(e.code());
        } catch (RuntimeException | LinkageError failure) {
            hookFailed("decryptError", failure, decryptErrorFailureReported);
        }
    }

    /**
     * Reports a failing hook once per method per client, by the exception's class only (its
     * message is the embedder's text). The report itself is contained too: it never replaces
     * the outcome it was reporting on.
     *
     * <p>What is contained, here and in the sink, is a {@code RuntimeException} or a {@code
     * LinkageError}: the likely way a hook fails is a metrics library missing or mismatched at
     * run time ({@code NoClassDefFoundError}, {@code ExceptionInInitializerError}), which says
     * the hook's dependency is broken, not that the JVM is unhealthy, and the client holds no
     * state the hook could have left half-changed. Every other {@code Error} propagates.
     */
    private void hookFailed(String method, Throwable e, AtomicBoolean reported) {
        if (!reported.compareAndSet(false, true)) {
            return;
        }
        try {
            warn.accept("Fieldseal metrics hook " + method + "() threw "
                    + e.getClass().getName() + "; the operation's outcome is unchanged, and"
                    + " further failures of this method on this client are not reported. The"
                    + " count it feeds is now short (docs/09 §2)");
        } catch (RuntimeException | LinkageError ignored) {
            // The outcome stands; a sink that throws loses only this report.
        }
    }

    // ----------------------------------------------------------------------------------------
    // docs/09 §3.1 steps 3-13 and §3.2 steps 3-7.

    private byte[] seal(byte[] plaintext, FieldContext ctx, Entropy entropy) {
        Suite suite = writeSuite;
        Aead aead = Aead.forSuite(suite).orElseThrow(
                () -> new IllegalStateException("write suite " + suite.hexId() + " is not built"));
        KeyMaterial km = encryptionKey(request(ctx, Purpose.ENCRYPT));
        byte[] msgSeed = new byte[32];
        byte[] nonce = new byte[suite.nonceLen()];
        entropy.fill(msgSeed, nonce);
        byte[] cc = CanonicalContext.encode(fields(ctx, suite.id()));
        byte[] recordKey = recordKeys.derive(suite, km.key(), km.keyId(), msgSeed, cc);
        try {
            byte[] env = EnvelopeCodec.newEnvelope(suite, km.keyId(), msgSeed, nonce,
                    plaintext.length);
            aead.sealInto(recordKey, nonce,
                    CanonicalContext.aad(EnvelopeCodec.FMT_VER, km.keyId(), msgSeed, cc),
                    plaintext, env, EnvelopeCodec.ciphertextOffset(suite));
            byte[] commitment = Commitment.compute(suite, recordKey, KDF);
            System.arraycopy(commitment, 0, env,
                    (int) EnvelopeCodec.commitmentOffset(suite, plaintext.length),
                    commitment.length);
            return env;
        } finally {
            Arrays.fill(recordKey, (byte) 0);
        }
    }

    private byte[] open(ParsedEnvelope p, Operand operand, FieldContext ctx) {
        Suite suite = p.suite();
        if (!allowed.permits(suite.id())) {
            throw new SuiteNotAllowedError("suite " + suite.hexId() + " is not on this client's"
                    + " allow-list (spec §4.3); key_id " + HEX.formatHex(p.keyId()));
        }
        FieldContext c = requireContext(ctx);
        // docs/09 §3.2 step 4: the context's suite_id is the envelope's, never the write suite.
        byte[] cc = CanonicalContext.encode(fields(c, suite.id()));
        Candidates candidates = candidates(
                new EnvelopeHeader(suite.id(), p.keyId(), request(c, Purpose.ENCRYPT)), p, c);
        Aead aead = Aead.forSuite(suite).orElseThrow(
                () -> new IllegalStateException("allow-listed suite " + suite.hexId()
                        + " is not built"));
        byte[] aad = CanonicalContext.aad(EnvelopeCodec.FMT_VER, p.keyId(), p.msgSeed(), cc);
        byte[] env = bytes(operand);
        byte[] plaintext = candidates.firstOpened(dek -> {
            byte[] recordKey = recordKeys.derive(suite, dek, p.keyId(), p.msgSeed(), cc);
            try {
                if (!Commitment.verify(suite, recordKey, p.commitment(), KDF)) {
                    return null;
                }
                Aead.Opened opened = aead.open(recordKey, p.nonce(), aad, env,
                        (int) p.ctOffset(), (int) p.ctAndTagLen());
                if (opened instanceof Aead.Opened.Plaintext pt) {
                    return pt.bytes();
                }
                throw new TagInvalidError("the tag did not verify under a key whose commitment"
                        + " did (spec §9): " + describe(p, c));
            } finally {
                Arrays.fill(recordKey, (byte) 0);
            }
        });
        if (plaintext != null) {
            return plaintext;
        }
        throw new CommitmentInvalidError("no candidate key's commitment verified (spec §4.6):"
                + " the key or the context is not the one this envelope was written under; "
                + describe(p, c));
    }

    /**
     * docs/08 §6's {@code encrypt_with_materials}, reached only through {@link MaterialsSeam}:
     * {@link #encrypt(byte[], FieldContext)} in full, API-boundary order included, except that
     * the envelope's {@code msg_seed} and nonce are the caller's. The materials are checked
     * first, since a wrong length is the harness's mistake, not an outcome the pipeline decides.
     */
    private static byte[] encryptWithMaterials(Fieldseal client, byte[] plaintext,
            FieldContext ctx, byte[] msgSeed, byte[] nonce) {
        MaterialsSeam.requireArmed();
        if (client == null) {
            throw new InvalidArgumentError("the client is null");
        }
        int nonceLen = client.writeSuite.nonceLen();
        if (msgSeed == null || msgSeed.length != 32) {
            throw new InvalidArgumentError("msg_seed must be 32 bytes (spec §3.1)");
        }
        if (nonce == null || nonce.length != nonceLen) {
            throw new InvalidArgumentError("the nonce must be " + nonceLen + " bytes for suite "
                    + client.writeSuite.hexId() + " (spec §4.4)");
        }
        return client.encrypt(plaintext == null ? null : Operand.of(plaintext), ctx,
                (s, n) -> {
                    System.arraycopy(msgSeed, 0, s, 0, s.length);
                    System.arraycopy(nonce, 0, n, 0, n.length);
                });
    }

    // ----------------------------------------------------------------------------------------
    // The key provider boundary: every failure is KEY_UNAVAILABLE (docs/27 §4), and what the
    // provider returns is read, never written or kept (docs/09 §8.1).

    private KeyMaterial encryptionKey(KeyRequest r) {
        KeyMaterial km;
        try {
            km = provider.encryptionKey(r);
        } catch (KeyUnavailableError e) {
            throw e;
        } catch (RuntimeException e) {
            throw new KeyUnavailableError("the key provider failed for " + r + ": "
                    + e.getClass().getName(), e);
        }
        if (km == null || km.key() == null || km.key().length == 0) {
            throw new KeyUnavailableError("the key provider returned no key for " + r);
        }
        if (km.keyId() == null || km.keyId().length != KeyMaterial.KEY_ID_LEN) {
            throw new KeyUnavailableError("the key provider returned a key_id that is not 16"
                    + " bytes for " + r + " (spec §3.1)");
        }
        return km;
    }

    /**
     * The tenant index key in {@code version} (spec §8, #332), under the same boundary rules as
     * {@link #encryptionKey(KeyRequest)}: every failure is {@code KEY_UNAVAILABLE}, and the array
     * returned is the provider's, read and never written, erased or kept (docs/09 §8.1).
     */
    private byte[] indexKey(KeyRequest r, int version) {
        byte[] key;
        try {
            key = provider.indexKey(r, version);
        } catch (KeyUnavailableError e) {
            throw e;
        } catch (RuntimeException e) {
            throw new KeyUnavailableError("the key provider failed for " + r + ", index key"
                    + " version " + version + ": " + e.getClass().getName(), e);
        }
        if (key == null || key.length == 0) {
            throw new KeyUnavailableError("the key provider returned no index key for " + r
                    + ", version " + version);
        }
        return key;
    }

    /**
     * A read's candidate keys, tried in preference order until one opens the envelope. {@code
     * attempt} returns the plaintext, or null when the key's commitment does not verify.
     */
    private interface Candidates {
        /** The first non-null result of {@code attempt}, or null if every candidate gave null. */
        byte[] firstOpened(Function<byte[], byte[]> attempt);
    }

    /**
     * The read's candidates (#200). From the shipped envelope provider, versions rather than
     * keys: each key is copied only when it is tried, and erased by the provider once tried, so a
     * read whose envelope names a cached version copies one key, not one per cached version. The
     * candidates and their order are {@link KeyProvider#decryptionKeys}'s, and so are the
     * failures up to the first attempt. A version that leaves the cache after it was listed is
     * skipped, as if it had left before the read; if every one did, the read is {@code
     * KEY_UNAVAILABLE}, as an empty list is. Any other provider is read through the SPI.
     */
    private Candidates candidates(EnvelopeHeader h, ParsedEnvelope p, FieldContext c) {
        if (provider instanceof EnvelopeProvider ep) {
            List<String> versions;
            try {
                versions = ep.candidateVersions(h);
            } catch (KeyUnavailableError e) {
                throw e;
            } catch (RuntimeException e) {
                throw new KeyUnavailableError("the key provider failed: "
                        + e.getClass().getName() + "; " + describe(p, c), e);
            }
            if (versions.isEmpty()) {
                throw new KeyUnavailableError("the key provider has no key for this envelope; "
                        + describe(p, c));
            }
            return attempt -> {
                byte[][] opened = new byte[1][];
                boolean tried = false;
                for (String v : versions) {
                    // Outside the provider-boundary catch above (docs/27 §4) on purpose:
                    // withCandidate throws only what attempt throws, and slot() already passed
                    // for this header in candidateVersions. Keep it that way, or wrap this call.
                    if (ep.withCandidate(h, v, dek -> opened[0] = attempt.apply(dek))) {
                        tried = true;
                        if (opened[0] != null) {
                            return opened[0];
                        }
                    }
                }
                if (!tried) {
                    throw new KeyUnavailableError("every candidate key left the provider's cache"
                            + " during this read (aged out or evicted to make room); warm it"
                            + " again (spec §5.5, §8.1); " + describe(p, c));
                }
                return null;
            };
        }
        List<byte[]> keys = decryptionKeys(h, p, c);
        return attempt -> {
            for (byte[] dek : keys) {
                byte[] opened = attempt.apply(dek);
                if (opened != null) {
                    return opened;
                }
            }
            return null;
        };
    }

    private List<byte[]> decryptionKeys(EnvelopeHeader h, ParsedEnvelope p, FieldContext c) {
        List<byte[]> keys;
        try {
            keys = provider.decryptionKeys(h);
        } catch (KeyUnavailableError e) {
            throw e;
        } catch (RuntimeException e) {
            throw new KeyUnavailableError("the key provider failed: " + e.getClass().getName()
                    + "; " + describe(p, c), e);
        }
        if (keys == null || keys.isEmpty()) {
            throw new KeyUnavailableError("the key provider has no key for this envelope; "
                    + describe(p, c));
        }
        for (byte[] k : keys) {
            if (k == null || k.length == 0) {
                throw new KeyUnavailableError("the key provider returned an empty candidate; "
                        + describe(p, c));
            }
        }
        return keys;
    }

    // ----------------------------------------------------------------------------------------

    private void refuseInReadonly(String operation) {
        if (readMode == ReadMode.READONLY) {
            throw new ModeViolationError(operation, "readonly");
        }
    }

    private void requireArmed() {
        if (writeSuite.provisional() && !armed) {
            throw new SuiteProvisionalError(writeSuite.id(), IN_CODE_ARMING);
        }
    }

    private static UnknownFormatVersionError reservedVersion() {
        return new UnknownFormatVersionError("fmt_ver 0x02 is reserved for a future format"
                + " (spec §3.1, §3.4); this data was written by a newer implementation");
    }

    /** A value operation's context: present, and naming no index. */
    private static FieldContext requireContext(FieldContext ctx) {
        FieldContext c = requireAnyContext(ctx);
        if (c.indexId() != null) {
            throw new InvalidArgumentError("the context names index '" + c.indexId() + "': a"
                    + " value is encrypted under purpose \"encrypt\" only (spec §6.1)");
        }
        return c;
    }

    /**
     * Every operation's context: present, and within spec §6.1's bound (G14, #43). The bound is
     * checked here, on the caller's context, before any key acquisition and any cryptographic
     * processing: {@code blindIndex} refuses an over-bound {@code row_id} too, though spec §7.2
     * drops it from the index derivation, and {@code decrypt} refuses whatever the envelope is.
     */
    private static FieldContext requireAnyContext(FieldContext ctx) {
        if (ctx == null) {
            throw new InvalidArgumentError("the field context is null");
        }
        requireContextWithinBound(ctx);
        return ctx;
    }

    /** spec §6.1, §9 (G14): {@code CONTEXT_LENGTH_EXCEEDED} past 4,096 bytes, per field. */
    private static void requireContextWithinBound(FieldContext c) {
        if (c.tenantIdLength() > ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN) {
            throw new ContextLengthExceededError("tenant_id", c.tenantIdLength());
        }
        if (c.rowIdLength() > ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN) {
            throw new ContextLengthExceededError("row_id", c.rowIdLength());
        }
    }

    /** The purpose is always the core's own (spec §6.1): never a string a caller supplied. */
    private static KeyRequest request(FieldContext c, String purpose) {
        return new KeyRequest(c.tableUuid(), c.columnUuid(), c.tenantId(), c.rowId(), purpose);
    }

    /** For the index key: its purpose from the declaration, and no row (spec §7.2). */
    private static KeyRequest indexRequest(FieldContext c, ValidatedIndex v) {
        return new KeyRequest(c.tableUuid(), c.columnUuid(), c.tenantId(), null, v.purpose());
    }

    private static ContextFields fields(FieldContext c, int suiteId) {
        return fields(c, suiteId, Purpose.ENCRYPT);
    }

    private static ContextFields fields(FieldContext c, int suiteId, String purpose) {
        return new ContextFields(suiteId, c.tableUuid(), c.columnUuid(), c.tenantId(), c.rowId(),
                purpose);
    }

    /** The operand's array: the public entry points build only array operands. */
    private static byte[] bytes(Operand op) {
        if (op instanceof Operand.ArrayOperand a) {
            return a.bytes();
        }
        throw new IllegalStateException("only an array operand carries content past the guard");
    }

    /** spec §9 / docs/09 §9: suite, key_id and the context identifiers, all public. */
    private static String describe(ParsedEnvelope p, FieldContext c) {
        return "suite " + p.suite().hexId() + ", key_id " + HEX.formatHex(p.keyId()) + ", table "
                + HEX.formatHex(c.tableUuid()) + ", column " + HEX.formatHex(c.columnUuid());
    }

    // ----------------------------------------------------------------------------------------
    // Configuration reflection (docs/09 §2): resolved values, nothing mutable, no provider.

    public ReadMode readMode() {
        return readMode;
    }

    public int writeSuite() {
        return writeSuite.id();
    }

    /** Unmodifiable, in ascending order. */
    public Set<Integer> allowedSuites() {
        return allowed.suites();
    }

    /** Whether provisional suites are armed (spec §4.8), by either mechanism. */
    public boolean provisionalArmed() {
        return armed;
    }

    /**
     * The validated index declarations, by {@link #indexRegistryKey} (docs/09 §2): resolved, with
     * every default filled in. Unmodifiable, and each value is immutable.
     */
    public Map<String, ValidatedIndex> indexes() {
        return indexes;
    }

    // ----------------------------------------------------------------------------------------
    // What a caller needs to compare its own declarations with a client's, and to check text
    // before it reaches a refusal (docs/09 §7, §7.1, §12).

    /**
     * Validates {@code declaration} as {@link Builder#build} does, and returns it resolved.
     *
     * @throws ConfigurationError naming the first rule it fails
     */
    public static ValidatedIndex validateIndexDeclaration(IndexDeclaration declaration) {
        return IndexValidation.validate(declaration);
    }

    /** The key {@link #indexes} files an index under: table and column in hex, then the id. */
    public static String indexRegistryKey(byte[] tableUuid, byte[] columnUuid, String indexId) {
        if (tableUuid == null || columnUuid == null || indexId == null) {
            throw new InvalidArgumentError("a registry key needs a table, a column and an id");
        }
        return HEX.formatHex(tableUuid) + "/" + HEX.formatHex(columnUuid) + "/" + indexId;
    }

    /**
     * The first code point in {@code text} that {@code nfc-casefold-v1} would refuse, with its
     * offset in code points; empty if there is none (docs/09 §7.1). A lone surrogate is reported
     * too, since it is refused on the same terms.
     */
    public static Optional<Unassigned> firstUnassigned(CharSequence text) {
        if (text == null) {
            throw new InvalidArgumentError("the text to check is null");
        }
        int[] u = Normalizers.firstUnassigned(text);
        return u == null ? Optional.empty() : Optional.of(new Unassigned(u[0], u[1]));
    }

    // ----------------------------------------------------------------------------------------
    // The header accessor (docs/09 §4, §12; #241): tooling's read of stored header bytes.

    /**
     * The {@code suite_id} and {@code key_id} of {@code value}, if it is an envelope; empty
     * otherwise. A value is returned exactly when {@link #isCiphertext} is true (spec §3.4's first
     * row): a {@code fmt_ver} 0x02 operand of 111 bytes or more, which {@code decrypt} refuses
     * with {@code UNKNOWN_FORMAT_VERSION}, is empty here, because a future format may move {@code
     * suite_id}. A {@code 0xFF02} envelope is reported, although no client can be configured for
     * that suite: recognition is the registry's alone.
     *
     * <p>Needs no client and no key: it never decrypts, never calls a key provider, and does not
     * depend on any client's read mode or allow-list. It never throws, for any operand, and a
     * null is empty. The result is unauthenticated: a {@code decrypt} of the same bytes that
     * succeeds is what verifies it, so tooling uses it to classify and count ({@code
     * tools/backfill/PROCEDURE.md} §7.1, §8), never to conclude that a value is sound. The key id
     * returned is a copy, not a view of {@code value}.
     */
    public static Optional<HeaderFields> readHeader(byte[] value) {
        if (value == null) {
            return Optional.empty();
        }
        Operand op = Operand.of(value);
        return EnvelopeCodec.recognize(op) instanceof Recognition.Envelope e
                ? Optional.of(new HeaderFields(e.suite().id(), EnvelopeCodec.keyIdOf(op)))
                : Optional.empty();
    }

    /**
     * Builds a {@link Fieldseal}. {@link #build} validates everything and the result is
     * immutable (docs/09 §2).
     */
    public static final class Builder {
        private KeyProvider keyProvider;
        private Set<Integer> allowedSuites;
        private Integer writeSuite;
        private ReadMode readMode = ReadMode.STRICT;
        private boolean armProvisionalSuites;
        private Consumer<String> onWarning;
        private FieldsealMetrics metrics;
        private Function<String, String> environment = System::getenv;
        private RecordKeys recordKeys = KeyDerivation::recordKey;
        private List<IndexDeclaration> indexes = List.of();

        private Builder() {}

        /**
         * The blind indexes this client derives (docs/09 §7). Each is validated in {@link
         * #build}; a declaration carrying an override is logged there, through {@link
         * #onWarning}, because spec §7.6 requires the override to be logged.
         */
        public Builder indexes(Collection<IndexDeclaration> declarations) {
            this.indexes = declarations == null ? null : new ArrayList<>(declarations);
            return this;
        }

        /** Required. */
        public Builder keyProvider(KeyProvider provider) {
            this.keyProvider = provider;
            return this;
        }

        /** Required and non-empty: there is no default (spec §4.3). */
        public Builder allowedSuites(Set<Integer> suites) {
            // Not Set.copyOf, which throws on a null element before AllowList can refuse it
            // with the ConfigurationError that names it.
            this.allowedSuites = suites == null ? null : new java.util.HashSet<>(suites);
            return this;
        }

        /** Required; must be in {@link #allowedSuites}. */
        public Builder writeSuite(int suiteId) {
            this.writeSuite = suiteId;
            return this;
        }

        /** Default {@link ReadMode#STRICT}. */
        public Builder readMode(ReadMode mode) {
            this.readMode = mode;
            return this;
        }

        /**
         * spec §4.8's in-code arming form. The environment variable {@code
         * FIELDSEAL_ARM_PROVISIONAL_SUITES=1} arms too, and either is enough; both are read in
         * {@link #build}.
         */
        public Builder armProvisionalSuites(boolean arm) {
            this.armProvisionalSuites = arm;
            return this;
        }

        /**
         * Where warnings go (docs/09 §2): a permissive or readonly client, and the static provider
         * outside test configuration, at construction; and, on the value path, the first failure
         * of each {@link #metrics} hook method. By default, {@link System.Logger} at {@code
         * WARNING}. A sink that throws at construction fails {@link #build}. On the value path a
         * {@code RuntimeException} or {@code LinkageError} it throws is contained, so it does not
         * change an operation's outcome; any other {@code Error} propagates and replaces it.
         */
        public Builder onWarning(Consumer<String> sink) {
            this.onWarning = sink;
            return this;
        }

        /**
         * docs/09 §2's metrics hook: plaintext reads and decrypt errors by code (see {@link
         * FieldsealMetrics} for exactly what is counted). Optional; null, the default, counts
         * nothing. The cache's counters are the key provider's, not this hook's (docs/09 §8.3).
         */
        public Builder metrics(FieldsealMetrics hook) {
            this.metrics = hook;
            return this;
        }

        /** Test seam: the environment {@link #build} reads. */
        Builder environment(Function<String, String> env) {
            this.environment = env;
            return this;
        }

        /** Test seam: how record keys are derived, so a test can see them erased. */
        Builder recordKeys(RecordKeys derive) {
            this.recordKeys = derive;
            return this;
        }

        /** @throws ConfigurationError on the first setting that fails validation */
        public Fieldseal build() {
            if (keyProvider == null) {
                throw new ConfigurationError("keyProvider is required (docs/09 §2)");
            }
            if (readMode == null) {
                throw new ConfigurationError("readMode may not be null");
            }
            AllowList allow = AllowList.of(allowedSuites);
            for (int id : allow.suites()) {
                Suite s = Registry.lookup(id).orElseThrow();
                if (!s.implemented()) {
                    throw unimplemented(s, "allowedSuites");
                }
            }
            if (writeSuite == null) {
                throw new ConfigurationError("writeSuite is required (docs/09 §2)");
            }
            if (!allow.permits(writeSuite)) {
                throw new ConfigurationError(String.format("writeSuite 0x%04X is not in"
                        + " allowedSuites %s (docs/09 §2)", writeSuite, hexes(allow.suites())));
            }
            Suite write = Registry.lookup(writeSuite).orElseThrow();

            boolean armed = armProvisionalSuites
                    || "1".equals(environment.apply(SuiteProvisionalError.ARMING_VARIABLE));

            Consumer<String> warn = onWarning != null ? onWarning : Builder::log;
            if (readMode != ReadMode.STRICT) {
                warn.accept("Fieldseal client in " + readMode.name().toLowerCase(Locale.ROOT)
                        + " mode: non-envelope input is returned as-is on decrypt. Use it for"
                        + " migration or rollback windows only (spec §10.3)");
            }
            if (keyProvider instanceof KeyProviders.StaticProvider
                    && !"1".equals(environment.apply(TEST_MODE_VARIABLE))) {
                warn.accept("Fieldseal client using the static key provider outside test"
                        + " configuration: it is for tests and development only (spec §8)");
            }
            Map<String, ValidatedIndex> registry = registry(warn);
            return new Fieldseal(this, keyProvider, write, allow, armed, registry, warn);
        }

        private Map<String, ValidatedIndex> registry(Consumer<String> warn) {
            if (indexes == null) {
                throw new ConfigurationError("indexes may not be null; pass an empty list");
            }
            Map<String, ValidatedIndex> out = new LinkedHashMap<>();
            for (IndexDeclaration d : indexes) {
                ValidatedIndex v = IndexValidation.validate(d);
                if (out.putIfAbsent(v.registryKey(), v) != null) {
                    throw new ConfigurationError("index '" + v.indexId() + "' is declared twice"
                            + " on table " + HEX.formatHex(v.tableUuid()) + ", column "
                            + HEX.formatHex(v.columnUuid()) + " (spec §7.2: one key per index)");
                }
                if (v.cardinalityOverride() != null) {
                    warn.accept(overridden(v, "spec §7.6's cardinality gate",
                            v.cardinalityOverride()));
                }
                if (v.onUnindexable() == IndexDeclaration.OnUnindexable.BUCKET) {
                    warn.accept(overridden(v, "docs/09 §7.2's refusal of unindexable values"
                            + " (on_unindexable = bucket)", v.unindexableOverride()));
                }
            }
            return out;
        }

        private static String overridden(ValidatedIndex v, String rule,
                IndexDeclaration.ReviewedOverride o) {
            return "index '" + v.indexId() + "' on table " + HEX.formatHex(v.tableUuid())
                    + ", column " + HEX.formatHex(v.columnUuid()) + " overrides " + rule
                    + ": \"" + o.reason() + "\", approved by " + o.approvedBy() + " on "
                    + o.date();
        }

        /** The {@code unimplemented-registered-suite} pin: refused, naming G7. */
        private static ConfigurationError unimplemented(Suite s, String setting) {
            return new ConfigurationError(setting + " names " + s.hexId() + " (" + s.name()
                    + "), which is registered but not implemented by this core; the suite is"
                    + " unbuilt pending G7 (spec §4.2). Its envelopes are still recognized, and"
                    + " decrypting one is SUITE_NOT_ALLOWED");
        }

        private static String hexes(Set<Integer> ids) {
            return ids.stream().map(i -> String.format("0x%04X", i)).toList().toString();
        }

        private static void log(String message) {
            System.getLogger("dev.fieldseal.core").log(System.Logger.Level.WARNING, message);
        }
    }
}
