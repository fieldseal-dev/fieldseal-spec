package dev.fieldseal.core;

import static dev.fieldseal.core.Fixtures.COLUMN;
import static dev.fieldseal.core.Fixtures.TABLE;
import static dev.fieldseal.core.Fixtures.builder;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.fieldseal.core.errors.CommitmentInvalidError;
import dev.fieldseal.core.errors.ContextLengthExceededError;
import dev.fieldseal.core.errors.FieldsealError;
import dev.fieldseal.core.internal.envelope.BufferLimits;
import dev.fieldseal.core.internal.envelope.SyntheticOperand;
import dev.fieldseal.core.internal.registry.Registry;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * G14 (#43; spec §6.1, §9; decided 2026-12-01): {@code tenant_id} and {@code row_id} are each at
 * most 4,096 bytes; a core MUST accept every length up to the bound, and MUST refuse a longer one
 * with {@code CONTEXT_LENGTH_EXCEEDED} before key acquisition, in all four value operations.
 *
 * <p>At the bound, the tests check that the end of each field reaches the derivation, not only
 * that the value path does not throw: the longest {@code canonical_context} is 8,313 bytes, past
 * Node's 1,024-byte {@code info} cap, which the bound makes non-conformant. Only the last byte is
 * varied, so a derivation that skipped a byte in the middle would pass them; a cap would not.
 *
 * <p>Until G14 these were 70,000-byte fields that every operation accepted. They are refusals now
 * ({@link #seventyThousandBytesIsRefusedEverywhere}).
 *
 * <p>The one input the bound does not refuse is a non-envelope under {@code permissive} or {@code
 * readonly}: spec §6.1 has {@code decrypt} pass it through (§10.3) whatever the context holds, since
 * nothing is derived from it ({@link #aNonEnvelopeIsPassedThroughWhateverTheContextHolds};
 * {@code errors/policy/decrypt-pass-through-row-id-4097b-permissive}).
 */
class LargeContextTest {

    private static final int MAX = 4096;
    private static final byte[] PT = "123-45-6789".getBytes(StandardCharsets.US_ASCII);

    /** An {@code n}-byte field; {@code last} is its final byte, the one the neighbour changes. */
    private static byte[] field(int n, int fill, int last) {
        byte[] b = Fixtures.bytes(n, fill);
        b[n - 1] = (byte) last;
        return b;
    }

    private static FieldContext sized(int tenantLen, int rowLen, int tenantLast, int rowLast) {
        return FieldContext.of(TABLE, COLUMN).withTenant(field(tenantLen, 0x54, tenantLast))
                .withRow(field(rowLen, 0x52, rowLast));
    }

    /** Both fields at exactly the bound. */
    private static FieldContext atMax(int tenantLast, int rowLast) {
        return sized(MAX, MAX, tenantLast, rowLast);
    }

    private static Fieldseal client(Fixtures.SpyProvider p) {
        return builder(p).indexes(List.of(Fixtures.emailIndex().build())).build();
    }

    @Test
    void encryptDecryptAndRotateRoundTripAtTheBound() {
        Fieldseal fs = client(new Fixtures.SpyProvider());
        FieldContext ctx = atMax(1, 1);
        byte[] env = fs.encrypt(PT, ctx);
        assertArrayEquals(PT, fs.decrypt(env, ctx));
        assertArrayEquals(PT, fs.decrypt(fs.rotate(env, ctx), ctx));
        // and the bound per field, the other absent
        for (FieldContext one : List.of(FieldContext.of(TABLE, COLUMN).withTenant(field(MAX, 1, 1)),
                FieldContext.of(TABLE, COLUMN).withRow(field(MAX, 1, 1)))) {
            assertArrayEquals(PT, fs.decrypt(fs.encrypt(PT, one), one));
        }
    }

    /**
     * The last byte of a 4,096-byte {@code tenant_id} changes the index key. An HKDF that stopped
     * reading {@code info} early would give both tenants one key, and so one index for every value.
     */
    @Test
    void theLastTenantByteReachesTheIndexKey() {
        Fieldseal fs = client(new Fixtures.SpyProvider());
        List<String> a = new ArrayList<>();
        List<String> b = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            String value = "user" + i + "@example.com";
            a.add(Arrays.toString(fs.blindIndex(value, atMax(1, 1).forIndex("email-eq"))));
            b.add(Arrays.toString(fs.blindIndex(value, atMax(2, 1).forIndex("email-eq"))));
        }
        // Truncated to 15 bits, one pair may collide by chance; eight cannot.
        assertFalse(a.equals(b), "two tenants differing in their last byte derived one index key");
    }

    /**
     * The last byte of each 4,096-byte field changes the record key, so the commitment refuses.
     * Were it cut from {@code info}, the record key would match and only the AAD, which carries
     * the whole context, would refuse: {@code TAG_INVALID}, not {@code COMMITMENT_INVALID}.
     */
    @Test
    void theLastByteOfEitherFieldReachesTheRecordKey() {
        Fieldseal fs = client(new Fixtures.SpyProvider());
        byte[] env = fs.encrypt(PT, atMax(1, 1));
        assertThrows(CommitmentInvalidError.class, () -> fs.decrypt(env, atMax(2, 1)), "tenant");
        assertThrows(CommitmentInvalidError.class, () -> fs.decrypt(env, atMax(1, 2)), "row");
    }

    /**
     * 4,097 bytes in either field, the other within the bound, is refused by every operation
     * with zero key-provider calls, and the message names the field and the bound and carries no
     * identifier byte. {@code decrypt} and {@code rotate} are given a valid envelope written
     * under an in-bound context, so the refusal does not depend on what is stored.
     */
    @Test
    void oneByteOverTheBoundIsRefusedByEveryOperation() {
        assertRefusedEverywhere(MAX + 1);
    }

    /**
     * Spec §6.1, §10.3 (G14): in {@code permissive} and {@code readonly}, {@code decrypt} of input
     * that is not an envelope returns it unchanged (the same array) with a 4,097-byte {@code
     * row_id}, {@code tenant_id}, or both, and asks the provider for nothing; a valid envelope
     * under the same context is still {@code CONTEXT_LENGTH_EXCEEDED}, so the bound is not lifted
     * by the mode, only kept off the input nothing is derived from. The first case is the context
     * of {@code errors/policy/decrypt-pass-through-row-id-4097b-permissive}: {@code tenant_id} at
     * the bound, {@code row_id} one past it.
     */
    @Test
    void aNonEnvelopeIsPassedThroughWhateverTheContextHolds() {
        for (ReadMode mode : List.of(ReadMode.PERMISSIVE, ReadMode.READONLY)) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = client(new Fixtures.SpyProvider()).encrypt(PT, atMax(1, 1));
            Fieldseal fs = builder(p).readMode(mode)
                    .indexes(List.of(Fixtures.emailIndex().build())).build();
            for (FieldContext over : List.of(sized(MAX, MAX + 1, 1, 1), sized(MAX + 1, MAX, 1, 1),
                    sized(MAX + 1, MAX + 1, 1, 1))) {
                byte[] plain = PT.clone();
                byte[] out = fs.decrypt(plain, over);
                assertSame(plain, out, mode + ": the non-envelope is not returned as-is");
                assertArrayEquals(PT, out, mode + ": the non-envelope was changed");
                FieldsealError e = assertThrows(ContextLengthExceededError.class,
                        () -> fs.decrypt(env, over), mode + ": a valid envelope");
                assertEquals("CONTEXT_LENGTH_EXCEEDED", e.code());
            }
            assertTrue(p.calls.isEmpty(), mode + ": provider reached: " + p.calls);
        }
    }

    /**
     * Where {@code decrypt} refuses an over-bound field, against the steps before it (#279;
     * docs/issues/G05-error-precedence.md). Spec §9 puts the bound outside the decrypt-path error
     * ordering, so its place against recognition and the allow-list is each core's choice (docs/09
     * §3.2), and this pins this core's position, not a required one: at the context step, after
     * the allow-list. In every read mode, with a 4,097-byte {@code
     * row_id} or {@code tenant_id}, the reserved {@code fmt_ver} is {@code UNKNOWN_FORMAT_VERSION},
     * an over-long envelope is the decrypt-side {@code LENGTH_EXCEEDED} and a recognized {@code
     * 0xFF02} envelope, never allow-listed, is {@code SUITE_NOT_ALLOWED}; only an allow-listed
     * envelope reaches the bound. Within the context step the bound precedes the index check: an
     * over-bound context that names an index is {@code CONTEXT_LENGTH_EXCEEDED}, not {@code
     * INVALID_ARGUMENT}. No case reaches the provider. The TypeScript core refuses the bound right
     * after recognition instead, before all three of those codes.
     */
    @Test
    void decryptRefusesAnOverBoundFieldOnlyAfterTheAllowList() {
        byte[] reserved = new byte[111];
        reserved[0] = 0x02;
        byte[] ff02 = Arrays.copyOf(SyntheticOperand.header(Registry.FF02),
                (int) BufferLimits.fixedOverhead(Registry.FF02));
        for (ReadMode mode : List.of(ReadMode.STRICT, ReadMode.PERMISSIVE, ReadMode.READONLY)) {
            Fixtures.SpyProvider p = new Fixtures.SpyProvider();
            byte[] env = client(new Fixtures.SpyProvider()).encrypt(PT, atMax(1, 1));
            Fieldseal fs = builder(p).readMode(mode)
                    .indexes(List.of(Fixtures.emailIndex().build())).build();
            for (FieldContext over
                    : List.of(sized(MAX, MAX + 1, 1, 1), sized(MAX + 1, MAX, 1, 1))) {
                String at = mode + ", tenant_id " + over.tenantIdLength() + ", row_id "
                        + over.rowIdLength();
                assertEquals("UNKNOWN_FORMAT_VERSION",
                        codeOf(() -> fs.decrypt(reserved, over)), at);
                assertEquals("LENGTH_EXCEEDED", codeOf(() -> fs.decrypt(SyntheticOperand.strict(
                        BufferLimits.fixedOverhead(Registry.FF01) + (1L << 31),
                        SyntheticOperand.ff01Header()), over)), at);
                assertEquals("SUITE_NOT_ALLOWED", codeOf(() -> fs.decrypt(ff02, over)), at);
                assertEquals("CONTEXT_LENGTH_EXCEEDED", codeOf(() -> fs.decrypt(env, over)), at);
                assertEquals("CONTEXT_LENGTH_EXCEEDED",
                        codeOf(() -> fs.decrypt(env, over.forIndex("email-eq"))), at);
            }
            assertTrue(p.calls.isEmpty(), mode + ": provider reached: " + p.calls);
        }
    }

    private static String codeOf(Executable call) {
        return assertThrows(FieldsealError.class, call).code();
    }

    /** The 70,000-byte fields this test used to accept (S8): refused now, as any over the bound. */
    @Test
    void seventyThousandBytesIsRefusedEverywhere() {
        assertRefusedEverywhere(70_000);
    }

    private static void assertRefusedEverywhere(int over) {
        Fixtures.SpyProvider p = new Fixtures.SpyProvider();
        Fieldseal fs = client(p);
        byte[] env = fs.encrypt(PT, atMax(1, 1));
        p.calls.clear();
        record Case(String field, FieldContext ctx) { }
        for (Case c : List.of(new Case("tenant_id", sized(over, MAX, 1, 1)),
                new Case("row_id", sized(MAX, over, 1, 1)))) {
            List<Function<FieldContext, Executable>> ops = List.of(
                    x -> () -> fs.encrypt(PT, x),
                    x -> () -> fs.decrypt(env, x),
                    x -> () -> fs.rotate(env, x),
                    x -> () -> fs.blindIndex("a@example.com", x.forIndex("email-eq")),
                    x -> () -> fs.blindIndex(PT, x.forIndex("email-eq")),
                    x -> () -> fs.unindexableMarker(x.forIndex("email-eq")));
            for (Function<FieldContext, Executable> op : ops) {
                FieldsealError e = assertThrows(ContextLengthExceededError.class, op.apply(c.ctx()));
                assertEquals("CONTEXT_LENGTH_EXCEEDED", e.code());
                String m = e.getMessage();
                assertTrue(m.contains(c.field()) && m.contains(String.valueOf(over))
                        && m.contains("4096"), m);
                assertFalse(m.contains("5454545454") || m.contains("5252525252")
                        || m.contains("TTTTT") || m.contains("RRRRR"), "identifier bytes: " + m);
                assertTrue(p.calls.isEmpty(), c.field() + ": provider reached: " + p.calls);
            }
        }
    }
}
