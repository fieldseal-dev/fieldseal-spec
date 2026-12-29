"""Bite checks for the Java core: each mutation must turn the tests it names red.

A test that has never been seen to fail proves only that it does not fail. For each entry below,
this script applies one mutation to the core's source, runs the named Gradle test tasks, records
the verdict, and restores the file, whatever happens.

Three rules keep a verdict honest (docs/07 §7, 2026-09-25, the S4b entry):

1. **A control first.** Every task named below is run unmutated before any mutation, and must
   pass. A task that fails unmutated would "bite" every mutation.
2. **Only failing tests count.** A mutation bites only when Gradle reports failing tests. A
   compile error or a launch failure is reported as BROKEN, never as a bite. (The S4a record was
   produced by a runner whose Gradle call never launched, and every run was printed as a bite.)
3. **The wrapper by absolute path.** `cmd /c gradlew.bat` from a subprocess does not launch on
   every Windows setup; the wrapper is invoked by its full path.

Entries marked `expect="none"` are mutations that cannot be observed today. They are run to show
that they change no outcome, which is itself a claim the record makes.

Usage, from anywhere, with JAVA_HOME set to a JDK 21:

    python core/java/scripts/bite_checks.py              # every entry
    python core/java/scripts/bite_checks.py cache warm   # entries whose name contains a word
    python core/java/scripts/bite_checks.py --anchors    # no JDK, no Gradle: see below

`--anchors` only counts: it reads each entry's file and reports every entry whose old text does
not occur exactly once, which is how an entry goes stale when the source moves. It runs in under
a second, so it can run where the full script cannot.

Exit status 0 when every verdict is as expected; 1 otherwise; 3 when the control fails.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent  # core/java
M = ROOT / "fieldseal-core/src/main/java/dev/fieldseal/core"
I = M / "internal"
CORE = ":fieldseal-core:test --tests "
VEC = ":fieldseal-core-testing:test --tests "
UNARMED = ":fieldseal-core-testing:unarmedTest"
FRESH = ":fieldseal-core-testing:freshJvmTest"
T = ROOT / "fieldseal-core-testing/src/test/java/dev/fieldseal/core/harness"

# (name, file, old text, new text, test tasks, expectation). The old text must occur exactly once.
MUTATIONS = [
    # ---- S4a: the primitives -------------------------------------------------------------
    ("s4a hkdf: empty salt passed through, not 64 zero bytes", I / "kdf/Hkdf.java",
     "byte[] macKey = salt.length == 0 ? new byte[HASH_LEN] : salt;", "byte[] macKey = salt;",
     [CORE + "*HkdfTest", VEC + "*CommitmentVectorsTest"], "red"),
    # Added at S8 (G14, #43; docs/27 §5.2): a platform-style cap on info. Round trips still pass,
    # since the AAD carries the whole context, so only the last-byte tests can see it. Since the
    # G14 decision (2026-12-01) those tests run at the 4,096-byte bound, not at 70,000 bytes.
    ("s4a hkdf: info capped at 1,024 bytes, as Node's hkdfSync caps it", I / "kdf/Hkdf.java",
     "            mac.update(info);", "            mac.update(info, 0, Math.min(info.length, 1024));",
     [CORE + "*LargeContextTest"], "red"),
    ("s4a context: row_id presence bit wrong", I / "context/CanonicalContext.java",
     "PRESENCE_ROW = 0x02;", "PRESENCE_ROW = 0x04;",
     [VEC + "*ContextVectorsTest", CORE + "*CanonicalContextTest"], "red"),
    ("s4a context: purpose without its u64be prefix", I / "context/CanonicalContext.java",
     "        w.prefixed(purpose);\n        return w.done();",
     "        w.raw(purpose);\n        return w.done();",
     [VEC + "*ContextVectorsTest"], "red"),
    ("s4a context: absent tenant_id encoded as empty", I / "context/CanonicalContext.java",
     "int presence = (ctx.tenantId() != null ? PRESENCE_TENANT : 0)",
     "int presence = (ctx.tenantId() != null && ctx.tenantId().length > 0 ? PRESENCE_TENANT : 0)",
     [VEC + "*ContextVectorsTest"], "red"),
    # Until suite 0.9.0 the pinned kdf/index-key/row-id-dropped vector carried no row_id, so only
    # the unit test saw this one (docs/07 §7, 2026-09-25); since 0.9.0 it carries one (#191).
    ("s4a context: index key keeps row_id", I / "context/CanonicalContext.java",
     "return encode(ctx.withoutRowId());", "return encode(ctx);",
     [VEC + "*KdfVectorsTest", CORE + "*CanonicalContextTest"], "red"),
    ("s4a commitment: label off by one byte", I / "commitment/Commitment.java",
     '"fieldseal-commit-v1".getBytes', '"fieldseal-commit-v2".getBytes',
     [VEC + "*CommitmentVectorsTest", CORE + "*CommitmentTest"], "red"),
    ("s4a context: AAD drops the fmt_ver prefix", I / "context/CanonicalContext.java",
     "        w.prefixed(ver);", "        w.raw(ver);",
     [VEC + "*EnvelopeCryptoVectorsTest"], "red"),
    ("s4a kdf: record-key salt is msg_seed only", I / "kdf/KeyDerivation.java",
     "return Hkdf.derive(tenantDek, recordKeySalt(keyId, msgSeed), canonicalContext,",
     "return Hkdf.derive(tenantDek, msgSeed, canonicalContext,",
     [VEC + "*KdfVectorsTest"], "red"),
    ("s4a aead: decrypt through update() then doFinal", I / "aead/Ff01Aead.java",
     "int written = c.doFinal(envelope, ctOffset, ctAndTagLen, out, 0);",
     "int written = c.update(envelope, ctOffset, ctAndTagLen, out, 0);"
     " written += c.doFinal(out, written);",
     [CORE + "*Ff01AeadTest"], "red"),
    ("s4a commitment: length check removed", I / "commitment/Commitment.java",
     "        if (envelopeCommitment.length != suite.commitLen()) {", "        if (false) {",
     [CORE + "*CommitmentTest"], "red"),
    ("s4a aead: range check removed", I / "aead/Ff01Aead.java",
     "        if (offset < 0 || offset + len > envelope.length) {", "        if (false) {",
     [CORE + "*Ff01AeadTest"], "red"),
    ("s4a context: fmt_ver narrowed unchecked", I / "context/CanonicalContext.java",
     "        if (fmtVer < 0 || fmtVer > 0xFF) {", "        if (false) {",
     [CORE + "*CanonicalContextTest"], "red"),

    # ---- S4b: the client, providers and cache --------------------------------------------
    ("s4b client: encrypt guard moved one statement later", M / "Fieldseal.java",
     "        BufferLimits.requirePlaintextWithinBound(plaintext);\n"
     "        FieldContext c = requireContext(ctx);\n",
     "        FieldContext c = requireContext(ctx);\n"
     "        BufferLimits.requirePlaintextWithinBound(plaintext);\n",
     [CORE + "*ApiBoundaryOrderTest"], "red"),
    ("s4b client: encrypt guard removed", M / "Fieldseal.java",
     "        BufferLimits.requirePlaintextWithinBound(plaintext);\n"
     "        FieldContext c = requireContext(ctx);\n",
     "        FieldContext c = requireContext(ctx);\n",
     [CORE + "*SeamWiringTest"], "red"),
    # G14 (#43, decided 2026-12-01; spec §6.1, §9): CONTEXT_LENGTH_EXCEEDED over 4,096 bytes.
    ("g14 client: the context-length refusal removed", M / "Fieldseal.java",
     "        requireContextWithinBound(ctx);\n", "",
     [CORE + "*LargeContextTest", CORE + "*ApiBoundaryOrderTest", VEC + "*ClientVectorsTest"],
     "red"),
    ("g14 client: the bound off by one (4,097 accepted)", M / "Fieldseal.java",
     "if (c.rowIdLength() > ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN) {",
     "if (c.rowIdLength() > ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN + 1) {",
     [CORE + "*ApiBoundaryOrderTest"], "red"),
    ("g14 client: the bound off by one (4,096 refused)", M / "Fieldseal.java",
     "if (c.tenantIdLength() > ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN) {",
     "if (c.tenantIdLength() >= ContextLengthExceededError.MAX_CONTEXT_FIELD_LEN) {",
     [CORE + "*LargeContextTest", CORE + "*ApiBoundaryOrderTest"], "red"),
    # Spec §6.1, §10.3 (G14, owner's review of #382): in permissive and readonly, a non-envelope
    # is passed through whatever the context holds. Checking the bound before recognition (the
    # null guard keeps a null context's behaviour as it was) turns that pass-through into a
    # refusal; the unit test and errors/policy/decrypt-pass-through-row-id-4097b-permissive see it.
    ("g14 client: decrypt checks the bound before recognition", M / "Fieldseal.java",
     "        return switch (EnvelopeCodec.frontOfDecrypt(envelope)) {\n",
     "        if (ctx != null) {\n            requireContextWithinBound(ctx);\n        }\n"
     "        return switch (EnvelopeCodec.frontOfDecrypt(envelope)) {\n",
     [CORE + "*LargeContextTest", VEC + "*ClientVectorsTest"], "red"),
    # #279 (docs/issues/G05-error-precedence.md): on decrypt this core checks the bound at the
    # context step, after the allow-list. Spec §9 leaves that free; checking the bound right after
    # recognition, as the TypeScript core does, turns SUITE_NOT_ALLOWED into CONTEXT_LENGTH_EXCEEDED.
    ("g14 client: decrypt checks the bound before the allow-list", M / "Fieldseal.java",
     "        Suite suite = p.suite();\n        if (!allowed.permits(suite.id())) {\n",
     "        Suite suite = p.suite();\n        if (ctx != null) {\n"
     "            requireContextWithinBound(ctx);\n        }\n"
     "        if (!allowed.permits(suite.id())) {\n",
     [CORE + "*LargeContextTest"], "red"),
    ("s4b client: SUITE_PROVISIONAL before MODE_VIOLATION", M / "Fieldseal.java",
     "        refuseInReadonly(\"encrypt\");\n        requireArmed();\n",
     "        requireArmed();\n        refuseInReadonly(\"encrypt\");\n",
     [CORE + "*ApiBoundaryOrderTest", VEC + "*ClientVectorsTest"], "red"),
    ("s4b client: AEAD opened without a verified commitment", M / "Fieldseal.java",
     "                if (!Commitment.verify(suite, recordKey, p.commitment(), KDF)) {\n"
     "                    return null;\n                }\n",
     "                Commitment.verify(suite, recordKey, p.commitment(), KDF);\n",
     [VEC + "*ClientVectorsTest", CORE + "*ApiBoundaryOrderTest"], "red"),
    ("s4b client: record_key not erased on decrypt", M / "Fieldseal.java",
     "            } finally {\n                Arrays.fill(recordKey, (byte) 0);\n            }\n"
     "        });\n",
     "            } finally {\n            }\n        });\n",
     [CORE + "*KeyMaterialOwnershipTest"], "red"),
    ("s4b client: record_key not erased on encrypt", M / "Fieldseal.java",
     "            return env;\n        } finally {\n            Arrays.fill(recordKey, (byte) 0);\n"
     "        }",
     "            return env;\n        } finally {\n        }",
     [CORE + "*KeyMaterialOwnershipTest"], "red"),
    ("s4b client: the core erases the provider's candidate key", M / "Fieldseal.java",
     "            } finally {\n                Arrays.fill(recordKey, (byte) 0);\n            }\n"
     "        });\n",
     "            } finally {\n                Arrays.fill(recordKey, (byte) 0);\n"
     "                Arrays.fill(dek, (byte) 0);\n            }\n        });\n",
     [CORE + "*KeyMaterialOwnershipTest"], "red"),
    ("s4b client: strict mode passes non-envelopes through", M / "Fieldseal.java",
     "                if (readMode == ReadMode.STRICT) {\n", "                if (false) {\n",
     [VEC + "*ClientVectorsTest"], "red"),
    ("s4b client: rotate passes non-envelopes through", M / "Fieldseal.java",
     "            case DecryptFront.NonEnvelope n -> throw new NotCiphertextError(\"rotate takes an\"\n"
     "                    + \" envelope in every read mode (spec §11.1)\");",
     "            case DecryptFront.NonEnvelope n -> bytes(envelope).clone();",
     [VEC + "*ClientVectorsTest"], "red"),
    ("s4b client: 0xFF02 accepted in allowedSuites", M / "Fieldseal.java",
     "                if (!s.implemented()) {", "                if (false) {",
     [CORE + "*FieldsealTest"], "red"),
    ("s4b client: arming trims whitespace", M / "Fieldseal.java",
     "|| \"1\".equals(environment.apply(SuiteProvisionalError.ARMING_VARIABLE));",
     "|| \"1\".equals(String.valueOf(environment.apply(SuiteProvisionalError.ARMING_VARIABLE))"
     ".strip());",
     [CORE + "*FieldsealTest"], "red"),
    ("s4b client: provider exception escapes unmapped", M / "Fieldseal.java",
     "            km = provider.encryptionKey(r);\n        } catch (KeyUnavailableError e) {\n"
     "            throw e;\n        } catch (RuntimeException e) {",
     "            km = provider.encryptionKey(r);\n        } catch (KeyUnavailableError e) {\n"
     "            throw e;\n        } catch (UnsupportedOperationException e) {",
     [CORE + "*FieldsealTest"], "red"),
    # docs/09 §3.2 step 4. With 0xFF01 the only configurable suite, the header's suite_id and
    # writeSuite are always equal, so this cannot bite until a second suite is built.
    ("s4b client: decrypt context suite_id from writeSuite (cannot bite yet)", M / "Fieldseal.java",
     "        byte[] cc = CanonicalContext.encode(fields(c, suite.id()));\n"
     "        Candidates candidates",
     "        byte[] cc = CanonicalContext.encode(fields(c, writeSuite.id()));\n"
     "        Candidates candidates",
     [":fieldseal-core:test", ":fieldseal-core-testing:test"], "none"),
    ("s4b cache: reads count as uses", I / "cache/DekCache.java",
     "                    out.put(k.version(), e.key.clone());",
     "                    e.uses++;\n                    out.put(k.version(), e.key.clone());",
     [CORE + "*DekCacheTest"], "red"),
    ("s4b cache: maxUses off by one", I / "cache/DekCache.java",
     "                if (e.uses >= limits.maxUses()) {",
     "                if (e.uses > limits.maxUses()) {",
     [CORE + "*DekCacheTest"], "red"),
    # #212 / #221: the index role has no use budget (docs/09 §8.3).
    ("212 cache: index-role fetches spend the use budget", I / "cache/DekCache.java",
     "            if (key.slot().role() == Role.DEK) {\n                e.uses++;",
     "            if (true) {\n                e.uses++;",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    ("212 cache: no role counts, so a DEK is never use-evicted", I / "cache/DekCache.java",
     "            if (key.slot().role() == Role.DEK) {\n                e.uses++;",
     "            if (key.slot().role() == Role.INDEX) {\n                e.uses++;",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    # Iterating an access-ordered LinkedHashMap's entrySet leaves the order alone, so this is a
    # lookup that finds the key without marking it recently used.
    # The anchor names takeForEncrypt: since #200, withKey opens with the same two lines.
    ("212 cache: an index fetch does not mark the key recently used", I / "cache/DekCache.java",
     "    public Optional<byte[][]> takeForEncrypt(Key key) {\n        synchronized (entries) {\n"
     "            Entry e = entries.get(key);\n            if (e == null || !fresh(key, e)) {",
     "    public Optional<byte[][]> takeForEncrypt(Key key) {\n        synchronized (entries) {\n"
     "            Entry e = key.slot().role() != Role.INDEX ? entries.get(key)"
     " : entries.entrySet().stream().filter(x -> x.getKey().equals(key))"
     ".map(Map.Entry::getValue).findFirst().orElse(null);\n"
     "            if (e == null || !fresh(key, e)) {",
     [CORE + "*DekCacheTest"], "red"),
    ("212 envelope: an index key's refusal blames a budget it has not got",
     M / "EnvelopeProvider.java",
     '''                        : " aged out")''',
     '''                        : " aged out, used up its budget,")''',
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("212 cache: an index key skips max-age too", I / "cache/DekCache.java",
     "            if (e == null || !fresh(key, e)) {\n                return Optional.empty();\n"
     "            }\n            byte[][] out",
     "            if (e == null || (key.slot().role() == Role.DEK && !fresh(key, e))) {\n"
     "                return Optional.empty();\n            }\n            byte[][] out",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    # #471: two warms of one slot run one at a time. Without the lock, the three race tests
    # reproduce the stale warm's rollback, revocation and dropped index-key version.
    ("471 envelope: warms of one slot are not serialised", M / "EnvelopeProvider.java",
     "        ReentrantLock lock = warmLocks[warmStripe(r)];\n        lock.lock();",
     "        ReentrantLock lock = new ReentrantLock();\n        lock.lock();",
     [CORE + "*EnvelopeProviderWarmRaceTest"], "red"),
    # #225: the report runs EnvelopeProviderTest.theIndexRoleHasNoUseBudget behind the
    # index-role-use-budget pinned decision, and fails when it is missing or red.
    ("225 report: index-role fetches spend the use budget", I / "cache/DekCache.java",
     "            if (key.slot().role() == Role.DEK) {\n                e.uses++;",
     "            if (true) {\n                e.uses++;",
     [VEC + "*ConformanceReportTest"], "red"),
    ("225 report: the backing test renamed",
     ROOT / "fieldseal-core/src/test/java/dev/fieldseal/core/EnvelopeProviderTest.java",
     "    void theIndexRoleHasNoUseBudget() {", "    void theIndexRoleHasNoUseBudgetRenamed() {",
     [VEC + "*ConformanceReportTest"], "red"),
    ("225 report: an unbacked pin is not a problem", T / "ConformanceReport.java",
     "            if (unmet != null) {\n                problems.add(\"pinned_decisions.\"",
     "            if (false) {\n                problems.add(\"pinned_decisions.\"",
     [VEC + "*ConformanceReportTest"], "red"),
    ("225 validate: the backed key may be missing", T / "ConformanceReport.java",
     "        keys.addAll(PINNED_TESTS.keySet());", "",
     [VEC + "*ConformanceReportTest"], "red"),
    # #254 to-do 3: isCiphertext(null) is false (docs/09 §3.4), and the report runs the
    # wrong-typed-operand tests, so undoing the fix turns both red.
    ("254 codec: isCiphertext(null) throws again", I / "envelope/EnvelopeCodec.java",
     "return bytes != null && recognize(Operand.of(bytes))", "return recognize(Operand.of(bytes))",
     [CORE + "*WrongTypedOperandTest", VEC + "*ConformanceReportTest"], "red"),
    # #279: decrypt-order's context step is measured; checking the context before the allow-list
    # must turn the measurement red.
    ("279 client: decrypt checks the context before the allow-list", M / "Fieldseal.java",
     "        Suite suite = p.suite();\n        if (!allowed.permits(suite.id())) {",
     "        Suite suite = p.suite();\n        requireContext(ctx);\n"
     "        if (!allowed.permits(suite.id())) {",
     [CORE + "*DecryptContextStepTest"], "red"),
    # #200: the client's read takes the envelope provider's keys one at a time and erases each.
    ("200 client: the envelope provider read through the SPI again", M / "Fieldseal.java",
     "        if (provider instanceof EnvelopeProvider ep) {",
     "        if (provider instanceof EnvelopeProvider ep && false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("200 cache: withKey leaves its copy unerased", I / "cache/DekCache.java",
     "            use.accept(copy);\n        } finally {\n            Arrays.fill(copy, (byte) 0);",
     "            use.accept(copy);\n        } finally {\n            copy.clone();",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    ("200 cache: withKey counts a use", I / "cache/DekCache.java",
     "            copy = e.key.clone();\n            copies.incrementAndGet();",
     "            copy = e.key.clone();\n            e.uses++;\n            copies.incrementAndGet();",
     [CORE + "*DekCacheTest"], "red"),
    ("200 cache: withKey skips the age check", I / "cache/DekCache.java",
     "            if (e == null || !fresh(key, e)) {\n                return false;",
     "            if (e == null) {\n                return false;",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    ("200 envelope: no fallback past the named and active versions", M / "EnvelopeProvider.java",
     "        for (String v : fresh) {\n            if (!out.contains(v)) {",
     "        for (String v : List.<String>of()) {\n            if (!out.contains(v)) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("200 client: a read whose keys all left mid-read is a commitment failure",
     M / "Fieldseal.java",
     "                if (!tried) {", "                if (false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("s4b cache: eviction does not erase", I / "cache/DekCache.java",
     "            Arrays.fill(e.key, (byte) 0);\n            evictions",
     "            evictions",
     [CORE + "*DekCacheTest"], "red"),
    ("s4b cache: no single-flight", I / "cache/DekCache.java",
     "        CompletableFuture<Void> running = inFlight.putIfAbsent(key, mine);",
     "        CompletableFuture<Void> running = null;",
     [CORE + "*DekCacheTest"], "red"),
    ("s4b cache: a failed load poisons the key", I / "cache/DekCache.java",
     "        } finally {\n            inFlight.remove(key, mine);\n        }",
     "        } finally {\n        }",
     [CORE + "*DekCacheTest"], "red"),
    ("s4b provider: unwraps on the value path", M / "EnvelopeProvider.java",
     "        String version = activeVersion(slot);\n        if (version == null) {",
     "        if (activeVersion(slot) == null) {\n            warm(java.util.List.of(request)).join();\n"
     "        }\n        String version = activeVersion(slot);\n        if (version == null) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("s4b policy: CachePolicy accepts 2^32 + 1", M / "CachePolicy.java",
     "        if (maxUses < 1 || maxUses > MAX_USES_BOUND) {",
     "        if (maxUses < 1 || maxUses > MAX_USES_BOUND + 1) {",
     [CORE + "*CachePolicyProperties"], "red"),

    # ---- #190 review round -----------------------------------------------------------------
    ("review cache: an Error strands the joiners", I / "cache/DekCache.java",
     "        } catch (Throwable t) {", "        } catch (RuntimeException t) {",
     [CORE + "*DekCacheTest"], "red"),
    ("review cache: a fresh entry is not refreshed", I / "cache/DekCache.java",
     "        CompletableFuture<Void> mine = new CompletableFuture<>();",
     "        synchronized (entries) {\n            Entry e0 = entries.get(key);\n"
     "            if (e0 != null && fresh(key, e0)) {\n"
     "                return CompletableFuture.completedFuture(null);\n            }\n        }\n"
     "        CompletableFuture<Void> mine = new CompletableFuture<>();",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderTest"], "red"),
    ("review provider: unlisted versions are not retired", M / "EnvelopeProvider.java",
     "        cache.retain(slot, listed, listed.isEmpty()",
     "        cache.retain(slot, java.util.Set.copyOf(cache.freshVersions(slot)), listed.isEmpty()",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("review provider: active set before the slot has loaded", M / "EnvelopeProvider.java",
     "        for (WrappedKeyStore.WrappedKey w : versions) {\n            cache.load(",
     "        cache.retain(slot, java.util.Set.copyOf(cache.freshVersions(slot)),\n"
     "                listed.isEmpty() ? null : listed.iterator().next());\n"
     "        for (WrappedKeyStore.WrappedKey w : versions) {\n            cache.load(",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("review client: warm throws instead of failing its future", M / "Fieldseal.java",
     "        } catch (RuntimeException e) {\n            return CompletableFuture.failedFuture(e);",
     "        } catch (UnsupportedOperationException e) {\n"
     "            return CompletableFuture.failedFuture(e);",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("review client: allowedSuites copied with Set.copyOf", M / "Fieldseal.java",
     "new java.util.HashSet<>(suites);", "Set.copyOf(suites);",
     [CORE + "*FieldsealTest"], "red"),

    # ---- #192: the cache indexed by slot ---------------------------------------------------
    # The first three read mutations are anchored in candidates(), the read the SPI's
    # decryptionKeys makes: since #200, freshVersions walks the slot with the same lines, and
    # has entries of its own below.
    ("192 cache: the pre-index read (every slot walked, no recency)", I / "cache/DekCache.java",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : List.copyOf(entries.keySet())) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n"
     "                if (!k.slot().equals(slot)) {\n                    continue;\n                }\n",
     [CORE + "*DekCacheTest"], "red"),
    ("192 cache: every slot walked, recency kept (review of #198)", I / "cache/DekCache.java",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : List.copyOf(entries.keySet())) {\n"
     "                lastWalked++;\n"
     "                if (!k.slot().equals(slot)) {\n                    continue;\n                }\n"
     "                Entry e = entries.get(k);\n",
     [CORE + "*DekCacheTest"], "red"),
    ("192 cache: a read age-checks other slots", I / "cache/DekCache.java",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n",
     "        Map<String, byte[]> out = new LinkedHashMap<>();\n        synchronized (entries) {\n"
     "            for (Key o : List.copyOf(entries.keySet())) {\n"
     "                fresh(o, entries.get(o));\n            }\n"
     "            lastWalked = 0;\n",
     [CORE + "*DekCacheTest"], "red"),
    # The same three on freshVersions, the read the client makes through the envelope provider
    # since #200, and one for its recency. Until #360 only the third bit, and only through
    # EnvelopeProviderTest: DekCacheTest's #192 tests called candidates() alone.
    ("192 cache: freshVersions walks every slot, no recency", I / "cache/DekCache.java",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : List.copyOf(entries.keySet())) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n"
     "                if (!k.slot().equals(slot)) {\n                    continue;\n                }\n",
     [CORE + "*DekCacheTest"], "red"),
    ("192 cache: freshVersions walks every slot, recency kept", I / "cache/DekCache.java",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : List.copyOf(entries.keySet())) {\n"
     "                lastWalked++;\n"
     "                if (!k.slot().equals(slot)) {\n                    continue;\n                }\n"
     "                Entry e = entries.get(k);\n",
     [CORE + "*DekCacheTest"], "red"),
    ("192 cache: freshVersions age-checks other slots", I / "cache/DekCache.java",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            for (Key o : List.copyOf(entries.keySet())) {\n"
     "                fresh(o, entries.get(o));\n            }\n"
     "            lastWalked = 0;\n",
     [CORE + "*DekCacheTest"], "red"),
    # As the 212 entry: an entrySet lookup finds the key without marking it recently used.
    ("192 cache: freshVersions does not mark its keys recently used", I / "cache/DekCache.java",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.get(k);\n",
     "        List<String> out = new ArrayList<>();\n        synchronized (entries) {\n"
     "            lastWalked = 0;\n"
     "            for (Key k : keysOf(slot)) {\n"
     "                lastWalked++;\n"
     "                Entry e = entries.entrySet().stream().filter(x -> x.getKey().equals(k))"
     ".map(Map.Entry::getValue).findFirst().orElse(null);\n",
     [CORE + "*DekCacheTest"], "red"),
    ("192 cache: eviction leaves the key in its slot's index", I / "cache/DekCache.java",
     "            if (keys != null && keys.remove(key) && keys.isEmpty()) {",
     "            if (false) {",
     [CORE + "*DekCacheTest"], "red"),
    # #486: what the envelope provider keeps per slot is the cache's note, bounded by capacity.
    ("486 cache: a slot's note outlives its last key", I / "cache/DekCache.java",
     "                notes.remove(key.slot());\n", "",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderBoundsTest"], "red"),
    ("486 cache: a note kept for a slot that holds no key", I / "cache/DekCache.java",
     "if (note != null && bySlot.containsKey(slot)) {", "if (note != null) {",
     [CORE + "*DekCacheTest", CORE + "*EnvelopeProviderBoundsTest"], "red"),
    # ---- #192: warm's executor -------------------------------------------------------------
    ("192 warm: runs on the common pool, whatever executor it was given", M / "EnvelopeProvider.java",
     "        }, warmExecutor);", "        });",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 warm: the default pool's threads keep the JVM alive", M / "EnvelopeProvider.java",
     "Thread.ofPlatform().daemon().name(", "Thread.ofPlatform().daemon(false).name(",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 warm: the default pool unbounded (review of #199)", M / "EnvelopeProvider.java",
     "WARM_THREADS, WARM_THREADS,\n"
     "                1, TimeUnit.MINUTES, new LinkedBlockingQueue<>(),",
     "WARM_THREADS, Integer.MAX_VALUE,\n"
     "                1, TimeUnit.MINUTES, new java.util.concurrent.SynchronousQueue<>(),",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 warm: a default pool per provider (review of #199)", M / "KeyProviders.java",
     "return envelopeWithClock(wrapper, store, policy, EnvelopeProvider.WARM_POOL,",
     "return envelopeWithClock(wrapper, store, policy, EnvelopeProvider.warmPool(),",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 warm: threads inherit the caller's thread-locals (review of #199)",
     M / "EnvelopeProvider.java",
     ".inheritInheritableThreadLocals(false)", ".inheritInheritableThreadLocals(true)",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 envelope: a null warmExecutor accepted", M / "KeyProviders.java",
     "        if (warmExecutor == null) {", "        if (false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 envelope: the seam accepts a null clock (review of #201)", M / "KeyProviders.java",
     "        if (nanoClock == null) {", "        if (false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 envelope: an evicted key's refusal blames age and uses only (review of #201)",
     M / "EnvelopeProvider.java", " or was evicted to make room for other", " or ran out of other",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 envelope: a null cache policy accepted", M / "KeyProviders.java",
     "        if (policy == null) {", "        if (false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("192 envelope: a direct warm throws an Error the executor threw (review of #201)", M / "EnvelopeProvider.java",
     "        } catch (Throwable t) {\n            // Throwable, as in DekCache.load",
     "        } catch (RuntimeException t) {\n            // Throwable, as in DekCache.load",
     [CORE + "*EnvelopeProviderTest"], "red"),
    # ---- S5: blind indexes and normalizers ------------------------------------------------
    ("s5 truncate: trailing bits not zeroed", I / "blindindex/Idf.java",
     "        out[out.length - 1] &= (byte) (0xFF << spare);\n", "",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 truncate: LSB-first instead of MSB-first", I / "blindindex/Idf.java",
     "out[out.length - 1] &= (byte) (0xFF << spare);",
     "out[out.length - 1] &= (byte) (0xFF >>> spare);",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 nfc-casefold-v1: the second NFC dropped", I / "blindindex/Normalizers.java",
     "int[] out = Nfc.nfc(Nfc.casefold(Nfc.nfc(cps)));",
     "int[] out = Nfc.casefold(Nfc.nfc(cps));",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 nfc-casefold-v1: unassigned code points accepted", I / "blindindex/Normalizers.java",
     "        if (bad != null) {\n            return new Result.Refused(",
     "        if (false) {\n            return new Result.Refused(",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 nfc-casefold-v1: lone surrogates accepted", I / "blindindex/Normalizers.java",
     "if (isSurrogate(cp) || !t.isAssigned(cp)) {", "if (!t.isAssigned(cp)) {",
     [CORE + "*NormalizersTest", CORE + "*BlindIndexClientTest"], "red"),
    ("s5 strict UTF-8: malformed input replaced", I / "blindindex/Normalizers.java",
     ".onMalformedInput(CodingErrorAction.REPORT)", ".onMalformedInput(CodingErrorAction.REPLACE)",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 firstUnassigned: offset in UTF-16 units", I / "blindindex/Normalizers.java",
     "return new int[] {cp, offset};", "return new int[] {cp, i};",
     [CORE + "*NormalizersTest", CORE + "*BlindIndexClientTest"], "red"),
    ("s5 marker: reserved preimage's leading byte", I / "blindindex/Normalizers.java",
     "out[0] = (byte) 0xFF;", "out[0] = (byte) 0xFE;",
     [VEC + "*BlindIndexVectorsTest", CORE + "*NormalizersTest"], "red"),
    ("s5 nfc: canonical ordering skipped", I / "blindindex/Nfc.java",
     "        order(t, d);\n", "",
     [CORE + "*UnicodeAgreementTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("s5 nfc: composition exclusions ignored", I / "blindindex/UnicodeTables.java",
     "if (d.length == 2 && Arrays.binarySearch(excluded, e.getKey()) < 0) {",
     "if (d.length == 2) {",
     [CORE + "*UnicodeAgreementTest"], "red"),
    ("s5 nfc: Hangul LV composes with U+11A7", I / "blindindex/Nfc.java",
     "return tr > 0 && tr < T_COUNT ? first + tr : -1;",
     "return tr >= 0 && tr < T_COUNT ? first + tr : -1;",
     [CORE + "*UnicodeAgreementTest"], "red"),
    ("s5 argon2id: salt label off by one byte", I / "blindindex/Idf.java",
     '"fieldseal-argon2-salt-v1".getBytes', '"fieldseal-argon2-salt-v2".getBytes',
     [VEC + "*BlindIndexVectorsTest"], "red"),
    ("s5 argon2id: cost from the minima, not the declaration", M / "IndexValidation.java",
     ": new Params.Argon2id(v.argon2().timeCost(), v.argon2().memoryKib());",
     ": new Params.Argon2id(3, 32768);",
     [VEC + "*BlindIndexVectorsTest"], "red"),
    ("s5 argon2id: a cost accepted on hmac-sha512", M / "IndexValidation.java",
     "            if (given != null) {\n                throw new ConfigurationError(where + \": hmac-sha512",
     "            if (false) {\n                throw new ConfigurationError(where + \": hmac-sha512",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 band: lower edge off by one bit", M / "IndexValidation.java",
     "boolean enoughCollisions = b + 1 <= 62 && p >= 1L << (b + 1);",
     "boolean enoughCollisions = b + 1 <= 62 && p >= 1L << b;",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 band: upper edge inclusive", M / "IndexValidation.java",
     "boolean fewEnough = 2 * b > 62 || p < 1L << (2 * b);",
     "boolean fewEnough = 2 * b > 62 || p <= 1L << (2 * b);",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 cardinality gate at 2^9", M / "IndexValidation.java",
     "CARDINALITY_GATE = 1L << 10;", "CARDINALITY_GATE = 1L << 9;",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 bucket: no override required", M / "IndexValidation.java",
     "            if (d.unindexableOverride() == null) {\n                throw new ConfigurationError(where + \": on_unindexable = bucket needs",
     "            if (false) {\n                throw new ConfigurationError(where + \": on_unindexable = bucket needs",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 bucket: refuses anyway", M / "Fieldseal.java",
     "if (v.onUnindexable() != IndexDeclaration.OnUnindexable.BUCKET) {", "if (true) {",
     [VEC + "*BlindIndexVectorsTest", CORE + "*BlindIndexClientTest"], "red"),
    ("s5 client: index key derived with the caller's row", M / "Fieldseal.java",
     "byte[] indexKey = KeyDerivation.indexKey(tenantIndexKey, CanonicalContext.encodeForIndexKey(",
     "byte[] indexKey = KeyDerivation.indexKey(tenantIndexKey, CanonicalContext.encode(",
     [VEC + "*BlindIndexVectorsTest", CORE + "*BlindIndexClientTest"], "red"),
    ("s5 client: index key request carries the row", M / "Fieldseal.java",
     "return new KeyRequest(c.tableUuid(), c.columnUuid(), c.tenantId(), null, v.purpose());",
     "return new KeyRequest(c.tableUuid(), c.columnUuid(), c.tenantId(), c.rowId(), v.purpose());",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 client: value operations accept an index context", M / "Fieldseal.java",
     "        if (c.indexId() != null) {\n            throw new InvalidArgumentError(\"the context names index '\"",
     "        if (false) {\n            throw new InvalidArgumentError(\"the context names index '\"",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 client: an undeclared index derives anyway", M / "Fieldseal.java",
     "        if (v == null) {\n            throw new ConfigurationError(\"this client declares no index '\"",
     "        if (v == null && false) {\n            throw new ConfigurationError(\"this client declares no index '\"",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 warm: the index role not warmed", M / "Fieldseal.java",
     "                        requests.add(indexRequest(c, v));\n", "",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 client: the cardinality override not logged", M / "Fieldseal.java",
     "                    warn.accept(overridden(v, \"spec §7.6's cardinality gate\",",
     "                    java.util.Objects.requireNonNull(overridden(v, \"spec §7.6's cardinality gate\",",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 strict UTF-8 grep: a lossy decode in a value path", I / "blindindex/Normalizers.java",
     "        CharBuffer out = CharBuffer.allocate(value.length);",
     "        CharBuffer out = CharBuffer.wrap(new String(value, StandardCharsets.UTF_8));"
     " out = CharBuffer.allocate(value.length);",
     [CORE + "*StrictUtf8GrepTest"], "red"),
    # ---- #208 review ----------------------------------------------------------------------
    ("s5 review: warm sends duplicate requests", M / "Fieldseal.java",
     "Set<KeyRequest> requests = new LinkedHashSet<>();",
     "List<KeyRequest> requests = new ArrayList<>();",
     [CORE + "*BlindIndexClientTest"], "red"),
    ("s5 review: a skewed column is not gated", M / "IndexValidation.java",
     "if (d.projectedPopulation() < CARDINALITY_GATE || d.skewed()) {",
     "if (d.projectedPopulation() < CARDINALITY_GATE) {",
     [CORE + "*BlindIndexClientTest", VEC + "*BlindIndexVectorsTest"], "red"),
    # ---- #210/#211: the declaration vectors (suite 0.10.0) ----------------------------------
    ("decl vectors: the index-id grammar reduced to non-empty", M / "IndexValidation.java",
     "if (!Purpose.isValidIndexId(id)) {", "if (id.isEmpty()) {",
     [VEC + "*ContextVectorsTest"], "red"),
    ("decl vectors: the gate at P <= 2^10", M / "IndexValidation.java",
     "if (d.projectedPopulation() < CARDINALITY_GATE || d.skewed()) {",
     "if (d.projectedPopulation() <= CARDINALITY_GATE || d.skewed()) {",
     [VEC + "*BlindIndexVectorsTest"], "red"),
    # gate-skewed-refused is the S5 review entry above, whose second task is the vectors'.
    ("decl vectors: a low population is not gated", M / "IndexValidation.java",
     "if (d.projectedPopulation() < CARDINALITY_GATE || d.skewed()) {",
     "if (d.skewed()) {",
     [VEC + "*BlindIndexVectorsTest"], "red"),
    ("decl vectors: an empty index id accepted", I / "context/Purpose.java",
     'Pattern.compile("[a-z0-9-]{1,32}")', 'Pattern.compile("[a-z0-9-]{0,32}")',
     [VEC + "*ContextVectorsTest"], "red"),
    ("decl vectors: the grammar stops at 31", I / "context/Purpose.java",
     'Pattern.compile("[a-z0-9-]{1,32}")', 'Pattern.compile("[a-z0-9-]{1,31}")',
     [VEC + "*ContextVectorsTest"], "red"),
    ("decl harness: argon2id without its cost takes the minima",
     T / "DeclarationVectors.java",
     """                assertTrue(p.has("time_cost") && p.has("memory_kib"),""",
     """                if (!p.has("time_cost")) { return; }
                assertTrue(p.has("time_cost") && p.has("memory_kib"),""",
     [VEC + "*DeclarationVectorsTest"], "red"),
    ("decl harness: hmac-sha512 idf_params unchecked", T / "DeclarationVectors.java",
     """            case "hmac-sha512" -> assertEquals(0, p.size(),""",
     """            case "hmac-sha512" -> assertEquals(p.size(), p.size(),""",
     [VEC + "*DeclarationVectorsTest"], "red"),
    ("decl harness: a fractional number truncated", T / "DeclarationVectors.java",
     "        assertTrue(n.path(field).isIntegralNumber() && n.path(field).canConvertToLong(),",
     "        assertTrue(n.path(field).canConvertToLong(),",
     [VEC + "*DeclarationVectorsTest"], "red"),
    ("decl vectors: an override without an approver", M / "IndexValidation.java",
     "if (blank(o.reason()) || blank(o.approvedBy()) || o.date() == null) {",
     "if (blank(o.reason()) || o.date() == null) {",
     [VEC + "*BlindIndexVectorsTest"], "red"),
    ("decl vectors: a recorded override ignored", M / "IndexValidation.java",
     "            if (d.cardinalityOverride() == null) {",
     "            if (true) {",
     [VEC + "*BlindIndexVectorsTest"], "red"),
    # ---- #213: the index context's suite_id is the declared suite ----------------------------
    # The mutation the issue is about: the index path reads the write suite again. Every
    # 0xFF02-declared index (the pinned vectors, the unit tests) then derives the 0xFF01 bytes.
    # The cross self-pair cannot see it (producer and consumer share the mutated code), so
    # CrossTest is not named; the other cores' documents are what catch it there.
    ("213 index: context suite_id from the write suite", M / "Fieldseal.java",
     "                fields(c, v.suiteId(), v.purpose())));",
     "                fields(c, writeSuite.id(), v.purpose())));",
     [CORE + "*DeclaredSuiteTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("213 validation: a declaration naming no suite takes 0xFF01", M / "IndexValidation.java",
     "        if (suiteId == null) {\n            throw new ConfigurationError(where",
     "        if (suiteId == null) {\n            return 0xFF01;\n        }\n"
     "        if (false) {\n            throw new ConfigurationError(where",
     [CORE + "*DeclaredSuiteTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("213 validation: an unregistered suite accepted", M / "IndexValidation.java",
     "        if (Registry.lookup(suiteId).isEmpty()) {", "        if (false) {",
     [CORE + "*DeclaredSuiteTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("213 validation: a declared suite must have a built AEAD",
     M / "IndexValidation.java",
     "        if (Registry.lookup(suiteId).isEmpty()) {",
     "        if (Registry.lookup(suiteId).isEmpty() || !Registry.lookup(suiteId).get().implemented()) {",
     [CORE + "*DeclaredSuiteTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("213 validated index: the suite left out of equality", M / "ValidatedIndex.java",
     " && suiteId == v.suiteId\n", "\n",
     [CORE + "*DeclaredSuiteTest"], "red"),
    ("213 harness: a declaration vector missing its suite_id is read anyway",
     T / "DeclarationVectors.java",
     "        if (d.has(SUITE)) {",
     "        if (true) {",
     [VEC + "*DeclarationVectorsTest"], "red"),
    # ---- S6: the testing artifact, the report -------------------------------------------
    ("s6 seam: the arming gate lets anything through", I / "testing/MaterialsSeam.java",
     'if (!"1".equals(environment.apply(ARMING_VARIABLE))) {', "if (false) {",
     [CORE + "*MaterialsSeamTest", UNARMED], "red"),
    ("s6 seam: armed by any value, not the byte-exact 1", I / "testing/MaterialsSeam.java",
     'if (!"1".equals(environment.apply(ARMING_VARIABLE))) {',
     "if (environment.apply(ARMING_VARIABLE) == null) {",
     [CORE + "*MaterialsSeamTest"], "red"),
    # Reachable only through MaterialsSeam.encryptor, which checks the same gate first: the
    # api's second check is defence for the class path, and no test can reach around the first.
    ("s6 seam: the api's own gate removed", M / "Fieldseal.java",
     "        MaterialsSeam.requireArmed();\n        if (client == null) {",
     "        if (client == null) {",
     [CORE + "*MaterialsSeamTest", UNARMED, VEC + "*FieldsealTestingTest"], "none"),
    ("s6 seam: the encryptor can be replaced", I / "testing/MaterialsSeam.java",
     "        if (installed != null) {", "        if (false) {",
     [CORE + "*MaterialsSeamTest"], "red"),
    ("s6 seam: the encryptor handed out under any types", I / "testing/MaterialsSeam.java",
     "        if (client != clientType || ctx != contextType) {", "        if (false) {",
     [VEC + "*FieldsealTestingTest"], "red"),
    ("s6 seam: exported to every module", ROOT / "fieldseal-core/src/main/java/module-info.java",
     "exports dev.fieldseal.core.internal.testing to dev.fieldseal.core.testing;",
     "exports dev.fieldseal.core.internal.testing;",
     [CORE + "*ModuleDescriptorTest"], "red"),
    ("s6 materials: seal ignores the caller's materials", M / "Fieldseal.java",
     "        entropy.fill(msgSeed, nonce);", "        csprng.fill(msgSeed, nonce);",
     [VEC + "*EnvelopeVectorsTest", VEC + "*FieldsealTestingTest"], "red"),
    ("s6 materials: production encrypt draws the fixed materials", M / "Fieldseal.java",
     "        return encrypt(plaintext, ctx, csprng);",
     "        return encrypt(plaintext, ctx, (s, n) -> { });",
     [VEC + "*FieldsealTestingTest"], "red"),
    ("s6 materials: a short msg_seed accepted", M / "Fieldseal.java",
     "if (msgSeed == null || msgSeed.length != 32) {", "if (msgSeed == null) {",
     [VEC + "*FieldsealTestingTest"], "red"),
    ("s6 materials: a wrong-length nonce accepted", M / "Fieldseal.java",
     "if (nonce == null || nonce.length != nonceLen) {", "if (nonce == null) {",
     [VEC + "*FieldsealTestingTest"], "red"),
    ("s6 report: a vector no test ran reads as a pass", T / "ConformanceReport.java",
     'e.put("status", "fail").put("reason", "not run: no test produced this result");\n'
     "                fail++;",
     'e.put("status", "pass");\n                pass++;',
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 report: #pipeline results not required", T / "ConformanceReport.java",
     'ids.add(id + "#pipeline");', "ids.size();",
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 report: a duplicated result id passes", T / "ConformanceReport.java",
     "if (byId.putIfAbsent(o.name(), o) != null) {", "if (byId.put(o.name(), o) == o) {",
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 report: a failed container is ignored", T / "ConformanceReport.java",
     'problems.add("container failed: " + o.name() + ": " + o.reason());', "o.name();",
     [VEC + "*ConformanceReportTest"], "red"),
    # unmet() is shared with the backed pinned decisions (#225), so this bites through both.
    ("s6 report: a failing out-of-band test still passes its entry", T / "ConformanceReport.java",
     "return tests == named.size() && failing.isEmpty() ? null",
     "return tests > 0 ? null",
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 report: a late problem leaves the L0 claim standing", T / "ConformanceReport.java",
     "        if (!problems.isEmpty()) {\n            ((ObjectNode) report",
     "        if (false) {\n            ((ObjectNode) report",
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 report: conclude never withdraws the claim", T / "ConformanceReport.java",
     "        finish(a.report(), problems);\n        return problems;",
     "        return problems;",
     [VEC + "*ConformanceReportTest"], "red"),
    # Initialize=false keeps the checked exception, so this compiles and only the init is lost.
    ("s6 seam: the testing module does not initialize the api",
     ROOT / "fieldseal-core-testing/src/main/java/dev/fieldseal/core/testing/FieldsealTesting.java",
     "Class.forName(Fieldseal.class.getName(), true, Fieldseal.class.getClassLoader());",
     "Class.forName(Fieldseal.class.getName(), false, Fieldseal.class.getClassLoader());",
     [FRESH], "red"),
    ("s6 validate: results need not be the required ids", T / "ConformanceReport.java",
     "        if (!ids.equals(expected)) {", "        if (false) {",
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 validate: held_out need not mirror the manifest", T / "ConformanceReport.java",
     '        if (!r.path("held_out").isArray() || !reported.equals(held)) {',
     '        if (!r.path("held_out").isArray()) {',
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 validate: L0 may be claimed over a failure", T / "ConformanceReport.java",
     '        if (r.path("claimed_levels").path("L0").asBoolean() && (counts[1] > 0 || !oobPass)) {',
     '        if (r.path("claimed_levels").path("L0").asBoolean() && counts[1] > 0) {',
     [VEC + "*ConformanceReportTest"], "red"),
    ("s6 validate: a pinned key may be missing", T / "ConformanceReport.java",
     '            if (r.path("pinned_decisions").path(k).asText("").isBlank()) {',
     '            if (r.path("pinned_decisions").path(k).isNull()) {',
     [VEC + "*ConformanceReportTest"], "red"),
    # ---- S7: the cross producer and consumer -----------------------------------------------
    ("s7 support: a corpus that fails its manifest hash is read", T / "Cross.java",
     '        if (bytes.length != entry.path("bytes").asLong(-1)\n'
     '                || !sha.equals(entry.path("sha256").asText())) {',
     "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: a permissive client hands a non-envelope back", T / "Cross.java",
     ".readMode(ReadMode.STRICT)", ".readMode(ReadMode.PERMISSIVE)",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: purpose not checked against index_id", T / "Cross.java",
     '        if (!purpose.equals(text(ctx, "purpose"))) {', "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: an unknown context field read past", T / "Cross.java",
     "        if (!fields.equals(CONTEXT)) {", "        if (!fields.containsAll(CONTEXT)) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: an unknown declaration field read past", T / "Cross.java",
     "        if (!missing.isEmpty() || !unknown.isEmpty()) {", "        if (!missing.isEmpty()) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: any schema accepted", T / "CrossConsume.java",
     "        } else if (!Cross.V1.equals(schema) && !Cross.V3.equals(schema)) {",
     "        } else if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: a v1 document's index cases ignored", T / "CrossConsume.java",
     '        } else if (Cross.V1.equals(schema) && doc.has("index_cases")) {',
     "        } else if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: a v3 document without index cases accepted", T / "CrossConsume.java",
     '        } else if (Cross.V3.equals(schema) && (!doc.path("index_cases").isArray()\n'
     '                || doc.path("index_cases").isEmpty())) {',
     "        } else if (false) {",
     [VEC + "*CrossTest"], "red"),
    # #213: cross/v2 is refused, because its index cases name no declared suite.
    ("s7 consumer: a cross/v2 document refused no longer", T / "CrossConsume.java",
     "        if (Cross.V2.equals(schema)) {", "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    # #213: the consumer builds the declaration from the document's suite_id, never its own.
    ("s7 consumer: the declared suite taken from a constant, not the document", T / "Cross.java",
     '                .suiteId(suite(text(d, "suite_id")))', "                .suiteId(0xFF01)",
     [VEC + "*CrossTest"], "red"),
    # #582: the Argon2id cost is the document's, never this core's default.
    ("s7 consumer: the stated argon2id cost read past", T / "Cross.java",
     '                b.argon2(new Argon2Params(integer(params, "time_cost"),\n'
     '                        integer(params, "memory_kib")));', "",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: plaintext not compared", T / "CrossConsume.java",
     '                if (!Arrays.equals(Cross.hex(c, "plaintext"), got)) {', "                if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: a repeated msg_seed or nonce accepted", T / "CrossConsume.java",
     "                if (seedTwin != null || nonceTwin != null) {", "                if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: the index not compared", T / "CrossConsume.java",
     "                if (!Arrays.equals(want, got)) {", "                if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: two value fields accepted", T / "CrossConsume.java",
     "                if (values.size() != 1) {", "                if (values.isEmpty()) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: value_bytes under any normalizer", T / "CrossConsume.java",
     '                        if (!"identity".equals(Cross.text(d, "normalize"))) {',
     "                        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: a false value_marker derives the marker", T / "CrossConsume.java",
     '                        if (!c.path("value_marker").isBoolean()\n'
     '                                || !c.path("value_marker").asBoolean()) {',
     "                        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 consumer: 0xFF02 not skipped", T / "CrossConsume.java",
     "private static final int UNBUILT = 0xFF02;", "private static final int UNBUILT = 0xFF09;",
     [VEC + "*CrossTest"], "red"),
    ("s7 producer: an armed process not refused", T / "CrossProduce.java",
     '        if ("1".equals(env.get("FIELDSEAL_TEST_MODE"))) {', "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 producer: repeated entropy not refused", T / "CrossProduce.java",
     "    static void fresh(ArrayNode cases) {\n",
     "    static void fresh(ArrayNode cases) {\n        if (cases != null) {\n            return;\n"
     "        }\n",
     [VEC + "*CrossTest"], "red"),
    # #232 review: the reviewer's reading of the offset (byte length - 66, a nonce byte) must
    # redden the pin, though the flip it makes is still TAG_INVALID.
    ("s7 test: the tag flip lands on a nonce byte", T / "CrossTest.java",
     "        int at = e.length() - 2 * 33;", "        int at = e.length() - 2 * 66;",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: 15 envelope cases enough", T / "CrossTest.java",
     "        if (cases.size() < 16) {", "        if (cases.size() < 15) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: one context shape of a field enough", T / "CrossTest.java",
     "            if (!present || !absent) {", "            if (!present && !absent) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: any normalizer enough", T / "CrossTest.java",
     "        if (!normalizers.containsAll(registry)) {", "        if (normalizers.isEmpty()) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: no bucket declaration passes the marker rule", T / "CrossTest.java",
     "        if (bucketed.isEmpty() || !marked.containsAll(bucketed)) {",
     "        if (!marked.containsAll(bucketed)) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: non-ASCII not required", T / "CrossTest.java",
     "        if (!nonAscii) {", "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    ("s7 floor: a colliding pair not required", T / "CrossTest.java",
     "        if (!collides) {", "        if (false) {",
     [VEC + "*CrossTest"], "red"),
    # Production encrypt cannot repeat a msg_seed or nonce, so produce's own call to fresh never
    # fires under test; the direct test above and every consumer's repeat check cover the check.
    ("s7 producer: produce no longer checks its own entropy", T / "CrossProduce.java",
     "        fresh(cases);\n        return doc;", "        return doc;",
     [VEC + "*CrossTest"], "none"),
    # ---- #332: tenant index-key versions (spec §5.6, §7.2, §8) ------------------------------
    ("332 client: the index key ignores the declared version", M / "Fieldseal.java",
     "indexKey(indexRequest(c, v), v.indexKeyVersion());",
     "indexKey(indexRequest(c, v), 1);",
     [CORE + "*IndexKeyVersionTest", CORE + "*EnvelopeProviderTest"], "red"),
    ("332 validation: index-key version 0 accepted", M / "IndexValidation.java",
     "        if (version < 1) {", "        if (version < 0) {",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 validation: an absent index-key version is not 1", M / "IndexValidation.java",
     "DEFAULT_INDEX_KEY_VERSION = 1;", "DEFAULT_INDEX_KEY_VERSION = 2;",
     [CORE + "*IndexKeyVersionTest", VEC + "*BlindIndexVectorsTest"], "red"),
    ("332 validated index: the key version left out of equality", M / "ValidatedIndex.java",
     "                && indexKeyVersion == v.indexKeyVersion\n", "",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 static: a missing index-key version falls back to version 1", M / "KeyProviders.java",
     "byte[] key = indexKeys.get(version);",
     "byte[] key = indexKeys.getOrDefault(version, indexKeys.get(1));",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 derived: version 2 and above under version 1's salt", M / "KeyProviders.java",
     "return Hkdf.derive(root, INDEX_VERSION_SALT.clone(), info, 32);",
     "return Hkdf.derive(root, INDEX_SALT.clone(), info, 32);",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 derived: version 1 no longer the pre-#332 bytes", M / "KeyProviders.java",
     "            if (version == 1) {\n                return Hkdf.derive(root, INDEX_SALT",
     "            if (false) {\n                return Hkdf.derive(root, INDEX_SALT",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 providers: encryptionKey serves an index purpose again", M / "KeyProviders.java",
     "        if (request.isIndex()) {\n            throw new KeyUnavailableError(\"encryptionKey",
     "        if (false) {\n            throw new KeyUnavailableError(\"encryptionKey",
     [CORE + "*IndexKeyVersionTest"], "red"),
    ("332 envelope: the highest listed index-key version served, as if active",
     M / "EnvelopeProvider.java",
     "new DekCache.Key(slot, indexVersion(version))",
     "new DekCache.Key(slot, indexVersion(java.util.Collections.max(listed)))",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("332 envelope: an index warm asks keys(), the DEK role's list", M / "EnvelopeProvider.java",
     "            if (r.isIndex()) {\n                warmIndexSlot(r);",
     "            if (false) {\n                warmIndexSlot(r);",
     [CORE + "*EnvelopeProviderTest"], "red"),
    ("332 envelope: a duplicated index-key version accepted", M / "EnvelopeProvider.java",
     "if (!numbers.add(w.version())) {", "if (!numbers.add(w.version()) && false) {",
     [CORE + "*EnvelopeProviderTest"], "red"),

    # ---- #241: the header accessor (docs/09 §4) ----------------------------------------------
    ("241 accessor: readHeader(null) throws", M / "Fieldseal.java",
     "        if (value == null) {\n            return Optional.empty();\n        }\n"
     "        Operand op = Operand.of(value);",
     "        Operand op = Operand.of(value);",
     [CORE + "*ReadHeaderTest"], "red"),
    ("241 accessor: reserved-version input read as a header", M / "Fieldseal.java",
     "        return EnvelopeCodec.recognize(op) instanceof Recognition.Envelope e\n",
     "        if (value.length >= 111 && value[0] == 2) {\n"
     "            return Optional.of(new HeaderFields(((value[1] & 0xFF) << 8) | (value[2] & 0xFF),"
     " EnvelopeCodec.keyIdOf(op)));\n        }\n"
     "        return EnvelopeCodec.recognize(op) instanceof Recognition.Envelope e\n",
     [CORE + "*ReadHeaderTest", VEC + "*ReadHeaderVectorsTest"], "red"),
    ("241 header: keyId() hands out the record's own array", M / "HeaderFields.java",
     "        return keyId.clone();", "        return keyId;",
     [CORE + "*ReadHeaderTest"], "red"),
    ("241 header: the constructor keeps the caller's array", M / "HeaderFields.java",
     "        keyId = keyId.clone();\n", "",
     [CORE + "*ReadHeaderTest"], "red"),
    ("241 header: equality by the array's identity", M / "HeaderFields.java",
     "                && Arrays.equals(keyId, h.keyId);", "                && keyId == h.keyId;",
     [CORE + "*ReadHeaderTest"], "red"),
    # ---- docs/09 §2: the metrics hook (2026-12-12) ------------------------------------------
    ("metrics client: the plaintext read is not counted", M / "Fieldseal.java",
     "                    countPlaintextRead();\n", "",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: decrypt errors are not counted", M / "Fieldseal.java",
     "        } catch (FieldsealError e) {\n            countDecryptError(e);\n            throw e;\n"
     "        }\n    }\n\n    byte[] rotate(",
     "        } catch (FieldsealError e) {\n            throw e;\n        }\n    }\n\n"
     "    byte[] rotate(",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: rotate's decrypt half is not counted", M / "Fieldseal.java",
     "            case DecryptFront.Ready r -> openCounted(", "            case DecryptFront.Ready r -> open(",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: INVALID_ARGUMENT counted", M / "Fieldseal.java",
     "if (m == null || e instanceof InvalidArgumentError || e instanceof ConfigurationError) {",
     "if (m == null || e instanceof ConfigurationError) {",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: a throwing plaintextRead escapes", M / "Fieldseal.java",
     '            hookFailed("plaintextRead", e, plaintextReadFailureReported);',
     "            throw e;",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: every hook failure reported", M / "Fieldseal.java",
     "        if (!reported.compareAndSet(false, true)) {",
     "        if (reported.get() && !reported.get()) {",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: a throwing warning sink escapes on the value path", M / "Fieldseal.java",
     "        } catch (RuntimeException | LinkageError ignored) {\n            // The outcome stands",
     "        } catch (ArithmeticException | LinkageError ignored) {\n            // The outcome stands",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: rotate's re-encrypt failure counted", M / "Fieldseal.java",
     "            return seal(plaintext, ctx, csprng);\n",
     "            try {\n                return seal(plaintext, ctx, csprng);\n"
     "            } catch (FieldsealError e) {\n                countDecryptError(e);\n"
     "                throw e;\n            }\n",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: a LinkageError from plaintextRead escapes", M / "Fieldseal.java",
     "            m.plaintextRead();\n        } catch (RuntimeException | LinkageError e) {",
     "            m.plaintextRead();\n        } catch (RuntimeException e) {",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: a LinkageError from decryptError escapes", M / "Fieldseal.java",
     "        } catch (RuntimeException | LinkageError failure) {",
     "        } catch (RuntimeException failure) {",
     [CORE + "*MetricsHookTest"], "red"),
    ("metrics client: a LinkageError from the warning sink escapes", M / "Fieldseal.java",
     "        } catch (RuntimeException | LinkageError ignored) {\n            // The outcome stands",
     "        } catch (RuntimeException ignored) {\n            // The outcome stands",
     [CORE + "*MetricsHookTest"], "red"),
]

RED, GREEN, BROKEN = 1, 0, 2


def gradle(task):
    """GREEN (0), RED (1: Gradle reports failing tests) or BROKEN (2: anything else)."""
    wrapper = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
    r = subprocess.run([str(wrapper), "-q", "--offline", *task.split()], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode == 0:
        return GREEN
    out = r.stdout + r.stderr
    if "There were failing tests" in out:
        return RED
    print("  BROKEN, not a test failure:", " | ".join(out[-600:].splitlines()), flush=True)
    return BROKEN


def moved_anchors():
    """Every entry whose old text does not occur exactly once in its file, as (name, count)."""
    return [(m[0], n) for m in MUTATIONS
            if (n := m[1].read_text(encoding="utf-8").count(m[2])) != 1]


def main():
    if sys.argv[1:] == ["--anchors"]:
        moved = moved_anchors()
        for name, n in moved:
            print(f"ANCHOR x{n}        {name}: the source moved; update this entry")
        print(f"{len(MUTATIONS)} entries, {len(moved)} anchors moved")
        sys.exit(1 if moved else 0)
    if not os.environ.get("JAVA_HOME"):
        sys.exit("JAVA_HOME must point at a JDK 21")
    words = sys.argv[1:]
    chosen = [m for m in MUTATIONS if not words or any(w in m[0] for w in words)]

    for task in sorted({t for m in chosen for t in m[4]}):
        ok = gradle(task) == GREEN
        print(f"control {'GREEN' if ok else 'NOT GREEN'} :: {task}", flush=True)
        if not ok:
            sys.exit(3)

    as_expected = True
    tally = {"bite": 0, "not as expected": 0, "none, as stated": 0}
    for name, path, old, new, tasks, expect in chosen:
        src = path.read_text(encoding="utf-8")
        if src.count(old) != 1:
            print(f"ANCHOR x{src.count(old)}        {name}: the source moved; update this entry")
            as_expected = False
            continue
        try:
            path.write_text(src.replace(old, new), encoding="utf-8", newline="")
            verdicts = [gradle(t) for t in tasks]
        finally:
            path.write_text(src, encoding="utf-8", newline="")
        if expect == "red":
            for t, v in zip(tasks, verdicts):
                label = {RED: "RED (bites)", GREEN: "GREEN (DOES NOT BITE)", BROKEN: "BROKEN"}[v]
                print(f"{label:22} {name} :: {t}", flush=True)
            bit = all(v == RED for v in verdicts)
            tally["bite" if bit else "not as expected"] += 1
            as_expected &= bit
        else:
            ok = all(v == GREEN for v in verdicts)
            print(f"{'no bite, as stated' if ok else f'NOT AS STATED {verdicts}':22} {name}",
                  flush=True)
            tally["none, as stated" if ok else "not as expected"] += 1
            as_expected &= ok
    anchors = len(chosen) - sum(tally.values())
    print(f"{len(chosen)} mutations: {tally['bite']} bite, {tally['none, as stated']} change"
          f" nothing as stated, {tally['not as expected']} not as expected, {anchors} anchors"
          " moved. RED lines above are one per mutation and test task.")
    print("every file restored")
    sys.exit(0 if as_expected else 1)


if __name__ == "__main__":
    main()
