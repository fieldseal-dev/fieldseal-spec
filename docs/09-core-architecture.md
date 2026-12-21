# Core Library Architecture Specification

**Date:** 2026-08-08 · **Status:** Draft 1 · **Purpose:** the language-agnostic architecture every core implementation (`core/{python,typescript,java,dotnet,go}`) follows. Per-language bindings of this architecture are in `docs/10-core-python.md` and `docs/11-core-typescript.md` (Phase 1); Java/.NET/Go follow in Phase 2 with their own documents.

**Authority:** `docs/02-spec-v0.1.md` is normative. Where this document goes beyond the spec it says so; where the spec is silent and the gap is cross-implementation-relevant, the gap is listed in `docs/07-implementation-plan.md` §5 as a spec issue rather than decided here. Envelope-level design is conditional on ADR-0001 (`docs/adr/0001-envelope-format-source.md`) — if the project profiles the AWS structured-encryption format instead of the v0.1 envelope, §4 and §5 of this document are rewritten.

---

## 1. Component decomposition

Identical module boundaries in every language, so a reader of one core can navigate any other:

```
core/<lang>/
  api          the five sync operations + warm()          (spec §11)
  envelope     header struct, parse/serialize, is_ciphertext, read_header   (spec §3; read_header §4)
  registry     frozen suite table + allow-list policy     (spec §4)
  context      FieldContext, canonical_context, AAD       (spec §6)
  kdf          record-key and index-key derivation        (spec §5.3, §7.2)
  aead         per-suite AEAD backends over platform crypto
  commitment   key-commitment compute/verify              (spec §4.6; construction provisional, G1)
  blindindex   IDFs (Argon2id, HMAC-SHA-512), truncation, normalizers  (spec §7)
  keyprovider  KeyProvider interface + Static/Derived/Envelope providers  (spec §8)
  cache        DEK cache (max-age + max-uses + zeroization)  (spec §5.5)
  config       client configuration: mode, allow-list, provider, index declarations
  errors       the §9 taxonomy as typed errors
  testing      encrypt_with_materials + fixed entropy source  (docs/08 §6; never exported from the main module)
```

Dependency rule, enforced by review and (where the language allows) by package visibility: `api` → everything; `envelope`/`context`/`kdf`/`aead`/`commitment`/`blindindex` → `registry` + `errors` only; `keyprovider`/`cache` → `errors` only. No module imports `api`. Where a core has one predicate deciding which operands count as bytes, shared by `envelope`'s recognizer and the operations, it lives in `registry`, so both may import it under this rule ([#257](https://github.com/fieldseal-dev/fieldseal-spec/issues/257)). `testing` imports the internals it injects into; nothing imports `testing`.

## 2. The client object

The spec's API (§11.1) is five functions plus `warm`, but they need configuration (mode, allow-list, provider). Every core therefore exposes a **client** — one constructed object holding configuration, with the five operations as methods:

```
Fieldseal(config) where config = {
    key_provider     : KeyProvider           (required)
    allowed_suites   : set<suite_id>         (required, non-empty — no implicit "all registered")
    write_suite      : suite_id              (required; MUST be in allowed_suites)
    read_mode        : strict | permissive | readonly    (default: strict)
    index_registry   : declared blind-index configurations (§7 below)
    on_warning       : hook (permissive-mode plaintext reads, StaticKeyProvider outside test)
    metrics          : hook (counters: plaintext_reads, decrypt_errors by type; cache counters are the provider's, §8.3)
}
```

**The cache policy is the provider's, not a client field (normative).** The §5.5 thresholds — `cache: { max_age, max_uses (≤ 2^32), capacity }` — are a **required argument of the envelope key provider** (`EnvelopeKeyProvider(cache: …)`), and the provider creates and owns the cache that policy describes (§8.3). The client's configuration has no `cache` member in any binding. A binding MAY **refuse** a `cache` key in the client configuration rather than accept and ignore it, and one does (docs/11 §4, a `ConfigurationError` naming the provider's option); what no binding may do is keep a second copy of the policy, validate it in one place and enforce it in another, or fall back to a default when the deployment supplied none — spec §5.5 gives the thresholds no defaults, and a default here is a silently weakened security threshold. (`§5.5` throughout this document is the **spec's** §5.5; this document's own cache section is §8.3.)

Design rules:

- **Explicit allow-list.** `allowed_suites` has no default. Forcing the deployment to write `["0xFF01"]` is the §4.3 retirement mechanism working as designed.
- **The client is immutable after construction.** Mode changes, suite changes, and provider changes are new clients. This removes a class of concurrency bugs and makes "which config produced this ciphertext" answerable.
- **Construction validates everything the client was given**: write suite in allow-list, every declared index passing the §7.6 cardinality gate or carrying an explicit logged override, StaticKeyProvider triggering the §8 warning outside test configuration. The **cache thresholds are validated where the policy is constructed** — in the provider's constructor, and in the policy type itself where the language has one — raising the binding's construction-time configuration error. No core validates them at client construction, because the client is never handed them.
- Per-language surface (constructor idioms, builder patterns) is defined in the per-language specs; the semantics above are fixed.

**Configuration reflection (normative).** A constructed client MUST be able to report back every element of its validated configuration that affects stored bytes, query results, or read behaviour: at minimum `read_mode`, `write_suite`, `allowed_suites`, the spec §4.8 arming state, and the **validated index declarations** (§7). Values MUST be reported in their **validated, resolved form** — defaults filled in — not as supplied. A client MUST NOT expose its `KeyProvider`, its cache, or any key material through this surface. An accessor MUST NOT permit mutation of the client: a core returning a collection MUST return one the caller cannot use to alter the client's own state, which the immutability rule above otherwise only claims.

*Justification.* The immutability rule states that it "makes 'which config produced this ciphertext' answerable"; immutability is necessary for that and not sufficient, and the sufficient half is being able to ask. Configuration a caller cannot read back is configuration a caller cannot check — the same argument spec §7.4 makes for recording both `b` and the projected population, and §7.6 for the logged override ceremony: a validated decision that leaves no inspectable trace cannot be audited afterwards.

The rule is stated as a principle rather than a field list so that it does not have to be re-litigated as the configuration grows, and the `KeyProvider` carve-out is why it must be a principle at all: "expose the configuration" would otherwise put a handle to the object holding key material on the public surface of every client, which is a strictly larger attack surface than any consumer needs. An index declaration contains no key material — table and column UUIDs, an index id, a suite id, an IDF name, cost parameters, a normalizer id, a truncation length, a projected population, and two override flags.

**Resolved, not as-declared**, because the two differ in the direction that matters: validation fills in the §7.3 Argon2 minima, the `"exact"` `index_id` default and the §7.2 `refuse` default, so reporting the as-supplied form would let two declarations that agree textually and differ operationally register as a match. That is not hypothetical — it is [#62](https://github.com/fieldseal-dev/fieldseal-spec/issues/62), where one core read the Argon2 cost from a module constant and the other took it per column, agreeing on every shipped vector and diverging the first time an operator raised the cost.

**The index registry is the load-bearing element**, because it is the only part of the configuration whose mismatch produces silent wrong answers rather than an error. A client missing a declared index fails every lookup on that column, visibly. A client carrying an **extra** index derives and stores values for a column under rules no schema states, and nothing ever raises. That asymmetry is why an adapter's registry check must be an exact match in both directions, and why a presence predicate (`has_index(ctx)`) does not satisfy this clause: it can detect the first case and not the second. **None of this is observable through the vector suite** — an accessor is a language-local API surface and no produce/consume run can see one — but unlike §3's erasure steps it is directly testable inside each core, so it carries **no `pinned_decisions` key**: a core without it is non-conformant to this section, not differently configured, and a report key would legitimise the divergence the clause exists to end.

## 3. Operation pipelines

These pipelines are the reference sequence every implementation follows. Steps map 1:1 onto spec clauses; reordering is permitted only where observable behavior (including error codes and timing notes) is unchanged.

**Erasure steps and what they apply to (normative).** Where a pipeline below says *zeroize*, it means best-effort erasure of a value **the core itself derived** — `record_key` and any intermediate plaintext buffer. It never licenses erasing key material a `KeyProvider` returned, which the core does not own (§8.1). Two preconditions bound these steps, and both are honesty obligations rather than escape hatches:

- A binding whose type for the value is **immutable** cannot perform the step. Python's `bytes` is the shipped example. This is permitted, and the binding's language document MUST name the steps it cannot perform (§8.3 already requires each per-language spec to state exactly what its zeroization does and does not achieve; these steps are within that obligation, not outside it).
- Erasure is best-effort everywhere. Spec §5.5 concedes that a garbage-collected runtime cannot guarantee that no copy survives, and no language document may claim more (§8.3).

**None of this is observable through the vector suite.** A wiped buffer and a live one produce identical bytes and identical error codes, so no vector and no produce/consume run can distinguish a core that performs these steps from one that does not. That is why the choice is declared in the conformance report (`pinned_decisions.key-material-ownership`, docs/14 §4) rather than tested.

### 3.1 `encrypt(plaintext, ctx) → envelope`

```
1. mode check: readonly → MODE_VIOLATION                   // §9, §10.3 (G6 resolved)
1a. write suite provisional (§4.8) and unarmed → SUITE_PROVISIONAL   // §9, §4.8; docs/18 D-04
1b. operand not bytes (the binding's byte type, §12) → INVALID_ARGUMENT, never coerced   // #254
    then len(plaintext) > 2^31−1 → LENGTH_EXCEEDED         // §3.5 (G10 resolved); API boundary, like step 1.
                                                           // Order of the length guard against steps 1 and 1a
                                                           // is unobservable: no vector pairs them (§3.5 has
                                                           // no vector at all, §12)
2. validate ctx (purpose = "encrypt"; table/column UUIDs present, 16 B)
   len(tenant_id) > 4096 or len(row_id) > 4096 → CONTEXT_LENGTH_EXCEEDED   // spec §6.1 (G14, #43); API
                                                           // boundary: MUST precede step 4. Its order against
                                                           // steps 1–1b is unpinned: no vector pairs them
3. suite = registry[config.write_suite]
4. (dek, key_id) = key_provider.encryption_key(ctx)        // cache hit expected; MUST NOT do network I/O (§11.1)
5. msg_seed = CSPRNG(32)                                   // §3.1
6. nonce    = CSPRNG(suite.nonce_len)                      // §4.4
7. cc  = canonical_context(ctx)                            // §6.2
8. record_key = HKDF(ikm=dek, salt=key_id ‖ msg_seed, info=cc, len=suite.key_len)   // §5.3
9. commitment = HKDF-SHA-512(record_key, salt "", "fieldseal-commit-v1", 32)  // §4.6, provisional (G1)
10. aad = AAD(fmt_ver, key_id, msg_seed, cc)               // §6.2
11. ct, tag = suite.aead.seal(record_key, nonce, plaintext, aad)
12. return fmt_ver ‖ suite_id ‖ key_id ‖ msg_seed ‖ nonce ‖ ct ‖ tag ‖ commitment
13. best-effort zeroize record_key                          // §3 preamble: derived here, so ours to erase;
                                                           // `dek` from step 4 is NOT (§8.1)
```

Steps 5–6 are the only entropy draws; `testing.encrypt_with_materials` replaces exactly these two steps and nothing else (docs/08 §6).

**Steps 1–1b: configuration first, then the operand (normative, [#254](https://github.com/fieldseal-dev/fieldseal-spec/issues/254) to-do 3).** Refusals that follow from the client's configuration come before any look at the operand (docs/18 D-04): `MODE_VIOLATION`, then `SUITE_PROVISIONAL`, then the operand check, then `LENGTH_EXCEEDED`, then the context, then key acquisition. That is why `readonly`'s answer never depends on the operand. An operand that is not the binding's byte type (§12, "Wrong-typed operand") is refused with `INVALID_ARGUMENT` in every core and every read mode, and is never coerced: an int is not "that many zero bytes", and an object with a byte conversion is not its conversion. `INVALID_ARGUMENT` is the implementation-local argument code of §9 and §7.1, not a spec §9 code. A bytes-typed operand of the wrong *shape* (a view of wider items, a strided view) is a separate question, [#257](https://github.com/fieldseal-dev/fieldseal-spec/issues/257), not decided here. No vector can carry a typed operand (the suite is hex bytes, docs/08), so the rule is pinned by `pinned_decisions.wrong-typed-operand` (docs/14 §4) and the tests behind it, not by an `errors/` vector.

### 3.2 `decrypt(envelope, ctx) → plaintext`

Proposed check order — **this order is an engineering proposal that must be pinned normatively by the G5 spec issue before error vectors freeze**, because each step's failure maps to a §9 error code and implementations must agree:

```
1.  mode: all read modes may decrypt (no mode gate)
    operand not bytes (§12)                       → INVALID_ARGUMENT in every mode, never coerced,
                                                    before recognition (#254; see below)
2.  structural parse:
      len < min registered envelope length        → NOT_CIPHERTEXT (strict) / pass-through (permissive
                                                    and readonly — §10.3 gives readonly permissive's
                                                    non-envelope behavior, G6 resolved)
      fmt_ver unrecognized                        → UNKNOWN_FORMAT_VERSION *
      suite_id not registered                     → NOT_CIPHERTEXT (recognition, §3.4)
      remaining length inconsistent with suite    → NOT_CIPHERTEXT
3.  suite_id not in allowed_suites                → SUITE_NOT_ALLOWED   (after recognition — §3.4 decoupling)
4.  ctx.suite_id ← header.suite_id                // NORMATIVE-INTENT NOTE: on decrypt, the context's
                                                  // suite_id member comes from the parsed (and now
                                                  // allow-listed) header — NEVER from config.write_suite.
                                                  // A 0xFF02-writing client must still derive the right
                                                  // key for a 0xFF01 envelope (§4.3/§5.6 mixed-suite
                                                  // reads; §5.9 re-encryption sweeps; §3.5 rotate).
                                                  // Tampering is caught: suite_id is bound in the KDF
                                                  // info and AAD (§6.2). Pinned normatively by G5.
5.  candidates = key_provider.decryption_keys(header)      // preference-ordered, all valid versions (§8)
      empty                                       → KEY_UNAVAILABLE
6.  for each candidate dek:
      record_key = HKDF(dek, key_id ‖ msg_seed, canonical_context(ctx))
      if commit_verify(record_key, commitment):   // constant-time compare
          ok = aead.open(record_key, nonce, ct, tag, aad)
          ok                                      → return plaintext (+ zeroize record_key, not the candidate)
          fail                                    → TAG_INVALID       // key+context proven right by commitment;
                                                                      // remaining causes: ct/tag corruption
7.  no candidate's commitment verified            → COMMITMENT_INVALID-or-AAD_MISMATCH [G5]
```

\* Whether `UNKNOWN_FORMAT_VERSION` can be raised at all is subtle: a future `fmt_ver` may not keep `suite_id` at the same offset, so an unrecognized version is *structurally* indistinguishable from non-ciphertext. Proposal for the G5 issue: raise `UNKNOWN_FORMAT_VERSION` when the first byte is a **reserved-known-future** version value and the length is plausible; otherwise `NOT_CIPHERTEXT`. This matches §9's stated meaning ("data written by a newer implementation") while keeping §3.4 recognition sound.

The step-7 ambiguity is real and worth stating plainly: under dual binding (§6.3), a wrong *context* produces a wrong *record key*, so context mismatch and key confusion are cryptographically indistinguishable at this layer. §9 wants `AAD_MISMATCH` distinguished from key problems because "usually a data-migration bug" needs different operator action than "partitioning-oracle attempt." Engineering proposal for the issue: report `COMMITMENT_INVALID`, and — as a **diagnostic, not a control path** — optionally re-derive with known-legitimate context variants (e.g. `row_id` omitted) to enrich the error message with "context mismatch suspected." Vectors then pin only the error code, not the diagnostics.

The spec §3.5 length bound (G10) is deliberately *not* placed in this ordering. Its decrypt-side form reads the received byte count against the suite's fixed overhead, so it is available anywhere between step 2's structural parse and the step-6 allocation, needs neither key nor context, and cannot change which code any other step produces. Implementations apply it before allocating the plaintext buffer; G5 does not have to adjudicate it.

**The operand step is pinned by #254, not by G5.** `decrypt` has no configuration-derived refusal, so under the §3.1 rule the operand check comes before recognition, which makes it the first step in a core with no earlier context step (docs/14 §4's `wrong-typed-operand` row): a non-bytes operand is `INVALID_ARGUMENT` in `strict`, `permissive` and `readonly` alike, and is never passed through as "not ciphertext", because it is not a value the column could hold. Recognition is then stated by spec §3.4's outcomes and its floors as the spec names them ("min registered envelope length", the §3.1 reserved-version floor), never by an implementation's internal length thresholds; docs/14 §4 asks the same of the `decrypt-order` key. **Not decided here: where `decrypt` validates the context.** The three cores differ, and as of 2026-11-29 the difference is measured in each core's own tests rather than read ([#279](https://github.com/fieldseal-dev/fieldseal-spec/issues/279)): TypeScript refuses a malformed or index-purpose context first, before the operand, with `INVALID_ARGUMENT`; Java after `SUITE_NOT_ALLOWED` and before key acquisition, with `INVALID_ARGUMENT`; Python refuses a context that is not a `FieldContext`, `None` included, after `SUITE_NOT_ALLOWED` and before key acquisition, with `INVALID_ARGUMENT`, Java's position for a null context (since [#338](https://github.com/fieldseal-dev/fieldseal-spec/issues/338), 2026-11-30); it refuses a mistyped member, a wrong-length UUID or an out-of-grammar purpose when the context is built (`CONFIGURATION_ERROR`), and an index-purpose context at record-key derivation, after key acquisition and before any commitment is compared (`CONFIGURATION_ERROR`). Each core's `decrypt-order` declares its own position (`docs/10` §4, `docs/11` §4, `docs/27` §4). The §6.1 length bound (`CONTEXT_LENGTH_EXCEEDED`, G14) splits the same way: TypeScript refuses an over-bound field right after recognition, before `UNKNOWN_FORMAT_VERSION`, the decrypt-side `LENGTH_EXCEEDED` and `SUITE_NOT_ALLOWED`; Java and Python at their context step, after the allow-list. Spec §9 leaves that order free; `docs/issues/G05-error-precedence.md` has the tables and the calls whose answer differs. Choosing one position is a G5 precedence decision under spec §9's `[PROVISIONAL — G5]` marker ([#5](https://github.com/fieldseal-dev/fieldseal-spec/issues/5)), left to Gate 0b, not to the operand rule. The pipeline above deliberately has no context step.

**The context length bound is not a context step in that sense (spec §6.1, G14, [#43](https://github.com/fieldseal-dev/fieldseal-spec/issues/43)).** A `tenant_id` or `row_id` longer than 4,096 bytes in the caller's context is refused with `CONTEXT_LENGTH_EXCEEDED`, and like the §3.5 length bound it is deliberately kept out of the ordering above: it reads only the caller's context, never the envelope, a key or the allow-list, so it cannot change which code any other step produces for an input that passes it. The one constraint is that it MUST precede step 5, so that an over-bound context never reaches the `KeyProvider`. Where before step 5 it sits is each core's choice, and no vector pairs it with another refusal, with one exception: in `permissive` and `readonly`, input that recognition finds is not an envelope is passed through (§10.3) whatever the context holds, never refused, since no key is derived from it (spec §6.1); `errors/policy/decrypt-pass-through-row-id-4097b-permissive` pins that. A core that checks the bound before recognition therefore has to let that outcome through. Because the check does not read the envelope, `decrypt` refuses an over-bound context whatever envelope is stored, a valid one included; that is what the `errors/` decrypt refusal vectors for it pin. `warm` (§3.6) is not a value operation and is not required to refuse; a core MAY. `unindexable_marker`, where a core exposes it, calls the provider as `blind_index` does and refuses on the same terms.

Timing note: commitment verification and tag comparison MUST be constant-time compares. The candidate-key loop's early exit on commitment success is acceptable — commitment values are public envelope content, not secrets — but per-candidate work should be identical in structure.

### 3.3 `blind_index(plaintext, ctx) → bytes`

```
1. mode: readonly MAY compute indexes (needed for queries) — readonly forbids *writes*, and an index
   computed for a WHERE clause is not a write. Normative as of §10.3 (G6 resolved).
1a. len(ctx.tenant_id) > 4096 or len(ctx.row_id) > 4096 → CONTEXT_LENGTH_EXCEEDED   // spec §6.1 (G14); on
   the caller's ctx, so an over-bound row_id is refused although step 5 drops it; MUST precede step 4
2. declaration = config.index_registry[ctx.table_uuid, ctx.column_uuid, index_id from ctx.purpose]
      missing → configuration error (fail closed; never fall back to a default IDF)
3. cardinality gate already enforced at construction (§2); here only assert declaration exists
4. (index_key_material, _) = key_provider.encryption_key(ctx)   // provider MUST return the tenant
      index key, never the DEK, when purpose is "index:…" (§8 / spec §8)
5. index_key = HKDF(ikm=index_key_material, salt="fieldseal-index-v1",
                    info=canonical_context(ctx with row_id=null,
                                           suite_id=declaration.suite_id), len=32)
                    // §7.2: the suite the index was declared with — NEVER config.write_suite
                    // and never an envelope's (#213)
6. normalized = normalizer[declaration.normalize](plaintext)
7. raw = IDF(index_key, normalized)          // Argon2id or HMAC-SHA-512 per declaration [G2]
8. return truncate(raw, declaration.b)       // §7.2: leading ⌈b/8⌉ bytes, trailing bits of final byte zeroed, MSB-first
```

The return value is the stored form: spec §7.11 makes those exact `⌈b/8⌉` bytes what goes in the column. The core returns bytes and MUST NOT encode them — the hexadecimal alternative §7.11 permits for text-only columns is applied by the adapter's storage layer, which is also where the binary-collation requirement is enforced through DDL. This keeps the bytes-in/bytes-out rule of §5 intact and keeps one representation decision out of five language cores.

**A wrong-typed operand ([#254](https://github.com/fieldseal-dev/fieldseal-spec/issues/254) to-do 3).** `blind_index` takes text or bytes (§7.1, "where the refusal has to live"), so for it *wrong-typed* means neither. Such an operand is `INVALID_ARGUMENT` in every core and every read mode, is never coerced, and is never filed in the bucket by `on_unindexable = bucket` (§7.2): an int is a caller's error, not a value the Unicode pin cannot define. Its position relative to steps 2–3 (context and declaration lookup) is **not** pinned, because the cores differ and no decision has chosen between them; each core states its position under `pinned_decisions.wrong-typed-operand` (docs/14 §4). In all three cores as built it precedes key acquisition (Python after the declaration is resolved, `docs/10` §4; Java and TypeScript on the value first, `docs/27` §4, `docs/11` §4).

### 3.4 `is_ciphertext(bytes) → bool`

Pure function of the registry (spec §3.4): length ≥ min registered envelope, recognized `fmt_ver`, **registered** suite (not allow-listed — recognition ≠ authorization). Never decrypts, never trial-decrypts. Operates on raw bytes only; base64-stored deployments decode at the adapter/storage layer before calling the core (the core is bytes-in/bytes-out everywhere — see §5). `read_header` (§4) answers on exactly the same inputs.

**Total (normative, [#254](https://github.com/fieldseal-dev/fieldseal-spec/issues/254) to-do 3).** `is_ciphertext` never raises. An operand that is not the binding's byte type (§12), including a null where the language has one, answers `false`; it is not refused with `INVALID_ARGUMENT` the way the operations refuse it. Spec §3.4 says the predicate "MUST return true only for the first row", and a predicate that throws gives a caller deciding *whether* to decrypt nothing to branch on. The principle, stated so it can be applied beyond this case: **the predicate never raises, and it never answers `true` for an operand the operations refuse.** [#257](https://github.com/fieldseal-dev/fieldseal-spec/issues/257) (a bytes-typed operand of the wrong shape, for which one core's predicate answers `true` while its `decrypt` refuses) is where the second half applies next. The type guard therefore belongs at the operations' boundary, not inside recognition. §4's property tests run over arbitrary *bytes* and do not reach a non-bytes operand; each core's `wrong-typed-operand` tests do.

### 3.5 `rotate(envelope, ctx) → envelope`

Mode check first: `rotate` produces ciphertext for storage, so `readonly` raises `MODE_VIOLATION` before any of the below runs (§10.3). Then the §4.8 gate (`SUITE_PROVISIONAL`, as §3.1 step 1a), then the operand as `decrypt` reads it (§3.2 step 1: not bytes → `INVALID_ARGUMENT`), then `decrypt` (full §3.2 pipeline, including allow-list — a retired suite is *not* decryptable even for rotation; un-retiring it for a migration sweep is an explicit, temporary allow-list change, which is the §4.3 model working as intended) followed by `encrypt` under `config.write_suite` and the provider's active-for-write key version. An over-bound context (spec §6.1) is therefore refused by `rotate` with `CONTEXT_LENGTH_EXCEEDED` through `decrypt`'s check, before any key is acquired; a core MAY check it once at `rotate`'s own boundary instead. Always produces a fresh envelope (fresh seed, fresh nonce) even when the input is already current — a deterministic "already current, skip" fast path would require comparing key versions, which callers (backfill tooling) can do themselves: the header through `read_header` (§4), against the key id a probe write carries (`tools/backfill/PROCEDURE.md` §7.2); the core stays simple.

**A reading, not spec text, revisitable at Gate 0b ([#254](https://github.com/fieldseal-dev/fieldseal-spec/issues/254)).** Spec §11.1 says, normatively, that "`rotate` of non-envelope input raises `NOT_CIPHERTEXT`". Every core reads that sentence as bounded by §11.1's own signature, which types the operand as bytes: an argument outside the byte type is outside the operation's domain, not non-envelope input, so `rotate(42)` (or `rotate(null)`) is `INVALID_ARGUMENT`, while bytes that are not an envelope remain `NOT_CIPHERTEXT` in every mode. The reading was first made in the Python core ([#256](https://github.com/fieldseal-dev/fieldseal-spec/pull/256), `docs/07` §7, 2026-10-05) and is recorded here so that every binding takes it from the architecture rather than from another core's tree. If Gate 0b's spec review reads §11.1 the other way, this paragraph and `pinned_decisions.wrong-typed-operand` change together.

### 3.6 `warm(contexts)` (async where the language has async)

Resolves and caches key material for the given contexts before the value path needs it. All KMS/network I/O lives here or in provider background refresh (§11.2). `warm` failures are reported but MUST NOT poison the cache; the value path either hits cache or fails `KEY_UNAVAILABLE` per the deployment's §8.1 degradation mode.

## 4. Envelope codec

- Header layout per spec §3.1; `suite_id` big-endian. The codec's internal parse yields at least the fields the decrypt pipeline needs (`fmt_ver`, `suite_id`, `key_id`, `msg_seed`, and the suite-determined offsets of nonce, ciphertext, tag and commitment). Its type is per binding and is **not** public surface: the three cores' `EnvelopeHeader` types differ (Python carries `msg_seed` and no nonce, TypeScript adds `nonce`, and Java's `keyprovider.EnvelopeHeader` carries `suite_id`, `key_id` and a `KeyRequest`, `docs/27` §4). What `KeyProvider.decryption_keys` receives is the binding's header type, passed whole as §8.1 shows; the public read of stored header bytes is the accessor below. *(Corrected by [#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241): this line used to say parse produces `EnvelopeHeader { fmt_ver, suite_id, key_id, msg_seed, nonce }`, which matched none of the three cores.)*
- **Header accessor (normative; [#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241)).** Every core MUST export, from its public surface and callable without a client, `read_header(value) → HeaderFields | not-an-envelope`. `HeaderFields` is `{ suite_id, key_id }`: `suite_id` is the big-endian u16 at bytes 1–2 and `key_id` the 16 bytes at 3–18 (spec §3.1). It carries no `fmt_ver` (always `0x01` when a value is returned), no `msg_seed`, no nonce and no offsets. Per-binding names are in §12.
  - **Returns a value exactly when `is_ciphertext(value)` is true** (§3.4; spec §3.4's first row), for every operand, and not-an-envelope otherwise. That includes reserved-version input (`fmt_ver 0x02`, 111 bytes or more), which is not-an-envelope rather than an error: spec §3.4 lets a future format move `suite_id`, so there is no `suite_id` to return. It also includes a `0xFF02` envelope in a core that refuses to configure `0xFF02`: recognition is registry-only.
  - **Total.** It never raises, for any operand, including a wrong-typed one and the language's null; where `is_ciphertext` answers `false`, the accessor answers not-an-envelope. A binding whose internal recognizer raises on `0x02` (the Python core's does) catches that exactly as its `is_ciphertext` does.
  - **Never decrypts.** It never trial-decrypts, never calls a key provider, needs no key and no client, ignores `read_mode` (a `readonly` deployment runs the census, `tools/backfill/PROCEDURE.md` §8), and is independent of the allow-list (spec §3.4).
  - **Unauthenticated until decrypt verifies it.** `key_id` enters the record-key salt and the AAD (§3.1 steps 8 and 10), and `suite_id` enters through `canonical_context` (§3.1 step 7; spec §6.2, whose encoding begins with a length-prefixed `suite_id`). So a `decrypt` of the same bytes that succeeds is what verifies them, and nothing before it does. A caller MUST NOT read the result as evidence of integrity, authenticity or decryptability: tooling uses it to classify and count (`PROCEDURE.md` §7.1, §8), never to conclude that a value is sound.
  - **No aliasing.** The returned `key_id` MUST NOT alias the operand or anything the core retains: it is a copy, or an immutable value. This is the reflection clause's mutation rule (§2) applied here.
  - **No `write_key_id(ctx)`** (`PROCEDURE.md` §11, D-5, decided). No core exposes the key id a write *would* carry: that would ask the provider on a caller's behalf, which is the surface §2's reflection clause withholds ("MUST NOT expose its `KeyProvider`"), reached another way. `PROCEDURE.md` §7.2's probe (`encrypt` of an empty value) is the write path itself, so it cannot drift from what `encrypt` does. **Revisit condition:** a provider whose key id lawfully depends on something the probe cannot carry.
  - **Not observable through vectors.** No `pinned_decisions` key and no `out_of_band` entry (the G18 pattern): the accessor is language-local API surface that no produce/consume run can see, and it is a required interface, not a choice a core may make differently. The executable obligations are per-core tests, listed in each binding document (`docs/10` §6, `docs/11` §6, `docs/27` §7).
  - **What it breaks.** Nothing stored, no derived value, no error code, no vector, no `docs/14` §4 change. It adds public surface, which is a compatibility commitment, mitigated only by pre-1.0 status.

  *Justification.* The rotation sweep's skip test (`docs/15` §1.1, §3.5's last sentence, spec §11.1's `rotate` paragraph) and the key-version census (`PROCEDURE.md` §8) both need `suite_id` and `key_id` from stored bytes without a key. A frontend parsing the bytes itself is forbidden (`PROCEDURE.md` §11, D-1), because a second parser is a second recognition rule that can drift from §3.4. The contract is "the fields `is_ciphertext` vouches for" and nothing more, which is why `0x02` is not-an-envelope rather than `UNKNOWN_FORMAT_VERSION`: raising would borrow `decrypt`'s answer for a path that has no key and no authorization step.
- Serialization is single-pass concatenation; total length = 51 + nonce_len + |ct| + tag_len + commit_len, all suite-determined.
- **Plaintext length bounds:** normative as of spec §3.5 (G10, issue #10, resolved 2026-08-09) — reject plaintexts > 2³¹−1 bytes at the API boundary with `LENGTH_EXCEEDED`, and reject on decrypt before allocating when an envelope implies more than the bound. The decrypt-side check reads the received byte count and the suite's fixed overhead only, so it needs no key or context and does not interact with the G5 ordering question. The bound is a ceiling, not a support guarantee: a runtime that fails below it with an allocation error is still conformant, but a 2³¹-byte input MUST produce `LENGTH_EXCEEDED` rather than the platform's error. **Per-binding obligation:** each core's binding doc states its platform's largest byte buffer, measured on the runtime the core targets, and says whether that ceiling or this bound binds first. This is a per-core fact, so it is owed by the binding docs rather than listed here — `docs/10` §5 and `docs/11` §5 carry the Phase 1 halves; the Java, .NET and Go halves are owed by those cores' documents when Phase 2 opens, and spec §3.5 already states the JVM case qualitatively (`byte[].length` is an `int`, so the platform binds by construction). **The length seam (G26, [#176](https://github.com/fieldseal-dev/fieldseal-spec/issues/176)).** A core MAY route the bound through one internal operand type whose length is a 64-bit integer: each public `encrypt`, `decrypt` and `rotate` entry point constructs it exactly once from the caller's bytes, every later step reads the operand through it, and the guard reads only its length. A test can then drive synthetic lengths through the same path every public call takes, which is what docs/14 §4's `basis: "seam"` requires. A core whose byte type cannot hold a 2³¹-byte operand (`int` array lengths on the JVM and .NET) has no other way to show the guard fires, so for it the seam is part of the core, not an option (`docs/26` §4); a core that can allocate the operand MAY still prefer it to a 2-GiB test. *(Reworded 2026-09-20, issue [#167](https://github.com/fieldseal-dev/fieldseal-spec/issues/167): the **[VERIFY]** this replaces asked for "each Phase 1 language" and then listed Node, the JVM and .NET — omitting Python, which is Phase 1, and naming two languages this document's own header calls Phase 2. It could not be discharged as written.)*
- **Context length bound (normative; spec §6.1, G14, [#43](https://github.com/fieldseal-dev/fieldseal-spec/issues/43), settled 2026-12-01, provisional).** `tenant_id` and `row_id` are each at most 4,096 bytes. Every value operation (`encrypt`, `decrypt`, `rotate`, `blind_index`) refuses a caller context with a longer one with `CONTEXT_LENGTH_EXCEEDED`, a spec §9 code distinct from `LENGTH_EXCEEDED`. *Where it sits:* at the API boundary, beside `MODE_VIOLATION`, `SUITE_PROVISIONAL`, the operand check and `LENGTH_EXCEEDED`, and always **before key acquisition** (§3.1 step 4, §3.2 step 5, §3.3 step 4): no `KeyProvider` method is called for an over-bound context, and nothing is derived. Its order relative to those other boundary refusals, and to `decrypt`'s recognition and allow-list steps, is not pinned and is not observable through the vectors, which never pair it with another refusal; this is the same latitude §3.1 gives the plaintext length guard. One position is pinned: `decrypt` in `permissive` and `readonly` passes non-envelope input through whatever the context holds (spec §6.1; §3.2). The bound is therefore checked in the operations only, never when a context is built: a binding that refused an over-bound context at construction could not build the context of `errors/policy/decrypt-pass-through-row-id-4097b-permissive`, so it could not pass that input through as spec §6.1 requires. *What it requires of the KDF:* every core MUST derive for every context within the bound, an `info` of up to 8,282 bytes for the record key and 4,209 for the index key (spec §5.3, §6.1; the 8,313-byte maximum `canonical_context` pairs an index `purpose` with a `row_id`, which no derivation sees), so a platform HKDF with a smaller `info` cap is not usable; each core builds RFC 5869 over HMAC or uses a platform HKDF without such a cap, and its binding document says which. *Error message:* names the field and the bound, never the field's bytes (spec §9). *Each core's executable obligations:* the 4,096-byte vectors pass (accepted), the 4,097-byte `errors/` vectors refuse with this code through every operation, a test shows the refusal precedes the `KeyProvider`, and a bite check shows that removing the refusal turns the 4,097-byte vectors red.
- The codec module is where fuzzing concentrates (per-language specs mandate a fuzz/property-test pass over `parse ∘ serialize` and over `is_ciphertext` on arbitrary bytes).

## 5. Byte-orientation and value semantics

The core is **bytes-in, bytes-out** in every language (spec §11.1 signatures). Serialization of application types (strings, ints, JSON) to bytes is the adapter's job, because it is inherently ORM/type-system-specific — with one hard rule inherited from Rails' RCE lesson (`docs/04` §8): adapters MUST use non-code-executing serializations. Nothing in any core ever deserializes bytes into executable or reflective structures.

Base64/text storage (spec §3.3) is likewise an adapter/storage concern: the core never emits or accepts base64.

## 6. Registry

A hard-coded, frozen table — not a plugin surface:

| field | 0xFF01 | 0xFF02 |
|---|---|---|
| aead | AES-256-GCM | XChaCha20-Poly1305 [G7: normative definition source] |
| key_len | 32 | 32 |
| nonce_len | 12 | 24 |
| tag_len | 16 | 16 |
| commit_len | 32 | 32 |
| kdf | HKDF-SHA-512 | HKDF-SHA-512 |

There is deliberately **no registration API**: adding a suite is a code change in every core plus vectors plus a spec revision (spec §4.1's freeze, PRD SP-20's registry process). The table's shape leaves room for a future NIST accordion-mode suite (spec §13.3) without structural change: a suite with `commit_len = 0` (natively committing AEAD) is already representable.

## 7. Blind-index declarations and normalizers

Index configuration is **declared to the client at construction**, not passed per call (spec §7.8 immutability; §7.6 gate at declaration time):

```
IndexDeclaration {
    table_uuid, column_uuid, index_id           // "exact" default; [a-z0-9-]{1,32} per spec §6.1 (G11)
    suite_id         : suite_id                 // required, no default; a registered suite whose KDF
                                                // this core performs. Fills the index context's
                                                // suite_id (spec §7.2, #213)
    idf              : argon2id | hmac-sha512   // per §7.3 domain classes
    argon2           : { time_cost, memory_kib } | absent
                                                // argon2id only; absent = the §7.3 minima
    normalize        : normalizer id
    truncate_bits    : b                        // §7.4 band; both b and projected P recorded
    projected_population : P                    // ≥ 16; recorded per SP-10
    skewed           : bool                     // §7.6 "declared as heavily skewed"; default false.
                                                // Gated exactly as P < 2^10 is (added 2026-09-27, #211)
    cardinality_override : { reason, approved_by, date } | absent   // §7.6 logged override
    on_unindexable   : refuse | bucket          // §7.2; default `refuse`
    unindexable_override : { reason, approved_by, date } | absent   // required for `bucket`
}
```

**The declared suite (spec §7.2, [#213](https://github.com/fieldseal-dev/fieldseal-spec/issues/213)).** `suite_id` is required and has no default, for the reason `allowed_suites` has none (§2): a default resolved from `write_suite` would make the index key follow the write suite again. Construction refuses a declaration whose suite is missing, unregistered, or one whose KDF this core cannot perform. It does **not** require the suite to be `write_suite` or a member of `allowed_suites`, and it does not require the suite's AEAD: an index derivation uses none. Because the suite is a member of the validated declaration, §2's reflection reports it and a registry comparison over declarations covers it; comparing `write_suite` adds nothing to an index check. Until this clause the shipped cores filled the index context from `write_suite` (`docs/27` §4 records it for Java), so two clients with equal `indexes()` and different write suites would have derived different bytes.

The validated form of these declarations is what §2's *Configuration reflection* clause requires a client to report back, keyed by `(table_uuid, column_uuid, index_id)`. A core MUST also expose the validation entry point and the registry-key construction publicly: a caller comparing its own declarations against a client's registry needs both to build the same keys and resolve the same defaults, and reconstructing either by hand is exactly the coupling the accessor exists to remove.

**The Argon2id cost is per-column, and §7.3 states it as a minimum rather than a value.** That section fixes `version`, `p`, `output_len` and the salt derivation, and permits a deployment to raise `t` and `m` — a raised pair being a *new index* under §7.8, not a reconfiguration of an existing one. A core that reads the cost from a constant is not merely less configurable than one that takes it per column: the two agree on every shipped vector, because the vectors pin the minima, and they diverge the first time an operator raises the cost on the core that can express it. The column then holds two index values for the same plaintext, and the cross-implementation lookup returns **nothing** rather than raising — the central claim failing in the one place the vector suite cannot see it. Every core therefore MUST take `t` and `m` from the declaration, default them to the §7.3 minima, and refuse at construction (`CONFIGURATION_ERROR`) both a value below either minimum and any value at all on an `hmac-sha512` index, which has no cost parameters. The vector schema carries the pair as `idf_params` (`docs/08` §4.4); the cores name the declaration field `argon2`, Argon2id being the only IDF that has parameters. Recorded as [#62](https://github.com/fieldseal-dev/fieldseal-spec/issues/62) — found in the Python core, which read the cost from a module constant while the TypeScript core took it per column.

The declared normalizer also fixes the **equality that re-verification compares under**: spec §7.5 (G19, resolved 2026-08-26) requires `normalize(stored)` against `normalize(queried)` on the normalizer's output bytes — a column has exactly one equality and the index can serve only it. That is why `normalize` and the normalizer identifiers are **public API** in every core: an adapter that reimplemented `nfc-casefold-v1` for its §7.5 step would be duplicating portability surface where a drift is a silent lookup miss.

Normalizers are a **closed, versioned set** shipped by every core identically (they affect stored index values, so they are portability surface):

- `identity` — bytes unchanged.
- `nfc-casefold-v1` — for email-like text. Defined completely below.
- `digits-only-v1` — strip ASCII non-digits (phone/SSN-like values). ASCII-scoped and defined on bytes; it consults no Unicode table and needs no version pin.

### 7.1 `nfc-casefold-v1` (normative)

The identifier *is* the definition: two cores that compute different bytes for the same input under this name are not both conformant, and the difference is a silent lookup miss rather than an error. All five clauses below are part of what `nfc-casefold-v1` means.

**1. Unicode version: 17.0.0**, for normalization and folding alike. Input containing any code point unassigned in Unicode 17.0.0 MUST be refused with `INVALID_ARGUMENT` — an argument error, not a §9 code (§9 below). A lone surrogate is refused on the same terms, having no UTF-8 encoding.

*Why refuse rather than pass through.* The refusal is what makes the pin exact rather than aspirational. Unicode's Strong Normalization Stability policy (4.1+) guarantees that a string composed only of characters assigned in version *V* normalizes identically under every conforming implementation at *V* or later. Restricting input to 17.0.0-assigned characters therefore buys agreement with every future version, for free. Accepting an unassigned code point buys the opposite: its combining class and decomposition are not yet fixed, so a core built against a later UCD would order and compose it differently — and would do so silently. A visible refusal is the better failure.

*The cost, stated.* A value containing a character encoded after Unicode 17.0.0 cannot be indexed until the pin moves, and what moving the pin costs depends on when it happens — see *Pin currency* below. Refusal is scoped to index derivation: `encrypt` does not normalize, so such a value can still be stored — but an adapter that derives an index on every write will fail that write rather than store a row its own queries cannot find. **Which of those an adapter should do is a per-column decision, not a global one** — §7.2's `IndexDeclaration.on_unindexable`, defaulting to refusal (G16 part B, closed 2026-08-25). The adapter obligation is in `docs/12` §10 and `docs/13` §9; an earlier version of this paragraph pointed at "§12" of each, and no such section existed in either, which is part of what G16 was filed about.

***Pin currency (normative).*** Unicode publishes a version roughly every September, so a pin with no policy behind it drifts by default and the project ships one version behind on its own launch day. The rule has two regimes, divided by the format freeze (PRD §8, Gate 0b):

- **Before freeze**, `nfc-casefold-v1` **tracks the most recent *released* Unicode version**, and the pin moves by **redefining `v1` in place**. This is legitimate only here: there are no stored index values to preserve, no frozen suite identifier naming the construction, and the vector suite is provisional, so a redefinition costs a regenerated `blind-index/` family and nothing else. A pin bump before freeze SHOULD therefore happen as soon as a release is available.
- **After freeze**, the same move MUST mint a new identifier (`nfc-casefold-v2`) and MUST be accompanied by a planned re-index. The identifier *is* the definition (§7 preamble), so redefining `v1` in place would silently change what every existing stored value means — two cores at different versions would agree on the name and disagree on the bytes, which is the precise failure this section exists to prevent.

The cost of a bump therefore rises discontinuously at the freeze, not gradually with stored data. **Deferring a bump past the freeze is a decision to keep the older pin permanently, or to pay for a new identifier and a migration later.**

*A released version, not merely a numbered one.* A bump MUST be to a version unicode.org has **published**, and an implementation generating its tables MUST fail rather than fetch a version path that redirects. Measured 2026-08-25, `https://www.unicode.org/Public/18.0.0/ucd/` answered `302` to `http://www.unicode.org/Public/draft/ucd/` for all three consumed files — an unreleased version's path is served as the *moving* draft, and over plaintext HTTP at that. A generator following that redirect produces tables from a draft, labels them with a release number, and cannot reproduce them a week later. `tools/ucd-gen/generate.py` refuses redirects, refuses non-HTTPS hops, and verifies that the URL that answered is the URL requested; `tools/ucd-gen/test_generate.py` holds those guards and runs in CI. This is a build-integrity requirement rather than a portability one, but it fails the same way if ignored: a wrong table is a silent lookup miss.

*Status.* The pin is 17.0.0, which is the current release. Unicode 18.0 is in draft with a stated September 2026 target; under the rule above it is adopted once released, in place, provided the freeze has not happened first. **No tracker issue carries the bump and none is needed** — the rule above is self-executing, and `tools/ucd-gen/` refuses to fetch an unreleased version at all: as of 2026-08-25 `Public/18.0.0/ucd/` 302-redirects to `Public/draft/ucd/` over plaintext HTTP, and the generator rejects the redirect, the protocol downgrade, and any served URL that is not the one requested. So the pin cannot move to a draft by accident, and the `unicode-tables` CI job fails if the vendored tables stop matching whatever version is pinned. G16 part C (tracker [#60](https://github.com/fieldseal-dev/fieldseal-spec/issues/60)) closed 2026-08-25 on the policy and the guards; the bump itself waits on the release.

**2. Folding: `CaseFolding-17.0.0.txt`, statuses C and F only**, applied per code point. No `T` (Turkic) mappings: they make the result depend on the caller's locale, and a blind index has no locale. No `S`, which `F` supersedes wherever both exist. This is "full case folding" as UAX #44 defines it — `ß` folds to `ss`, not to `ß`.

**3. Normalization: NFC at 17.0.0.** A core MAY take NFC from its platform **only if** the platform's Unicode version is at least 17.0.0 *and* the core demonstrates agreement with the pinned tables exhaustively in its own test suite. Otherwise it MUST vendor the normalization data.

Refusing code points newer than the *platform's* version, as a way to use an older platform normalizer, is **not** a conformant route. It would make the set of accepted inputs a property of the deployment's runtime: one core would index a value that another refuses, both would pass the whole vector suite, and neither report would show it. "A accepts what B rejects" is an interoperability failure of the same kind this specification exists to prevent, and it is invisible to the vectors precisely because the vectors contain no such characters.

Both reference cores vendor both tables rather than taking either from the platform. `tools/ucd-gen/generate.py` generates them from the published UCD; CI re-runs it with `--check`, so a hand-edited table fails the build.

**4. A second normalization after folding.** The output of clause 2 is normalized to NFC again and then UTF-8 encoded. `nfc-casefold-v1` is therefore:

```
NFC( toCasefold( NFC( X ) ) )
```

*Why the second pass is not optional.* Without it this is a deterministic function that is not a caseless-matching one, and caseless matching is the entire reason the normalizer exists. Folding a precomposed character can produce a decomposed sequence, so one letter written in two cases lands on two index values: U+0390 (ΐ) folds to `U+03B9 U+0308 U+0301`, while the same letter spelled in uppercase as `U+03AA U+0301` folds to `U+03CA U+0301`. Those are canonically equivalent — one lookup to a user — and two different blind indexes to the database. Measured over UCD 16.0.0, dropping the second pass fails to collide 12 case/canonical variant pairs at the code-point level and 302 letter-plus-combining-mark strings in the BMP; restoring it fixes 8 and 294 of those respectively and breaks none.

*This is not Unicode's canonical caseless match*, which is `NFD(toCasefold(NFD(X)))` and outputs NFD. Documents MUST NOT describe `nfc-casefold-v1` as canonical caseless matching. NFC is chosen for the final step because it is shorter as a stored value; over the BMP below U+2000 the NFC form is 7,467 UTF-16 units against NFD's 8,536.

**5. Bytes input is decoded as strict UTF-8** before clause 1; a decoding failure is `INVALID_ARGUMENT`. Decoding with replacement characters would map distinct malformed inputs onto one index value, which is a false-match primitive rather than a leniency. Pinned by the `blind-index/` `refuse` vectors since suite `0.8.0-provisional` (docs/08 §4.4; G26). A text-typed API (Python `str`, JavaScript `string`) reaches clause 1 directly.

> **Where the refusal has to live (normative).** **An index-derivation API MUST accept the language's text type**, not bytes alone — Python `str`, JavaScript `string`, Java `String`, .NET `string`, Go `string`. A caller MAY still pass bytes, which clause 5 decodes strictly.
>
> The reason is that the encoding step is lossy in one direction only, and in the direction that matters. `TextEncoder` and its equivalents substitute U+FFFD for an unpaired surrogate rather than failing (WHATWG Encoding requires it), and U+FFFD is an assigned character, so a core that receives only bytes sees well-formed UTF-8 and cannot tell. Two distinct malformed values reach one index. That is a false match manufactured inside the construction whose purpose is to prevent them, and it is invisible to the vectors and to the conformance report, because the collision happens before the core is called.
>
> An earlier version of this section put the obligation on the caller instead — "a core that accepts bytes only MUST expose the assigned-code-point check, and an adapter encoding on the core's behalf MUST apply it before encoding." That is unenforceable: it is advice to a frame the core cannot inspect, a missed call raises no error and fails no test, and integrations the project does not write are outside its reach. It was also actively countermanded in one core, whose refusal message told callers that encoding was the adapter's job and thereby named the substituting conversion as the way in. Accepting text does not merely add a backstop behind that path; it removes the trap, because the safe call becomes the obvious one.
>
> Cores MUST still export the assigned-code-point check (`first_unassigned` / `firstUnassigned`) for adapters that hold the text earlier and can give a better-sited error, and clause 5's strict decode still governs the bytes path. Neither is the mechanism any longer.

**Satisfied 2026-08-31 (G22, [#88](https://github.com/fieldseal-dev/fieldseal-spec/issues/88)), and the signature is part of the requirement.** The check returns the offending code point **and its offset in code points** — not the code point alone, which is what both cores returned while the MUST went unexported. `docs/12` §10.2 requires a rendered message to name the character *and its position*, so a check that answers only half of that leaves an adapter parsing the core's error text for the rest, which is the dependency this clause exists to remove. The unit is code points, not UTF-16 units: it is what §10.2's own example counts ("3rd character"), and it is the only unit every target language can produce without extra work. `UNICODE_VERSION` / `unicode_version` is exported alongside it, because an adapter rendering "not assigned in Unicode 17.0.0" that keeps its own copy of the version has two copies to drift.
>
> *A note on the resulting asymmetry.* `encrypt` remains bytes-only while `blind_index` takes text. This is deliberate and is not to be tidied away: normalization is a text operation and encryption is not, so index derivation is the only place where the difference between a string and its encoding changes the answer. The Python core has had exactly this asymmetry since it was written.
>
> *Rejecting U+FFFD outright was considered and declined.* It is an assigned character that legitimately occurs in text; refusing it would convert this false match into an unindexable row, which is the failure mode of `on_unindexable` below. It would also catch only one symptom of one cause — the same naive truncation can cut between a base character and its combining marks, or mid-grapheme in a legitimately composed name, producing text that is valid and merely wrong. It remains available as an opt-in per-column data-quality check, and is not part of the normalizer.

Custom normalizers are out: a deployment-defined normalizer is a portability break by definition. New normalizers go through the same process as suites (spec change + vectors).

`index_id` is validated against the spec §6.1 `index-id` grammar at declaration time and rejected as a `ConfigurationError` if it fails — fail closed, before any derivation string is built. This is construction-time validation, so it has no §9 error code (docs/09 §9); the `context/` vector family pins the refusals (docs/08 §4.3).

### 7.2 Unindexable values: `on_unindexable` (normative)

`encrypt` does not normalize and `blind_index` does, so the two operations disagree about what they can accept. A value containing a code point the pin does not define **encrypts perfectly well and cannot be fingerprinted** (§7.1 clause 1). That leaves an adapter with a choice no earlier version of this document made: fail the write, or store a row that its own queries can never find.

Neither horn is acceptable as a global default. A required, searched-on column — a login email — is worse unfindable than un-writable. A column holding a person's name is the opposite: refusing it is a hard failure for that person, and "your name is unsupported" is not a message any product wants to send. **`on_unindexable` is therefore declared per column**, because the right answer differs per column and a single rule is wrong somewhere.

```
on_unindexable = refuse   (default)
    Index derivation raises INVALID_ARGUMENT (§7.1 clause 1, unchanged).
    An adapter deriving an index on write fails the write.

on_unindexable = bucket
    Index derivation returns the declaration's `unindexable_marker`
    instead of raising. The row is stored and remains findable.
```

**The marker (normative).** `bucket` MUST NOT store *no* index — an absent index value is the silent-missing-row failure this whole section exists to prevent, and spec §10.2 forbids it by name. Instead the value is derived, exactly like any other index value:

```
RESERVED_PREIMAGE  = 0xFF || "fieldseal-unindexable-v1"      (25 bytes)
unindexable_marker = truncate(IDF(index_key, RESERVED_PREIMAGE), b)
```

Two properties do the work. The leading `0xFF` **can never appear in UTF-8**, so no input `nfc-casefold-v1` accepts can normalize to this preimage: the marker cannot collide with a real value by construction rather than by luck. And because it is derived under the column's own `index_key`, it is a per-column, per-tenant value that **looks like every other index value** to anyone reading the column. A fixed constant — all-zero bytes, say — would announce to an observer with no key exactly which rows hold a character the pin does not define.

**Why this needs nothing from the query path.** The marker is returned on *lookup* as well as on write, because the same value normalizes the same way whichever direction it is travelling. So a query for an unindexable value derives the marker, matches the bucketed rows, and spec §7.5 re-verification — already mandatory and unconditional for every index hit — decrypts the candidates and keeps the ones that match **under §7.5's comparison rule** (G19, resolved 2026-08-26: equality under the index's declared normalizer; for a bucket column the normalizer *refuses* these values, so the comparison falls back to their raw bytes — two different unindexable values sharing one marker are separated by exactly this step). A query for an *indexable* value derives an ordinary index value and never touches the bucket, since a bucketed row by definition contains a character no accepted value can contain.

> This is a correction to how the mechanism was first described in G16 part B, which had every indexed lookup additionally probe the marker. That is unnecessary and strictly worse: it doubles every query's candidate set to no purpose and widens the leak below. Equality lookup already works, because the bucket is not a special case in the query path — it is one more collision class in an index that spec §7.4 *mandates* collisions in.

**The cost, stated.** The bucket is an equivalence class that can grow far larger than §7.4's expected `P × 2^(−b)`, so it is **distinguishable by frequency**: an observer who can read the index column sees one value that is unusually popular, and can infer that those rows share the property "contains a character outside the pin". That observer cannot tell *which* character, cannot compute the marker without the index key, and learns nothing about any other column. The class is also **growable by anyone who can write to the column**, so a hostile writer can inflate it and make lookups against it progressively more expensive — bounded by §7.5 re-verification cost, not by anything cryptographic. A column where either property is unacceptable keeps `refuse`.

**Declaring `bucket` requires the §7.6 ceremony.** `unindexable_override` MUST carry `{ reason, approved_by, date }`, refused as a `ConfigurationError` if absent. This is deliberately the same shape spec §7.6 already requires to relax the cardinality gate: relaxing a default-deny rule on a column is a reviewed, recorded act, not a configuration default that gets copied between columns. A declaration whose normalizer can never refuse well-formed text (`identity`, `digits-only-v1` — neither consults a Unicode table) is also a `ConfigurationError` under `bucket`: the setting could never take effect, and silently accepting it would misrepresent the column as protected. *Well-formed* matters: over a text-typed input, `identity` does refuse a lone surrogate, because the value has no UTF-8 encoding to hand on. That refusal is not a reason to allow `bucket`, because spec §3.6 has the adapter refuse to store such a string at all (`codec/string/write/lone-*-surrogate`), so there is no row for a marker to keep findable. *(Clarified 2026-09-27, #208 review: "can never refuse" read as a claim about every input, which it is not.)*

**What `refuse` obliges the adapter to do.** A refusal is only humane if the value can still be stored by *someone*, so `refuse` and `bucket` are specified as a pair: `bucket` is the escape hatch behind the refusal, applied per column by an operator, not a dead end. `docs/12` §10 and `docs/13` §9 carry the resulting adapter obligation and the shape of the message — including the three rules a refusal message must satisfy: name the character and its position, put the fault on the system, and offer a route that ends with the real value stored.

**Vectors.** The marker's *bytes* are pinned, not merely its behaviour: two cores deriving different markers would put their unindexable rows in two different buckets, and a lookup across them would silently return nothing — the failure this setting exists to prevent, reintroduced by the fix. `blind-index/` carries `unindexable-marker-b15` (the derivation) and `unindexable-bucketed-b15` (that a refused value lands on it, and that `refuse` still refuses), from suite `0.3.0-provisional`.

## 8. Key providers and cache

### 8.1 Interface (spec §8, made concrete)

```
KeyProvider:
    encryption_key(ctx)  → (key_material, key_id[16])
        // purpose "encrypt" only → tenant DEK (active-for-write version)
    decryption_keys(header) → ordered list of key_material
        // all currently-valid versions, active first (§5.6)
    index_key(ctx, version) → key_material
        // purpose "index:*"  → tenant INDEX key (sibling, never the DEK), in exactly
        // the index-key version the declaration names; no active version — spec §5.6, §8
    warm(contexts)       → async prefetch (§11.2)
```

`key_id` structure is provider-defined and opaque to the core (spec §3.1). `EnvelopeKeyProvider`'s recommended layout — documented, not normative: 4 B provider tag ‖ 8 B tenant-key handle ‖ 4 B version. Rationale: `decryption_keys` must resolve versions from the header alone.

**Index-key versions (spec §5.6, [#332](https://github.com/fieldseal-dev/fieldseal-spec/issues/332)).** The core asks `index_key` with the bound index context and the validated declaration's `index_key_version` (1 where the declaration names none), and never asks `encryption_key` for an index purpose. The shipped providers refuse one there. An index-key version is not a DEK version: a provider keeps the two apart, so promoting a DEK version changes no index key. Until #332 the Python and TypeScript `EnvelopeKeyProvider` kept the wrapped index key beside each DEK version and served the one beside the active version, so promoting a DEK version that carried a different index key changed every blind index of the scope with nothing raised.

**Ownership of returned key material (normative).** Key material returned by `encryption_key`, `decryption_keys` and `index_key` is **owned by the provider**. A core MUST NOT mutate or erase it, and MUST NOT retain a reference to it beyond the call that obtained it. A core that needs erasable material MUST copy first and erase its own copy.

*Justification.* Without this rule the signature alone decides the question, and it cannot: a returned byte string may be a fresh copy or a reference into the provider's own cache, and the two are indistinguishable to the caller. A core that erases what it was handed silently destroys the second kind — the next derivation runs against zeroes and the failure surfaces as `COMMITMENT_INVALID` on a read of data written moments earlier, a decrypt-side error for a write-side memory bug with nothing pointing at the provider. The rule is stated in this direction, rather than as "the core owns and MUST erase", for three reasons. It is implementable in every target language, where the converse is not: a binding whose key material is an immutable type cannot erase anything, so a MUST to erase would be one a conformant core could not meet. It fails safe in both directions — a provider handing over a copy loses nothing under a borrow rule, while a provider handing over its cache is destroyed under an ownership rule. And it costs the core almost nothing: what it declines to erase is a per-call copy of material the cache holds anyway, and §8.3 already zeroizes on eviction.

The corollary for providers is worth stating, because it is where the cost lands: a provider that wants its returned material erased MUST erase it itself, on its own schedule. Returning a copy remains the safe default and is what the three shipped providers do.

**Candidate reads are not uses (normative).** `decryption_keys` MUST NOT count against §8.3's `max_uses`. §8.3 states use counting only from the write side — incremented per DEK-role `encryption_key` return — and the read-path half has to be said rather than inferred: a decrypt resolving four candidate versions would otherwise spend four uses of a budget spec §5.5 defines as a limit on **encryptions** under one key, and a rotation sweep would evict the key it is reading with. The candidate list is a read of what the cache already holds. The same argument, one level over, is why §8.3 gives the index role no use budget at all.

### 8.2 The three shipped providers

- **StaticKeyProvider** — one DEK and one index key, or one index key per index-key version (spec §5.6), with a warning outside test config (spec §8). Its warning fires through `on_warning`, not a log side effect, so embedders can escalate it to a hard failure.
- **DerivedKeyProvider** — tenant DEK = HKDF(root_secret, salt=provider-defined, info=tenant scope); index key derived with a distinct info label so the sibling rule (§5.2) holds even in the derived provider. Index-key version 1 keeps that derivation; every later version is derived under a label of its own that carries the version, from the root and never from another version (spec §5.4). No network I/O by construction.
- **EnvelopeKeyProvider** — KMS-wrapped DEKs; the production path. Unwrap happens **only** in `warm`/background refresh; `encryption_key`/`decryption_keys` are cache-only and MUST NOT block on network (spec §11.1). On cache miss the behavior is the deployment's §8.1 degradation mode: `fail-closed` → `KEY_UNAVAILABLE`; `serve-cached` is the same thing on the read path (that mode's meaning is *only* "what the cache can decrypt"). KMS SDK integration is per-language and pluggable behind a small `Wrapper` interface (`wrap(dek) / unwrap(blob)`), keeping cloud SDK dependencies optional.

### 8.3 DEK cache (spec §5.5)

- Keyed by (provider scope, tenant, key version, role: dek|index). For the index role the version is the index-key version (spec §5.6), which is not a DEK version.
- Eviction: max-age AND max-uses (≤ 2³²) AND capacity LRU. Use counting is per cached entry, incremented per **DEK-role** `encryption_key` return. **The index role has no use budget.** An index key is never AEAD key material (spec §8: `index_key` returns the tenant index key, never the tenant DEK) and draws no nonce, so the SP 800-38D ceiling spec §5.5 sets `max_uses` for does not reach it; spending that budget on index derivations bounds nothing, and is reachable in practice, since `max_uses` is configurable from 1 to 2³² while index derivation runs on every write and on every query. `max_age` and the **capacity LRU still apply to both roles** — an index key retires on TTL and can be evicted under memory pressure exactly as a DEK can. This is §8.1's "candidate reads are not uses" one level over, and by the same argument: a budget §5.5 defines as a limit on **encryptions** must not be spent by a path that is not an encryption.
- **The cache belongs to the provider, not to the client.** Its policy is a provider argument (§2), its instance is created in the provider's constructor, and its lifetime is the provider's, so it outlives any one client built on it. A deployment that wants a private cache builds a provider of its own; a binding MUST NOT give a client a second cache, or copy the policy into the client.
- **Zeroization on eviction is best-effort and honesty-documented per language** — GC languages cannot guarantee no copies (spec §5.5's own "honest limitation"). Each per-language spec states exactly what its zeroization does and does not achieve; no language doc may claim guaranteed erasure.
- `mlock`/no-swap: SHOULD where the platform supports it (spec §5.5). Python and Node cannot do this meaningfully for GC-managed buffers; both per-language specs document the deviation instead of pretending.
- Concurrency: single-flight on refresh (one KMS unwrap per key even under concurrent misses that share a scheduler: one event loop, or one warm pool), lock-free or fine-grained-locked reads; the value path never blocks on another tenant's refresh. **Single-flight reaches as far as the scheduler and no further.** A pending task belongs to the event loop that created it, so a binding whose warms can run on several independent loops shares one in-flight unwrap per loop, not per process: the Python core's `warm_blocking` runs `asyncio.run` in each calling thread, so N threads warming one scope together make up to N unwraps of each key ([#472](https://github.com/fieldseal-dev/fieldseal-spec/issues/472); docs/10 §5). Sharing one future across loops is not an option: it cannot be awaited from another loop, and when its owner's loop shuts down it is cancelled under the others. **A warm joins only a refresh that read the key list the directory returns now.** A warm called after a rotation that joined a refresh still unwrapping the old list would return without the new version, and writes would be `KEY_UNAVAILABLE` until the next warm ([#498](https://github.com/fieldseal-dev/fieldseal-spec/issues/498), found in the Python and TypeScript cores); a warm that finds the list changed starts a refresh of its own. The stale refresh still finishes, and caches only versions the directory lists at the moment it caches them: a revoked version cached late holds a slot that, in a full cache, evicts the current one.
- Metrics: hits, misses, evictions by cause, age distribution — the §5.5 "TTL is a security parameter" stance needs observability to be auditable. **These counters live on the provider's cache, not on the client's `metrics` hook (§2):** the client does not own the cache, so it has nothing to count them on, and a provider shared by several clients has one set of counters for all of them. The three shipped cores already do this — Python `CacheMetrics.evictions`, TypeScript `DekCache.metrics.evictions`, Java `DekCache.evictions(cause)`.

**What sharing one provider means (normative consequences, not choices).** The key carries the tenant scope, but the capacity LRU is **one queue over the whole cache**, not one per tenant. So for the clients built from a single provider:

- a key is unwrapped **once per residency** in the cache, whichever client first needs it (a refresh or a re-warm after eviction unwraps it again, and restarts its age and budget), and once per event loop where concurrent warms run on several (the Concurrency bullet above);
- a DEK entry's `max_uses` budget is **shared**: every client's returns of that key spend one budget, not one each (which returns count as uses is §8.3's own business, and is the same for every client);
- `capacity` is **one budget covering every tenant the sharing clients serve**, so one client's warms can evict a key that another client — serving a tenant it has nothing to do with — is relying on. The evicted key then fails closed with `KEY_UNAVAILABLE` until it is warmed again (a key evicted because its store no longer lists it — Java's `RETIRED` cause — is not restored by warming). The refusal SHOULD name eviction as one of its causes; that is advisory, not a conformance requirement: a refusal that tells the caller to warm the key, as the Python and TypeScript cores' do, is conformant, and Java's wording, which also names eviction, is the better message rather than the floor. Size `capacity` for the sum over tenants, or give tenants separate providers, where that coupling is not wanted;
- the client's own immutability is unaffected — this is about who shares the cache, not about what a client can change.

A core MAY partition the capacity queue per tenant, or key entries by client as well as by tenant, if it says so in its binding document. The three shipped cores keep **one global queue** — Python `cache.py`'s `while len(self._entries) >= self.policy.capacity`, the TypeScript `cache.ts` equivalent, and the Java `DekCache`'s `while (entries.size() > limits.capacity())` over its whole `entries` map, whose `Slot(scope, tenant, role)` index makes *lookup* per-slot without partitioning *capacity*. The loops differ in one detail that does not change the conclusion: Python and TypeScript evict before inserting and never exceed `capacity`, while Java inserts first and evicts down to it, so it briefly holds `capacity + 1` entries inside its lock. Verified 2026-09-27 at `origin/dev`; Java's slot index is described in `docs/27` §3.

## 9. Errors

One root type per language (`FieldsealError`) with exactly the §9 taxonomy as subtypes/codes: `UNKNOWN_FORMAT_VERSION`, `SUITE_NOT_ALLOWED`, `KEY_UNAVAILABLE`, `AAD_MISMATCH`, `TAG_INVALID`, `COMMITMENT_INVALID`, `NOT_CIPHERTEXT`, `MODE_VIOLATION` (added to §9 by G6), `LENGTH_EXCEEDED` (added by G10; spec §3.5), `CONTEXT_LENGTH_EXCEEDED` (added by G14; spec §6.1), plus a configuration-error code for construction-time failures that remains implementation-local — §9 does not define one, because construction never reaches the crypto path or the vectors. Messages carry: error code, suite_id, key_id (hex — it is public envelope content), context identifiers (table/column UUIDs — public by §6.5), and never plaintext, key material, or derived keys (§9). The vector-suite error strings map 1:1 to these codes; the mapping table lives in each per-language spec and is exercised by the `errors/` vectors.

## 10. Concurrency and process model

- The client is thread-safe after construction: its configuration is immutable, and every provider it was given is safe to call from several threads and to share between clients (§8.3). All five sync operations are re-entrant.
- No global mutable state; multiple clients with different configs coexist in one process (needed for `readonly` analytics alongside `strict` serving, §10.3). Clients that share a provider also share its cache, its use budgets and its capacity — see §8.3 — so a process mixing a `readonly` analytics client and a `strict` serving client over one provider is sharing one §5.5 cache, not two.
- Fork-safety: CSPRNG must be fork-safe (per-language: Python `os.urandom`/`secrets` — kernel-backed, fork-safe; Node `crypto.randomBytes` — kernel-backed). Cache contents surviving a fork are DEK copies in the child — documented as part of the §5.5 memory-exposure honesty, with guidance to construct clients post-fork in prefork servers (gunicorn/uwsgi).

## 11. What the core deliberately does not contain

Restating spec §11.3 as a review checklist: no SQL, no ORM types, no row/column names (only opaque UUID surrogates), no HTTP, no KMS SDK in the required dependency set (optional provider extras only), no logging framework dependency (hooks only), no plaintext persistence of any kind, no telemetry with values in it.

On async: the five operations are synchronous in every core, and that is not negotiable (spec §11.1). Spec §11.1 does now permit *additional* async companions (G9, issue #9), but a core that ships them owes byte-identical output, identical error codes, a suite run through both paths, and a sync implementation that is not merely a blocking wait on the async one. Whether to ship them at all is a per-language decision recorded in that core's tech spec, not a default.

## 12. Cross-language consistency table

| Concern | Rule |
|---|---|
| Public operation names | `encrypt`, `decrypt`, `blind_index`, `unindexable_marker`, `is_ciphertext`, `rotate`, `warm` — snake_case or the language's casing of the same words; no synonyms |
| Asynchronous companions | Optional, per binding (spec §11.1, G9). Where a binding ships one it is named in that binding's own convention — the TypeScript core spells them `blindIndexAsync` and `unindexableMarkerAsync` — and these are **not** portable names: no cross-implementation test can observe a companion's shape, because only an L4 adapter written against one core in one language ever calls it. The obligations that *are* portable are §11.1's: byte-identical output, the same §9 error for the same condition, and a synchronous form that is not a blocking wait on the companion |
| Index parameters | supplied by the `IndexDeclaration` given at construction (§7), never as arguments to `blind_index`. The §7.4 band and the §7.6 cardinality gate are properties of a column, so they are checked once, where the column is declared, and a declaration that fails never reaches a key derivation |
| Argon2id cost | `t` and `m` come from that declaration and default to the spec §7.3 minima; below either minimum, or present at all on an `hmac-sha512` index, is refused at construction. `version`, `p`, `output_len` and the salt derivation are fixed by §7.3 and are fields on nothing |
| Bytes type | Python `bytes` in/out · TypeScript `Uint8Array` in, `Buffer` out (Buffer is a Uint8Array) · Java `byte[]` · future cores: idiomatic byte type |
| Wrong-typed operand | What counts as bytes on input: Python `bytes`, `bytearray`, or a one-dimensional contiguous `memoryview` of format `'B'` (`blindindex.is_byte_string`) · TypeScript `Uint8Array`, `Buffer` included · Java a non-null `byte[]` · future cores state theirs. Anything else is `INVALID_ARGUMENT` from `encrypt`, `decrypt` and `rotate` in every read mode, never coerced; `blind_index` refuses what is neither text nor bytes; `is_ciphertext` answers `false` and never raises. Order: §3.1 steps 1–1b, §3.2 step 1, §3.3 note, §3.4, §3.5; declared under `pinned_decisions.wrong-typed-operand` (docs/14 §4). Wrong *shape* is [#257](https://github.com/fieldseal-dev/fieldseal-spec/issues/257) |
| FieldContext | identical field names as spec §6.1; constructed once per column by adapters, not per call. The `suite_id` member is filled by the **core**, never the adapter: `config.write_suite` on encrypt, the parsed header on decrypt (§3.2 step 4), and the index declaration's `suite_id` on `blind_index` and `unindexable_marker` (§3.3 step 5; spec §7.2) |
| Assigned-code-point check | `first_unassigned` / `firstUnassigned` (§7.1's MUST), returning the code point **and its offset in code points** under one shared type name, `Unassigned` — a NamedTuple in Python, an interface in TypeScript. The unit is part of the contract: UTF-16 offsets are an artifact of one binding's string type, and `docs/12` §10.2 renders the position to a person as "the Nth character". `UNICODE_VERSION` / `unicode_version` is exported beside it, so no caller keeps its own copy of the pin to drift. (Row added by G22, [#88](https://github.com/fieldseal-dev/fieldseal-spec/issues/88); the two cores had shipped the same concept under two type names, which is what this table exists to catch.) |
| Header accessor | `read_header` / `readHeader` (§4), returning `HeaderFields { suite_id, key_id }` under that one shared type name — a NamedTuple in Python, a frozen interface object in TypeScript, a record in Java — or the language's absent value (`None`, `null`, `Optional.empty()`) for not-an-envelope. A package-level function (a static on `Fieldseal` in Java), not a client method, because it needs neither a client nor a key. Not each core's internal `EnvelopeHeader`, whose three shapes differ (§4). (Row added by [#241](https://github.com/fieldseal-dev/fieldseal-spec/issues/241) on 2026-11-04; built in all three cores on 2026-12-01: Python `fieldseal.read_header` ([#362](https://github.com/fieldseal-dev/fieldseal-spec/pull/362)), Java `Fieldseal.readHeader` ([#364](https://github.com/fieldseal-dev/fieldseal-spec/pull/364)) and TypeScript `readHeader` ([#365](https://github.com/fieldseal-dev/fieldseal-spec/pull/365)).) |
| Error codes | identical strings to §9, exposed as a machine-readable `code` property |
| Testing namespace | `fieldseal.testing` / `@fieldseal/core/testing` — same function name `encrypt_with_materials` |
| Vector harness output | the shared report format of `docs/14-conformance-ci.md` §4 |
