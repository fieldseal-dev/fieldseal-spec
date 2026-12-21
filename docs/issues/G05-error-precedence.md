# G5 — §9/§3.4/§6.3: Decrypt error classification order is undefined

**Labels:** §9 · §3.4 · §6.3 · spec-gap · blocks-vectors · needs-crypto-review (partly)
**Blocks:** most of `errors/crypto.json`; the precedence cases in `errors/format.json`.

## Gap

§9 enumerates the error taxonomy (UNKNOWN_FORMAT_VERSION, SUITE_NOT_ALLOWED, KEY_UNAVAILABLE, AAD_MISMATCH, TAG_INVALID, COMMITMENT_INVALID, NOT_CIPHERTEXT) but not the **order of checks**, so an input failing two checks at once (e.g., unknown format version *and* truncated) can legally produce different errors from different implementations — making negative vectors unwritable, since each must pin one expected error.

Two sub-problems need normative answers:

1. **Precedence.** The order structural-parse → suite-policy → key-acquisition → commitment → AEAD must be pinned. A proposed order exists in `docs/09-core-architecture.md` §3.2, including the §3.4-mandated decoupling (unregistered suite → NOT_CIPHERTEXT during recognition; registered-but-not-allowed → SUITE_NOT_ALLOWED after).
2. **The dual-binding ambiguity.** Under §6.3, a context mismatch produces a *wrong derived key*, so at decrypt time it is cryptographically indistinguishable from key confusion: both surface as "no candidate key's commitment verifies." §9 wants AAD_MISMATCH (usually a data-migration bug) distinguished from COMMITMENT_INVALID (possible partitioning-oracle attempt) — but at that point in the state machine the implementation cannot know which occurred. As written, §9's distinction is unimplementable in the case where both bindings fail together, and the spec should say so honestly.

Also folded in: whether UNKNOWN_FORMAT_VERSION is *raisable at all*, since a future `fmt_ver` need not keep `suite_id` at the same offset, making an unrecognized version structurally indistinguishable from non-ciphertext (docs/09 §3.2 footnote).

## Proposed direction (starting point, not a decision)

Adopt the docs/09 §3.2 state machine normatively:

- Structural parse failures → NOT_CIPHERTEXT (strict) / pass-through (permissive), except a **reserved-known-future** version byte with plausible length → UNKNOWN_FORMAT_VERSION.
- **Decrypt-side context assembly is part of the pinned machine:** the context's `suite_id` member MUST be taken from the parsed, allow-listed header — never from the client's write suite. Mixed-suite reads (§4.3/§5.6), re-encryption sweeps (§5.9), and `rotate` all require decrypting envelopes whose suite differs from the write suite; a write-suite-sourced context derives the wrong key for every one of them. Tampering is caught because `suite_id` is bound in both the KDF info and the AAD (§6.2).
- Registered suite not on allow-list → SUITE_NOT_ALLOWED (after recognition, honoring §3.4).
- No candidate keys → KEY_UNAVAILABLE.
- Per candidate: commitment verify (constant-time) → on success, AEAD open; AEAD failure with verified commitment → TAG_INVALID (key and context proven right; remaining cause is ciphertext/tag corruption).
- No candidate's commitment verifies → **COMMITMENT_INVALID**, with an optional *diagnostic* (never control-path) re-derivation under known-legitimate context variants to annotate "context mismatch suspected." AAD_MISMATCH is then reserved for suites/paths where AAD verification is separable from key verification, and §9 gains a sentence acknowledging the collapse under dual binding.

## Reviewer input: where each core refuses a bad context on decrypt (#279, measured 2026-11-29, checked again 2026-12-21)

The proposed machine above has no context step, and the three shipped cores put one in three different places. [#279](https://github.com/fieldseal-dev/fieldseal-spec/issues/279) asked for the positions to be declared and measured, not changed; choosing one is this gap's decision, at Gate 0b. "Bad" means missing (`null`, `None`, or not a context at all), malformed (a UUID that is not 16 bytes, a member of the wrong type, or a purpose outside spec §6.1's grammar) or carrying an index purpose. Each row is pinned by that core's own tests and stated in its `decrypt-order` report key. The code column names the function where the refusal is made, not a line number, so that the reference survives edits. Checked against `dev` at `7e54d11` on 2026-12-21: every row still holds; what changed since 2026-11-29 is the §6.1 length bound (G14, 2026-12-01), which has its own subsection below.

| Core | Where `decrypt` refuses it | Code | Where in the code | Tests |
|---|---|---|---|---|
| TypeScript | **First**, before the operand check and recognition, in every read mode, for every kind of bad context. A bad context with non-envelope bytes is refused, not passed through in `permissive`. `FieldContext` is a plain interface, so there is no construction step. | `INVALID_ARGUMENT` | `core/typescript/src/api.ts`, `Fieldseal.decrypt`, its first statement: `validateFieldContextShape(ctx, "encrypt")` (`src/context.ts`) | `core/typescript/tests/boundary-order.test.ts` |
| Java | **After `SUITE_NOT_ALLOWED`**, before key acquisition, for a null context or one that names an index. Recognition, the decrypt-side `LENGTH_EXCEEDED` and the allow-list answer first. A malformed context cannot be built. | `INVALID_ARGUMENT` (also at construction) | `core/java/fieldseal-core/src/main/java/dev/fieldseal/core/Fieldseal.java`, `open`, the `requireContext(ctx)` call right after `allowed.permits(...)`; construction in `FieldContext.java`'s compact constructor | `DecryptContextStepTest`, `ApiBoundaryOrderTest.decrypt` |
| Python | **After `SUITE_NOT_ALLOWED`** for a context that is not a `FieldContext` (`None` included), before key acquisition, as Java; added by [#338](https://github.com/fieldseal-dev/fieldseal-spec/issues/338) on 2026-11-30, the project owner's call not to wait for this gap. A context with a mistyped member, a wrong-length UUID or a purpose outside spec §6.1's grammar cannot be built. An index-purpose context passes that step and reaches record-key derivation, after one `decryption_keys` call and before any commitment is compared. | `INVALID_ARGUMENT` (not a `FieldContext`); `CONFIGURATION_ERROR` (construction; index purpose at derivation) | `core/python/src/fieldseal/api.py`, `Fieldseal._decrypt` step 4, `_require_context(ctx, "decrypt")`; construction in `context.py`, `FieldContext.__post_init__`; the index purpose in `kdf.py`, `record_key` | `core/python/tests/test_parity.py`, the eight #279 and #338 tests |

### The context length bound (G14), since 2026-12-01

Spec §6.1 bounds `tenant_id` and `row_id` at 4,096 bytes each and refuses a longer one with `CONTEXT_LENGTH_EXCEEDED`, a spec §9 code. §9 says it "sits outside the decrypt-path error ordering" and leaves its place relative to recognition unconstrained, so where it falls against the later steps, the allow-list included, is each core's choice, as docs/09 §3.2 says of the context step. There is one rule: non-envelope input is passed through in `permissive` and `readonly` whatever the context holds. All three cores keep that rule, and all three refuse an over-bound field on a valid envelope before key acquisition. They differ on where, and so on what an envelope that also fails an earlier check gets:

| Core | Where `decrypt` refuses an over-bound field | Where in the code | Tests |
|---|---|---|---|
| TypeScript | **Right after recognition**: after the pass-through (or `NOT_CIPHERTEXT` in `strict`), and before `UNKNOWN_FORMAT_VERSION`, the decrypt-side `LENGTH_EXCEEDED` and `SUITE_NOT_ALLOWED`. So this core's context check is split in two: the shape first, the length after recognition. | `api.ts`, `Fieldseal.decrypt`, `checkContextLength(ctx)` (`src/context.ts`) | `boundary-order.test.ts`, case (e) and the `context-length` block |
| Java | **At the context step**, after `SUITE_NOT_ALLOWED`: null first, then the bound, then the index check. | `Fieldseal.java`, `requireAnyContext` → `requireContextWithinBound`, reached from `open`'s `requireContext(ctx)` | `LargeContextTest.decryptRefusesAnOverBoundFieldOnlyAfterTheAllowList` (added 2026-12-21), with the refusal and the pass-through in the rest of `LargeContextTest` |
| Python | **At the context step**, after `SUITE_NOT_ALLOWED`: not a `FieldContext` first, then the bound. `FieldContext` construction does not refuse it. | `api.py`, `_require_context` → `check_context_lengths` (`context.py`) | `test_parity.py::test_where_this_core_refuses_an_over_bound_context` |

Spec §9 allows every one of these, since the bound "sits outside the decrypt-path error ordering", and no vector pairs the bound with another refusal, so none is a conformance failure. It is still a user-visible difference, and unlike the rows above it involves a §9 code rather than an implementation-local one.

### What a caller sees

The same call, made against each core with the same client configuration:

| Call | TypeScript | Java | Python |
|---|---|---|---|
| Non-envelope bytes, missing context, `permissive` | `INVALID_ARGUMENT` | returned as-is | returned as-is |
| Non-envelope bytes, index-purpose context, `permissive` | `INVALID_ARGUMENT` | returned as-is | returned as-is |
| Reserved-version (`fmt_ver` 0x02) input, missing context | `INVALID_ARGUMENT` | `UNKNOWN_FORMAT_VERSION` | `UNKNOWN_FORMAT_VERSION` |
| Valid envelope, index-purpose context | `INVALID_ARGUMENT`, no provider call | `INVALID_ARGUMENT`, no provider call | `CONFIGURATION_ERROR`, after one `decryption_keys` call |
| Valid envelope, a UUID 15 bytes long | `INVALID_ARGUMENT` at `decrypt` | `INVALID_ARGUMENT` when the `FieldContext` is built | `CONFIGURATION_ERROR` when the `FieldContext` is built |
| Reserved-version input, `row_id` of 4,097 bytes | `CONTEXT_LENGTH_EXCEEDED` | `UNKNOWN_FORMAT_VERSION` | `UNKNOWN_FORMAT_VERSION` |
| Envelope under a suite not on the allow-list, `row_id` of 4,097 bytes | `CONTEXT_LENGTH_EXCEEDED` | `SUITE_NOT_ALLOWED` | `SUITE_NOT_ALLOWED` |
| Valid envelope, `row_id` of 4,097 bytes | `CONTEXT_LENGTH_EXCEEDED` | `CONTEXT_LENGTH_EXCEEDED` | `CONTEXT_LENGTH_EXCEEDED` |
| Valid envelope, index-purpose context, `row_id` of 4,097 bytes | `INVALID_ARGUMENT` | `CONTEXT_LENGTH_EXCEEDED` | `CONTEXT_LENGTH_EXCEEDED` |

Each cell follows from the rows above and the tests they cite; the last four rows are the G14 subsection's. In the last one TypeScript's shape check refuses the purpose before its length check runs, while Java and Python check the bound before the purpose (`LargeContextTest.decryptRefusesAnOverBoundFieldOnlyAfterTheAllowList`, `test_where_this_core_refuses_an_over_bound_context`).

What this shows a reviewer:

- **Two cores answer an argument code and one a configuration code.** `INVALID_ARGUMENT` and `CONFIGURATION_ERROR` are both implementation-local (docs/09 §9), so neither breaks a vector, but the same call gets different codes.
- **#279's guess was wrong for Python.** It expected an index-purpose context to fail at the commitment (`COMMITMENT_INVALID`). It fails earlier, at the KDF, with a configuration code. So no core lets a wrong-purpose context reach the commitment step, and the dual-binding collapse described under the gap is not reached this way.
- **Only Python consults the key provider before refusing, and only for an index-purpose context.** That matters if a provider call is observable (a KMS request, a cache use counted against a budget).
- **TypeScript is the only core where a bad context changes the `permissive` outcome for non-envelope bytes.** It raises where the others return the value as-is. An over-bound field does not do this in any core.
- **TypeScript checks the context in two places.** Its shape check is the first step and its length check comes right after recognition, while Java and Python make both checks at one step after the allow-list. So a single shared position, if Gate 0b picks one, also has to say whether the length bound moves with it.
- **The metrics hook follows the positions.** In all three cores the implementation-local codes (`INVALID_ARGUMENT`, `CONFIGURATION_ERROR`) are not counted as decrypt errors, and `CONTEXT_LENGTH_EXCEEDED` and the other §9 codes are (docs/09 §2). So for the over-bound rows the positions change which code is counted, not whether one is. Where TypeScript's shape check answers first, they also change whether anything is counted: TypeScript counts nothing, while Java and Python count a §9 code (`UNKNOWN_FORMAT_VERSION` for reserved-version input) or, for a non-envelope in `permissive`, a plaintext read.

## Justification

§3.4 already mandates half the ordering ("Recognition MUST be independent of the decrypt allow-list") with a spelled-out failure story (double-encryption corruption). The operational reason to keep COMMITMENT_INVALID distinct is the partitioning-oracle detection story behind §4.6 (Len–Grubbs–Ristenpart, USENIX Security '21): a commitment failure is a signal an operator should be able to alert on separately from migration bugs. Vectors cannot exist without a pinned order — `CONTRIBUTING.md`'s vector rule applies to error semantics exactly as to positive paths.

## What it breaks

Error-code behavior only; no envelope bytes change. Implementations written against a different informal order would misreport — which is the point of pinning before any exist.

## Vector obligations

- `errors/format.json`: multi-defect inputs pinning precedence (truncated + unknown version; unknown version + unregistered suite; etc.).
- `errors/crypto.json`: wrong-key → COMMITMENT_INVALID; wrong-context (row_id altered) → the pinned code; verified-commitment + flipped ciphertext bit → TAG_INVALID; verified-commitment + flipped tag bit → TAG_INVALID.
- Vectors pin **codes only**, never diagnostic annotations.

## Review flag

**Partly.** The precedence itself is engineering; a reviewer should sign off on (a) the timing posture (early exit on commitment success; constant-time compares) and (b) that the diagnostic re-derivation cannot be abused as an oracle.
