"""Vector harness (docs/08 §5) and conformance report (docs/14 §4).

Runnable two ways: directly, writing the docs/14 §4 JSON report to stdout
(and nothing else -- prose goes to stderr, so the redirect in
`.github/workflows/conformance.yml` yields a file that parses), and via
pytest through `test_vectors.py`.

The manifest is the authority on what the suite contains. This harness iterates
`files` and never `held_out`: a held-out family is reported as `not-run` so its
absence is visible rather than silent. A manifest hash mismatch aborts the run
before any vector is consulted (docs/08 §5 item 1): a suite that does not match
its own manifest is not a suite this report can be about.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import mmap
import os
import platform
import subprocess
import sys
import tempfile
import unicodedata
import warnings
import xml.etree.ElementTree as ET
from pathlib import Path

os.environ.setdefault("FIELDSEAL_TEST_MODE", "1")

REPO = Path(__file__).resolve().parents[3]
VECTORS = REPO / "vectors"
sys.path.insert(0, str(REPO / "core" / "python" / "src"))

import fieldseal  # noqa: E402
from fieldseal import FieldContext, Fieldseal  # noqa: E402
from fieldseal import unicode as fs_unicode  # noqa: E402
from fieldseal.blindindex import (  # noqa: E402
    ARGON2_OUTPUT_LEN,
    ARGON2_PARALLELISM,
    ARGON2_VERSION,
    NORMALIZERS,
    Argon2Params,
    CardinalityOverride,
    IndexDeclaration,
    argon2_salt,
    idf,
    truncate,
)
from fieldseal.context import aad, canonical_context  # noqa: E402
from fieldseal.envelope import MAX_PLAINTEXT, serialize_header  # noqa: E402
from fieldseal.errors import (  # noqa: E402
    ConfigurationError,
    FieldsealError,
    InvalidArgument,
    LengthExceeded,
)
from fieldseal.kdf import commitment, index_key, record_key  # noqa: E402
from fieldseal.keyprovider import StaticKeyProvider  # noqa: E402
from fieldseal.testing import encrypt_with_materials  # noqa: E402

H = bytes.fromhex

# Spec §9 (G5), docs/14 §4: what this core pinned where the specification is
# open or silent, in one place, so the Python and TypeScript reports can be
# diffed key by key. Each key names the docs/18 entry that records the gap.
PINNED_DECISIONS = {
    "decrypt-order": (
        "an operand that is not bytes → INVALID_ARGUMENT (non-§9) in every "
        "mode, never coerced (pinned_decisions.wrong-typed-operand) → "
        "recognition by spec §3.4's outcomes: an envelope (fmt_ver 0x01, a "
        "registered suite, length ≥ that suite's minimum envelope length) "
        "proceeds; reserved-version input (fmt_ver 0x02, length ≥ the §3.1 "
        "floor of 111 bytes) → UNKNOWN_FORMAT_VERSION in every mode; "
        "anything else is non-envelope → NOT_CIPHERTEXT in strict, returned "
        "as-is in permissive/readonly → LENGTH_EXCEEDED (§3.5 decrypt side) "
        "→ SUITE_NOT_ALLOWED → KEY_UNAVAILABLE (provider returned no "
        "candidate) → per candidate: HKDF record key, constant-time "
        "commitment verify, then AEAD open; open failure after a verified "
        "commitment → TAG_INVALID; no candidate's commitment verifies → "
        "COMMITMENT_INVALID. The context (#279, measured; G5 decides its "
        "position at Gate 0b): decrypt has one context step, between "
        "SUITE_NOT_ALLOWED and KEY_UNAVAILABLE, where it first reads the "
        "context. A context that is not a FieldContext, None included, is "
        "INVALID_ARGUMENT (non-§9) there, in every mode, with no "
        "decryption_keys call (#338, added 2026-11-30 on the project "
        "owner's decision not to wait for G5; the position is this core's, "
        "the one the Java core declares for a null context; tests/"
        "test_parity.py::"
        "test_decrypt_refuses_a_missing_context_before_key_acquisition, "
        "tests/test_parity.py::"
        "test_decrypt_reaches_a_missing_context_only_after_the_earlier_steps"
        "). A FieldContext whose UUIDs are not bytes of length 16, whose "
        "tenant_id or row_id is neither bytes nor None, or whose purpose is "
        "not a str inside the §6.1 grammar cannot be built -- "
        "CONFIGURATION_ERROR (non-§9) at FieldContext construction, "
        "for_index and dataclasses.replace included (tests/test_parity.py::"
        "test_a_malformed_field_context_is_refused_at_construction, "
        "tests/test_parity.py::"
        "test_a_mistyped_field_context_is_refused_at_construction; until "
        "#338 a mistyped one built and failed at record-key derivation as a "
        "raw TypeError). An "
        "index-purpose context builds, and on a valid envelope reaches the "
        "first candidate's record-key derivation, which refuses any purpose "
        "but 'encrypt' (spec §5.3): CONFIGURATION_ERROR (non-§9), in every "
        "mode, after the allow-list and one decryption_keys call, before any "
        "commitment is compared -- not COMMITMENT_INVALID (tests/"
        "test_parity.py::"
        "test_decrypt_refuses_an_index_context_at_record_key_derivation, "
        "tests/test_parity.py::"
        "test_decrypt_reaches_the_index_context_only_after_the_earlier_steps"
        "). Every earlier step answers without reading the context: a "
        "non-bytes operand under an index context is INVALID_ARGUMENT, and "
        "non-envelope bytes under one are NOT_CIPHERTEXT in strict and "
        "returned as-is otherwise (tests/test_parity.py::"
        "test_decrypt_refuses_the_operand_before_reading_the_context, "
        "tests/test_parity.py::"
        "test_a_non_envelope_under_an_index_context_is_recognised_not_refused"
        "). CONTEXT_LENGTH_EXCEEDED (spec §6.1, G14) is outside this "
        "ordering (spec §9); where this core makes it is stated under "
        "api-boundary-order"
        ". The report generator runs these eight tests and claims no level if "
        "one is missing or red (docs/14 §4, test-backed since 2026-11-30)  "
        "[docs/09 §3.2; D-02, D-11; #254, #279, #338]"),
    "aad-mismatch": (
        "AAD_MISMATCH is never raised on the 0xFF01 decrypt path: under §6.3 "
        "dual binding a context mismatch changes the record key and is "
        "indistinguishable from key confusion at the commitment check (G5). "
        "The optional diagnostic re-derivation docs/09 §3.2 describes is not "
        "implemented.  [D-02]"),
    "api-boundary-order": (
        "encrypt/rotate: MODE_VIOLATION → SUITE_PROVISIONAL → an operand "
        "that is not bytes (INVALID_ARGUMENT, non-§9) → LENGTH_EXCEEDED "
        "(encrypt; rotate's operand is an envelope, bounded on the decrypt "
        "side) → context validation: not a FieldContext (None included, "
        "#338), then a tenant_id or row_id over 4,096 bytes "
        "(CONTEXT_LENGTH_EXCEEDED, spec §6.1, G14), then a purpose other "
        "than 'encrypt' (INVALID_ARGUMENT, non-§9); all before "
        "key acquisition. The spec leaves CONTEXT_LENGTH_EXCEEDED's place "
        "among the boundary refusals free (§9); this core makes it at every "
        "operation's first read of the context: on decrypt at its one "
        "context step (decrypt-order), so the operand, recognition, the "
        "pass-through, UNKNOWN_FORMAT_VERSION, the decrypt-side "
        "LENGTH_EXCEEDED and SUITE_NOT_ALLOWED answer first; on blind_index "
        "and unindexable_marker first, on the caller's context before §7.2 "
        "drops row_id. FieldContext construction does not refuse it "
        "(measured by tests/test_parity.py::"
        "test_where_this_core_refuses_an_over_bound_context). The operand "
        "step's answer, what bytes means, "
        "where blind_index refuses a wrong-typed operand, and the §11.1 "
        "rotate reading are stated under wrong-typed-operand (docs/14 §4)  "
        "[D-04; #254, #338, #43]"),
    "unimplemented-registered-suite": (
        "0xFF02 is registered (is_ciphertext → True) but refused at "
        "construction if allow-listed or set as write_suite "
        "(CONFIGURATION_ERROR naming G7); no §9 code is reachable for it "
        "because no client can be built that accepts it  [D-12]"),
    "commitment-construction": (
        "HKDF-SHA-512(ikm = record_key, salt = \"\", info = "
        "\"fieldseal-commit-v1\", 32), verified constant-time before AEAD "
        "open -- spec §4.6's provisional construction (written 2026-08-23 "
        "from the G1 draft; G1 stays open)  [D-01]"),
    "key-material-ownership": (
        "provider-owned (docs/09 §8.1): the core never mutates what "
        "`decryption_keys` or the encryption-key path returned, and cannot "
        "-- both are `bytes`. Erasure steps performed: §8.3 cache eviction "
        "only (the cache holds `bytearray`). **Not performed: docs/09 §3.1 "
        "step 13 and §3.2 record_key**, because `kdf.record_key()` returns "
        "immutable `bytes` and CPython offers nothing to overwrite (§3 "
        "preamble; docs/10 §5). **Also not performed: the spec §7.3 "
        "Argon2id salt**, which is key material -- with K and X "
        "forbidden, keying rests entirely on it -- and which the "
        "TypeScript core does erase. argon2-cffi accepts only "
        "immutable `bytes` for `salt=` (`bytearray` and `memoryview` "
        "raise TypeError, verified against 25.1.0 and pinned by "
        "tests/test_blindindex_salt.py), so there is no buffer to "
        "overwrite. Candidate reads do not count against max_uses."),
    "index-role-use-budget": (
        "none (docs/09 §8.3): the index role has no use budget. max_uses "
        "is spent only by DEK-role `encryption_key` returns; an index key "
        "is never AEAD key material and draws no nonce, so the SP 800-38D "
        "ceiling spec §5.5 sets max_uses for does not reach it. max_age and "
        "the capacity LRU still apply to both roles. This core decides it "
        "once, where the role is known: `EnvelopeKeyProvider` puts its "
        "index-role cache slots with `counted=False` (keyprovider.py), and "
        "`DekCache.get` spends no budget on an uncounted slot (cache.py). "
        "Test-backed (docs/14 §4): docs/08 §8 keeps provider behaviour out "
        "of the vector suite, so this generator runs "
        "tests/test_index_role_budget.py::TestIndexRoleUseBudget::"
        "test_index_role_slot_never_spends_max_uses (an index-role slot "
        "read past max_uses=1, with a counted DEK slot as the control) and "
        "tests/test_providers.py::TestEnvelopeKeyProvider::"
        "test_index_key_returns_do_not_deplete_max_uses (the same end to "
        "end through blind_index), and claims no level if either did not "
        "run or did not pass  [#212, #225]"),
    "wrong-typed-operand": (
        "bytes means bytes, bytearray, or a one-dimensional contiguous "
        "memoryview of format 'B' (registry.is_byte_string); text, for "
        "blind_index alone, means str (docs/09 §7.1, G16 part A; §11.1's "
        "signature types it bytes). Anything else -- an int, a float, None, "
        "a str where bytes are taken, a list, array.array, mmap, an object "
        "with __bytes__, a memoryview of another shape -- is "
        "INVALID_ARGUMENT (non-§9) from encrypt, decrypt, rotate and "
        "blind_index in strict, permissive and readonly, never coerced and "
        "never reaching the key provider. Where: on encrypt and rotate "
        "after MODE_VIOLATION and SUITE_PROVISIONAL (so readonly answers "
        "MODE_VIOLATION whatever the operand), before LENGTH_EXCEEDED and "
        "the context; on decrypt first, before recognition and so before "
        "the permissive/readonly pass-through; on blind_index after the "
        "index is resolved from ctx.purpose (a purpose naming no index, then "
        "an undeclared index, answer first), before normalization and key "
        "acquisition, and outside on_unindexable=bucket, which never files "
        "it. is_ciphertext answers False for any such operand, in every "
        "mode, and never raises. Reading, not spec text, revisitable at "
        "Gate 0b (docs/09 §3.5): §11.1's 'rotate of non-envelope input "
        "raises NOT_CIPHERTEXT' is bounded by its own bytes signature, so "
        "rotate(42) is INVALID_ARGUMENT, while bytes that are not an "
        "envelope stay NOT_CIPHERTEXT. Not independent of the other cores: "
        "this core's answer was set with the #254 thread in hand, which "
        "quotes theirs (docs/07 §7, 2026-10-05), and docs/09 adopted it as "
        "the rule. Test-backed (docs/14 §4): no vector can carry a typed "
        "operand (docs/08), so this generator runs "
        "tests/test_parity.py::"
        "test_encrypt_and_rotate_still_take_any_bytes_like, "
        "tests/test_parity.py::"
        "test_blind_index_still_takes_any_bytes_like, "
        "tests/test_parity.py::"
        "test_a_memoryview_the_operation_cannot_use_is_refused, "
        "tests/test_parity.py::"
        "test_other_buffer_types_are_refused_and_a_memoryview_over_them_is_not, "
        "tests/test_parity.py::"
        "test_encrypt_refuses_an_operand_that_is_not_bytes, "
        "tests/test_parity.py::"
        "test_decrypt_refuses_an_operand_that_is_not_bytes_in_every_mode, "
        "tests/test_parity.py::"
        "test_rotate_refuses_an_operand_that_is_not_bytes, "
        "tests/test_parity.py::"
        "test_blind_index_refuses_an_operand_that_is_neither_text_nor_bytes, "
        "tests/test_parity.py::"
        "test_readonly_refuses_a_write_before_looking_at_the_operand, "
        "tests/test_parity.py::"
        "test_boundary_order_puts_the_operand_after_the_configuration, "
        "tests/test_parity.py::"
        "test_decrypt_refuses_the_operand_before_reading_the_context, "
        "tests/test_parity.py::"
        "test_blind_index_refuses_the_operand_after_resolving_the_declaration, "
        "tests/test_parity.py::"
        "test_bucket_does_not_file_an_operand_that_is_neither_text_nor_bytes, "
        "tests/test_parity.py::"
        "test_client_is_ciphertext_stays_total, "
        "tests/test_parity.py::"
        "test_is_ciphertext_is_total_over_non_bytes_too, "
        "tests/test_parity.py::"
        "test_rotate_refuses_non_envelope_input_in_every_mode"
        " -- each with every parametrisation -- and claims no level if any "
        "did not run or did not pass  [D-04; #254, #256]"),
}

# docs/14 §4: a **test-backed pinned decision** cites the tests that prove it,
# and the report generator runs them; if any did not run or did not pass, the
# report claims no level (the key's text still states the decision). Node ids
# are relative to core/python and are quoted verbatim in the key's text --
# `test_vectors.py` asserts that, so the text and the run cannot drift.
PINNED_TESTS: dict[str, tuple[str, ...]] = {
    "index-role-use-budget": (
        "tests/test_index_role_budget.py::TestIndexRoleUseBudget::"
        "test_index_role_slot_never_spends_max_uses",
        "tests/test_providers.py::TestEnvelopeKeyProvider::"
        "test_index_key_returns_do_not_deplete_max_uses",
    ),
    # #279: the tests that measure where `decrypt` refuses a bad context,
    # run rather than only cited (docs/14 §4, decided 2026-11-30).
    "decrypt-order": tuple(
        f"tests/test_parity.py::{name}" for name in (
            "test_a_malformed_field_context_is_refused_at_construction",
            "test_a_mistyped_field_context_is_refused_at_construction",
            "test_decrypt_refuses_a_missing_context_before_key_acquisition",
            "test_decrypt_reaches_a_missing_context_only_after_the_earlier_steps",
            "test_decrypt_refuses_an_index_context_at_record_key_derivation",
            "test_decrypt_reaches_the_index_context_only_after_the_earlier_steps",
            "test_decrypt_refuses_the_operand_before_reading_the_context",
            "test_a_non_envelope_under_an_index_context_is_recognised_not_refused",
        )),
    # #254 to-do 3. Function-level node ids: each runs, and must pass, in
    # every parametrisation (`run_pinned_tests`).
    "wrong-typed-operand": tuple(
        f"tests/test_parity.py::{name}" for name in (
            "test_encrypt_and_rotate_still_take_any_bytes_like",
            "test_blind_index_still_takes_any_bytes_like",
            "test_a_memoryview_the_operation_cannot_use_is_refused",
            "test_other_buffer_types_are_refused_and_a_memoryview_over_them_is_not",
            "test_encrypt_refuses_an_operand_that_is_not_bytes",
            "test_decrypt_refuses_an_operand_that_is_not_bytes_in_every_mode",
            "test_rotate_refuses_an_operand_that_is_not_bytes",
            "test_blind_index_refuses_an_operand_that_is_neither_text_nor_bytes",
            "test_readonly_refuses_a_write_before_looking_at_the_operand",
            "test_boundary_order_puts_the_operand_after_the_configuration",
            "test_decrypt_refuses_the_operand_before_reading_the_context",
            "test_blind_index_refuses_the_operand_after_resolving_the_declaration",
            "test_bucket_does_not_file_an_operand_that_is_neither_text_nor_bytes",
            "test_client_is_ciphertext_stays_total",
            "test_is_ciphertext_is_total_over_non_bytes_too",
            "test_rotate_refuses_non_envelope_input_in_every_mode",
        )),
}
# Retired 2026-08-24 when issue #48 (G15) closed and the specification took
# these over: `unknown-format-version-set` → spec §3.1/§3.4/§9/§10.3,
# `rotate-in-permissive` → §11.1, `provisional-arming` → §4.8,
# `normalizer-text-over-bytes` → docs/09 §7. A pinned decision records where
# a core had to choose without text behind it; once the text exists there is
# nothing left to declare.


def _client(key_id: bytes, dek: bytes, index_key_material: bytes,
            indexes: tuple[IndexDeclaration, ...] = ()) -> Fieldseal:
    return Fieldseal(
        key_provider=StaticKeyProvider(key_id, dek, index_key_material),
        allowed_suites={0xFF01}, write_suite=0xFF01, indexes=indexes,
        # Spec §4.8: the suite is provisional, so even a harness must say so
        # explicitly to write. A harness that did not need to would be evidence
        # the gate does not work -- and `encrypt_with_materials` runs the
        # same boundary as `encrypt`, so the gate does apply here.
        arm_provisional_suites=True,
    )


def _ctx(v: dict, suite_id: int) -> FieldContext:
    return _ctx_from(v["context"], suite_id)


# The vectors pin an index's IDF, normalizer and truncation length, but carry
# no projected population -- P is a property of the deployment, not of the
# derivation the vector fixes. The harness supplies one inside the §7.4 band
# for any b >= 2: P*2^-b == 2 exactly, and sqrt(P) > 2.
def _population_for(b_bits: int) -> int:
    return 2 ** (b_bits + 1)


_HARNESS_OVERRIDE = CardinalityOverride(
    reason="vector harness", approved_by="vectors", date="2026-08-25")


# Spec §7.3 pins these outright; a vector declaring anything else is one this
# core cannot derive at, and is refused rather than derived at the constant.
_ARGON2_FIXED = (("version", ARGON2_VERSION),
                 ("parallelism", ARGON2_PARALLELISM),
                 ("output_len", ARGON2_OUTPUT_LEN))


def _argon2_params(inp: dict) -> Argon2Params | None:
    """docs/08 §4.4: an Argon2id vector states the cost it was generated at
    in `idf_params`, and the harness derives at that cost rather than at this
    core's default -- which is what lets a vector at a *raised* cost test the
    core instead of the harness. Dropping the parameters would fail such a
    vector against a correct core and point the failure at the primitive
    (issue #62).

    Missing keys raise on purpose: a vector that omits them is malformed, not
    a vector at the minimum. The raise is a recorded failure rather than an
    abort because `run_blind_index` has a per-vector boundary -- the #108
    review found it aborting the whole run with a bare KeyError instead, and
    emitting no report. The fields §7.3 pins -- `version`, `parallelism`,
    `output_len` -- are checked rather than read: deriving at the constant
    regardless of what the vector declared would be the silent assumption
    #62 exists to catch.
    """
    if inp["idf"] != "argon2id":
        return None
    params = inp.get("idf_params")
    missing = not isinstance(params, dict) or any(
        k not in params for k in ("time_cost", "memory_kib"))
    if missing:
        raise KeyError("argon2id vector without idf_params.time_cost / "
                       ".memory_kib (docs/08 §4.4: malformed, not the minimum)")
    assert isinstance(params, dict)
    for name, pinned in _ARGON2_FIXED:
        declared = params.get(name)
        if declared is not None and declared != pinned:
            raise ValueError(
                f"argon2id vector declares idf_params.{name}={declared!r}; "
                f"spec §7.3 pins {pinned} and this core cannot derive at "
                "anything else")
    return Argon2Params(time_cost=params["time_cost"],
                        memory_kib=params["memory_kib"])


def _index_decl(inp: dict, ctx: FieldContext,
                on_unindexable: str = "refuse") -> IndexDeclaration:
    return IndexDeclaration(
        table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
        # The DECLARED suite (spec §7.2, #213): `inp["suite_id"]` is it in
        # every shape -- under `inputs` beside `idf`, or at the top level of a
        # primitive vector. The client below is built on 0xFF01 only, so a
        # vector declared under 0xFF02 also checks that the declaration is not
        # tied to the write suite.
        suite_id=_suite_id(inp),
        index_id=inp["index_id"], idf=inp["idf"],
        argon2=_argon2_params(inp),
        normalize=inp["normalize"], truncate_bits=inp["truncate_bits"],
        projected_population=_population_for(inp["truncate_bits"]),
        on_unindexable=on_unindexable,
        unindexable_override=(_HARNESS_OVERRIDE
                              if on_unindexable == "bucket" else None))


def _record(results: list[dict], vid: str, ok: bool, reason: str = "",
            **details: object) -> None:
    entry: dict = {"id": vid, "status": "pass" if ok else "fail"}
    if not ok and reason:
        entry["reason"] = reason
    if details:
        entry["details"] = details
    results.append(entry)


def _suite_id(v: dict) -> int:
    return int(v["suite_id"], 16)


def _ctx_from(c: dict, suite_id: int) -> FieldContext:
    return FieldContext(
        table_uuid=H(c["table_uuid"]), column_uuid=H(c["column_uuid"]),
        purpose=c["purpose"],
        tenant_id=None if c["tenant_id"] is None else H(c["tenant_id"]),
        row_id=None if c["row_id"] is None else H(c["row_id"]),
    ).with_suite(suite_id)


# -- families -----------------------------------------------------------------

def _run_declaration(v: dict, results: list[dict]) -> None:
    """`assertion: "declaration"` (suite 0.10.0; #210, #211): declare the
    vector's index to a client at construction and check the outcome.

    A refusal is configuration-level and has no §9 code (docs/08 §4.3), so
    the check is the exception's type, never a code: `ConfigurationError`
    passes, and any other exception -- a §9 `FieldsealError` included -- is a
    failure, since it means the declaration was refused for the wrong reason
    or not refused at all. An accepted declaration must construct cleanly.
    """
    d = v["inputs"]["declaration"]
    o = d["cardinality_override"]
    want = v["expected"]["declaration"]
    if want not in ("refused", "accepted"):
        _record(results, v["id"], False,
                f"unknown expected.declaration {want!r}")
        return
    if d["idf"] != "hmac-sha512" or d["idf_params"] != {}:
        # The declaration vectors carry no Argon2id cost; one that did would
        # need `_argon2_params`, which this runner does not apply.
        _record(results, v["id"], False,
                "declaration vector with an IDF this runner does not build")
        return
    try:
        # Built inside the boundary: a malformed vector is its own recorded
        # failure, never an abort with no report (the #108 lesson).
        # A declaration vector names the declared suite as
        # `inputs.declaration.suite_id` (docs/08 §3); its top-level suite_id
        # names the CLIENT, which `_client` builds on 0xFF01 only (docs/08
        # §4.4). `IndexDeclaration.suite_id` has no default, so a member the
        # vector omits is passed as `None` -- the Python constructor cannot be
        # called without it, and it is the validator's refusal of a missing
        # suite that `declared-suite-missing-refused` pins.
        decl = IndexDeclaration(
            table_uuid=H(d["table_uuid"]), column_uuid=H(d["column_uuid"]),
            suite_id=_suite_id(d) if "suite_id" in d else None,  # type: ignore[arg-type]
            index_id=d["index_id"], idf=d["idf"], normalize=d["normalize"],
            truncate_bits=d["truncate_bits"],
            projected_population=d["projected_population"],
            skewed=d["skewed"],
            cardinality_override=None if o is None else CardinalityOverride(
                reason=o["reason"], approved_by=o["approved_by"],
                date=o["date"]),
            on_unindexable=d["on_unindexable"])
        _client(H("00" * 16), H("aa" * 32), H("bb" * 32), (decl,))
    except ConfigurationError as exc:
        _record(results, v["id"], want == "refused",
                f"declaration refused ({exc}), want accepted")
        return
    except Exception as exc:  # noqa: BLE001 - a harness reports, not raises
        _record(results, v["id"], False,
                f"declaration raised {exc!r}, not a configuration refusal")
        return
    _record(results, v["id"], want == "accepted",
            "declaration accepted, want refused at declaration time")


def run_context(doc: dict, results: list[dict]) -> None:
    for v in doc["vectors"]:
        if v.get("assertion") == "declaration":
            _run_declaration(v, results)
            continue
        sid = _suite_id(v)
        if v.get("assertion") == "distinct":
            # Suite 0.2.0 carries both inputs (docs/18 D-08): reproduce each
            # side, then check the relation.
            a = canonical_context(_ctx_from(v["inputs"]["context_a"], sid))
            b = canonical_context(_ctx_from(v["inputs"]["context_b"], sid))
            ok = (a.hex() == v["expected"]["tenant_absent"]
                  and b.hex() == v["expected"]["tenant_zero_length"]
                  and (a == b) == v["expected"]["must_be_equal"])
            _record(results, v["id"], ok)
            continue
        ctx = _ctx(v, sid)
        encoded = canonical_context(ctx)
        ok = (encoded.hex() == v["expected"]["canonical_context"]
              and ctx.presence == v["expected"]["presence"]
              and len(encoded) == v["expected"]["length"])
        _record(results, v["id"], ok)


def _index_key_from(tenant_index_key: bytes, ictx: FieldContext) -> bytes:
    """The core's index_key takes the caller's context and the index-id and
    retargets the purpose itself; a vector context already carries
    `index:<id>`. Split it back so the core does the retargeting."""
    assert ictx.purpose.startswith("index:"), ictx.purpose
    return index_key(tenant_index_key, ictx, ictx.purpose[len("index:"):])


def run_kdf(doc: dict, results: list[dict]) -> None:
    for v in doc["vectors"]:
        sid = _suite_id(v)
        if v.get("assertion") == "distinct":
            i = v["inputs"]
            if "msg_seed_a" in i:
                ctx = _ctx_from(i["context"], sid)
                a = record_key(H(i["tenant_dek"]), H(i["key_id"]),
                               H(i["msg_seed_a"]), ctx, 32)
                b = record_key(H(i["tenant_dek"]), H(i["key_id"]),
                               H(i["msg_seed_b"]), ctx, 32)
            else:
                a = _index_key_from(H(i["tenant_index_key"]),
                                    _ctx_from(i["context_a"], sid))
                b = _index_key_from(H(i["tenant_index_key"]),
                                    _ctx_from(i["context_b"], sid))
            ok = (a.hex() == v["expected"]["key_a"]
                  and b.hex() == v["expected"]["key_b"]
                  and (a == b) == v["expected"]["must_be_equal"])
            _record(results, v["id"], ok)
        elif "tenant_dek" in v:
            got = record_key(H(v["tenant_dek"]), H(v["key_id"]),
                             H(v["msg_seed"]), _ctx(v, sid), 32)
            _record(results, v["id"], got.hex() == v["expected"]["record_key"])
        else:
            # Suite 0.2.0: the context carries the index purpose itself
            # (docs/18 D-06). It is the caller's context, so it may carry a
            # row_id; expected.info is the §7.2 derivation context, after the
            # drop (suite 0.9.0, #191).
            ctx = _ctx(v, sid)
            got = _index_key_from(H(v["tenant_index_key"]), ctx)
            # Spelled here rather than through the core's
            # `index_derivation_context`, so the check stays independent.
            info = canonical_context(dataclasses.replace(ctx, row_id=None))
            bad = [name for name, ok in (
                ("index_key", got.hex() == v["expected"]["index_key"]),
                ("info", info.hex() == v["expected"]["info"])) if not ok]
            _record(results, v["id"], not bad,
                    f"mismatch: {', '.join(bad)}" if bad else "")


def run_commitment(doc: dict, results: list[dict]) -> None:
    for v in doc["vectors"]:
        if v.get("assertion") == "distinct":
            a = commitment(H(v["inputs"]["record_key_a"]))
            b = commitment(H(v["inputs"]["record_key_b"]))
            ok = (a.hex() == v["expected"]["commitment_a"]
                  and b.hex() == v["expected"]["commitment_b"]
                  and (a == b) == v["expected"]["must_be_equal"])
            _record(results, v["id"], ok)
        else:
            ok = (commitment(H(v["record_key"])).hex()
                  == v["expected"]["commitment"])
            _record(results, v["id"], ok)


def _blind_index_primitive(which: str, index_key_bytes: bytes,
                           normalized: bytes, b_bits: int,
                           argon2: Argon2Params | None = None,
                           ) -> tuple[bytes, bytes]:
    """`(raw, truncated)` for either IDF, at the cost the vector declares.

    Dispatches through the core's own `blindindex.idf` rather than calling a
    primitive directly, so the vector exercises the dispatch an adapter goes
    through instead of a harness-local shortcut. Until suite 0.6.0-provisional
    this refused anything but HMAC, because `blind-index/argon2id.json` was
    held out and no Argon2id vector could reach it; the family is pinned now
    (docs/07 §7).

    `argon2` is the vector's declared cost, not this core's default. Deriving
    at the default would make a vector at a *raised* cost fail against a
    correct core and point the failure at the primitive (issue #62).
    """
    raw = idf(which, index_key_bytes, normalized, argon2)
    return raw, truncate(raw, b_bits)


def _raised(exc: BaseException) -> str:
    """The reason recorded for an exception the per-vector boundary caught."""
    missing_argon2 = (isinstance(exc, ModuleNotFoundError)
                      and (exc.name or "").startswith("argon2"))
    if missing_argon2:
        return ("argon2 extra not installed -- pip install -e "
                "'./core/python[argon2,dev]'; the family cannot be derived "
                "without it")
    return f"raised {exc!r}"


def run_blind_index(doc: dict, results: list[dict]) -> None:
    for v in doc["vectors"]:
        before = len(results)
        try:
            _run_blind_index_vector(v, results)
        except Exception as exc:  # noqa: BLE001 - a harness reports, not raises
            # The #108 review stripped the eight idf_params blocks from a copy
            # of the suite: the TypeScript harness recorded eight failures and
            # emitted its report; this one aborted inside _argon2_params with a
            # bare KeyError and emitted nothing -- no artifact for the CI gate
            # to read. Same boundary as run_envelope's #decrypt and run_errors.
            # A primitive vector owes two results: record whichever the raise
            # cut short, and both if it cut short the first.
            reason = _raised(exc)
            if len(results) > before:
                _record(results, v["id"] + "#pipeline", False, reason)
            else:
                _record(results, v["id"], False, reason)
                if "assertion" not in v:
                    _record(results, v["id"] + "#pipeline", False, reason)


def _run_blind_index_vector(v: dict, results: list[dict]) -> None:
    if v.get("assertion") == "declaration":
        _run_declaration(v, results)
        return
    sid = _suite_id(v)
    if v.get("assertion") == "equal":
        i = v["inputs"]
        norm = NORMALIZERS[i["normalize"]]
        cost = _argon2_params(i)
        _, a = _blind_index_primitive(i["idf"], H(i["index_key"]),
                                      norm(i["plaintext_preimage_a"]),
                                      i["truncate_bits"], cost)
        _, b = _blind_index_primitive(i["idf"], H(i["index_key"]),
                                      norm(i["plaintext_preimage_b"]),
                                      i["truncate_bits"], cost)
        ok = (a.hex() == v["expected"]["index_a"]
              and b.hex() == v["expected"]["index_b"]
              and (a == b) == v["expected"]["must_be_equal"])
        _record(results, v["id"], ok)
        return
    if v.get("assertion") == "unindexable-marker":
        # docs/09 §7.2: the reserved marker's bytes, not merely its
        # behaviour. Two cores that disagree on this value put their
        # unindexable rows in two different buckets, and a lookup across
        # them silently returns nothing.
        i = v["inputs"]
        _, got = _blind_index_primitive(i["idf"], H(i["index_key"]),
                                        H(i["reserved_preimage"]),
                                        i["truncate_bits"],
                                        _argon2_params(i))
        ctx = _ctx_from(i["context"], sid)
        caller = FieldContext(
            table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
            purpose=f"index:{i['index_id']}", tenant_id=ctx.tenant_id)
        fs = _client(bytes(16), b"\x22" * 32, H(i["tenant_index_key"]),
                     (_index_decl(i, ctx, "bucket"),))
        api = fs.unindexable_marker(caller)
        _record(results, v["id"],
                got.hex() == v["expected"]["index"] and api == got,
                f"primitive {got.hex()}, api {api.hex()}, "
                f"want {v['expected']['index']}")
        return
    if v.get("assertion") == "unindexable-bucket":
        # ...and that a refused value actually lands in it, while the
        # default still refuses. Both halves matter: `bucket` that never
        # fires is useless, and `refuse` that stopped refusing would be a
        # silent policy change.
        i = v["inputs"]
        ctx = _ctx_from(i["context"], sid)
        caller = FieldContext(
            table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
            purpose=f"index:{i['index_id']}", tenant_id=ctx.tenant_id)
        key = H(i["tenant_index_key"])
        # `on_unindexable` is a property of the column (docs/09 §7.2), so
        # the two policies are two declarations, not two calls.
        bucket_fs = _client(bytes(16), b"\x22" * 32, key,
                            (_index_decl(i, ctx, "bucket"),))
        refuse_fs = _client(bytes(16), b"\x22" * 32, key,
                            (_index_decl(i, ctx, "refuse"),))
        bucketed = bucket_fs.blind_index(i["plaintext_preimage"], caller)
        try:
            refuse_fs.blind_index(i["plaintext_preimage"], caller)
            refused = "NONE"
        except InvalidArgument:
            refused = "INVALID_ARGUMENT"
        _record(results, v["id"],
                bucketed.hex() == v["expected"]["index"]
                and refused == v["expected"]["on_unindexable_refuse"],
                f"bucketed {bucketed.hex()} want {v['expected']['index']}; "
                f"refuse gave {refused}")
        return
    if v.get("assertion") == "refuse":
        # Suite 0.8.0 (G26): a bytes preimage the index path must refuse --
        # docs/09 §7.1 clause 5's strict decode. The hex is passed as bytes
        # and never decoded here, so a core that decoded with replacement
        # would index it and record "NONE".
        i = v["inputs"]
        ctx = _ctx_from(i["context"], sid)
        caller = FieldContext(
            table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
            purpose=f"index:{i['index_id']}", tenant_id=ctx.tenant_id)
        refuse_fs = _client(bytes(16), b"\x22" * 32, H(i["tenant_index_key"]),
                            (_index_decl(i, ctx, "refuse"),))
        try:
            refuse_fs.blind_index(H(i["preimage"]), caller)
            got = "NONE"
        except FieldsealError as exc:
            got = exc.code
        want = v["expected"]["refuse"]
        _record(results, v["id"], got == want,
                f'on_unindexable="refuse" gave {got}, want {want}')
        return
    if "assertion" in v:
        # Fail closed, as the TypeScript loader does: an unrecognised shape
        # falling through to the primitive path would fail on a KeyError
        # with a reason that names the wrong cause.
        _record(results, v["id"], False,
                f"unknown assertion {v['assertion']!r}")
        return
    # Primitive level: the vector's normalized plaintext is the normative
    # input (docs/08 §4.4); the preimage checks the shipped normalizer. A
    # primitive vector carries idf/idf_params at the top level, an assertion
    # vector under inputs -- hence _argon2_params(v) here and (i) above.
    normalized = NORMALIZERS[v["normalize"]](v["plaintext_preimage"])
    raw, stored = _blind_index_primitive(v["idf"], H(v["index_key"]),
                                         H(v["plaintext"]),
                                         v["truncate_bits"],
                                         _argon2_params(v))
    exp = v["expected"]
    checks = {
        "normalizer": normalized.hex() == v["plaintext"],
        "raw": raw.hex() == exp["raw"],
        "index": stored.hex() == exp["index"],
        "stored.binary": stored.hex() == exp["stored"]["binary"],
        "stored.hex": stored.hex() == exp["stored"]["hex"],
        "stored.octets": len(stored) == exp["stored"]["octets"],
    }
    if v["idf"] == "argon2id":
        # docs/08 §4.4: the HKDF-derived salt is asserted on its own so an
        # HKDF-step bug and an Argon2-step bug are distinguishable. The
        # TypeScript harness did this from the start; this one did not until
        # the #108 review, which had made §4.4's sentence true of one core.
        checks["salt"] = (argon2_salt(H(v["index_key"])).hex()
                          == v["idf_params"]["salt"])
    _record(results, v["id"], all(checks.values()),
            " ".join(f"{k}={ok}" for k, ok in checks.items()))
    # End to end through the public API with the tenant index key the
    # vector carries, text-in and bytes-in. Both are accepted at this
    # boundary and must agree: docs/09 §7.1 requires an index API to take
    # text, and widening the type must not fork the function.
    ctx = _ctx(v, sid)
    caller_ctx = FieldContext(
        table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
        purpose=f"index:{v['index_id']}", tenant_id=ctx.tenant_id,
        # Must be ignored by index derivation (spec §7.2), as in the
        # TypeScript harness; None here left the drop unexercised (#191).
        row_id=H("deadbeef"))
    fs = _client(bytes(16), b"\x22" * 32, H(v["tenant_index_key"]),
                 (_index_decl(v, ctx),))
    got = fs.blind_index(v["plaintext_preimage"], caller_ctx)
    got_b = fs.blind_index(v["plaintext_preimage"].encode("utf-8"),
                           caller_ctx)
    _record(results, v["id"] + "#pipeline",
            got.hex() == exp["stored"]["binary"] and got == got_b,
            f"got {got.hex()} (bytes-in {got_b.hex()})")


def run_envelope(doc: dict, results: list[dict]) -> None:
    for v in doc["vectors"]:
        sid = _suite_id(v)
        ctx = _ctx(v, sid)
        fs = _client(H(v["key_id"]), H(v["tenant_dek"]), b"\x11" * 32)
        exp = v["expected"]
        # Direction 1: encrypt with injected materials -> expected envelope,
        # plus every intermediate the vector states.
        got = encrypt_with_materials(fs, H(v["plaintext"]), ctx,
                                     H(v["msg_seed"]), H(v["nonce"]))
        checks = {
            "envelope": got.hex() == exp["envelope"],
            "envelope_bytes": len(got) == exp["envelope_bytes"],
            "canonical_context": canonical_context(ctx).hex()
            == exp["canonical_context"],
            "aad": aad(serialize_header(sid, H(v["key_id"]),
                                        H(v["msg_seed"]))[0],
                       H(v["key_id"]), H(v["msg_seed"]), ctx).hex()
            == exp["aad"],
        }
        if "intermediates" in v:
            rk = record_key(H(v["tenant_dek"]), H(v["key_id"]),
                            H(v["msg_seed"]), ctx, 32)
            checks["record_key"] = rk.hex() == v["intermediates"]["record_key"]
            checks["commitment"] = (commitment(rk).hex()
                                    == v["intermediates"]["commitment"])
        _record(results, v["id"], all(checks.values()),
                " ".join(f"{k}={ok}" for k, ok in checks.items()))
        # Direction 2: decrypt the expected envelope -> plaintext. docs/08 §4.1
        # requires both; an implementation can pass one and fail the other.
        try:
            pt = fs.decrypt(H(exp["envelope"]), ctx)
            _record(results, v["id"] + "#decrypt", pt.hex() == v["plaintext"],
                    "plaintext differs")
        except Exception as exc:  # noqa: BLE001 - a harness reports, not raises
            _record(results, v["id"] + "#decrypt", False, repr(exc))


def _errors_client(v: dict) -> Fieldseal:
    c = v["config"]
    indexes: tuple[IndexDeclaration, ...] = ()
    if "index_declaration" in v:
        d = v["index_declaration"]
        ctx = _ctx(v, _suite_id(v))
        # This family's `index_declaration` has no suite member (docs/08
        # §4.6) and its vectors assert an outcome, not bytes, so the index is
        # declared under the vector's own top-level suite.
        indexes = (IndexDeclaration(
            table_uuid=ctx.table_uuid, column_uuid=ctx.column_uuid,
            suite_id=_suite_id(v),
            index_id=d["index_id"], idf=d["idf"], normalize=d["normalize"],
            truncate_bits=d["truncate_bits"],
            projected_population=_population_for(d["truncate_bits"])),)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")     # §10.3 warns in permissive/readonly
        return Fieldseal(
            key_provider=StaticKeyProvider(
                H(v["key_id"]), H(v["tenant_dek"]),
                H(v["tenant_index_key"]) if "tenant_index_key" in v
                else b"\x22" * 32),
            allowed_suites={int(x, 16) for x in c["allowed_suites"]},
            write_suite=int(c["write_suite"], 16),
            read_mode=c["read_mode"], indexes=indexes,
            arm_provisional_suites=c["arm_provisional_suites"],
        )


def run_errors(doc: dict, results: list[dict]) -> None:
    """docs/08 §4.6. `input` is literal; `expected` is one of
    {error}, {value} (pass-through), {plaintext}, {is_ciphertext}, {index}."""
    for v in doc["vectors"]:
        op = v.get("operation", "decrypt")
        exp = v["expected"]
        try:
            fs = _errors_client(v)
            data = H(v["input"])
            ctx = _ctx(v, _suite_id(v)) if "context" in v else None
            if op == "decrypt":
                got: object = fs.decrypt(data, ctx)
            elif op == "rotate":
                got = fs.rotate(data, ctx)
            elif op == "encrypt":
                got = fs.encrypt(data, ctx)
            elif op == "is_ciphertext":
                got = fs.is_ciphertext(data)
            elif op == "blind_index":
                d = v["index_declaration"]
                # `for_index` retargets `purpose` and keeps `row_id`, so the
                # G14 refusal of an over-bound `row_id` (spec §6.1) and the
                # §7.2 drop after it are both the core's to make.
                got = fs.blind_index(data, ctx.for_index(d["index_id"]))
            else:
                raise ValueError(f"unknown operation {op!r}")
        except FieldsealError as exc:
            ok = exp.get("error") == exc.code
            _record(results, v["id"], ok,
                    f"expected {exp}, raised {exc.code}", raised=exc.code)
            continue
        except Exception as exc:  # noqa: BLE001
            _record(results, v["id"], False,
                    f"expected {exp}, raised non-Fieldseal {exc!r}")
            continue
        if "error" in exp:
            ok, detail = False, f"expected {exp['error']}, no error raised"
        elif "is_ciphertext" in exp:
            ok, detail = got == exp["is_ciphertext"], f"got {got!r}"
        elif "value" in exp:
            ok = (isinstance(got, (bytes, bytearray, memoryview))
                  and bytes(got).hex() == exp["value"])
            detail = "pass-through value differs"
        elif "plaintext" in exp:
            ok, detail = bytes(got).hex() == exp["plaintext"], "plaintext differs"
        elif "index" in exp:
            ok, detail = bytes(got).hex() == exp["index"], f"got {bytes(got).hex()}"
        else:
            ok, detail = False, f"unrecognized expectation {exp}"
        _record(results, v["id"], ok, detail)


RUNNERS = {
    "context/canonical.json": run_context,
    "kdf/record-key.json": run_kdf,
    "kdf/index-key.json": run_kdf,
    "commitment/ff01.json": run_commitment,
    "blind-index/hmac-sha512.json": run_blind_index,
    "blind-index/argon2id.json": run_blind_index,
    "envelope/ff01.json": run_envelope,
    "errors/format.json": run_errors,
    "errors/policy.json": run_errors,
    "errors/crypto.json": run_errors,
}


# -- out of band (docs/08 §5 item 8; docs/14 §4) -------------------------------

def run_out_of_band() -> list[dict]:
    """Spec §3.5 has no vector: a 2 GiB input is not a repository artifact.
    Both sides are exercised here, on operands the runtime allocates lazily
    (zero pages are never touched), and the exact code is asserted."""
    fs = _client(bytes(16), b"\x22" * 32, b"\x33" * 32)
    ctx = FieldContext(table_uuid=bytes(16), column_uuid=bytes(16))
    out = []

    def attempt(vid: str, method: str, fn) -> None:
        try:
            fn()
            out.append({"id": vid, "status": "fail", "basis": "direct",
                        "method": method,
                        "reason": "no error raised"})
        except LengthExceeded:
            out.append({"id": vid, "status": "pass", "basis": "direct",
                        "method": method})
        except MemoryError as exc:
            out.append({"id": vid, "status": "not-run", "basis": "direct",
                        "method": method,
                        "reason": f"runtime could not allocate: {exc!r}"})
        except Exception as exc:  # noqa: BLE001
            out.append({"id": vid, "status": "fail", "basis": "direct",
                        "method": method,
                        "reason": f"wrong error: {exc!r}"})

    attempt("spec/3.5/length-bound",
            "a 2^31-byte plaintext is refused with LENGTH_EXCEEDED before key "
            "acquisition (the provider is never called)",
            lambda: fs.encrypt(bytes(MAX_PLAINTEXT + 1), ctx))

    def oversize_decrypt() -> None:
        # An anonymous mapping is zero without being touched on every
        # platform; bytearray(n) would memset 2 GiB into residency on Linux.
        blob = mmap.mmap(-1, 111 + MAX_PLAINTEXT + 1)
        mv = memoryview(blob)
        try:
            blob[:51] = serialize_header(0xFF01, bytes(16), bytes(32))
            fs.decrypt(mv, ctx)
        finally:
            # Release the export before the mapping closes; a traceback
            # holding `mv` would otherwise turn the close into BufferError.
            mv.release()
            blob.close()
    attempt("spec/3.5/length-bound#decrypt",
            "an envelope whose implied plaintext length is 2^31 bytes is "
            "refused with LENGTH_EXCEEDED before allocation or key lookup",
            oversize_decrypt)

    # docs/09 §7.1 (G16 part A): the index boundary takes text, and refuses an
    # unpaired surrogate *distinguishably*.
    #
    # This cannot be a vector. `blind-index/` keys its input as hex bytes and
    # an unpaired surrogate has no UTF-8 encoding, so the case is
    # inexpressible in the family's shape; widening that field to text would
    # not help either, since Go string literals may not hold a surrogate value
    # and Rust's `String` is UTF-8 by invariant, so two of the five target
    # languages cannot carry the operand at all. A core in either records
    # this entry with basis "representability", and `pass` only under docs/08
    # §5 item 9's conditions, which rest on the blind-index/ `refuse` vectors
    # carrying the operand's bytes form (suite 0.8.0, G26); `not-run` until
    # then. Python's `str` holds the operand, so this entry is "direct".
    idx_fs = _client(bytes(16), b"\x22" * 32, b"\x33" * 32, (IndexDeclaration(
        table_uuid=bytes(16), column_uuid=bytes(16), suite_id=0xFF01,
        index_id="exact",
        idf="hmac-sha512", normalize="nfc-casefold-v1", truncate_bits=15,
        projected_population=_population_for(15)),))
    idx_ctx = FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                           purpose="index:exact")

    def refuse(value: str) -> tuple[str, str]:
        try:
            idx_fs.blind_index(value, idx_ctx)
        except InvalidArgument as exc:
            return "INVALID_ARGUMENT", str(exc)
        except Exception as exc:  # noqa: BLE001
            return type(exc).__name__, str(exc)
        return "NONE", ""

    oob_id = "docs/09/7.1/lone-surrogate-refusal"
    oob_method = ("two distinct unpaired surrogates passed as text to "
                  "blind_index are both refused, with messages that name "
                  "different code points")
    high_code, high_msg = refuse("a\ud800b")
    low_code, low_msg = refuse("a\udc00b")
    if high_code != "INVALID_ARGUMENT" or low_code != "INVALID_ARGUMENT":
        out.append({"id": oob_id, "status": "fail", "basis": "direct",
                    "method": oob_method,
                    "reason": f"expected INVALID_ARGUMENT for both, got "
                              f"{high_code} and {low_code}"})
    elif high_msg == low_msg:
        # Same outcome is not enough: an identical diagnosis leaves the two
        # values indistinguishable to the caller, which is the property the
        # refusal exists to deny them.
        out.append({"id": oob_id, "status": "fail", "basis": "direct",
                    "method": oob_method,
                    "reason": "both surrogates produced the same message; "
                              "the refusal does not distinguish them"})
    else:
        out.append({"id": oob_id, "status": "pass", "basis": "direct",
                    "method": oob_method})
    return out


# -- report ---------------------------------------------------------------------

def _commit() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO,
                              capture_output=True, text=True, check=True,
                              timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _environment() -> dict:
    import cryptography
    from cryptography.hazmat.backends.openssl import backend as ossl
    return {
        "runtime": f"{platform.python_implementation()} "
                   f"{platform.python_version()}",
        "os": f"{sys.platform} {platform.machine()}",
        "crypto_backend": f"{ossl.openssl_version_text()} via "
                          f"pyca/cryptography {cryptography.__version__}",
        # Reported for information only: since the G15 closure
        # `nfc-casefold-v1` reads vendored tables for both normalization and
        # folding, so this core's index values do not depend on which Unicode
        # the interpreter shipped with (docs/09 §7).
        "unicode_platform": f"CPython unicodedata "
                            f"{unicodedata.unidata_version} "
                            "(not used for nfc-casefold-v1)",
        "unicode_tables": f"vendored UCD {fs_unicode.UNICODE_VERSION} "
                          "(NFC + CaseFolding C+F)",
    }


def check_manifest() -> dict:
    manifest = json.loads((VECTORS / "MANIFEST.json").read_text("utf-8"))
    bad = []
    for entry in manifest["files"]:
        got = hashlib.sha256((VECTORS / entry["path"]).read_bytes()).hexdigest()
        if got != entry["sha256"]:
            bad.append(f"{entry['path']}: sha256 {got} != {entry['sha256']}")
    if bad:
        raise AssertionError("vector suite does not match MANIFEST.json:\n  "
                             + "\n  ".join(bad))
    return manifest


CORE = REPO / "core" / "python"


def _junit_address(nodeid: str) -> tuple[str, str]:
    # pytest's junit report addresses a test by `classname` -- the node id's
    # path, `.py` dropped and `/` as `.`, then its classes -- and `name`, the
    # last part: "tests/test_x.py::TestY::test_z" is ("tests.test_x.TestY",
    # "test_z"). Node ids are relative to the rootdir this run pins.
    path, *rest = nodeid.split("::")
    if path.endswith(".py"):
        path = path[:-3]
    return ".".join([path.replace("/", "."), *rest[:-1]]), (rest[-1] if rest else "")


def _classify_junit_cases(cases, by_address: dict[tuple[str, str], str],
                          tests: dict[str, str]) -> dict[str, str]:
    """Folds junit `testcase` elements into a status per cited node id.

    Pure, so the rule below is unit-tested without a failing test file
    (`tests/test_vectors.py`). A function-level node id stands for every
    parametrisation of it, which junit names "test_z[...]", and is `pass`
    only if every parametrisation passed: one bad parametrisation fails the
    node id, in whichever order junit lists them, and a later good one does
    not undo it. A skip is not a pass: a backing test that did not run its
    assertions proves nothing (docs/14 §4). A node id no case names keeps
    the status it came in with (`missing`)."""
    out = dict(tests)
    for case in cases:
        classname = case.get("classname", "")
        name = case.get("name", "")
        nid = (by_address.get((classname, name))
               or by_address.get((classname, name.split("[", 1)[0])))
        if nid is None:
            continue
        bad = any(case.find(t) is not None
                  for t in ("failure", "error", "skipped"))
        if bad:
            out[nid] = "fail"
        elif out[nid] == "missing":
            out[nid] = "pass"
    return out


def run_pinned_tests(
        pinned: dict[str, tuple[str, ...]] | None = None) -> dict[str, dict]:
    """Runs the tests behind each test-backed pinned decision (docs/14 §4)
    and classifies every cited node id as `pass`, `fail` or `missing`.

    Only the cited node ids run, in a child pytest -- never the whole suite,
    which imports this module (`test_vectors.py`) and would recurse. A key is
    `pass` only if every test it cites ran and passed; a function-level node
    id of a parametrised test is `pass` only if every parametrisation did.
    Fail closed: no pytest, no junit file, or a node id the run did not report
    is `missing`, never a pass."""
    pinned = PINNED_TESTS if pinned is None else pinned
    out: dict[str, dict] = {}
    for key, nodeids in pinned.items():
        tests: dict[str, str] = {n: "missing" for n in nodeids}
        reason = ""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "pinned.xml"
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", "-q",
                     "-p", "no:cacheprovider", f"--rootdir={CORE}",
                     f"--junitxml={xml_path}", *nodeids],
                    cwd=CORE, capture_output=True, text=True, timeout=600)
            except (OSError, subprocess.TimeoutExpired) as e:
                proc = None
                reason = f"pytest could not be run: {e}"
            if proc is not None and xml_path.exists():
                by_address = {_junit_address(n): n for n in nodeids}
                try:
                    cases = list(ET.parse(xml_path).getroot().iter("testcase"))
                except ET.ParseError as e:
                    cases = []
                    reason = f"pytest's junit report could not be read: {e}"
                tests = _classify_junit_cases(cases, by_address, tests)
            if (proc is not None and not reason
                    and any(s != "pass" for s in tests.values())):
                tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
                reason = (f"pytest exit {proc.returncode}: "
                          + " | ".join(tail))
        if all(s == "pass" for s in tests.values()):
            status = "pass"
        elif any(s == "fail" for s in tests.values()):
            status = "fail"
        else:
            status = "missing"
        out[key] = {"status": status, "tests": tests, "reason": reason}
    return out


def _pinned_note(key: str, pin: dict) -> str:
    listed = "; ".join(f"{n}: {s}" for n, s in pin["tests"].items())
    verdict = ("backed" if pin["status"] == "pass"
               else "NOT backed, so no level is claimed")
    note = (f"pinned_decisions.{key} is test-backed (docs/14 §4); this run: "
            f"{listed}. {verdict}")
    if pin["status"] != "pass" and pin["reason"]:
        note += f" ({pin['reason']})"
    return note


def run() -> dict:
    manifest = check_manifest()
    results: list[dict] = []
    for entry in manifest["files"]:
        path = entry["path"]
        doc = json.loads((VECTORS / path).read_text("utf-8"))
        if doc.get("status") != "pinned":
            raise AssertionError(
                f"{path} is in MANIFEST.files but status={doc.get('status')!r}")
        RUNNERS[path](doc, results)
    results.sort(key=lambda r: r["id"])

    held = [{"path": h["path"], "status": "not-run", "reason": h["reason"]}
            for h in manifest.get("held_out", [])]
    oob = run_out_of_band()
    npass = sum(r["status"] == "pass" for r in results)
    nfail = sum(r["status"] == "fail" for r in results)
    # docs/14 §4: a test-backed pinned decision whose tests did not run or did
    # not pass withholds the level on the same terms as a failed result. It is
    # not folded into `summary`, which counts vectors only.
    pins = run_pinned_tests()
    backed = all(p["status"] == "pass" for p in pins.values())
    green = nfail == 0 and all(o["status"] == "pass" for o in oob) and backed
    return {
        "schema": "fieldseal-conformance/v1",
        "implementation": {"name": "python-core",
                           "version": fieldseal.__version__,
                           "commit": _commit(), "language": "python"},
        "vector_suite_version": manifest["vector_suite_version"],
        "spec_version": manifest["spec_version"],
        # L0 is claimable only on a green run, and even then this says nothing
        # about a frozen format: the suite is provisional (spec §4.8).
        "claimed_levels": {"L0": green, "L1": False, "L2": False,
                           "L3": False, "L4": False},
        "suites_supported": ["0xFF01"],
        "provisional_suites": True,
        "environment": _environment(),
        "pinned_decisions": PINNED_DECISIONS,
        "harness_notes": [
            "docs/08 §5 item 2 (JSON-Schema validation) could not be "
            "performed: vectors/schema/ is empty in this checkout. The harness "
            "validates each vector's shape as it consumes it and fails loudly "
            "on a missing field.",
            "MANIFEST.json hashes are verified before any vector is run; a "
            "mismatch aborts the harness rather than appearing in `results`, "
            "so `summary` counts vectors only.",
            "Envelope vectors are reported twice: '<id>' is the encrypt "
            "direction (envelope, envelope_bytes, canonical_context, aad, and "
            "the stated intermediates) and '<id>#decrypt' is the decrypt "
            "direction.",
            "'<id>#pipeline' results run blind-index vectors through "
            "Fieldseal.blind_index() end to end, text-in and bytes-in, using "
            "the tenant index key recovered from the kdf/index-key vector that "
            "produced the vector's index_key.",
            "Assertion vectors (assertion: distinct|equal) carry their inputs "
            "since suite 0.2.0; both sides are reproduced and the relation "
            "checked.",
            "blind-index/ 'refuse' vectors (suite 0.8.0, G26) pass their hex "
            "preimage to Fieldseal.blind_index() as bytes under "
            "on_unindexable='refuse' and match the raised FieldsealError's "
            "code against expected.refuse; the bytes are never decoded by the "
            "harness. An assertion kind this harness does not know is a "
            "recorded failure.",
            "'declaration' vectors (suite 0.10.0, #210 context/ and #211 "
            "blind-index/) build the vector's index declaration into a "
            "Fieldseal client at construction. 'refused' passes only on a "
            "ConfigurationError -- no §9 code is matched, because none "
            "exists for a configuration refusal (docs/08 §4.3); any other "
            "exception is a failure. 'accepted' passes only if construction "
            "succeeds.",
            "Declared suite (suite 0.11.0, #213; spec §7.2): every blind-index "
            "vector's index is declared under the vector's declared suite "
            "(inputs.suite_id, or the top-level suite_id of a primitive "
            "vector) on a client whose write suite and decrypt allow-list are "
            "0xFF01 only, and every 'declaration' vector is run on such a "
            "client. A declaration vector without a suite_id member is "
            "built with suite_id=None, because the Python constructor "
            "cannot be called without the member; the validator's "
            "ConfigurationError is what the vector pins. The errors/ "
            "family's index_declaration carries no suite and is declared "
            "under the vector's top-level suite_id.",
            "Every out_of_band entry carries basis 'direct' (docs/14 §4): the "
            "length-bound operands are allocated or mapped and the "
            "lone-surrogate operand is held in a str, so this harness uses "
            "neither the seam route nor the representability route.",
            "errors/ vectors run each operation against a client built from "
            "the vector's config; a raised FieldsealError is matched by code, "
            "a non-Fieldseal exception is a failure. The blind_index cases "
            "pass the preimage bytes and the vector's index_declaration, "
            "under ctx.for_index(index_id), which retargets purpose to "
            "'index:<index_id>' and keeps row_id as the vector carries it, "
            "so the core's own §7.2 drop, and the §6.1 (G14) "
            "CONTEXT_LENGTH_EXCEEDED refusal of an over-bound row_id made "
            "before it, are both the core's.",
            "blind-index/argon2id.json is pinned as of suite "
            "0.6.0-provisional (docs/07 §7) and is iterated like any other "
            "family; Argon2id now contributes to this report's summary. Each "
            "vector derives at the cost it declares in idf_params, not at "
            "this core's default (docs/08 §4.4), and the declared salt is "
            "asserted on its own. A vector this core cannot derive at -- a "
            "missing or non-§7.3 idf_params, or the argon2 extra not "
            "installed -- is a recorded failure, not an abort.",
            *(_pinned_note(k, p) for k, p in pins.items()),
        ],
        "results": results,
        "held_out": held,
        "out_of_band": oob,
        "async_companions": False,
        "summary": {"pass": npass, "fail": nfail, "skipped": 0,
                    "held_out": len(held)},
    }


def main() -> int:
    report = run()
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    err = sys.stderr
    for r in report["results"]:
        if r["status"] != "pass":
            err.write(f"  FAIL {r['id']}: {r.get('reason', '')}\n")
    for o in report["out_of_band"]:
        if o["status"] != "pass":
            err.write(f"  OUT-OF-BAND {o['status'].upper()} {o['id']}: "
                      f"{o.get('reason', '')}\n")
    for h in report["held_out"]:
        err.write(f"  NOT RUN (held out): {h['path']}\n")
    for note in report["harness_notes"]:
        if note.startswith("pinned_decisions.") and "NOT backed" in note:
            err.write(f"  PINNED UNBACKED {note}\n")
    err.write(json.dumps(report["summary"]) + "\n")
    # L0 is withheld by an unbacked test-backed pinned decision too (docs/14
    # §4), so exit 1 whenever the report claims no level.
    ok = (report["summary"]["fail"] == 0
          and all(o["status"] == "pass" for o in report["out_of_band"])
          and report["claimed_levels"]["L0"] is True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
