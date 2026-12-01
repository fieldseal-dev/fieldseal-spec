"""`blind-index/hmac-sha512.json` and `blind-index/argon2id.json` (spec §7).

File shape per docs/08 §4.4; normalizer identifiers per docs/09 §7.
"""

from __future__ import annotations

from .. import declaration
from .. import inputs as I
from ..blindindex import (ARGON2_MEMORY_KIB, ARGON2_OUTPUT_LEN,
                          ARGON2_PARALLELISM, ARGON2_TIME_COST, ARGON2_VERSION,
                          argon2_salt, idf_argon2id, idf_hmac)
from ..context import FieldContext
from ..keys import index_key
from ..normalizer import UNINDEXABLE_PREIMAGE, normalize_nfc_casefold_v1
from ..primitives import truncate
from ._common import ctx_json, suite_str, wrapper

SUITE = 0xFF01
NORMALIZER = "nfc-casefold-v1"   # docs/09 §7's versioned identifier


# (slug, preimage, truncate_bits, provisional_on)
# Spec §12 / docs/08 §4.4: at least three b mod 8 != 0 values plus one
# multiple-of-8 control. 15 is the value G3 was pinned on; 12, 21 and 30 are
# the examples docs/08 gives.
CASES = [
    ("ascii-email", "alice@example.com", 15, None),
    ("mixed-case-email", "Alice@Example.COM", 15, None),
    ("non-ascii", "grüße@example.com", 21, None),
    ("byte-aligned-16", "alice@example.com", 16, None),
    ("short-b12", "alice@example.com", 12, None),
    ("b30", "bob@example.org", 30, None),
    # U+01F0 (LATIN SMALL LETTER J WITH CARON) folds to U+006A U+030C, which
    # the second NFC recomposes to U+01F0. Pins that a normalization DOES
    # follow the fold: the stored bytes are c7 b0, not 6a cc 8c.
    ("fold-nfc-stable", "ǰ@example.com", 15, None),
    # U+A7D2 (LATIN CAPITAL LETTER DOUBLE THORN) gained its folding in
    # Unicode 17.0.0; a core folding with 16.0 tables leaves it unchanged.
    # Pins the version of the folding table.
    ("folding-added-in-17", "꟒@example.com", 15, None),
    # U+16EA0 is a Beria Erfe capital, assigned in 17.0.0. A core pinned to
    # 16.0.0 would refuse it; one pinned to 17.0.0 must index it.
    ("assigned-in-17", "\U00016ea0@example.com", 15, None),
    # U+1AD9 is a combining mark assigned in 17.0.0 with a non-zero combining
    # class, so it participates in canonical ordering. Pins NFC at 17.0.0.
    ("nfc-reordering-17", "a᫙̖@example.com", 15, None),
    # U+A7DD (LATIN CAPITAL LETTER LAMBDA WITH STROKE) was assigned in 18.0.0
    # with a C folding to U+0277. A core pinned to 17.0.0 would refuse it, and
    # one that took the code point but not the folding would leave it as it
    # is. Pins the version of the folding table, as folding-added-in-17 does.
    ("folding-added-in-18", "\ua7dd@example.com", 15, None),
    # U+0558 is the lowest of the 13,007 code points assigned in 18.0.0. A core
    # pinned to 17.0.0 would refuse it; one pinned to 18.0.0 must index it.
    ("assigned-in-18", "\u0558@example.com", 15, None),
    # U+1ADE is a combining mark assigned in 18.0.0 with combining class 230,
    # so it sorts after U+0316 (class 220) under canonical ordering: the
    # input carries the two the other way round. Pins NFC at 18.0.0.
    ("nfc-reordering-18", "a\u1ade\u0316@example.com", 15, None),
    # U+FFFD is an ordinary assigned character and MUST index normally. This
    # pins the alternative declined in G16 part A: a core that rejected the
    # replacement character as a data-quality signal would refuse a value
    # every other core indexes, which is a silent cross-implementation split
    # in the direction of the unfindable row.
    ("replacement-char-is-text", "a�b@example.com", 15, None),
]

# Inputs that MUST collide, or equality lookup does not work. The Greek pairs
# are the reason `nfc-casefold-v1` normalizes again after folding: folding a
# precomposed character can yield a decomposed sequence, so without the
# second pass one letter in two cases lands on two index values.
COLLISION_PAIRS = [
    ("normalizer-collapses-case", "alice@example.com", "Alice@Example.COM",
     "values differing only by case"),
    ("normalizer-collapses-fold-nfc", "ΐ@example.com", "Ϊ́@example.com",
     "U+0390 and its uppercase spelling U+03AA U+0301"),
    ("normalizer-collapses-fold-nfc-upsilon", "ΰ@example.com", "Ϋ́@example.com",
     "U+03B0 and its uppercase spelling U+03AB U+0301"),
    ("normalizer-collapses-precomposed",
     "\u01f0@example.com", "j\u030c@example.com",
     "U+01F0 and the decomposed j + U+030C"),
    ("normalizer-collapses-sharp-s", "straße@example.com", "STRASSE@example.com",
     "ß and SS under full case folding"),
    # G19's named pair (spec §7.5, resolved 2026-08-26): two spellings of the
    # same text to every reader and every rendering engine. This pair and the
    # precomposed one above are the two whose sides NFC-compose into each
    # other, so they are written as backslash-u escapes: a source file
    # holding them as literals is one editor-normalization away from a pair
    # of identical strings. The distinctness assert in _vectors is the guard
    # that holds either way, for every pair, escaped or not.
    ("normalizer-collapses-e-acute",
     "ren\u00e9@example.com", "rene\u0301@example.com",
     "precomposed U+00E9 and the decomposed e + U+0301"),
]


def declared_cost(idf_name: str, salt_hex: str, *,
                  time_cost: int = ARGON2_TIME_COST) -> dict:
    """The cost an Argon2id vector was generated at, `{}` for an IDF with none.

    Carried on **every** shape, assertion vectors included, not only the
    primitive ones. A harness derives at the cost the vector declares rather
    than at its own default (docs/08 §4.4, issue #62) -- and both cores treat a
    missing block as a malformed vector rather than as "the minimum", which is
    the whole point: a vector at a raised cost must test the core, not the
    harness. While this family was held out nothing iterated its assertion
    vectors, so the omission cost nothing and was invisible; promoting it into
    the suite is what made it reachable. Found by promoting the family, which
    is a fair argument for not leaving vectors unrun.

    `salt_hex` is derived once per file by the caller -- it depends only on
    the index key, which every vector in a file shares (#108 review).
    `time_cost` is the one parameter the raised-cost vectors move.
    """
    if idf_name != "argon2id":
        return {}
    return {
        "version": ARGON2_VERSION, "time_cost": time_cost,
        "memory_kib": ARGON2_MEMORY_KIB,
        "parallelism": ARGON2_PARALLELISM,
        "output_len": ARGON2_OUTPUT_LEN,
        # Asserted separately so an HKDF-step bug and an Argon2-step bug are
        # distinguishable at the point of failure.
        "salt": salt_hex,
    }


def _vectors(index_id: str, idf_name: str, idf) -> list[dict]:
    ctx = FieldContext(suite_id=SUITE, table_uuid=I.TABLE_UUID,
                       column_uuid=I.COLUMN_UUID, purpose="encrypt",
                       tenant_id=I.TENANT_ID)
    ik = index_key(I.TENANT_INDEX_KEY, ctx, index_id)
    # One salt per file: it depends only on the index key, which every vector
    # here shares, so each shape's declared_cost carries the same value.
    salt_hex = argon2_salt(ik).hex() if idf_name == "argon2id" else ""
    out = []
    for slug, preimage, b_bits, provisional_on in CASES:
        normalized = normalize_nfc_casefold_v1(preimage)
        raw = idf(ik, normalized)
        idx = truncate(raw, b_bits)
        vec = {
            "id": f"blind-index/{idf_name}/{slug}-b{b_bits}",
            "description": f"{idf_name} index over {preimage!r} truncated to "
                           f"{b_bits} bits",
            "spec_ref": "§7.2, §7.3, §7.4, §7.11",
            "suite_id": suite_str(SUITE),
            "idf": idf_name,
            "idf_params": {},
            # The normative input is index_key. tenant_index_key and context
            # are its provenance (spec §7.2), carried so a harness can run
            # the public blind_index operation end to end from this vector
            # alone instead of recovering the tenant key from kdf/.
            "index_key": ik.hex(),
            "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
            "index_id": index_id,
            "context": ctx_json(ctx.for_index(index_id)),
            "normalize": NORMALIZER,
            "plaintext": normalized.hex(),
            "plaintext_preimage": preimage,
            "truncate_bits": b_bits,
            "expected": {
                "raw": raw.hex(),
                "index": idx.hex(),
                # spec §7.11: raw ceil(b/8) bytes in a binary column is the
                # MUST; declared-per-column lowercase hex is the only MAY.
                "stored": {"binary": idx.hex(), "hex": idx.hex(),
                           "octets": len(idx)},
            },
        }
        if idf_name == "argon2id":
            vec["idf_params"] = declared_cost(idf_name, salt_hex)
            vec["provisional_on"] = ["G2"]
        if provisional_on:
            vec["provisional_on"] = vec.get("provisional_on", []) + [provisional_on]
        out.append(vec)

    # Collision is the point of declaring a normalizer. Inputs carried (D-08).
    for slug, pre_a, pre_b, why in COLLISION_PAIRS:
        # Identical preimages would satisfy the equality below vacuously --
        # the exact hole an NFC-normalizing editor would open (found in the
        # PR #84 review). Neither harness re-checks distinctness, so this
        # assert is what keeps every collision pair a real assertion.
        assert pre_a != pre_b, (
            f"{slug}: the two preimages are identical; the pair asserts "
            "nothing. If an editor NFC-normalized this source file, "
            "restore the decomposed spelling as backslash-u escapes."
        )
        a = truncate(idf(ik, normalize_nfc_casefold_v1(pre_a)), 15)
        b = truncate(idf(ik, normalize_nfc_casefold_v1(pre_b)), 15)
        assert a == b, f"{slug}: {pre_a!r} and {pre_b!r} do not collide"
        out.append({
            "id": f"blind-index/{idf_name}/{slug}",
            "description": f"{why} MUST produce the same index under the "
                           f"{NORMALIZER} normalizer",
            "spec_ref": "§7.2",
            "assertion": "equal",
            "suite_id": suite_str(SUITE),
            "inputs": {
                "suite_id": suite_str(SUITE),
                "idf": idf_name,
                "idf_params": declared_cost(idf_name, salt_hex),
                "index_key": ik.hex(),
                "normalize": NORMALIZER,
                "plaintext_preimage_a": pre_a,
                "plaintext_preimage_b": pre_b,
                "truncate_bits": 15,
            },
            "expected": {"index_a": a.hex(), "index_b": b.hex(),
                         "must_be_equal": True},
        })

    # docs/09 §7.2: the `on_unindexable = bucket` marker. Two cores that
    # disagree on this value put "unindexable" rows in two different buckets,
    # and a lookup across them silently returns nothing -- the exact failure
    # the setting exists to prevent, reintroduced by the fix. So the bytes are
    # pinned, not merely the behaviour.
    marker = truncate(idf(ik, UNINDEXABLE_PREIMAGE), 15)
    out.append({
        "id": f"blind-index/{idf_name}/unindexable-marker-b15",
        "description": "the docs/09 §7.2 reserved marker: "
                       "truncate(IDF(index_key, 0xFF||'fieldseal-unindexable-v1'), 15)",
        "spec_ref": "§7.2, §7.5; docs/09 §7.2",
        "assertion": "unindexable-marker",
        "suite_id": suite_str(SUITE),
        "inputs": {
            "suite_id": suite_str(SUITE),
            "idf": idf_name,
            "idf_params": declared_cost(idf_name, salt_hex),
            "index_key": ik.hex(),
            "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
            "index_id": index_id,
            "context": ctx_json(ctx.for_index(index_id)),
            "normalize": NORMALIZER,
            # Carried as hex because it is deliberately not valid UTF-8 and
            # therefore has no text form a JSON string could hold.
            "reserved_preimage": UNINDEXABLE_PREIMAGE.hex(),
            "truncate_bits": 15,
        },
        "expected": {"index": marker.hex(),
                     "stored": {"binary": marker.hex(), "hex": marker.hex(),
                                "octets": len(marker)}},
    })

    # ...and that a value the pin refuses actually lands in it. U+0378 is
    # unassigned in every Unicode version so far and encodes cleanly as UTF-8,
    # so unlike a lone surrogate it can be carried as a text preimage.
    out.append({
        "id": f"blind-index/{idf_name}/unindexable-bucketed-b15",
        "description": "under on_unindexable=bucket, a value containing a code "
                       "point the pin does not define derives the reserved "
                       "marker instead of raising INVALID_ARGUMENT",
        "spec_ref": "§7.2, §7.5, §10.2; docs/09 §7.2",
        "assertion": "unindexable-bucket",
        "suite_id": suite_str(SUITE),
        "inputs": {
            "suite_id": suite_str(SUITE),
            "idf": idf_name,
            "idf_params": declared_cost(idf_name, salt_hex),
            "index_key": ik.hex(),
            "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
            "index_id": index_id,
            "context": ctx_json(ctx.for_index(index_id)),
            "normalize": NORMALIZER,
            "on_unindexable": "bucket",
            "plaintext_preimage": "a͸b@example.com",
            "unassigned_code_point": "U+0378",
            "truncate_bits": 15,
        },
        "expected": {"index": marker.hex(), "equals_marker": True,
                     "on_unindexable_refuse": "INVALID_ARGUMENT"},
    })

    # docs/09 §7.1 clause 5: bytes input is decoded as strict UTF-8, and a
    # decoding failure is INVALID_ARGUMENT. The two operands are the
    # generalized-UTF-8 encodings of U+D800 and U+DC00 -- the form a lone
    # surrogate takes in a language whose strings are bytes (Go) -- so these
    # pin, on every core's bytes path, the refusal the docs/14 §4 lone-surrogate
    # entry needs before a core without a surrogate-capable string type may
    # record it by representability (G26, #176). A vector pins the code only;
    # whether the two refusals are distinguishable stays a harness assertion.
    surrogate_bytes = {"high": bytes.fromhex("eda080"), "low": bytes.fromhex("edb080")}
    for which, seq in surrogate_bytes.items():
        preimage = b"a" + seq + b"b"
        try:
            preimage.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:  # pragma: no cover - a guard on this file, not on a core
            raise AssertionError(f"{preimage!r} decodes as UTF-8")
        out.append({
            "id": f"blind-index/{idf_name}/invalid-utf8-{which}-surrogate-b15",
            "description": f"bytes input carrying the generalized-UTF-8 encoding "
                           f"of a {which} surrogate ({seq.hex(' ').upper()}) is "
                           "refused with INVALID_ARGUMENT under "
                           "on_unindexable=refuse, never decoded with replacement",
            "spec_ref": "§7.1; docs/09 §7.1 clause 5; docs/14 §4",
            "assertion": "refuse",
            "suite_id": suite_str(SUITE),
            "inputs": {
                "suite_id": suite_str(SUITE),
                "idf": idf_name,
                "idf_params": declared_cost(idf_name, salt_hex),
                "index_key": ik.hex(),
                "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
                "index_id": index_id,
                "context": ctx_json(ctx.for_index(index_id)),
                "normalize": NORMALIZER,
                "on_unindexable": "refuse",
                # Hex, like reserved_preimage: not valid UTF-8, so no JSON
                # string could carry it.
                "preimage": preimage.hex(),
                "truncate_bits": 15,
            },
            "expected": {"refuse": "INVALID_ARGUMENT"},
        })
    assert surrogate_bytes["high"] != surrogate_bytes["low"]
    if idf_name == "argon2id":
        out.extend(_raised_cost_vectors(index_id, ctx, ik, salt_hex))
    return out


RAISED_T = ARGON2_TIME_COST + 1


def _raised_cost_vectors(index_id: str, ctx: FieldContext, ik: bytes,
                         salt_hex: str) -> list[dict]:
    """Two vectors at `t = 4`: the raised cost docs/issues/G02 asks for.

    Every other Argon2id vector is at the minima, which is exactly the
    configuration under which a core that hard-codes them -- or a harness
    that derives at its own default -- still passes. A vector off the minima
    is the only one that can tell the two apart across implementations, and
    the #108 review found the TypeScript harness deriving the reserved marker
    at its default with nothing to say so. One primitive vector, which earns
    a `#pipeline` companion through the public API, and one marker vector,
    the shape the omission was in.
    """
    cost = declared_cost("argon2id", salt_hex, time_cost=RAISED_T)
    preimage = "alice@example.com"
    normalized = normalize_nfc_casefold_v1(preimage)
    raw = idf_argon2id(ik, normalized, time_cost=RAISED_T)
    idx = truncate(raw, 15)
    marker = truncate(
        idf_argon2id(ik, UNINDEXABLE_PREIMAGE, time_cost=RAISED_T), 15)
    # A raised cost that derived the minima's bytes would assert nothing.
    assert raw != idf_argon2id(ik, normalized), "raised cost changed nothing"
    assert marker != truncate(idf_argon2id(ik, UNINDEXABLE_PREIMAGE), 15)
    return [
        {
            "id": f"blind-index/argon2id/raised-cost-t{RAISED_T}-b15",
            "description": f"argon2id index over {preimage!r} at "
                           f"time_cost={RAISED_T} (spec §7.3: a minimum a "
                           "deployment MAY raise), truncated to 15 bits",
            "spec_ref": "§7.2, §7.3, §7.4, §7.11",
            "suite_id": suite_str(SUITE),
            "idf": "argon2id",
            "idf_params": cost,
            "index_key": ik.hex(),
            "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
            "index_id": index_id,
            "context": ctx_json(ctx.for_index(index_id)),
            "normalize": NORMALIZER,
            "plaintext": normalized.hex(),
            "plaintext_preimage": preimage,
            "truncate_bits": 15,
            "expected": {
                "raw": raw.hex(),
                "index": idx.hex(),
                "stored": {"binary": idx.hex(), "hex": idx.hex(),
                           "octets": len(idx)},
            },
            "provisional_on": ["G2"],
        },
        {
            "id": f"blind-index/argon2id/unindexable-marker-t{RAISED_T}-b15",
            "description": "the docs/09 §7.2 reserved marker for a column "
                           f"declared at time_cost={RAISED_T}: the marker "
                           "derives at the column's cost like any other value",
            "spec_ref": "§7.2, §7.3, §7.5; docs/09 §7.2",
            "assertion": "unindexable-marker",
            "suite_id": suite_str(SUITE),
            "inputs": {
                "suite_id": suite_str(SUITE),
                "idf": "argon2id",
                "idf_params": cost,
                "index_key": ik.hex(),
                "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
                "index_id": index_id,
                "context": ctx_json(ctx.for_index(index_id)),
                "normalize": NORMALIZER,
                "reserved_preimage": UNINDEXABLE_PREIMAGE.hex(),
                "truncate_bits": 15,
            },
            "expected": {"index": marker.hex(),
                         "stored": {"binary": marker.hex(),
                                    "hex": marker.hex(),
                                    "octets": len(marker)}},
        },
    ]


SUITE_FF02 = 0xFF02   # registered (spec §4.2); its KDF is HKDF-SHA-512 too


def declared_suite_vector() -> dict:
    """spec §7.2 (#213): the index context carries the index's DECLARED suite.

    The inputs of `ascii-email-b15` with the declared suite moved to 0xFF02.
    Everything a write-suite-filled core would use is unchanged (the client
    writes under 0xFF01), so a core that fills the index context from the
    write suite derives the `ascii-email-b15` bytes and fails here. Index
    derivation uses only the suite's KDF, so this is derivable today although
    0xFF02's AEAD is not built.
    """
    from .kdf_family import generate_index_key
    ctx = FieldContext(suite_id=SUITE_FF02, table_uuid=I.TABLE_UUID,
                       column_uuid=I.COLUMN_UUID, purpose="encrypt",
                       tenant_id=I.TENANT_ID)
    index_id = "email-eq"
    ik = index_key(I.TENANT_INDEX_KEY, ctx, index_id)
    preimage, b_bits = "alice@example.com", 15
    normalized = normalize_nfc_casefold_v1(preimage)
    raw = idf_hmac(ik, normalized)
    idx = truncate(raw, b_bits)
    # Same index key as the kdf/ vector that pins the derivation context, and
    # a different index from the 0xFF01 one: the suite is the only variable.
    kdf = {v["id"]: v for v in generate_index_key()["vectors"]}
    assert ik.hex() == kdf["kdf/index-key/email-eq-suite-ff02"]["expected"]["index_key"]
    base_ik = index_key(I.TENANT_INDEX_KEY, FieldContext(
        suite_id=SUITE, table_uuid=I.TABLE_UUID, column_uuid=I.COLUMN_UUID,
        purpose="encrypt", tenant_id=I.TENANT_ID), index_id)
    assert ik != base_ik
    assert idx != truncate(idf_hmac(base_ik, normalized), b_bits), (
        "the 0xFF02 vector would not tell the two suites apart")
    return {
        "id": f"blind-index/hmac-sha512/ascii-email-suite-ff02-b{b_bits}",
        "description": "hmac-sha512 index over 'alice@example.com' truncated "
                       "to 15 bits, the inputs of ascii-email-b15 with the "
                       "index declared under suite 0xFF02 (spec §7.2, #213). "
                       "A core run through a client whose write suite is "
                       "0xFF01 and whose index is declared with suite 0xFF02 "
                       "MUST produce these bytes. A core that fills the index "
                       "context's suite_id from the write suite produces the "
                       "ascii-email-b15 bytes instead and fails",
        "spec_ref": "§7.2, §7.3, §7.4, §7.11",
        "suite_id": suite_str(SUITE_FF02),
        "idf": "hmac-sha512",
        "idf_params": {},
        "index_key": ik.hex(),
        "tenant_index_key": I.TENANT_INDEX_KEY.hex(),
        "index_id": index_id,
        "context": ctx_json(ctx.for_index(index_id)),
        "normalize": NORMALIZER,
        "plaintext": normalized.hex(),
        "plaintext_preimage": preimage,
        "truncate_bits": b_bits,
        "expected": {
            "raw": raw.hex(),
            "index": idx.hex(),
            "stored": {"binary": idx.hex(), "hex": idx.hex(),
                       "octets": len(idx)},
        },
    }


def generate_hmac() -> dict:
    return wrapper("blind-index", _vectors("email-eq", "hmac-sha512", idf_hmac)
                   + [declared_suite_vector()] + gate_vectors()
                   + declared_suite_declaration_vectors())


# Spec §7.6's default-deny gate (#211), as `"declaration"` vectors: the gate
# is a refusal at declaration time with no §9 code, the shape #210's
# identifier refusals use. They live in blind-index/ because §7.6 is a
# blind-index rule, where the identifier refusals sit in context/ because
# §6.1 is a context rule (docs/08 §4.3). And they live in this file only: the
# gate reads P, `skewed` and the override, never the IDF, so a copy in
# argon2id.json would count one requirement twice.
#
# Each refusal has an accepted twin that differs in one field, so a core that
# refused everything, or gated at <= 2^10, or ignored the override, fails one.
_GATE_LOW, _GATE_HIGH = (1 << 10) - 1, 1 << 20
_GATE_CASES = [
    # (slug, description, P, b, skewed, override, expect)
    ("gate-low-cardinality-refused",
     "P = 2^10 - 1 distinct values, below the §7.6 gate, no override: refused",
     _GATE_LOW, 6, False, None, "refused"),
    ("gate-at-threshold-accepted",
     "P = 2^10 distinct values, exactly the §7.6 gate, is not below it: "
     "accepted without an override",
     1 << 10, 6, False, None, "accepted"),
    ("gate-low-cardinality-override-accepted",
     "P = 2^10 - 1 with a recorded cardinality_override {reason, "
     "approved_by, date}: the gate is relieved, accepted",
     _GATE_LOW, 6, False, declaration.OVERRIDE, "accepted"),
    ("gate-override-incomplete-refused",
     "P = 2^10 - 1 with a cardinality_override whose approved_by is empty: "
     "not a reviewed override (§7.6), refused",
     _GATE_LOW, 6, False, {**declaration.OVERRIDE, "approved_by": ""},
     "refused"),
    ("gate-skewed-refused",
     "P = 2^20 but declared skewed, no override: refused by the §7.6 gate's "
     "second half",
     _GATE_HIGH, 16, True, None, "refused"),
    ("gate-skewed-override-accepted",
     "P = 2^20, declared skewed, with a recorded cardinality_override: the "
     "gate is relieved, accepted",
     _GATE_HIGH, 16, True, declaration.OVERRIDE, "accepted"),
]


# Spec §7.2's declared-suite rule (#213), as `"declaration"` vectors. Each is
# otherwise valid (P = 2^20, b = 16: inside the §7.4 band, clear of the §7.6
# gate), so the suite is the only thing wrong. The client under test has
# write suite and allow-list 0xFF01 only (the shape's top-level `suite_id`).
_DECLARED_SUITE_CASES = [
    # (slug, description, declared suite, expect)
    ("declared-suite-missing-refused",
     "the declaration names no suite_id, and the declared suite has no "
     "default (spec §7.2): refused, not filled in from the write suite",
     None, "refused"),
    ("declared-suite-unregistered-refused",
     "the declaration names suite 0x0001, reserved and unassigned in §4.2 and "
     "so not registered: refused",
     0x0001, "refused"),
    ("declared-suite-ff02-accepted",
     "the declaration names suite 0xFF02 on a client whose write suite and "
     "allow-list are 0xFF01 only: accepted, because the declared suite need "
     "not be the write suite nor on the allow-list (spec §7.2, §4.3). It "
     "fails a core that refuses a declared suite its client is not "
     "configured for",
     SUITE_FF02, "accepted"),
]


def declared_suite_declaration_vectors() -> list[dict]:
    return [
        declaration.vector(
            f"blind-index/hmac-sha512/{slug}",
            f"index declaration: {description} (configuration outcome, no §9 "
            "code)",
            "§7.2, §4.2, §4.3",
            declaration.Declaration(index_id="email-eq",
                                    projected_population=1 << 20,
                                    truncate_bits=16, suite_id=suite),
            expect,
            "§7.2 declared suite" if expect == "refused" else None)
        for slug, description, suite, expect in _DECLARED_SUITE_CASES
    ]


def gate_vectors() -> list[dict]:
    return [
        declaration.vector(
            f"blind-index/hmac-sha512/{slug}",
            f"index declaration: {description} (configuration outcome, no §9 "
            "code)",
            "§7.6",
            declaration.Declaration(index_id="email-eq",
                                    projected_population=p, truncate_bits=b,
                                    skewed=skewed,
                                    cardinality_override=override),
            expect, "§7.6 gate" if expect == "refused" else None)
        for slug, description, p, b, skewed, override, expect in _GATE_CASES
    ]


def generate_argon2id() -> dict:
    """Pinned since suite 0.6.0-provisional (docs/07 §7, 2026-08-31).

    Held out until then pending a project decision (docs/18 D-15), not a
    technical gap: the generator has checked its Argon2id primitive against
    libsodium's seven published known answers at every run since 2026-08-23,
    and the expected values did not move on promotion. What the hold-out did
    cost is visible in `declared_cost` above -- eight of these nineteen
    vectors were malformed and no harness could say so, because none ran them.

    The #108 review of the promotion added the two raised-cost vectors
    (`_raised_cost_vectors`): twenty-one vectors since, still at suite
    0.6.0-provisional, which had not been published.
    """
    return wrapper("blind-index", _vectors("ssn-eq", "argon2id", idf_argon2id))
