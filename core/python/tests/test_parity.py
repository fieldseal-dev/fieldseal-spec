"""Behaviour the pinned suite does not reach.

Two cores can pass the same 42 vectors and still disagree on every one of
these, because nothing in `vectors/` exercises a read mode, a second key
version, a reserved format version, or a hostile length (docs/18 §3, and the
2026-08-22 review). Each test here pins one line of `run_vectors.PINNED_DECISIONS`
or one clause the specification already settles, so that the declaration in
the conformance report is a statement about code that is actually tested.
"""

from __future__ import annotations

import array
import ctypes
import dataclasses
import mmap
import os
import sys
import warnings
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
os.environ.setdefault("FIELDSEAL_TEST_MODE", "1")

from fieldseal import (  # noqa: E402
    CardinalityOverride,
    FieldContext,
    Fieldseal,
    IndexDeclaration,
    blindindex,
    kdf,
    normalize,
    registry,
)
from fieldseal.blindindex import NORMALIZERS  # noqa: E402
from fieldseal.context import (  # noqa: E402
    canonical_context,
    index_derivation_context,
)
from fieldseal.envelope import (  # noqa: E402
    MAX_PLAINTEXT,
    MIN_ENVELOPE_LEN,
    EnvelopeHeader,
    is_ciphertext,
    recognize,
    serialize_header,
)
from fieldseal.errors import (  # noqa: E402
    CommitmentInvalid,
    ConfigurationError,
    ContextLengthExceeded,
    FieldsealError,
    FieldsealWarning,
    InvalidArgument,
    KeyUnavailable,
    LengthExceeded,
    ModeViolation,
    NotCiphertext,
    SuiteNotAllowed,
    SuiteProvisional,
    TagInvalid,
    UnknownFormatVersion,
)
from fieldseal.keyprovider import StaticKeyProvider  # noqa: E402
from fieldseal.testing import encrypt_with_materials  # noqa: E402

KEY_ID = bytes(range(16))
DEK = bytes(range(32))
INDEX_KEY = bytes(range(32, 64))
CTX = FieldContext(table_uuid=bytes(16), column_uuid=bytes(range(16)),
                   purpose="encrypt", tenant_id=b"t1")


def _decl(index_id: str = "email-eq", normalize: str = "nfc-casefold-v1",
          truncate_bits: int = 15, **kw) -> IndexDeclaration:
    d = dict(table_uuid=CTX.table_uuid, column_uuid=CTX.column_uuid,
             suite_id=0xFF01, index_id=index_id, idf="hmac-sha512", normalize=normalize,
             truncate_bits=truncate_bits,
             projected_population=2 ** (truncate_bits + 1))
    d.update(kw)
    return IndexDeclaration(**d)


def _client(read_mode: str = "strict", provider=None, **kw) -> Fieldseal:
    kw.setdefault("arm_provisional_suites", True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FieldsealWarning)
        return Fieldseal(
            key_provider=provider or StaticKeyProvider(KEY_ID, DEK, INDEX_KEY),
            allowed_suites={0xFF01}, write_suite=0xFF01, read_mode=read_mode,
            **kw)


class _VersionedProvider:
    """Several currently-valid DEK versions under one key_id, as a rotating
    production provider would have (spec §5.6). Preference order is the
    provider's; the core tries them in the order given."""

    def __init__(self, key_id: bytes, *deks: bytes) -> None:
        self.key_id, self.deks = key_id, list(deks)

    def encryption_key(self, ctx):
        return self.deks[0], self.key_id

    def index_key(self, ctx, version):
        return INDEX_KEY

    def decryption_keys(self, header: EnvelopeHeader):
        return self.deks if header.key_id == self.key_id else []


# -- spec §10.3: read modes on the decrypt path ---------------------------------

@pytest.mark.parametrize("junk", [b"", b"plain text", b"\x00" * 200,
                                  bytes([0x03]) + b"\xff\x01" + bytes(200)])
def test_strict_raises_not_ciphertext_on_non_envelope(junk):
    with pytest.raises(NotCiphertext):
        _client("strict").decrypt(junk, CTX)


@pytest.mark.parametrize("mode", ["permissive", "readonly"])
@pytest.mark.parametrize("junk", [b"", b"plain text", b"\x00" * 200])
def test_pass_through_modes_return_non_envelope_as_is(mode, junk):
    fs = _client(mode)
    assert fs.decrypt(junk, CTX) is junk
    assert fs.plaintext_reads == 1


@pytest.mark.parametrize("mode", ["permissive", "readonly"])
@pytest.mark.parametrize("junk", [bytearray(b"plain text"),
                                  memoryview(b"plain text")])
def test_pass_through_modes_return_other_bytes_likes_as_bytes(mode, junk):
    fs = _client(mode)
    assert fs.decrypt(junk, CTX) == b"plain text"
    assert fs.plaintext_reads == 1


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("operand", ["plain text", 42, -3, 1.5, None])
def test_decrypt_refuses_an_operand_that_is_not_bytes_in_every_mode(
        mode, operand):
    """#251: the pass-through coerced its operand with `bytes()`, so a str
    raised `TypeError`, -3 raised `ValueError`, and 42 came back as 42 zero
    bytes -- an int the size of a phone number allocates gigabytes. The
    refusal is the same in every mode, as `rotate`'s domain is (below)."""
    fs = _client(mode)
    with pytest.raises(InvalidArgument, match=type(operand).__name__):
        fs.decrypt(operand, CTX)
    assert fs.plaintext_reads == 0


@pytest.mark.parametrize("mode", ["permissive", "readonly"])
@pytest.mark.parametrize("field", ["tenant_id", "row_id"])
def test_pass_through_modes_pass_non_envelope_through_an_over_bound_context(
        mode, field):
    """Spec §6.1 (#43): in `permissive` and `readonly`, non-envelope input
    is passed through whatever the context holds, an over-bound field
    included. The vector `decrypt-pass-through-row-id-4097b-permissive`
    covers permissive only; this pins readonly too, for each field."""
    over = dataclasses.replace(CTX, **{field: b"x" * 4097})
    fs = _client(mode, provider=_Untouchable())
    assert fs.decrypt(b"123-45-6789", over) == b"123-45-6789"
    assert fs.plaintext_reads == 1


@pytest.mark.parametrize("mode", ["permissive", "readonly"])
def test_pass_through_modes_still_decrypt_real_envelopes(mode):
    blob = _client().encrypt(b"secret", CTX)
    fs = _client(mode)
    assert fs.decrypt(blob, CTX) == b"secret"
    assert fs.plaintext_reads == 0


@pytest.mark.parametrize("mode", ["permissive", "readonly"])
def test_pass_through_modes_warn_at_construction(mode):
    """Spec §10.3: implementations MUST warn when the mode is active."""
    with pytest.warns(FieldsealWarning, match=mode):
        Fieldseal(key_provider=StaticKeyProvider(KEY_ID, DEK, INDEX_KEY),
                  allowed_suites={0xFF01}, write_suite=0xFF01, read_mode=mode)


def test_strict_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error", FieldsealWarning)
        Fieldseal(key_provider=StaticKeyProvider(KEY_ID, DEK, INDEX_KEY),
                  allowed_suites={0xFF01}, write_suite=0xFF01)


@pytest.mark.parametrize("mode", ["strict", "permissive"])
def test_rotate_refuses_non_envelope_input_in_every_mode(mode):
    """spec §11.1 (G15 part B): `rotate` is ciphertext-to-ciphertext, so its
    domain does not widen in `permissive`. The §10.3 pass-through is a read
    behaviour and the decrypt inside `rotate` is not a read.

    The point of the parametrisation is that both modes give the same answer:
    an operation whose domain depended on the read mode would be a portability
    hazard no vector could adjudicate."""
    with pytest.raises(NotCiphertext):
        _client(mode).rotate(b"unmigrated", CTX)


def test_rotate_of_reserved_version_is_unknown_format_version():
    """Recognition (spec §3.4) distinguishes a future-format envelope from
    unmigrated plaintext, and `rotate` inherits that: a v2 envelope is not
    plaintext and must not be reported as such."""
    blob = bytes([0x02]) + _ff02_blob(MIN_ENVELOPE_LEN)[1:]
    with pytest.raises(UnknownFormatVersion):
        _client("permissive").rotate(blob, CTX)


def test_rotate_in_readonly_refuses_before_reading():
    """docs/09 §3.5: the mode gate runs before the decrypt, so even
    non-envelope input is refused rather than passed through."""
    with pytest.raises(ModeViolation):
        _client("readonly").rotate(b"anything", CTX)


# -- #254: an operand that is not bytes, on every operation that takes one ------
#
# Spec §11.1 types every operand as bytes, and `blind_index`'s as text too
# (docs/10 §4). Before #254 one such operand got four answers across four
# operations: INVALID_ARGUMENT from `decrypt` (#251), NOT_CIPHERTEXT from
# `rotate`, a raw `TypeError` from `encrypt`, and from `blind_index` an index
# of `bytes(42)` -- 42 NUL bytes -- with no error at all.

NOT_BYTES = ["plain text", 42, -3, 1.5, None]
NOT_TEXT_OR_BYTES = [42, -3, 1.5, None, ["a"]]


class _Untouchable:
    """Every refusal below is at the API boundary, before key acquisition
    (spec §9), so no call may reach the provider."""

    def encryption_key(self, ctx):
        raise AssertionError("provider consulted before the boundary")

    def decryption_keys(self, header):
        raise AssertionError("provider consulted before the boundary")

    def index_key(self, ctx, version):
        raise AssertionError("provider consulted before the boundary")


@pytest.mark.parametrize("mode", ["strict", "permissive"])
@pytest.mark.parametrize("operand", NOT_BYTES)
def test_encrypt_refuses_an_operand_that_is_not_bytes(mode, operand):
    """Was a raw `TypeError` -- `len()` of an int, or the AEAD refusing a
    str -- which is not a `FieldsealError` and carries no code."""
    fs = _client(mode, provider=_Untouchable())
    with pytest.raises(InvalidArgument,
                       match=f"encrypt takes bytes, not {type(operand).__name__}"):
        fs.encrypt(operand, CTX)


@pytest.mark.parametrize("mode", ["strict", "permissive"])
@pytest.mark.parametrize("operand", NOT_BYTES)
def test_rotate_refuses_an_operand_that_is_not_bytes(mode, operand):
    """Was NOT_CIPHERTEXT, so after #251 one operand carried two codes in
    this core: INVALID_ARGUMENT from `decrypt`, NOT_CIPHERTEXT from
    `rotate`. A value that is not bytes is not "not an envelope"; it is not
    an operand."""
    fs = _client(mode, provider=_Untouchable())
    with pytest.raises(InvalidArgument,
                       match=f"rotate takes bytes, not {type(operand).__name__}"):
        fs.rotate(operand, CTX)


@pytest.mark.parametrize("op", ["encrypt", "rotate"])
@pytest.mark.parametrize("operand", NOT_BYTES)
def test_readonly_refuses_a_write_before_looking_at_the_operand(op, operand):
    """docs/09 §3.5: the mode gate runs first, so readonly's answer does not
    depend on the operand."""
    fs = _client("readonly", provider=_Untouchable())
    with pytest.raises(ModeViolation):
        getattr(fs, op)(operand, CTX)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("operand", NOT_TEXT_OR_BYTES)
def test_blind_index_refuses_an_operand_that_is_neither_text_nor_bytes(
        mode, operand):
    """The serious row of #254: `blind_index(42)` returned the index of 42 NUL
    bytes, so an equality lookup computed from an int found nothing, or found
    the rows holding that many NULs. -3 raised a raw `ValueError`; 1.5 and
    None a raw `TypeError`."""
    fs = _client(mode, provider=_Untouchable(), indexes=[_decl()])
    with pytest.raises(InvalidArgument, match=(
            f"blind_index takes str or bytes, not {type(operand).__name__}")):
        fs.blind_index(operand, CTX.for_index("email-eq"))


def test_bucket_does_not_file_an_operand_that_is_neither_text_nor_bytes():
    """`on_unindexable="bucket"` catches the normalizer's INVALID_ARGUMENT and
    derives the column's reserved marker. An int is a caller's error, not a
    value the pin cannot define, so it must not land in the bucket."""
    fs = _client(indexes=[_decl(
        on_unindexable="bucket",
        unindexable_override=CardinalityOverride(
            reason="test", approved_by="tests", date="2026-10-05"))])
    ctx = CTX.for_index("email-eq")
    assert fs.blind_index("a\u0378b", ctx) == fs.unindexable_marker(ctx)
    with pytest.raises(InvalidArgument, match="not int"):
        fs.blind_index(42, ctx)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_blind_index_refuses_the_operand_after_resolving_the_declaration(mode):
    """docs/09 §3.3 leaves the operand step's position on `blind_index` to
    each core (`pinned_decisions.wrong-typed-operand`). This core's: after
    the index is resolved from `ctx.purpose`, and before key acquisition. So
    an int under a context that names no index is the context's refusal,
    under an undeclared index the declaration's, and only under a declared
    one the operand's."""
    fs = _client(mode, provider=_Untouchable(), indexes=[_decl()])
    with pytest.raises(InvalidArgument, match="requires ctx.purpose"):
        fs.blind_index(42, CTX)
    with pytest.raises(ConfigurationError, match="'undeclared'"):
        fs.blind_index(42, CTX.for_index("undeclared"))
    with pytest.raises(InvalidArgument,
                       match="blind_index takes str or bytes, not int"):
        fs.blind_index(42, CTX.for_index("email-eq"))


@pytest.mark.parametrize("normalizer", sorted(NORMALIZERS))
@pytest.mark.parametrize("operand", NOT_TEXT_OR_BYTES)
def test_normalize_refuses_an_operand_that_is_neither_text_nor_bytes(
        normalizer, operand):
    """The public `normalize` is the function `blind_index` uses, and an
    adapter re-verifies candidates with it (spec §7.5); it coerced with
    `bytes()` too."""
    with pytest.raises(InvalidArgument, match=type(operand).__name__):
        normalize(normalizer, operand)


def _released_view():
    mv = memoryview(b"secret")
    mv.release()
    return mv


# Bytes-typed and refused. The AEAD refused the first three with a raw
# `TypeError` or `BufferError` after the provider had been consulted, `len()`
# undercounts the 2-D one, and a normalizer indexed the wide one's
# machine-endian bytes with no error. The last two worked on `dev` where the
# operation could read them (the strided one too, in `decrypt`'s pass-through
# and `blind_index`); they are refused because the rule is the format, not the
# operation's tolerance, and `.cast("B")` or `bytes(...)` is the way through.
# Since #257 recognition refuses every one of these too, so `is_ciphertext`
# agrees with the operations rather than answering True for a value `decrypt`
# refuses.
UNUSABLE_VIEWS = {
    "wide-items": lambda: memoryview(array.array("I", [1, 2, 3])),
    "signed-bytes": lambda: memoryview(b"secret").cast("b"),
    "strided": lambda: memoryview(b"s_e_c_r_e_t")[::2],
    "two-dimensional": lambda: memoryview(b"secret").cast("B", [2, 3]),
    "ctypes-ubyte": lambda: memoryview((ctypes.c_ubyte * 6)(*b"secret")),
    "char": lambda: memoryview(b"secret").cast("c"),
}


@pytest.mark.parametrize("mode", ["strict", "permissive"])
@pytest.mark.parametrize("op", ["encrypt", "decrypt", "rotate"])
@pytest.mark.parametrize("view", sorted(UNUSABLE_VIEWS))
def test_a_memoryview_the_operation_cannot_use_is_refused(mode, op, view):
    fs = _client(mode, provider=_Untouchable())
    with pytest.raises(InvalidArgument, match=(
            f"{op} takes bytes, not a memoryview that is not a "
            "one-dimensional, contiguous view of format 'B'")):
        getattr(fs, op)(UNUSABLE_VIEWS[view](), CTX)
    assert fs.plaintext_reads == 0


@pytest.mark.parametrize("view", sorted(UNUSABLE_VIEWS))
def test_blind_index_refuses_a_memoryview_it_cannot_use(view):
    fs = _client(provider=_Untouchable(), indexes=[_decl()])
    with pytest.raises(InvalidArgument,
                       match="blind_index takes str or bytes, not a memoryview"):
        fs.blind_index(UNUSABLE_VIEWS[view](), CTX.for_index("email-eq"))


@pytest.mark.parametrize("op", ["encrypt", "decrypt", "rotate", "blind_index"])
def test_a_released_view_is_refused_and_named_as_released(op):
    """A released view was one-dimensional, contiguous and of format 'B'; the
    shape message would send its caller looking for the wrong fix."""
    fs = _client("permissive", provider=_Untouchable(), indexes=[_decl()])
    ctx = CTX.for_index("email-eq") if op == "blind_index" else CTX
    with pytest.raises(InvalidArgument, match="not a released memoryview$"):
        getattr(fs, op)(_released_view(), ctx)
    assert fs.plaintext_reads == 0


@pytest.mark.parametrize("view", sorted(UNUSABLE_VIEWS))
def test_a_refused_view_is_accepted_once_cast_or_copied(view):
    """The way through for a caller whose view is refused: `.cast("B")` where
    the view allows it, `bytes(...)` always."""
    mv = UNUSABLE_VIEWS[view]()
    fs = _client(indexes=[_decl()])
    blob = fs.encrypt(bytes(mv), CTX)
    assert fs.decrypt(blob, CTX) == bytes(mv)
    if mv.c_contiguous and mv.ndim == 1:
        assert fs.decrypt(fs.encrypt(mv.cast("B"), CTX), CTX) == bytes(mv)


# The issue's three views (ctypes' '<B', a strided view, and a wide `array`),
# plus the other three shapes in UNUSABLE_VIEWS, each carrying a *real*
# envelope's bytes. `bytes(...)` of each is still an envelope, so a False
# answer below is about the view's shape, not its content.
ENVELOPE_VIEWS = ("ctypes-ubyte", "strided", "wide-items", "signed-bytes",
                  "char", "two-dimensional")


def _envelope_in(view: str, blob: bytes) -> memoryview:
    if view == "ctypes-ubyte":
        return memoryview((ctypes.c_ubyte * len(blob))(*blob))
    if view == "strided":
        interleaved = bytes(x for b in blob for x in (b, 0))
        return memoryview(interleaved)[::2]
    if view == "wide-items":
        wide = array.array("I")
        wide.frombytes(blob + b"\0" * (-len(blob) % 4))
        return memoryview(wide)
    if view == "signed-bytes":
        return memoryview(blob).cast("b")
    if view == "char":
        return memoryview(blob).cast("c")
    if view == "two-dimensional":
        padded = blob + b"\0" * (len(blob) % 2)
        return memoryview(padded).cast("B", [2, len(padded) // 2])
    raise AssertionError(view)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("view", ENVELOPE_VIEWS)
def test_an_envelope_in_a_view_the_operations_refuse_is_not_ciphertext(
        mode, view):
    """#257: `is_ciphertext` used to answer True for the first three views
    while `decrypt` refused them. Recognition now shares the operations'
    predicate, and stays total."""
    blob = _client().encrypt(b"secret", CTX)
    refused = _envelope_in(view, blob)
    assert is_ciphertext(bytes(refused)) is True  # positive control
    assert recognize(refused) is None
    assert is_ciphertext(refused) is False
    assert _client(mode).is_ciphertext(refused) is False
    if mode != "readonly":
        with pytest.raises(InvalidArgument):
            _client(mode).decrypt(refused, CTX)


def test_recognition_and_the_operations_share_one_byte_predicate():
    """One definition of a usable byte view, so the split #257 found cannot
    silently return: the predicate is one function object, and every answer
    recognition gives is the predicate's own."""
    assert registry.is_byte_string is blindindex.is_byte_string
    blob = _client().encrypt(b"secret", CTX)
    fs = _client()
    operands: list[object] = [blob, bytearray(blob), memoryview(blob),
                              _released_view()]
    operands.extend(_envelope_in(view, blob) for view in ENVELOPE_VIEWS)
    for operand in operands:
        usable = registry.is_byte_string(operand)
        assert is_ciphertext(operand) is usable
        if usable:
            assert fs.decrypt(operand, CTX) == b"secret"
        else:
            with pytest.raises(InvalidArgument):
                fs.decrypt(operand, CTX)


class _HasDunderBytes:
    def __bytes__(self):
        return b"secret"


def _mmap_of_secret():
    m = mmap.mmap(-1, 6)
    m[:] = b"secret"
    return m


# Accepted on `dev` before #254 by `encrypt` (the first two) and `blind_index`
# (all three), and refused by `decrypt` since #251. A caller holding one wraps
# it: `memoryview(...)` over any of the first two is accepted.
NO_LONGER_ACCEPTED = {
    "array": lambda: array.array("B", b"secret"),
    "mmap": _mmap_of_secret,
    "__bytes__": _HasDunderBytes,
}


@pytest.mark.parametrize("op", ["encrypt", "decrypt", "rotate", "blind_index"])
@pytest.mark.parametrize("kind", sorted(NO_LONGER_ACCEPTED))
def test_other_buffer_types_are_refused_and_a_memoryview_over_them_is_not(
        op, kind):
    fs = _client(indexes=[_decl()])
    ctx = CTX.for_index("email-eq") if op == "blind_index" else CTX
    with pytest.raises(InvalidArgument, match="takes"):
        getattr(fs, op)(NO_LONGER_ACCEPTED[kind](), ctx)
    if kind == "__bytes__":
        return
    if op == "blind_index":
        assert (fs.blind_index(memoryview(NO_LONGER_ACCEPTED[kind]()), ctx)
                == fs.blind_index(b"secret", ctx))
    elif op == "encrypt":
        blob = fs.encrypt(memoryview(NO_LONGER_ACCEPTED[kind]()), CTX)
        assert fs.decrypt(blob, CTX) == b"secret"


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
def test_encrypt_and_rotate_still_take_any_bytes_like(wrap):
    fs = _client()
    blob = fs.encrypt(wrap(b"secret"), CTX)
    assert fs.decrypt(blob, CTX) == b"secret"
    assert fs.decrypt(fs.rotate(wrap(blob), CTX), CTX) == b"secret"


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
def test_blind_index_still_takes_any_bytes_like(wrap):
    fs = _client(indexes=[_decl()])
    ctx = CTX.for_index("email-eq")
    assert (fs.blind_index(wrap(b"Ada@Example.COM"), ctx)
            == fs.blind_index("Ada@Example.COM", ctx))


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("operand", NOT_BYTES + [b"", b"plain text",
                                                 _released_view()])
def test_client_is_ciphertext_stays_total(mode, operand):
    """Spec §3.4: the predicate is total, and the backfill asks it about
    exactly these values on a partially migrated column. It answers False,
    never raises, in every mode. A released view raised `ValueError` until
    #256's review round 2: recognition caught only `TypeError`."""
    assert _client(mode).is_ciphertext(operand) is False


# -- spec §3.4 / docs/09 §3.2: recognition precedes policy ----------------------

def _ff02_blob(length: int) -> bytes:
    return serialize_header(0xFF02, bytes(16), bytes(32)) + bytes(length - 51)


def test_registered_but_not_allowed_suite_is_suite_not_allowed():
    """The §3.4 decoupling case: recognition must succeed first."""
    blob = _ff02_blob(123)  # 0xFF02's fixed overhead: 51 + 24 + 16 + 32
    assert is_ciphertext(blob)
    for mode in ("strict", "permissive", "readonly"):
        with pytest.raises(SuiteNotAllowed):
            _client(mode).decrypt(blob, CTX)


def test_short_blob_under_a_disallowed_suite_is_not_ciphertext():
    """Per-suite minimum (docs/18 D-11): a 115-byte 0xFF02-tagged blob cannot
    be an envelope, so it is not ciphertext -- and that verdict comes before
    the allow-list is consulted, so it is NOT_CIPHERTEXT, never
    SUITE_NOT_ALLOWED."""
    blob = _ff02_blob(115)
    assert not is_ciphertext(blob)
    with pytest.raises(NotCiphertext):
        _client("strict").decrypt(blob, CTX)
    assert _client("permissive").decrypt(blob, CTX) is blob


def test_unregistered_suite_is_not_ciphertext_not_suite_not_allowed():
    """docs/08 §4.6: recognition, not authorization."""
    blob = serialize_header(0x00FF, bytes(16), bytes(32)) + bytes(100)
    assert not is_ciphertext(blob)
    with pytest.raises(NotCiphertext):
        _client("strict").decrypt(blob, CTX)
    assert _client("permissive").decrypt(blob, CTX) is blob


# -- docs/18 D-03: the reserved-known-future version set ------------------------

def _with_fmt_ver(v: int, length: int = 123) -> bytes:
    return bytes([v]) + b"\xff\x01" + bytes(length - 3)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_reserved_future_version_raises_in_every_mode(mode):
    with pytest.raises(UnknownFormatVersion):
        _client(mode).decrypt(_with_fmt_ver(0x02), CTX)
    # ...but it is not *recognized* ciphertext (spec §3.4).
    assert not is_ciphertext(_with_fmt_ver(0x02))


def test_reserved_future_version_at_implausible_length_is_not_ciphertext():
    short = _with_fmt_ver(0x02, MIN_ENVELOPE_LEN - 1)
    with pytest.raises(NotCiphertext):
        _client("strict").decrypt(short, CTX)
    assert _client("permissive").decrypt(short, CTX) is short


@pytest.mark.parametrize("v", [0x00, 0x03, 0x7f, 0x80, 0xff])
def test_other_version_bytes_are_not_ciphertext(v):
    blob = _with_fmt_ver(v)
    with pytest.raises(NotCiphertext):
        _client("strict").decrypt(blob, CTX)
    assert _client("permissive").decrypt(blob, CTX) is blob
    assert not is_ciphertext(blob)


# -- spec §8: every currently-valid version is a candidate ----------------------

def test_no_candidate_is_key_unavailable():
    blob = _client().encrypt(b"secret", CTX)
    other = StaticKeyProvider(bytes(range(16, 32)), DEK, INDEX_KEY)
    with pytest.raises(KeyUnavailable) as e:
        _client(provider=other).decrypt(blob, CTX)
    assert KEY_ID.hex() in str(e.value)


def test_later_candidate_is_tried_after_an_earlier_commitment_fails():
    writer = _client(provider=_VersionedProvider(KEY_ID, DEK))
    blob = writer.encrypt(b"secret", CTX)
    rotated = _VersionedProvider(KEY_ID, bytes(32), b"\x01" * 32, DEK)
    assert _client(provider=rotated).decrypt(blob, CTX) == b"secret"


def test_no_candidate_commits_is_commitment_invalid():
    blob = _client().encrypt(b"secret", CTX)
    wrong = _VersionedProvider(KEY_ID, bytes(32), b"\x01" * 32)
    with pytest.raises(CommitmentInvalid):
        _client(provider=wrong).decrypt(blob, CTX)


# -- docs/09 §3.2 step 6-7: commitment, then open --------------------------------

def _flip(blob: bytes, index: int) -> bytes:
    b = bytearray(blob)
    b[index] ^= 0x01
    return bytes(b)


def test_ciphertext_or_tag_damage_after_a_verified_commitment_is_tag_invalid():
    blob = _client().encrypt(b"payload", CTX)
    n = len(blob)
    for i in (63, n - 32 - 16, n - 33):  # ciphertext, tag[0], tag[-1]
        with pytest.raises(TagInvalid):
            _client().decrypt(_flip(blob, i), CTX)


def test_commitment_damage_is_commitment_invalid():
    blob = _client().encrypt(b"payload", CTX)
    with pytest.raises(CommitmentInvalid):
        _client().decrypt(_flip(blob, len(blob) - 1), CTX)


def test_msg_seed_damage_is_commitment_invalid():
    """A different seed derives a different record key, whose commitment
    cannot match -- so this surfaces before the AEAD (docs/08 §4.6 lists the
    outcome as G5-dependent; this is the pin)."""
    blob = _client().encrypt(b"payload", CTX)
    with pytest.raises(CommitmentInvalid):
        _client().decrypt(_flip(blob, 30), CTX)


def test_wrong_context_is_commitment_invalid_never_aad_mismatch():
    """pinned_decisions.aad-mismatch: under §6.3 dual binding a wrong context
    is a wrong record key, indistinguishable from key confusion (G5)."""
    blob = _client().encrypt(b"payload", CTX)
    for other in (
        FieldContext(bytes(16), bytes(range(16)), tenant_id=b"t2"),
        FieldContext(bytes(16), bytes(range(16)), tenant_id=b"t1",
                     row_id=b"r"),
        FieldContext(bytes(16), bytes(16), tenant_id=b"t1"),
        FieldContext(bytes(16), bytes(range(16))),
    ):
        with pytest.raises(CommitmentInvalid):
            _client().decrypt(blob, other)


def test_decrypt_uses_the_header_suite_not_the_write_suite():
    """docs/09 §3.2 step 4: the context's suite_id comes from the parsed
    header. With one performable suite the observable consequence is that the
    header's suite must be allow-listed on its own merits."""
    blob = _client().encrypt(b"x", CTX)
    assert blob[1:3] == b"\xff\x01"
    assert _client().decrypt(blob, CTX) == b"x"


# -- spec §3.5 and the API boundary order (docs/18 D-04) -------------------------

def test_oversize_plaintext_is_refused_before_the_provider():
    class Loud:
        def encryption_key(self, ctx):
            raise AssertionError("provider consulted before the boundary")

        def decryption_keys(self, header):
            raise AssertionError("provider consulted before the boundary")

    fs = _client(provider=Loud())
    with pytest.raises(LengthExceeded):
        fs.encrypt(bytes(MAX_PLAINTEXT + 1), CTX)
    blob = mmap.mmap(-1, 111 + MAX_PLAINTEXT + 1)
    mv = memoryview(blob)
    try:
        blob[:51] = serialize_header(0xFF01, KEY_ID, bytes(32))
        with pytest.raises(LengthExceeded):
            fs.decrypt(mv, CTX)
    finally:
        mv.release()
        blob.close()


def test_exact_bound_is_accepted_by_the_boundary():
    """2^31 - 1 passes the check; whether the AEAD can take it is a platform
    question the spec exempts. Only the boundary is asserted here."""
    class Stop(Exception):
        pass

    class Halt:
        def encryption_key(self, ctx):
            raise Stop

    with pytest.raises(Stop):
        _client(provider=Halt()).encrypt(bytes(MAX_PLAINTEXT), CTX)


def test_boundary_order_mode_then_provisional_then_length_then_context():
    big = bytes(MAX_PLAINTEXT + 1)
    index_ctx = CTX.for_index("email-eq")
    with pytest.raises(ModeViolation):
        _client("readonly", arm_provisional_suites=False).encrypt(big, index_ctx)
    with pytest.raises(SuiteProvisional):
        _client("strict", arm_provisional_suites=False).encrypt(big, index_ctx)
    with pytest.raises(LengthExceeded):
        _client("strict").encrypt(big, index_ctx)
    with pytest.raises(InvalidArgument, match="purpose"):
        _client("strict").encrypt(b"x", index_ctx)


@pytest.mark.parametrize("op", ["encrypt", "rotate"])
def test_boundary_order_puts_the_operand_after_the_configuration(op):
    """#254: an operand that is not bytes is refused after the two refusals
    that follow from configuration and before anything that reads the
    operand's length or its context."""
    index_ctx = CTX.for_index("email-eq")
    call = lambda fs: getattr(fs, op)(42, index_ctx)  # noqa: E731
    with pytest.raises(ModeViolation):
        call(_client("readonly", arm_provisional_suites=False))
    with pytest.raises(SuiteProvisional):
        call(_client("strict", arm_provisional_suites=False))
    with pytest.raises(InvalidArgument, match=f"{op} takes bytes"):
        call(_client("strict"))


def test_rotate_checks_the_context_before_recognition():
    """`rotate` runs the same boundary as `encrypt`, so a non-envelope
    operand under an index context is the context's refusal, not
    NOT_CIPHERTEXT. Not new in #254; pinned because the boundary now takes
    the operand."""
    with pytest.raises(InvalidArgument, match="purpose"):
        _client().rotate(b"x", CTX.for_index("email-eq"))
    with pytest.raises(NotCiphertext):
        _client().rotate(b"x", CTX)


# -- #279 and #338: where `decrypt` refuses a bad field context ------------------
#
# docs/09 §3.2's pipeline has no context step, and where `decrypt` validates the
# context is G5's question at Gate 0b (#254 decision note §4). #338 added one
# step on the project owner's decision not to wait: a context that is not a
# FieldContext is refused where `decrypt` first reads it, after the allow-list
# and before key acquisition. G5 can still move it. Everything else here is
# measured, not chosen, so that `pinned_decisions.decrypt-order` states a
# measurement, not a reading.


class _CountingProvider(StaticKeyProvider):
    """Counts `decryption_keys` calls: key acquisition, on the decrypt path."""

    def __init__(self, key_id: bytes, tenant_dek: bytes,
                 tenant_index_key: bytes) -> None:
        super().__init__(key_id, tenant_dek, tenant_index_key)
        self.decryption_key_calls = 0

    def decryption_keys(self, header: EnvelopeHeader):
        self.decryption_key_calls += 1
        return super().decryption_keys(header)


@pytest.mark.parametrize("build", [
    lambda: FieldContext(table_uuid=bytes(15), column_uuid=bytes(16)),
    lambda: FieldContext(table_uuid=bytes(16), column_uuid=bytes(17)),
    lambda: FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                         purpose="decrypt"),
    lambda: FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                         purpose="index:Upper"),
    lambda: FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                         purpose="index:" + "a" * 33),
    lambda: CTX.for_index("not an id"),
    lambda: CTX.for_index(""),
], ids=["table-uuid-15", "column-uuid-17", "purpose-decrypt",
        "purpose-index-uppercase", "purpose-index-too-long",
        "for-index-space", "for-index-empty"])
def test_a_malformed_field_context_is_refused_at_construction(build):
    """#279 (a): a context whose UUIDs are not 16 long or whose purpose is
    outside the spec §6.1 grammar cannot be built. `for_index` and
    `dataclasses.replace` re-run the same check; only bypassing the frozen
    dataclass (`object.__setattr__`) evades it, which is not a supported
    path. The check is of length and grammar, not of type: a mistyped
    context does build (the next test)."""
    with pytest.raises(ConfigurationError):
        build()


# #338: every member's type, refused at construction. A wrong length was
# refused there already; a wrong type built and failed later, raw.
MISTYPED_MEMBERS = [
    ("table_uuid", "a" * 16), ("table_uuid", None), ("table_uuid", 16),
    ("column_uuid", list(range(16))),
    ("column_uuid", memoryview(bytes(32)).cast("H")),
    ("column_uuid", memoryview(bytes(16)).cast("c")),
    ("column_uuid", memoryview(bytes(16)).cast("B", (4, 4))),
    ("column_uuid", _released_view()),
    ("tenant_id", "tenant"), ("tenant_id", 7),
    ("row_id", 5), ("row_id", "row-7"),
    ("purpose", b"encrypt"), ("purpose", None),
    ("purpose", memoryview(b"encrypt")),
]
_MISTYPED_IDS = ["str-table-uuid", "none-table-uuid", "int-table-uuid",
                 "list-column-uuid", "wide-view-column-uuid",
                 "char-view-column-uuid", "2d-view-column-uuid",
                 "released-view-column-uuid",
                 "str-tenant-id", "int-tenant-id", "int-row-id",
                 "str-row-id", "bytes-purpose", "none-purpose",
                 "view-purpose"]


@pytest.mark.parametrize("field, value", MISTYPED_MEMBERS, ids=_MISTYPED_IDS)
def test_a_mistyped_field_context_is_refused_at_construction(field, value):
    """#338: `__post_init__` checks each member's type before its length or
    grammar: the UUIDs are bytes (`registry.is_byte_string`), `tenant_id`
    and `row_id` are bytes or None, `purpose` is a str. A wrong type is
    CONFIGURATION_ERROR, the code a wrong length already gets, whether the
    context is spelled directly or reached through `dataclasses.replace`.
    Until #338 a 16-character `str` UUID, a non-bytes `tenant_id` or
    `row_id` built, and failed on a valid envelope at the first candidate's
    record-key derivation as a raw TypeError, after one `decryption_keys`
    call."""
    kw = dict(table_uuid=CTX.table_uuid, column_uuid=CTX.column_uuid,
              tenant_id=CTX.tenant_id)
    kw[field] = value
    # The type's message, not the length's: a mutation that let a view of
    # the wrong shape through to the length check would otherwise still
    # match (#345 review). The view cases are 16 bytes long, so only the
    # type check can refuse them.
    expected = f"{field} must be (bytes|str)"
    with pytest.raises(ConfigurationError, match=expected):
        FieldContext(**kw)
    with pytest.raises(ConfigurationError, match=expected):
        dataclasses.replace(CTX, **{field: value})


@pytest.mark.parametrize("field, value, says", [
    ("column_uuid", _released_view(), "not a released memoryview"),
    ("column_uuid", memoryview(bytes(16)).cast("c"),
     "not a memoryview that is not a one-dimensional"),
    ("purpose", memoryview(b"encrypt"), "purpose must be str, not memoryview "),
], ids=["released-view", "char-view", "view-purpose"])
def test_a_mistyped_member_is_named_by_what_is_wrong_with_it(field, value,
                                                             says):
    """#345 review: a released view is named as released, as the operations
    name it (`registry.describe_operand`), and `purpose`, which takes no
    view at all, names the type rather than a view's shape."""
    with pytest.raises(ConfigurationError, match=says):
        dataclasses.replace(CTX, **{field: value})


@pytest.mark.parametrize("wrap", [bytearray, memoryview])
def test_a_bytes_like_member_is_kept_as_an_immutable_copy(wrap):
    """#338: a context accepts the bytes-like types every byte operand does
    (`registry.is_byte_string`) and keeps `bytes`, so a member checked at
    construction cannot be resized afterwards, and the context stays
    hashable and equal to its `bytes` spelling."""
    table = bytearray(CTX.table_uuid)
    ctx = FieldContext(table_uuid=wrap(table), column_uuid=wrap(
        bytearray(CTX.column_uuid)), tenant_id=wrap(bytearray(b"t1")),
        row_id=wrap(bytearray(b"r")))
    assert all(type(getattr(ctx, f)) is bytes
               for f in ("table_uuid", "column_uuid", "tenant_id", "row_id"))
    if wrap is bytearray:
        table.extend(b"!")
    assert len(ctx.table_uuid) == 16
    assert hash(ctx) == hash(dataclasses.replace(CTX, row_id=b"r"))
    blob = _client().encrypt(b"secret", ctx)
    assert _client().decrypt(blob, dataclasses.replace(CTX, row_id=b"r")) \
        == b"secret"


NOT_A_CONTEXT = [None, "ctx", {"table_uuid": bytes(16)}, (bytes(16),) * 2]
_NOT_A_CONTEXT_IDS = ["none", "str", "dict", "tuple"]


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("ctx", NOT_A_CONTEXT, ids=_NOT_A_CONTEXT_IDS)
def test_decrypt_refuses_a_missing_context_before_key_acquisition(mode, ctx):
    """#338, and this core's context step on `decrypt` (#279; G5 decides
    the position at Gate 0b): a context that is not a `FieldContext`,
    `None` included, on a valid, allow-listed envelope is INVALID_ARGUMENT
    in every read mode, with no `decryption_keys` call -- where `decrypt`
    first reads the context. Until #338 it was a raw AttributeError (or
    TypeError) from that same read."""
    blob = _client().encrypt(b"secret", CTX)
    provider = _CountingProvider(KEY_ID, DEK, INDEX_KEY)
    with pytest.raises(InvalidArgument, match="decrypt takes a FieldContext"):
        _client(mode, provider=provider).decrypt(blob, ctx)
    assert provider.decryption_key_calls == 0


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_decrypt_reaches_a_missing_context_only_after_the_earlier_steps(mode):
    """#338's context step, the position: the operand, recognition, the
    decrypt-side LENGTH_EXCEEDED and the allow-list each answer before a
    missing context, and key acquisition comes after it, so KEY_UNAVAILABLE
    does not. The same position the Java core declares for a null context
    (docs/27 §4); TypeScript checks the context first (docs/11 §4)."""
    fs = _client(mode, provider=_Untouchable())
    with pytest.raises(InvalidArgument, match="decrypt takes bytes"):
        fs.decrypt(42, None)
    junk = b"plain text"
    if mode == "strict":
        with pytest.raises(NotCiphertext):
            fs.decrypt(junk, None)
    else:
        assert fs.decrypt(junk, None) is junk
    with pytest.raises(UnknownFormatVersion):
        fs.decrypt(_with_fmt_ver(0x02), None)
    with pytest.raises(SuiteNotAllowed):
        fs.decrypt(_ff02_blob(123), None)
    buf = mmap.mmap(-1, 111 + MAX_PLAINTEXT + 1)
    mv = memoryview(buf)
    try:
        buf[:51] = serialize_header(0xFF01, KEY_ID, bytes(32))
        with pytest.raises(LengthExceeded):
            fs.decrypt(mv, None)
    finally:
        mv.release()
        buf.close()
    blob = _client().encrypt(b"secret", CTX)
    with pytest.raises(InvalidArgument, match="decrypt takes a FieldContext"):
        fs.decrypt(blob, None)


@pytest.mark.parametrize("mode", ["strict", "permissive"])
@pytest.mark.parametrize("op", ["encrypt", "rotate"])
@pytest.mark.parametrize("ctx", NOT_A_CONTEXT, ids=_NOT_A_CONTEXT_IDS)
def test_a_write_refuses_a_missing_context_last_at_the_boundary(mode, op, ctx):
    """#338: `encrypt` and `rotate` refuse a context that is not a
    `FieldContext` with INVALID_ARGUMENT, with no key acquisition, as the
    last boundary step -- after MODE_VIOLATION, SUITE_PROVISIONAL, the
    operand and LENGTH_EXCEEDED (`api-boundary-order`), where the index
    purpose was already refused. readonly refuses either before looking."""
    blob = _client().encrypt(b"secret", CTX)
    operand = b"x" if op == "encrypt" else blob
    call = lambda fs, v=operand: getattr(fs, op)(v, ctx)  # noqa: E731
    with pytest.raises(InvalidArgument, match=f"{op} takes a FieldContext"):
        call(_client(mode, provider=_Untouchable()))
    with pytest.raises(ModeViolation):
        call(_client("readonly", provider=_Untouchable()))
    with pytest.raises(SuiteProvisional):
        call(_client(mode, provider=_Untouchable(),
                     arm_provisional_suites=False))
    with pytest.raises(InvalidArgument, match=f"{op} takes bytes"):
        call(_client(mode, provider=_Untouchable()), 42)
    if op == "encrypt":
        with pytest.raises(LengthExceeded):
            call(_client(mode, provider=_Untouchable()),
                 bytes(MAX_PLAINTEXT + 1))


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("op", ["blind_index", "unindexable_marker"])
@pytest.mark.parametrize("ctx", NOT_A_CONTEXT, ids=_NOT_A_CONTEXT_IDS)
def test_an_index_operation_refuses_a_missing_context_first(mode, op, ctx):
    """#338: `blind_index` and `unindexable_marker` refuse a context that is
    not a `FieldContext` with INVALID_ARGUMENT, in every mode (an index is
    not a write), with no key acquisition. It is their first step: the
    declaration is resolved from the context, and `blind_index` refuses its
    operand after the declaration
    (`test_blind_index_refuses_the_operand_after_resolving_the_declaration`),
    so a bad operand under a missing context is the context's refusal."""
    fs = _client(mode, provider=_Untouchable(), indexes=[_decl()])
    args = (("alice@example.com",) if op == "blind_index" else ())
    with pytest.raises(InvalidArgument, match=f"{op} takes a FieldContext"):
        getattr(fs, op)(*args, ctx)
    if op == "blind_index":
        with pytest.raises(InvalidArgument, match="takes a FieldContext"):
            fs.blind_index(42, ctx)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_decrypt_refuses_an_index_context_at_record_key_derivation(mode):
    """#279 (b), measured: an index-purpose context, which builds, passed to
    `decrypt` with a valid envelope is CONFIGURATION_ERROR, not the
    COMMITMENT_INVALID #279 guessed. Nothing on the decrypt path checks the
    context; `kdf.record_key` refuses any purpose but "encrypt" (spec §5.3)
    at the first candidate's derivation -- after recognition, the allow-list
    and key acquisition, before any commitment is compared. In every mode:
    the operand is an envelope, so the pass-through is not in play."""
    blob = _client().encrypt(b"secret", CTX)
    provider = _CountingProvider(KEY_ID, DEK, INDEX_KEY)
    with pytest.raises(ConfigurationError,
                       match=r"record_key requires purpose='encrypt'"):
        _client(mode, provider=provider).decrypt(
            blob, CTX.for_index("email-eq"))
    assert provider.decryption_key_calls == 1
    # The same context, spelled directly rather than through `for_index`.
    direct = FieldContext(table_uuid=CTX.table_uuid,
                          column_uuid=CTX.column_uuid,
                          purpose="index:email-eq", tenant_id=CTX.tenant_id)
    with pytest.raises(ConfigurationError):
        _client(mode).decrypt(blob, direct)


def test_decrypt_reaches_the_index_context_only_after_the_earlier_steps():
    """#279 (b), the position: every earlier decrypt step answers first, so
    the context is not checked before recognition, the allow-list or
    KEY_UNAVAILABLE."""
    index_ctx = CTX.for_index("email-eq")
    with pytest.raises(UnknownFormatVersion):
        _client().decrypt(_with_fmt_ver(0x02), index_ctx)
    with pytest.raises(SuiteNotAllowed):
        _client().decrypt(_ff02_blob(123), index_ctx)
    blob = _client().encrypt(b"secret", CTX)
    other = StaticKeyProvider(bytes(range(16, 32)), DEK, INDEX_KEY)
    with pytest.raises(KeyUnavailable):
        _client(provider=other).decrypt(blob, index_ctx)


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
@pytest.mark.parametrize("operand", [42, None, "plain text"])
def test_decrypt_refuses_the_operand_before_reading_the_context(mode, operand):
    """#279 (c), and where `wrong-typed-operand` places the operand step on
    decrypt: this core has no earlier context step, so the operand comes
    first. A non-bytes operand under an index context is the operand's
    INVALID_ARGUMENT, in every mode, with no key acquisition."""
    fs = _client(mode, provider=_Untouchable())
    with pytest.raises(InvalidArgument, match="decrypt takes bytes"):
        fs.decrypt(operand, CTX.for_index("email-eq"))
    assert fs.plaintext_reads == 0


@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_a_non_envelope_under_an_index_context_is_recognised_not_refused(mode):
    """#279 (c): bytes that are not an envelope under an index context get
    recognition's answer -- NOT_CIPHERTEXT in strict, returned as-is in
    permissive and readonly -- and the context is never read."""
    fs = _client(mode, provider=_Untouchable())
    junk = b"plain text"
    if mode == "strict":
        with pytest.raises(NotCiphertext):
            fs.decrypt(junk, CTX.for_index("email-eq"))
        assert fs.plaintext_reads == 0
    else:
        assert fs.decrypt(junk, CTX.for_index("email-eq")) is junk
        assert fs.plaintext_reads == 1


# -- G14 (#43): the spec §6.1 context length bound -------------------------------
#
# `tenant_id` and `row_id` are each at most 4,096 bytes. A longer one is
# CONTEXT_LENGTH_EXCEEDED from every value operation, at the API boundary,
# before any key acquisition. This core refuses in the operations, at their
# first read of the context (`api._require_context`), not at FieldContext
# construction (docs/10 §4): an over-bound context builds.

CONTEXT_FIELDS = ["tenant_id", "row_id"]
VALUE_OPS = ["encrypt", "decrypt", "rotate", "blind_index",
             "unindexable_marker"]
# A fill byte no message would carry by chance, so that a message holding the
# identifier's bytes is caught (spec §9).
_FILL = b"Q"


def _sized(field: str, n: int, base: FieldContext = CTX) -> FieldContext:
    return dataclasses.replace(base, **{field: _FILL * n})


def _call(fs: Fieldseal, op: str, ctx: FieldContext, blob: bytes) -> object:
    """Run `op` the way a caller would: an index operation gets
    `ctx.for_index(...)`, which keeps `row_id` (spec §7.2's drop is the
    derivation's), so the caller's `row_id` is still on it."""
    if op == "encrypt":
        return fs.encrypt(b"secret", ctx)
    if op in ("decrypt", "rotate"):
        return getattr(fs, op)(blob, ctx)
    ictx = ctx.for_index("email-eq")
    if op == "blind_index":
        return fs.blind_index("alice@example.com", ictx)
    return fs.unindexable_marker(ictx)


def test_an_over_bound_context_still_builds():
    """The choice docs/09 §3.2 offers a binding: refuse at construction or
    in the operations. This one refuses in the operations, so an over-bound
    context builds, `for_index` and `dataclasses.replace` included."""
    ctx = FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                       tenant_id=_FILL * 4097, row_id=_FILL * 70_000)
    assert len(ctx.for_index("email-eq").tenant_id or b"") == 4097
    assert len(ctx.for_index("email-eq").row_id or b"") == 70_000
    assert len(_sized("row_id", 4097).row_id or b"") == 4097


# readonly refuses a write with MODE_VIOLATION before any of this.
_MODES_FOR = [(op, mode) for op in VALUE_OPS
              for mode in ("strict", "permissive", "readonly")
              if not (mode == "readonly" and op in ("encrypt", "rotate"))]


@pytest.mark.parametrize("field", CONTEXT_FIELDS)
@pytest.mark.parametrize("op, mode", _MODES_FOR)
def test_an_over_bound_context_field_is_refused_before_key_acquisition(
        mode, op, field):
    """G14: a 4,097-byte `tenant_id` or `row_id` is CONTEXT_LENGTH_EXCEEDED
    from every operation, in every read mode where the operation runs at all,
    with no `KeyProvider` call (`_Untouchable` raises on any). `decrypt` and
    `rotate` get a valid envelope written under a valid context, so the
    refusal is the caller's context's, not the stored value's.
    `blind_index` and `unindexable_marker` refuse an over-bound `row_id`
    although spec §7.2 drops it: the check is on the caller's context."""
    blob = _client().encrypt(b"secret", CTX)
    fs = _client(mode, provider=_Untouchable(), indexes=[_decl()])
    with pytest.raises(ContextLengthExceeded) as ei:
        _call(fs, op, _sized(field, 4097), blob)
    assert ei.value.code == "CONTEXT_LENGTH_EXCEEDED"
    message = str(ei.value)
    assert field in message and "4097" in message and "4096" in message
    assert "QQQQQQQQ" not in message and (_FILL * 8).hex() not in message


@pytest.mark.parametrize("op", VALUE_OPS)
def test_far_over_bound_and_both_fields_are_refused_too(op):
    """The bound is a ceiling, not a band: 70,000 bytes (the Java core's old
    LargeContextTest size) and both fields over at once are refused the same
    way, `tenant_id` named first."""
    blob = _client().encrypt(b"secret", CTX)
    fs = _client(provider=_Untouchable(), indexes=[_decl()])
    with pytest.raises(ContextLengthExceeded, match="row_id is 70000 bytes"):
        _call(fs, op, _sized("row_id", 70_000), blob)
    both = _sized("row_id", 4097, _sized("tenant_id", 4097))
    with pytest.raises(ContextLengthExceeded, match="tenant_id"):
        _call(fs, op, both, blob)


class _Recorder(StaticKeyProvider):
    """Records every context the core hands to key acquisition."""

    def __init__(self) -> None:
        super().__init__(KEY_ID, DEK, INDEX_KEY)
        self.seen: list[FieldContext] = []

    def encryption_key(self, ctx):
        self.seen.append(ctx)
        return super().encryption_key(ctx)

    def index_key(self, ctx, version):
        self.seen.append(ctx)
        return super().index_key(ctx, version)


@pytest.mark.parametrize("fields", [("tenant_id",), ("row_id",),
                                    ("tenant_id", "row_id")],
                         ids=["tenant_id", "row_id", "both"])
def test_a_context_field_at_exactly_the_bound_is_accepted(fields):
    """G14: every length up to and including 4,096 is accepted, each field
    independently and both at once (spec §6.1). The 4,096-byte value reaches
    key acquisition whole, an encrypt/decrypt and a rotate/decrypt round trip
    succeed, and an index is derived (row_id dropped, spec §7.2) -- with a
    32-character index-id too, the 8,313-byte maximum `canonical_context`."""
    ctx = CTX
    for f in fields:
        ctx = _sized(f, 4096, ctx)
    rec = _Recorder()
    long_id = "a" * 32
    fs = _client(provider=rec, indexes=[_decl(), _decl(index_id=long_id)])
    blob = fs.encrypt(b"secret", ctx)
    assert fs.decrypt(blob, ctx) == b"secret"
    assert fs.decrypt(fs.rotate(blob, ctx), ctx) == b"secret"
    for f in fields:
        assert getattr(rec.seen[0], f) == _FILL * 4096
    for index_id in ("email-eq", long_id):
        ictx = ctx.for_index(index_id)
        rowless = dataclasses.replace(ictx, row_id=None)
        assert (fs.blind_index("alice@example.com", ictx)
                == fs.blind_index("alice@example.com", rowless))
        assert fs.unindexable_marker(ictx) == fs.unindexable_marker(rowless)
    # The 8,313-byte maximum of spec §6.1 is only reached with both fields.
    if len(fields) == 2:
        top = dataclasses.replace(ctx, row_id=_FILL * 4096,
                                  purpose=f"index:{long_id}").with_suite(0xFF01)
        assert len(canonical_context(top)) == 8313


@pytest.mark.parametrize("field", CONTEXT_FIELDS)
def test_one_byte_over_differs_from_the_bound_only_by_the_refusal(field):
    """4,096 encrypts and 4,097 is refused on the same client: the bound is
    `>`, not `>=`, and an envelope written at the bound decrypts under its own
    context but not under that context with one byte more."""
    fs = _client(indexes=[_decl()])
    at = _sized(field, 4096)
    blob = fs.encrypt(b"secret", at)
    with pytest.raises(ContextLengthExceeded):
        fs.decrypt(blob, _sized(field, 4097))
    assert fs.decrypt(blob, at) == b"secret"


def test_for_index_retargets_the_purpose_and_keeps_row_id():
    """`for_index` changes `purpose` and nothing else (owner's review of
    #382): the §7.2 `row_id` drop is the index derivation's, so the §6.1
    bound is checked on the `row_id` the caller passed, as the Java and
    TypeScript cores check it."""
    ctx = dataclasses.replace(CTX, row_id=b"row-7", suite_id=0xFF01)
    ictx = ctx.for_index("email-eq")
    assert ictx.purpose == "index:email-eq"
    assert ictx == dataclasses.replace(ctx, purpose="index:email-eq")
    assert ictx.row_id == b"row-7"


@pytest.mark.parametrize("op", ["blind_index", "unindexable_marker"])
@pytest.mark.parametrize("mode", ["strict", "permissive", "readonly"])
def test_an_over_bound_row_id_through_for_index_is_refused(op, mode):
    """G14 through the documented call: `ctx.for_index(...)` on a context
    with a 4,097-byte `row_id` is CONTEXT_LENGTH_EXCEEDED from `blind_index`
    and `unindexable_marker`, with no `KeyProvider` call. Before the review
    fix `for_index` dropped `row_id`, and this returned an index."""
    calls: list[str] = []

    class _Counting(_Untouchable):
        def index_key(self, ctx, version):
            calls.append("index_key")
            return super().index_key(ctx, version)

    fs = _client(mode, provider=_Counting(), indexes=[_decl()])
    ictx = _sized("row_id", 4097).for_index("email-eq")
    assert len(ictx.row_id or b"") == 4097
    with pytest.raises(ContextLengthExceeded, match="row_id is 4097 bytes"):
        if op == "blind_index":
            fs.blind_index("alice@example.com", ictx)
        else:
            fs.unindexable_marker(ictx)
    assert calls == []


def test_a_row_id_at_the_bound_through_for_index_is_dropped_from_the_index():
    """Spec §7.2 after the review fix: a 4,096-byte `row_id` passes the §6.1
    check on `for_index`'s context, then the derivation drops it, so the
    index and the marker equal those of the same context with `row_id=None`,
    and the provider is handed the row-less context. `kdf.index_key` drops it
    too, whatever context it is handed."""
    rec = _Recorder()
    fs = _client(provider=rec, indexes=[_decl()])
    with_row = _sized("row_id", 4096).for_index("email-eq")
    rowless = CTX.for_index("email-eq")
    assert rowless.row_id is None and len(with_row.row_id or b"") == 4096
    assert (fs.blind_index("alice@example.com", with_row)
            == fs.blind_index("alice@example.com", rowless))
    assert fs.unindexable_marker(with_row) == fs.unindexable_marker(rowless)
    assert rec.seen and all(c.row_id is None for c in rec.seen)
    assert (kdf.index_key(INDEX_KEY, with_row.with_suite(0xFF01), "email-eq")
            == kdf.index_key(INDEX_KEY, rowless.with_suite(0xFF01),
                             "email-eq"))
    assert canonical_context(index_derivation_context(
        with_row.with_suite(0xFF01), "email-eq")) == canonical_context(
            rowless.with_suite(0xFF01))


@pytest.mark.parametrize("field", CONTEXT_FIELDS)
def test_where_this_core_refuses_an_over_bound_context(field):
    """`pinned_decisions.api-boundary-order`, measured. The spec leaves the
    refusal's order among the boundary refusals, and on `decrypt` against
    recognition and the allow-list, free (spec §9, docs/09 §3.2); this is
    this core's. encrypt/rotate: after MODE_VIOLATION, SUITE_PROVISIONAL,
    the operand and LENGTH_EXCEEDED, before the purpose check. decrypt: at
    its one context step, after the operand, recognition (a non-envelope is
    NOT_CIPHERTEXT or passed through), UNKNOWN_FORMAT_VERSION, the
    decrypt-side LENGTH_EXCEEDED and SUITE_NOT_ALLOWED. blind_index and
    unindexable_marker: first, before the purpose names an index, before the
    index's declaration is looked up, and before the operand."""
    over = _sized(field, 4097)
    index_over = over.for_index("email-eq")
    blob = _client().encrypt(b"secret", CTX)

    def fs(mode="strict", **kw):
        return _client(mode, provider=_Untouchable(), **kw)

    for op, operand in (("encrypt", b"x"), ("rotate", blob)):
        call = getattr
        with pytest.raises(ModeViolation):
            call(fs("readonly"), op)(operand, over)
        with pytest.raises(SuiteProvisional):
            call(fs(arm_provisional_suites=False), op)(operand, over)
        with pytest.raises(InvalidArgument, match="takes bytes"):
            call(fs(), op)(42, over)
        with pytest.raises(ContextLengthExceeded):
            call(fs(), op)(operand, index_over)
    with pytest.raises(LengthExceeded):
        fs().encrypt(bytes(MAX_PLAINTEXT + 1), over)

    with pytest.raises(InvalidArgument, match="decrypt takes bytes"):
        fs().decrypt(42, over)
    with pytest.raises(NotCiphertext):
        fs().decrypt(b"plain text", over)
    assert fs("permissive").decrypt(b"plain text", over) == b"plain text"
    with pytest.raises(UnknownFormatVersion):
        fs().decrypt(_with_fmt_ver(0x02), over)
    with pytest.raises(SuiteNotAllowed):
        fs().decrypt(_ff02_blob(123), over)
    buf = mmap.mmap(-1, 111 + MAX_PLAINTEXT + 1)
    mv = memoryview(buf)
    try:
        buf[:51] = serialize_header(0xFF01, KEY_ID, bytes(32))
        with pytest.raises(LengthExceeded):
            fs().decrypt(mv, over)
    finally:
        mv.release()
        buf.close()
    with pytest.raises(ContextLengthExceeded):
        fs().decrypt(blob, index_over)

    for target in (over, index_over, over.for_index("undeclared")):
        with pytest.raises(ContextLengthExceeded):
            fs().blind_index(42, target)
        with pytest.raises(ContextLengthExceeded):
            fs().unindexable_marker(target)


def test_the_testing_seam_refuses_an_over_bound_context():
    """docs/08 §6: the seam runs the production boundary, this check
    included, so a harness cannot write an envelope the client refuses."""
    with pytest.raises(ContextLengthExceeded):
        encrypt_with_materials(_client(provider=_Untouchable()), b"x",
                               _sized("tenant_id", 4097), bytes(32),
                               bytes(12))


def test_testing_seam_runs_the_same_boundary(monkeypatch):
    """docs/08 §6: the full production pipeline except the entropy draws --
    the gates included. A seam that skipped them would let a harness certify
    gates that do not work."""
    monkeypatch.delenv("FIELDSEAL_ARM_PROVISIONAL_SUITES", raising=False)
    seed, nonce = bytes(32), bytes(12)
    with pytest.raises(ModeViolation):
        encrypt_with_materials(_client("readonly"), b"x", CTX, seed, nonce)
    with pytest.raises(SuiteProvisional):
        encrypt_with_materials(_client(arm_provisional_suites=False), b"x",
                               CTX, seed, nonce)
    with pytest.raises(LengthExceeded):
        encrypt_with_materials(_client(), bytes(MAX_PLAINTEXT + 1), CTX,
                               seed, nonce)
    with pytest.raises(InvalidArgument, match="encrypt takes bytes, not int"):
        encrypt_with_materials(_client(), 42, CTX, seed, nonce)
    out = encrypt_with_materials(_client(), b"x", CTX, seed, nonce)
    assert _client().decrypt(out, CTX) == b"x"


# -- blind indexes: normalizers are portability surface (docs/09 §7) ------------

def test_bytes_in_equals_text_in_for_the_text_normalizer():
    fs = _client(indexes=[_decl()])
    ctx = CTX.for_index("email-eq")
    assert (fs.blind_index("Alice@Example.com", ctx)
            == fs.blind_index(b"Alice@Example.com", ctx)
            == fs.blind_index("alice@example.com", ctx))


def test_blind_index_drops_the_callers_row_id():
    """Spec §7.2: one value has one index key across rows. The client drops
    row_id before key acquisition as well as inside the derivation; the
    derivation's drop masks a missing client drop in the output, so the
    provider's view is what observes it (#191 review)."""
    seen = []

    class _Recording(StaticKeyProvider):
        def index_key(self, ctx, version):
            seen.append(ctx)
            return super().index_key(ctx, version)

    fs = _client(provider=_Recording(KEY_ID, DEK, INDEX_KEY), indexes=[_decl()])
    rowless = CTX.for_index("email-eq")
    with_row = FieldContext(table_uuid=rowless.table_uuid,
                            column_uuid=rowless.column_uuid,
                            purpose=rowless.purpose,
                            tenant_id=rowless.tenant_id, row_id=b"row-42")
    assert (fs.blind_index("alice@example.com", with_row)
            == fs.blind_index("alice@example.com", rowless))
    assert seen and all(c.row_id is None for c in seen)


def test_invalid_utf8_is_refused_not_folded():
    """Replacement characters would map distinct invalid inputs onto one index
    value (docs/18 D-10(d))."""
    fs = _client(indexes=[_decl()])
    with pytest.raises(InvalidArgument):
        fs.blind_index(b"\xff\xfe", CTX.for_index("email-eq"))


def test_identity_and_digits_only_normalizers():
    """`digits-only-v1` strips to exactly what `identity` would see for the
    same digits. Asserted on the normalizers themselves: two declarations on
    one column need distinct index-ids, and the index key is derived from the
    index-id (spec §7.2), so the same preimage under two declarations no
    longer produces the same index value -- by design."""
    assert (NORMALIZERS["digits-only-v1"]("123-45-6789")
            == NORMALIZERS["identity"](b"123456789") == b"123456789")
    fs = _client(indexes=[_decl("ssn-digits", "digits-only-v1", 16),
                          _decl("ssn-raw", "identity", 16)])
    assert fs.blind_index("123-45-6789", CTX.for_index("ssn-digits"))
    # identity never decodes, so invalid UTF-8 is fine there.
    assert fs.blind_index(b"\xff\xfe", CTX.for_index("ssn-raw"))


def test_unknown_idf_or_normalizer_fails_closed():
    """docs/09 §3.3 step 2: refused where the index is declared, so a column
    the spec cannot express never reaches a key derivation."""
    with pytest.raises(ConfigurationError):
        _client(indexes=[_decl(idf="md5")])
    with pytest.raises(ConfigurationError):
        # the unversioned name
        _client(indexes=[_decl(normalize="nfc-casefold")])
    with pytest.raises(ConfigurationError):
        _client(indexes=[_decl(truncate_bits=0)])


def test_index_derivation_never_sees_the_dek():
    class Strict:
        def encryption_key(self, ctx):
            raise AssertionError("an index derivation asked for the DEK")

        def index_key(self, ctx, version):
            assert ctx.purpose == "index:email-eq" and ctx.row_id is None
            assert version == 1
            return INDEX_KEY

        def decryption_keys(self, header):
            return []

    fs = _client(provider=Strict(), indexes=[_decl()])
    ctx = FieldContext(bytes(16), bytes(range(16)), tenant_id=b"t1",
                       row_id=b"row-7")
    assert fs.blind_index("a", ctx.for_index("email-eq"))


# -- totality (docs/08 §4.6 first row; docs/18 D-02) ------------------------------

_operands = st.binary(max_size=400).flatmap(
    lambda b: st.sampled_from([b, bytearray(b), memoryview(b)]))


@settings(max_examples=300, deadline=None)
@given(_operands)
def test_decrypt_is_total_over_bytes_like_operands(blob):
    fs = _client("strict")
    try:
        fs.decrypt(blob, CTX)
    except FieldsealError:
        pass
    assert is_ciphertext(blob) in (True, False)


@settings(max_examples=300, deadline=None)
@given(_operands)
def test_pass_through_is_total_and_identity_shaped(blob):
    out = _client("permissive").decrypt(blob, CTX)
    assert isinstance(out, bytes)
    if not is_ciphertext(blob):
        assert out == bytes(blob)


@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview])
def test_every_prefix_of_a_valid_envelope_is_a_typed_error(wrap):
    blob = _client().encrypt(b"payload", CTX)
    fs = _client("strict")
    for cut in range(len(blob)):
        with pytest.raises(FieldsealError):
            fs.decrypt(wrap(blob[:cut]), CTX)
    assert fs.decrypt(wrap(blob), CTX) == b"payload"


@pytest.mark.parametrize("value", [None, 0, 1.5, "", "str", [], {}, object(),
                                   memoryview(bytearray(range(8))).cast("B"),
                                   memoryview(b"\x01\xff\x01" * 40)[::2],
                                   _released_view()])
def test_is_ciphertext_is_total_over_non_bytes_too(value):
    assert is_ciphertext(value) in (True, False)


def test_recognition_is_total_over_a_released_view():
    """`recognize` states it is total, and `is_ciphertext` inherits that; a
    released view raised `ValueError` from both until #256's review round 2."""
    assert recognize(_released_view()) is None
