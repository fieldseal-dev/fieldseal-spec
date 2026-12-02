"""FieldContext, canonical_context and AAD (spec §6.1, §6.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from .errors import ConfigurationError, ContextLengthExceeded
from .registry import describe_operand, is_byte_string

PRESENCE_TENANT_ID = 0x01
PRESENCE_ROW_ID = 0x02

# Spec §6.1 (G14): `tenant_id` and `row_id`, when present, are each at most
# this many bytes. With a 32-character index-id that puts the longest
# `canonical_context` at 121 + 4,096 + 4,096 = 8,313 bytes.
MAX_CONTEXT_FIELD_LEN = 4096

_PURPOSE_RE = re.compile(r"\A(encrypt|index:[a-z0-9-]{1,32})\Z")


def _u64be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def _lv(value: bytes) -> bytes:
    return _u64be(len(value)) + value


@dataclass(frozen=True, slots=True)
class FieldContext:
    table_uuid: bytes
    column_uuid: bytes
    purpose: str = "encrypt"
    tenant_id: bytes | None = None
    row_id: bytes | None = None
    # Filled by the core, never by the caller (docs/09 §3.2 step 4): the write
    # suite on encrypt, the parsed header's suite on decrypt.
    suite_id: int | None = None

    def __post_init__(self) -> None:
        # Types first (#338): `len()` alone let a 16-character `str` UUID
        # through, and a `str` `tenant_id` was not looked at, so a mistyped
        # context built and failed later inside canonical encoding with a raw
        # TypeError that no caller catching FieldsealError would see.
        for name, optional in (("table_uuid", False), ("column_uuid", False),
                               ("tenant_id", True), ("row_id", True)):
            value = getattr(self, name)
            if value is None and optional:
                continue
            if not is_byte_string(value):
                raise ConfigurationError(
                    f"{name} must be bytes{' or None' if optional else ''}, "
                    f"not {describe_operand(value)} (spec §6.1)")
            # Kept as an immutable copy: a bytearray checked here could be
            # resized afterwards, and a context is hashed and compared.
            if not isinstance(value, bytes):
                object.__setattr__(self, name, bytes(value))
        if not isinstance(self.purpose, str):
            raise ConfigurationError(
                f"purpose must be str, not {type(self.purpose).__name__} "
                "(spec §6.1)")
        if len(self.table_uuid) != 16:
            raise ConfigurationError("table_uuid must be 16 bytes (spec §6.1)")
        if len(self.column_uuid) != 16:
            raise ConfigurationError("column_uuid must be 16 bytes (spec §6.1)")
        if not _PURPOSE_RE.match(self.purpose):
            raise ConfigurationError(
                f"purpose {self.purpose!r} is outside the §6.1 grammar")

    def with_suite(self, suite_id: int) -> "FieldContext":
        return replace(self, suite_id=suite_id)

    def for_index(self, index_id: str) -> "FieldContext":
        """Retarget `purpose` to `index:<index_id>` and keep everything else,
        `row_id` included.

        The caller's `row_id` stays on the context so that `blind_index` and
        `unindexable_marker` check it against the spec §6.1 bound (G14)
        exactly as the caller passed it. The index derivation then drops it
        (spec §7.2, `index_derivation_context`): an index spans rows, so
        binding one to a row would make every lookup miss. A context with a
        `row_id` therefore derives the same index value as the same context
        without one."""
        return replace(self, purpose=f"index:{index_id}")

    @property
    def index_id(self) -> str | None:
        """The index-id this context names, or None for any other purpose.

        `__post_init__` has already checked `purpose` against the §6.1
        grammar, so anything carrying the prefix carries a well-formed id."""
        prefix = "index:"
        if not self.purpose.startswith(prefix):
            return None
        return self.purpose[len(prefix):]

    @property
    def presence(self) -> int:
        bits = 0
        if self.tenant_id is not None:
            bits |= PRESENCE_TENANT_ID
        if self.row_id is not None:
            bits |= PRESENCE_ROW_ID
        return bits


def check_context_lengths(ctx: FieldContext) -> None:
    """Spec §6.1, §9 (G14): refuse a `tenant_id` or `row_id` over
    `MAX_CONTEXT_FIELD_LEN` with CONTEXT_LENGTH_EXCEEDED.

    Not checked in `FieldContext.__post_init__`, which spec §6.1 would
    allow: the operations refuse instead, so an over-bound context still
    builds and every operation answers it with the §9 code rather than
    construction answering it with the non-§9 CONFIGURATION_ERROR, or with a
    code no other construction-time failure carries. The operations call
    this on the caller's context before anything else reads it for key
    acquisition -- on `blind_index`, before the §7.2 derivation drops
    `row_id` (`index_derivation_context`).

    The message names the field, its length and the bound. Never the bytes
    (spec §9)."""
    for name in ("tenant_id", "row_id"):
        value = getattr(ctx, name)
        if value is not None and len(value) > MAX_CONTEXT_FIELD_LEN:
            raise ContextLengthExceeded(
                f"{name} is {len(value)} bytes, over the "
                f"{MAX_CONTEXT_FIELD_LEN}-byte bound (spec §6.1)")


def index_derivation_context(ctx: FieldContext,
                             index_id: str) -> FieldContext:
    """Spec §7.2: the context an index key is derived under -- the field's
    with `purpose` retargeted to `index:<index_id>` and `row_id` dropped.

    The one place the drop is made. `FieldContext.for_index` keeps `row_id`,
    so the §6.1 length check sees the caller's; this is what the key
    acquisition and `kdf.index_key` read after it."""
    return replace(ctx, purpose=f"index:{index_id}", row_id=None)


def canonical_context(ctx: FieldContext) -> bytes:
    """Spec §6.2. An absent optional field contributes nothing at all; a
    present one contributes its length prefix even at zero length. That is what
    keeps `tenant_id=None` and `tenant_id=b""` distinct."""
    if ctx.suite_id is None:
        raise ConfigurationError(
            "suite_id is unset; the core fills it, callers must not")
    out = bytearray()
    out.append(ctx.presence)
    out += _lv(ctx.suite_id.to_bytes(2, "big"))
    out += _lv(ctx.table_uuid)
    out += _lv(ctx.column_uuid)
    if ctx.tenant_id is not None:
        out += _lv(ctx.tenant_id)
    if ctx.row_id is not None:
        out += _lv(ctx.row_id)
    out += _lv(ctx.purpose.encode("ascii"))
    return bytes(out)


def aad(fmt_ver: int, key_id: bytes, msg_seed: bytes,
        ctx: FieldContext) -> bytes:
    """Spec §6.2. The envelope-bound fields enter here and nowhere else."""
    return (_lv(bytes([fmt_ver])) + _lv(key_id) + _lv(msg_seed)
            + canonical_context(ctx))
