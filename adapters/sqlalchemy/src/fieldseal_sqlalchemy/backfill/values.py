"""One value's work under its own row's tenant, and the code its failure is
recorded under (PROCEDURE §5.5, §7.4)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import nullcontext
from typing import TypeVar

from fieldseal import Fieldseal
from fieldseal.errors import FieldsealError, KeyUnavailable

from .. import codec
from ..binding import ColumnBinding, IndexBinding
from ..context import tenant_scope
from ..errors import FieldsealNotSupported, FieldsealUnindexable
from .catalog import tenant_bytes
from .rows import Row

_T = TypeVar("_T")

#: PROCEDURE §7.4: the codes a core error may be recorded under.
_CORE_CODES = frozenset({
    "KEY_UNAVAILABLE", "SUITE_NOT_ALLOWED", "AAD_MISMATCH", "TAG_INVALID",
    "COMMITMENT_INVALID", "UNKNOWN_FORMAT_VERSION", "NOT_CIPHERTEXT",
    "LENGTH_EXCEEDED", "SUITE_PROVISIONAL", "MODE_VIOLATION",
    "CONTEXT_LENGTH_EXCEEDED", "INVALID_ARGUMENT",
})


class Refused(Exception):
    """One value's failure, by its PROCEDURE §7.4 code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def error_code(e: Exception) -> str:
    """PROCEDURE §7.4. Only ever a code: a message can carry a value."""
    if isinstance(e, FieldsealUnindexable):
        return "INVALID_ARGUMENT"
    if isinstance(e, FieldsealNotSupported):
        return "RENDERING_REFUSED"
    if isinstance(e, FieldsealError) and e.code in _CORE_CODES:
        return str(e.code)
    return "INTERNAL"


def work_on(client: Fieldseal, b: ColumnBinding, row: Row,
            tenant_kind: str | None, indexes: Sequence[IndexBinding],
            work: Callable[[], _T]) -> _T:
    """`work()` for one value of `row`'s column `b`, or `Refused`.

    The tenant is the row's own, from the row's own column (§5.5). One the
    process has bound is never used: carried over from elsewhere, it is a
    guess (§6.3).

    `indexes` are those whose key `work` needs besides the column's. A cached
    key ages out, or uses up its budget, during a long run, so a missing one
    is warmed once and `work` tried once more (`docs/31` §12.7).
    """
    tenant = None
    if b.tenant_bound:
        tenant = tenant_bytes(tenant_kind or "", row.tenant)
        if tenant is None:
            raise Refused("CONTEXT_UNAVAILABLE")
    try:
        with nullcontext() if tenant is None else tenant_scope(tenant):
            try:
                return work()
            except KeyUnavailable:
                _warm(client, b, indexes)
                return work()
    except Refused:
        raise
    except Exception as e:  # noqa: BLE001 - a value failure, by its code
        raise Refused(error_code(e)) from None


def _warm(client: Fieldseal, b: ColumnBinding,
          indexes: Sequence[IndexBinding]) -> None:
    """Fetch the column's data key and each index's key, under the tenant
    bound now. Whatever the key service raises, the key is what is missing."""
    ctx = b.context()
    try:
        client.warm_blocking(
            [ctx, *(ctx.for_index(i.index_id) for i in indexes)])
    except Exception:  # noqa: BLE001 - a value failure, by its code
        raise Refused("KEY_UNAVAILABLE") from None


def derive(b: ColumnBinding, index: IndexBinding, stored: bytes) -> bytes:
    """The index value of a stored envelope: the adapter's own read, then the
    derivation its write path makes from the same rendering (§13.3)."""
    value = b.decrypt(stored)
    return index.derive(b._operand(value, codec.render(b.kind, value)),
                        b.context())
