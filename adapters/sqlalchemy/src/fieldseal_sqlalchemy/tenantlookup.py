"""The likely cause, in the error of a lookup that met another tenant's row
(`docs/31` §3.2, #556).

A `tenant_bound` column's index is derived under the tenant, but it is only
`truncate_bits` long (spec §7.4), so another tenant's row can hold the same
index value. The database returns it, and it cannot be decrypted under the
tenant in scope: `COMMITMENT_INVALID`, or `KEY_UNAVAILABLE` where the provider
has not loaded that tenant's keys. Neither message says what to do about it.

The row is not skipped. A damaged row, or one whose key is not loaded, can
raise the same two errors, and skipping would turn it into "not found". For the
same reason the hint is conditional: it blames another tenant's row only for a
query without the filter, and names what else it can be. The failing row may
also be a related one, loaded with the row the lookup matched.

Two halves, because neither knows enough alone. `ColumnBinding.decrypt` knows
that a *stored value of a tenant-bound column* failed to decrypt
(`note_tenant_bound_read`); the session listener knows that a tenant-bound
lookup chose the rows (`naming_the_tenant_filter`). Only both together get the
hint, so a missing key while the lookup itself is being derived does not.

It covers the lookups the listener verifies. Under `fieldseal_candidates` the
rows are decrypted as the caller fetches them, after the listener has
returned, and the core's message stands alone.
"""

from __future__ import annotations

import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from fieldseal.errors import CommitmentInvalid, FieldsealError, KeyUnavailable

# The last error noted, beside the object and not on it: a key provider can
# raise one stored error every time, and a mark on it would outlive the read.
# Weakly, so that the error's frames, and the values in them, are not kept.
_noted: ContextVar[weakref.ref[FieldsealError] | None] = ContextVar(
    "fieldseal_tenant_bound_read", default=None)

_LOOKUP = " -- raised by a query that looks up a tenant-bound column. "
_ROW = (
    "another tenant's row: its blind-index value can equal the one looked up "
    "by chance (spec §7.4), and it cannot be decrypted under the tenant in "
    "scope. Add the filter if it is missing, as in `.where(P.email == value, "
    "P.tenant_id == tenant)`. "
    "A related row loaded with it can be another tenant's too, and needs its "
    "own filter. If every table the query reads is filtered, "
)
_HINTS: dict[type[FieldsealError], str] = {
    CommitmentInvalid: (
        _LOOKUP + "If that query does not filter on your own plaintext tenant "
        "column, the likely cause is " + _ROW + "the row is damaged or was "
        "written under another key (docs/31 §3.2)."
    ),
    KeyUnavailable: (
        _LOOKUP + "Either a key of the tenant in scope is not available, or "
        "that query does not filter on your own plaintext tenant column and "
        "met " + _ROW + "it is the key, or a damaged row (docs/31 §3.2)."
    ),
}


def note_tenant_bound_read(error: FieldsealError) -> None:
    """Record that `error` came from decrypting a tenant-bound column."""
    _noted.set(weakref.ref(error))


def _with_hint(error: FieldsealError, hint: str) -> FieldsealError:
    """A copy of `error` that says `hint` after its message.

    A copy, because the object may not be ours to change: a key provider can
    raise one stored error every time, and the next read that raises it need
    not be a lookup.
    """
    cls = type(error)
    named = cls.__new__(cls, *error.args)
    named.__dict__.update(error.__dict__)
    message = str(error.args[0]) if error.args else ""
    named.args = (message + hint, *error.args[1:])
    return named.with_traceback(error.__traceback__)


@contextmanager
def naming_the_tenant_filter(tenant_lookup: bool) -> Iterator[None]:
    """Add the hint to a noted error raised inside, if `tenant_lookup`.

    The error that goes on has the core's type, code, traceback and cause.
    """
    _noted.set(None)
    try:
        yield
    except (CommitmentInvalid, KeyUnavailable) as e:
        noted = _noted.get()
        # A lookup inside this one raises its own copy, which was not noted.
        if not tenant_lookup or noted is None or noted() is not e:
            raise
        hint = _HINTS[
            KeyUnavailable if isinstance(e, KeyUnavailable) else CommitmentInvalid]
        named = _with_hint(e, hint)
        if e.__cause__ is None and e.__context__ and not e.__suppress_context__:
            # `e` is printed first, with what it came from.
            raise named  # noqa: B904
        raise named from e.__cause__
