"""The likely cause, in the error of a lookup that met another tenant's row
(`docs/31` §3.2, #556).

A `tenant_bound` column's index is derived under the tenant, but it is only
`truncate_bits` long (spec §7.4), so another tenant's row can hold the same
index value. The database returns it, and it cannot be decrypted under the
tenant in scope: `COMMITMENT_INVALID`, or `KEY_UNAVAILABLE` where the provider
has not loaded that tenant's keys. Neither message says what to do about it.

The row is not skipped. A damaged row, or one whose key is not loaded, raises
the same two errors, and skipping would turn it into "not found".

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

from collections.abc import Iterator
from contextlib import contextmanager

from fieldseal.errors import CommitmentInvalid, FieldsealError, KeyUnavailable

_NOTED = "_fieldseal_tenant_bound_read"

HINT = (
    " -- raised while decrypting a row that a lookup on a tenant-bound column "
    "matched. The likely cause is another tenant's row: its blind-index value "
    "can equal the one looked up by chance (spec §7.4), and it cannot be "
    "decrypted under the tenant in scope. Filter on your own plaintext tenant "
    "column in the same query, as in `.where(P.email == value, P.tenant_id == "
    "tenant)`. If the query already does, the row is damaged or its key is "
    "not available, which look the same from here (docs/31 §3.2)."
)


def note_tenant_bound_read(error: FieldsealError) -> None:
    """Record that `error` came from decrypting a tenant-bound column."""
    setattr(error, _NOTED, True)


@contextmanager
def naming_the_tenant_filter(tenant_lookup: bool) -> Iterator[None]:
    """Add the hint to a noted error raised inside, if `tenant_lookup`.

    The same exception goes on, so its type, code and traceback are the
    core's.
    """
    try:
        yield
    except (CommitmentInvalid, KeyUnavailable) as e:
        if tenant_lookup and getattr(e, _NOTED, False):
            message = str(e.args[0]) if e.args else ""
            if HINT not in message:
                e.args = (message + HINT, *e.args[1:])
        raise
