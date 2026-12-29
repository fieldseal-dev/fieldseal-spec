"""The contexts to warm before the first read or write (`docs/31` §7).

Under a provider that fetches its keys from a key service, the core's
`EnvelopeKeyProvider` for one, nothing in the value path may call that service
(spec §11.2): a key that is not in the cache is `KEY_UNAVAILABLE`. The
application warms the client first, and `contexts()` says with what.
"""

from __future__ import annotations

from collections.abc import Iterable

from fieldseal import FieldContext
from sqlalchemy import MetaData

from .binding import ColumnBinding
from .context import tenant_scope
from .errors import FieldsealConfigurationError
from .install import _by_metadata


def contexts(metadata: MetaData, *,
             tenants: Iterable[str | bytes] = (),
             ) -> tuple[list[FieldContext], list[str]]:
    """Return `(contexts, skipped)` for the encrypted columns of `metadata`,
    which `install()` must already have bound.

    `contexts` goes to `client.warm()` or `client.warm_blocking()`. It holds
    one context per encrypted column and one per blind index, building indexes
    included, since every write derives them. An index key is a sibling of the
    data key and not derived from it (spec §5.2), so it is listed on its own.
    A `tenant_bound` column gets its contexts once for each of `tenants`.

    With no tenant named, those columns are left out, and `skipped` holds their
    labels (`Class.attribute`, or `table.column` where the column is not
    mapped): the adapter cannot list an application's tenants. A tenant that
    happens to be bound by `tenant_scope` does not count as named.

    A `metadata` that was never installed is refused, and so is an empty
    tenant: either would return less than was asked for and look like a
    complete warm-up.
    """
    if not isinstance(metadata, MetaData):
        raise FieldsealConfigurationError(
            "contexts() takes the MetaData given to install(), got "
            f"{type(metadata).__name__}")
    entry = _by_metadata.get(metadata)
    if entry is None:
        raise FieldsealConfigurationError(
            "contexts() was given a MetaData that install() has not bound, so "
            "it has no columns to list, and warming with an empty list would "
            "look like a warm cache. Call install(engine, metadata=...) "
            "first, and pass the same MetaData here (docs/31 §7).")
    named = _named(tenants)

    columns = [column for state in entry[1].tables.values()
               for column in state.encrypted.values()]
    bound = [column for column in columns if column.tenant_bound]
    out = [ctx for column in columns if not column.tenant_bound
           for ctx in _of(column)]
    for tenant in named:
        # entered even with no tenant-bound column, so that a tenant the
        # adapter refuses is refused whatever the declarations are
        with tenant_scope(tenant):
            out.extend(ctx for column in bound for ctx in _of(column))
    return out, [] if named else [column.label for column in bound]


def _named(tenants: Iterable[str | bytes]) -> list[str | bytes]:
    # a str is an iterable of its characters: "acme" would warm the tenants
    # "a", "c", "m" and "e" and report nothing skipped
    if isinstance(tenants, (str, bytes)) or not isinstance(tenants, Iterable):
        raise FieldsealConfigurationError(
            "contexts() takes tenants= as a list of tenant ids, got "
            f"{type(tenants).__name__}. For one tenant, pass "
            "tenants=[tenant].")
    named = list(tenants)
    if any(tenant is None for tenant in named):
        # `tenant_scope(None)` means no tenant, which is not one to warm
        raise FieldsealConfigurationError(
            "contexts() was given None as a tenant id. Leave it out: columns "
            "that are not tenant_bound are always listed.")
    return named


def _of(column: ColumnBinding) -> list[FieldContext]:
    ctx = column.context()
    return [ctx, *(ctx.for_index(index.index_id) for index in column.indexes)]
