"""The tenant side channel (`docs/31` §4, spec §10's L3 row).

SQLAlchemy's type processors receive a value and a dialect, nothing the ORM
carries per operation, so a read cannot learn its tenant from the statement.
The tenant is therefore a `ContextVar`, with the Django adapter's API, read at
bind time and at result time and never stored on a type or in a statement:
one cached compiled statement serves every tenant (`docs/31` §1, `cache_ok`).
A `ContextVar` set before an `AsyncSession` call is visible inside the type
processors (measured, `docs/31` §1).

A column declared `tenant_bound=True` with no tenant set fails closed, on
write and on read: a write under a tenantless context would store a row no
correctly configured reader can decrypt, and the failure would surface later
as a commitment error that names neither the column nor the missing binding.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

from .errors import FieldsealConfigurationError, FieldsealNotSupported

_tenant: ContextVar[bytes | None] = ContextVar(
    "fieldseal_sqlalchemy_tenant", default=None)


def set_tenant(tenant_id: bytes | str | None) -> Token[bytes | None]:
    """Bind the tenant for the current context; a `str` becomes its UTF-8
    bytes. Returns the token that restores the previous value; prefer
    `tenant_scope()`, which does it for you."""
    if tenant_id is None:
        return _tenant.set(None)
    if isinstance(tenant_id, str):
        tenant_id = tenant_id.encode("utf-8")
    if not isinstance(tenant_id, bytes):
        raise FieldsealConfigurationError(
            f"tenant_id must be bytes or str, got {type(tenant_id).__name__}")
    if not tenant_id:
        raise FieldsealConfigurationError(_EMPTY_TENANT)
    return _tenant.set(tenant_id)


#: Why an empty tenant is refused (#484). Spec §6.2 keeps a present, empty
#: `tenant_id` apart from an absent one, and the core accepts both, but no
#: application means "" as a tenant: it is what a lookup returns when it falls
#: back (a missing header, an unset variable). Every request whose lookup
#: falls back would then write under the one tenant "", sharing one key
#: across tenants with nothing raised, and the Python core's
#: `EnvelopeKeyProvider` maps "" to the key scope of no tenant at all
#: (`_scope_of`). The adapter refuses it; the core is the way to read rows an
#: earlier version wrote under it.
_EMPTY_TENANT = (
    "tenant_id is empty. fieldseal_sqlalchemy refuses an empty tenant "
    "(#484): it is what a tenant lookup returns when it falls back (a "
    "missing header, an unset variable), and binding it would write every "
    "such request's rows under one shared key, with nothing raised. Bind the "
    "real tenant, or `None` where no column is tenant_bound. Rows an earlier "
    "version wrote under an empty tenant cannot be read through the adapter; "
    "read them through the core with `FieldContext(tenant_id=b\"\")` and "
    "write them again under their real tenant (docs/31 §4).")


def get_tenant() -> bytes | None:
    return _tenant.get()


@contextmanager
def tenant_scope(tenant_id: bytes | str | None) -> Iterator[None]:
    """Bind a tenant for the duration of a block, restoring the previous one."""
    token = set_tenant(tenant_id)
    try:
        yield
    finally:
        _tenant.reset(token)


def require_tenant(label: str) -> bytes:
    """The tenant for a column declared `tenant_bound`, or a refusal."""
    tenant = _tenant.get()
    if tenant is None:
        raise FieldsealNotSupported(
            f"{label} is declared tenant_bound=True and no tenant is set in "
            "this context. Set one with `fieldseal_sqlalchemy.set_tenant(...)` "
            "or `with fieldseal_sqlalchemy.tenant_scope(...):` before the "
            "statement runs. Encrypting without it would store a row that no "
            "correctly configured reader can decrypt (docs/31 §4).")
    if not tenant:
        # `set_tenant` refuses it; this is the same rule for a value bound
        # into the context variable some other way.
        raise FieldsealNotSupported(f"{label}: {_EMPTY_TENANT}")
    return tenant
