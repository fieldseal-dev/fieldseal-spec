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

import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

from .errors import FieldsealConfigurationError, FieldsealNotSupported

_tenant: ContextVar[bytes | None] = ContextVar(
    "fieldseal_sqlalchemy_tenant", default=None)


def _set(tenant_id: bytes | str | None) -> Token[bytes | None]:
    """Bind the tenant for the current context; a `str` becomes its UTF-8
    bytes. `tenant_scope()` resets the token this returns."""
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


_SET_TENANT_DEPRECATED = (
    "fieldseal_sqlalchemy.set_tenant() is deprecated and will be removed in "
    "a later release: a tenant it binds stays bound until its token is "
    "reset, so on a WSGI server that reuses a thread it carries into the "
    "next request (#475). Bind the tenant around the request or unit of "
    "work with `with fieldseal_sqlalchemy.tenant_scope(...):`.")


def set_tenant(tenant_id: bytes | str | None) -> Token[bytes | None]:
    """Deprecated: use `tenant_scope()` around the request or unit of work.

    Binds the tenant for the current context until the returned token is
    reset, and warns with `DeprecationWarning`. A tenant set here and never
    reset outlives the request that set it: a WSGI server that reuses a
    thread (wsgiref, gunicorn `sync` and `gthread`, waitress) serves the
    thread's next request in the same context, and a request that sets no
    tenant is then served under this one rather than refused (#475). Inside
    a `tenant_scope()` the scope's exit undoes it; anywhere else, reset the
    token yourself in a `finally`. It will be removed in a later release."""
    warnings.warn(_SET_TENANT_DEPRECATED, DeprecationWarning, stacklevel=2)
    return _set(tenant_id)


def get_tenant() -> bytes | None:
    return _tenant.get()


@contextmanager
def tenant_scope(tenant_id: bytes | str | None) -> Iterator[None]:
    """Bind a tenant for the duration of a block, restoring the previous one."""
    token = _set(tenant_id)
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
            "this context. Bind one around the request or unit of work with "
            "`with fieldseal_sqlalchemy.tenant_scope(...):`, which ends with "
            "it. Encrypting without it would store a row that no correctly "
            "configured reader can decrypt (docs/31 §4).")
    if not tenant:
        # `_set` refuses it; this is the same rule for a value bound into the
        # context variable some other way.
        raise FieldsealNotSupported(f"{label}: {_EMPTY_TENANT}")
    return tenant
