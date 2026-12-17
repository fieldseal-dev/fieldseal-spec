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
    """Bind the tenant for the current context, until the returned token
    is reset; a `str` becomes its UTF-8 bytes.

    Prefer `tenant_scope()`, which resets it for you. A tenant set here and
    never reset outlives the request that set it: a WSGI server that reuses
    a thread (wsgiref, gunicorn `sync` and `gthread`, waitress) serves the
    thread's next request in the same context, and a request that sets no
    tenant is then served under this one rather than refused (#475). If you
    call it, reset the token in a `finally` that runs when the request
    ends."""
    if tenant_id is None:
        return _tenant.set(None)
    if isinstance(tenant_id, str):
        tenant_id = tenant_id.encode("utf-8")
    if not isinstance(tenant_id, bytes):
        raise FieldsealConfigurationError(
            f"tenant_id must be bytes or str, got {type(tenant_id).__name__}")
    return _tenant.set(tenant_id)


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
            "this context. Bind one around the request or unit of work with "
            "`with fieldseal_sqlalchemy.tenant_scope(...):`, which ends with "
            "it. Encrypting without it would store a row that no correctly "
            "configured reader can decrypt (docs/31 §4).")
    return tenant
