"""Tenant binding and per-column `FieldContext` assembly (docs/12 §4).

Django field types cannot see the record they belong to. `get_db_prep_value`
receives a value, a connection and a `prepared` flag -- not the instance, not
the row, not the request. Spec §10's L3 row for Django therefore reads
"documented contextvar side channel", and this module is that side channel,
written to fail closed.

**The failure mode this is built around.** A tenant-bound column whose tenant
is unset must not quietly encrypt under a tenantless context: the write would
succeed, the row would be unreadable by every correctly-configured reader,
and nothing would say so until someone tried to read it. `require_tenant()`
raises instead. That is spec §10.2's rule applied to context rather than to
queries.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token

from fieldseal import FieldContext

from .errors import FieldsealConfigurationError

#: Bound per request (`middleware.TenantMiddleware`), per task (Celery) or
#: per command, always with `tenant_scope()`. A ContextVar rather than a
#: thread-local so that asyncio tasks and asgiref's `sync_to_async` and
#: `async_to_sync` carry it the way Django's own async plumbing expects. A
#: thread pool does not: a `ThreadPoolExecutor` runs each task in its worker
#: thread's own context, which persists from one task to the next, and so do
#: the WSGI servers that reuse a thread per request (#475).
_tenant: ContextVar[bytes | None] = ContextVar(
    "fieldseal_django_tenant", default=None)


def _set(tenant_id: bytes | str | None) -> Token[bytes | None]:
    """Bind the tenant for the current context; a `str` becomes its UTF-8
    bytes. `tenant_scope()` resets the token this returns."""
    if tenant_id is None:
        return _tenant.set(None)
    if isinstance(tenant_id, str):
        tenant_id = tenant_id.encode("utf-8")
    if not isinstance(tenant_id, bytes):
        raise FieldsealConfigurationError(
            f"tenant_id must be bytes or str, got {type(tenant_id).__name__}"
        )
    if not tenant_id:
        raise FieldsealConfigurationError(_EMPTY_TENANT)
    return _tenant.set(tenant_id)


#: Why an empty tenant is refused (#484). Spec §6.2 keeps a present, empty
#: `tenant_id` apart from an absent one, and the core accepts both, but no
#: application means "" as a tenant: it is what a lookup returns when it falls
#: back (a missing header, an unset variable). Every request whose lookup
#: falls back would then write under the one tenant "", sharing one key
#: across tenants with nothing raised, and the Python and TypeScript cores'
#: providers map "" to the same key scope as no tenant at all (`_scope_of`,
#: `scopeOf`). The adapter refuses it; the core is the way to read rows an
#: earlier version wrote under it.
_EMPTY_TENANT = (
    "tenant_id is empty. fieldseal_django refuses an empty tenant (#484): it "
    "is what a tenant lookup returns when it falls back (a missing header, "
    "an unset variable), and binding it would write every such request's "
    "rows under one shared key, with nothing raised. Bind the real tenant, "
    "or no tenant at all with `None` for a column that is not tenant_bound. "
    "Rows an earlier version wrote under an empty tenant cannot be read "
    "through the adapter or the backfill tool; read them through the core "
    "with `FieldContext(tenant_id=b\"\")` and write them again under their "
    "real tenant (docs/12 §4)."
)


_SET_TENANT_DEPRECATED = (
    "fieldseal_django.set_tenant() is deprecated and will be removed in a "
    "later release: a tenant it binds stays bound until its token is reset, "
    "so on a WSGI server that reuses a thread it carries into the next "
    "request (#475). Bind the tenant with "
    "`with fieldseal_django.tenant_scope(...):`, and for requests list a "
    "subclass of `fieldseal_django.middleware.TenantMiddleware` that returns "
    "each request's tenant."
)


def set_tenant(tenant_id: bytes | str | None) -> Token[bytes | None]:
    """Deprecated: use `tenant_scope()`, or `TenantMiddleware` for requests.

    Binds the tenant for the current context until the returned token is
    reset, and warns with `DeprecationWarning`. A tenant set here and never
    reset outlives the request that set it: a WSGI server that reuses a
    thread (wsgiref, gunicorn `sync` and `gthread`, waitress) serves the
    thread's next request in the same context, and a request that sets no
    tenant is then served under this one rather than refused (#475). Under
    `TenantMiddleware` or inside a `tenant_scope()` the scope's exit undoes
    it; anywhere else, reset the token yourself in a `finally`. It will be
    removed in a later release.
    """
    warnings.warn(_SET_TENANT_DEPRECATED, DeprecationWarning, stacklevel=2)
    return _set(tenant_id)


def get_tenant() -> bytes | None:
    return _tenant.get()


@contextmanager
def tenant_scope(tenant_id: bytes | str | None) -> Iterator[None]:
    """Bind a tenant for the duration of a block, restoring the previous one.

    The way to bind a tenant. `TenantMiddleware` runs each request in one;
    management commands, Celery tasks and shell sessions run outside any
    request and need their own.
    """
    token = _set(tenant_id)
    try:
        yield
    finally:
        _tenant.reset(token)


def require_tenant(model: str, field: str) -> bytes:
    """The tenant for a column declared `tenant_bound`, or a refusal.

    Failing closed here is the whole point. The alternative -- treating an
    unset tenant as "no tenant" -- writes a row under a context no configured
    reader will reconstruct, and the error surfaces later as
    `COMMITMENT_INVALID` on a read, which names neither the column nor the
    missing binding.
    """
    tenant = _tenant.get()
    if tenant is None:
        raise FieldsealConfigurationError(
            f"{model}.{field} is declared tenant_bound and no tenant is set "
            "in this context. Bind one around the work with "
            "`with fieldseal_django.tenant_scope(...):`. For requests, list "
            "a subclass of `fieldseal_django.middleware.TenantMiddleware` "
            "that returns each request's tenant; management commands, "
            "Celery tasks and shell sessions run outside it and need their "
            "own `tenant_scope(...)`. Encrypting without a tenant would "
            "store a row that no correctly configured reader can decrypt."
        )
    if not tenant:
        # `_set` refuses it; this is the same rule for a value bound
        # into the context variable some other way.
        raise FieldsealConfigurationError(f"{model}.{field}: {_EMPTY_TENANT}")
    return tenant


def build_context(
    *,
    table_uuid: bytes,
    column_uuid: bytes,
    tenant_bound: bool,
    model: str,
    field: str,
    purpose: str = "encrypt",
) -> FieldContext:
    """Assemble the per-operation `FieldContext` for a column.

    `row_id` is always `None` in v0 (`docs/12` §4, §9): Django cannot see the
    primary key at INSERT time for identity keys, so L3-row is deferred
    rather than half-implemented. The coverage matrix records it as ❌ with
    that reason rather than leaving it unmentioned.
    """
    return FieldContext(
        table_uuid=table_uuid,
        column_uuid=column_uuid,
        purpose=purpose,
        tenant_id=require_tenant(model, field) if tenant_bound else None,
        row_id=None,
    )
