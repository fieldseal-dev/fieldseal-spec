"""A request-scoped tenant (docs/12 §4, #475).

`set_tenant()`, deprecated for this reason, sets a `ContextVar` and leaves it
set until its token is reset. A WSGI server that runs requests one after
another on one thread (wsgiref, gunicorn `sync` and `gthread`, waitress) runs
them in that thread's own context, so a tenant set and never reset is still
set when the thread serves the next request. A request that sets no tenant is
then served under the previous request's tenant instead of being refused: its
rows are encrypted under another tenant's key, and the fail-closed check in
`context.require_tenant()` never fires. Measured on gunicorn `gthread` with
four threads too, whenever the pool hands the next request to the same thread
(#475).

`TenantMiddleware` runs every request inside `tenant_scope()`, so whatever a
request binds is undone when it ends, and a tenant a request inherited from
its thread is replaced before the view runs. List it before any middleware
that reads or writes a tenant-bound column. Used as it is, it binds no
tenant, so each request starts with none and a bare `set_tenant()` in a view
or in a later middleware lasts until the request ends. Subclassed, it binds
the tenant `tenant_for(request)` returns.

The scope ends when the response is returned. A streaming response's body is
produced after that, outside the scope, so a tenant-bound read there is
refused: read what the body needs inside the view.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async

from .context import tenant_scope


class TenantMiddleware:
    """Run each request inside `tenant_scope(self.tenant_for(request))`.

    Sync and async capable. Override `tenant_for()` to bind each request's
    tenant; it defaults to none. On the async path it runs in a thread, so a
    lookup that reads the database works there too; overriding
    `atenant_for()` with an awaiting lookup (`request.auser()`) only saves
    that hop. A `str` is bound as its UTF-8 bytes, as with
    `tenant_scope()`, and it must be the tenant every other writer and reader
    of the row uses, the backfill's `--tenant` rendering included
    (`tools/backfill/PROCEDURE.md` §5.5).
    """

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Callable[[Any], Any]) -> None:
        self.get_response = get_response
        self._async = iscoroutinefunction(get_response)
        if self._async:
            markcoroutinefunction(self)

    def tenant_for(self, request: Any) -> bytes | str | None:
        """The tenant to bind for `request`, or `None` to bind none."""
        return None

    async def atenant_for(self, request: Any) -> bytes | str | None:
        """The async form of `tenant_for()`, called on the async path.

        By default it runs `tenant_for()` through `sync_to_async`, so a
        lookup that touches the database (`request.user` loads the session)
        works on ASGI instead of raising `SynchronousOnlyOperation` in the
        event loop. Override it only to save that thread hop, with a lookup
        that awaits (`await request.auser()`).
        """
        return await sync_to_async(self.tenant_for)(request)

    def __call__(self, request: Any) -> Any:
        if self._async:
            return self.__acall__(request)
        with tenant_scope(self.tenant_for(request)):
            return self.get_response(request)

    async def __acall__(self, request: Any) -> Any:
        tenant = await self.atenant_for(request)
        get_response: Callable[[Any], Awaitable[Any]] = self.get_response
        with tenant_scope(tenant):
            return await get_response(request)
