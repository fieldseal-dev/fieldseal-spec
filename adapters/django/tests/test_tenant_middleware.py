"""#475: a tenant must not carry from one request into the next.

`set_tenant` sets a `ContextVar` and nothing resets it. A WSGI server that
serves requests one after another on one thread runs them in that thread's
own context, so a tenant one request set and never reset is still set when
the next request runs, and a request that sets none is served under it: the
fail-closed check in `require_tenant` never fires, and its rows are
encrypted under the other tenant's key.

Each test here serves its requests through Django's own `WSGIHandler` on one
reused thread, in two ways the issue measured: wsgiref's server (one thread,
requests in turn, as gunicorn `sync` serves them) and a one-worker
`ThreadPoolExecutor` (what gunicorn `gthread` submits each request to; with
more workers the leak needs the pool to pick the same thread, which one
worker makes certain). The first test reproduces the leak without the
middleware, so the rest are known to run on a thread that would leak.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from wsgiref.util import setup_testing_defaults

import pytest
from django.core.exceptions import SynchronousOnlyOperation
from django.core.handlers.wsgi import WSGIHandler
from django.http import HttpRequest, HttpResponse
from django.test import override_settings
from django.utils.asyncio import async_unsafe

from fieldseal_django import get_tenant, set_tenant, tenant_scope
from fieldseal_django.middleware import TenantMiddleware

Serve = Callable[[str, dict[str, str]], str]


class HeaderTenantMiddleware(TenantMiddleware):
    """The subclass a deployment writes: the tenant from the request."""

    def tenant_for(self, request: Any) -> str | None:
        return request.headers.get("X-Tenant")  # type: ignore[no-any-return]


# These tests call the deprecated `set_tenant` on purpose: it is the
# application code the middleware has to undo. Its warning is tested in
# test_context.py.
pytestmark = pytest.mark.filterwarnings(
    "ignore:fieldseal_django.set_tenant:DeprecationWarning")

BASE = "fieldseal_django.middleware.TenantMiddleware"
HEADER = f"{__name__}.HeaderTenantMiddleware"


class _Quiet(WSGIRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass


def _wsgiref(handler: WSGIHandler) -> Iterator[Serve]:
    """wsgiref's server, every request on one server thread, in turn."""
    server: WSGIServer = make_server("127.0.0.1", 0, handler,
                                     handler_class=_Quiet)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            server.handle_request()

    thread = threading.Thread(target=loop, daemon=True)
    server.timeout = 0.2
    thread.start()
    port = server.server_address[1]

    def serve(path: str, headers: dict[str, str]) -> str:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", path, headers={**headers, "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read().decode()
            assert resp.status == 200, body
            return body
        finally:
            conn.close()

    try:
        yield serve
    finally:
        stop.set()
        thread.join(5)
        server.server_close()


def _pool(handler: WSGIHandler) -> Iterator[Serve]:
    """A one-worker `ThreadPoolExecutor`, as gunicorn `gthread` uses."""
    pool = ThreadPoolExecutor(max_workers=1)

    def call(path: str, headers: dict[str, str]) -> str:
        p, _, q = path.partition("?")
        environ: dict[str, Any] = {"PATH_INFO": p, "QUERY_STRING": q,
                                   "wsgi.input": io.BytesIO()}
        for k, v in headers.items():
            environ["HTTP_" + k.upper().replace("-", "_")] = v
        setup_testing_defaults(environ)
        status: list[str] = []
        body = b"".join(handler(environ, lambda s, h, e=None: status.append(s)))
        assert status[0].startswith("200"), body
        return body.decode()

    def serve(path: str, headers: dict[str, str]) -> str:
        return pool.submit(call, path, headers).result(10)

    serve.pool = pool  # type: ignore[attr-defined]
    try:
        yield serve
    finally:
        pool.shutdown(wait=True)


RUNNERS = {"wsgiref": _wsgiref, "thread-pool": _pool}


@pytest.fixture(params=list(RUNNERS))
def server(request: pytest.FixtureRequest) -> Iterator[Callable[..., Serve]]:
    """`server(middleware)` serves requests through a fresh `WSGIHandler`
    with `middleware` listed, on one reused thread."""
    runners: list[Iterator[Serve]] = []

    def start(*middleware: str) -> Serve:
        with override_settings(MIDDLEWARE=list(middleware),
                               ROOT_URLCONF="tests.urls_tenant",
                               ALLOWED_HOSTS=["*"]):
            handler = WSGIHandler()  # loads MIDDLEWARE now
        it = RUNNERS[request.param](handler)
        runners.append(it)
        serve = next(it)

        def guarded(path: str, headers: dict[str, str] | None = None) -> str:
            with override_settings(ROOT_URLCONF="tests.urls_tenant",
                                   ALLOWED_HOSTS=["*"]):
                return serve(path, headers or {})

        guarded.inner = serve  # type: ignore[attr-defined]
        return guarded

    yield start
    for it in runners:
        for _ in it:
            pass


def test_without_the_middleware_a_bare_set_tenant_leaks(server: Any) -> None:
    """#475 reproduced: the second request sets no tenant and is served
    under the first request's. This is the hazard the rest guard against,
    and proof that the runner reuses one context."""
    serve = server()
    assert serve("/set?t=acme") == "acme"
    assert serve("/seen") == "acme"


def test_the_middleware_undoes_a_bare_set_tenant_when_the_request_ends(
        server: Any) -> None:
    serve = server(BASE)
    assert serve("/set?t=acme") == "acme"
    assert serve("/seen") == "refused"


def test_a_resolved_tenant_does_not_reach_the_next_request(
        server: Any) -> None:
    serve = server(HEADER)
    assert serve("/seen", {"X-Tenant": "acme"}) == "acme"
    assert serve("/seen") == "refused"
    assert serve("/seen", {"X-Tenant": "beta"}) == "beta"
    assert serve("/set?t=gamma", {"X-Tenant": "beta"}) == "gamma"
    assert serve("/seen") == "refused"


@pytest.mark.parametrize("server", ["thread-pool"], indirect=True)
def test_a_tenant_the_thread_already_held_is_replaced(server: Any) -> None:
    """A tenant left on the worker thread by something outside any request
    (a leak from code that ran before the middleware) is not inherited: the
    request runs under its own, or none. The pool lets the test run code on
    the server's thread; wsgiref's server gives no such hook."""
    serve = server(HEADER)
    serve.inner.pool.submit(set_tenant, "stale").result(10)  # type: ignore[attr-defined]
    assert serve("/seen") == "refused"
    assert serve("/seen", {"X-Tenant": "acme"}) == "acme"


# -- the middleware alone ---------------------------------------------------


def test_the_scope_is_restored_when_the_view_raises() -> None:
    def view(request: Any) -> HttpResponse:
        set_tenant("leaked")
        raise RuntimeError("boom")

    mw = HeaderTenantMiddleware(view)
    req = HttpRequest()
    req.META["HTTP_X_TENANT"] = "acme"
    with pytest.raises(RuntimeError):
        mw(req)
    assert get_tenant() is None


def test_the_previous_tenant_is_restored_after_the_request() -> None:
    """The middleware restores what it found; in a server that is none,
    because every earlier request was restored too."""
    mw = TenantMiddleware(lambda r: HttpResponse(str(get_tenant())))
    with tenant_scope("outer"):
        assert mw(HttpRequest()).content == b"None"
        assert get_tenant() == b"outer"


def test_the_async_path_scopes_each_request() -> None:
    seen: list[bytes | None] = []

    async def view(request: Any) -> HttpResponse:
        seen.append(get_tenant())
        set_tenant("leaked")
        return HttpResponse()

    class Async(TenantMiddleware):
        async def atenant_for(self, request: Any) -> str | None:
            await asyncio.sleep(0)
            return request.headers.get("X-Tenant")  # type: ignore[no-any-return]

    mw = Async(view)
    assert asyncio.iscoroutinefunction(mw)

    async def two_requests() -> bytes | None:
        a = HttpRequest()
        a.META["HTTP_X_TENANT"] = "acme"
        await mw(a)
        await mw(HttpRequest())
        return get_tenant()

    assert asyncio.run(two_requests()) is None
    assert seen == [b"acme", None]


def test_the_async_path_runs_a_sync_lookup_in_a_thread() -> None:
    """A `tenant_for` that reads the database (`request.user` loads the
    session) must work on ASGI without the deployment overriding
    `atenant_for` (review of #490). Django guards its database calls with
    `async_unsafe`, which raises `SynchronousOnlyOperation` in a thread
    running an event loop; the lookup here carries the same guard."""
    seen: list[bytes | None] = []

    async def view(request: Any) -> HttpResponse:
        seen.append(get_tenant())
        return HttpResponse()

    class DbLookup(TenantMiddleware):
        @async_unsafe("a tenant lookup that reads the database")
        def tenant_for(self, request: Any) -> str | None:
            return request.headers.get("X-Tenant")  # type: ignore[no-any-return]

    mw = DbLookup(view)

    async def one_request() -> None:
        # The guard is real: called in the event loop, the lookup refuses.
        with pytest.raises(SynchronousOnlyOperation):
            mw.tenant_for(HttpRequest())
        req = HttpRequest()
        req.META["HTTP_X_TENANT"] = "acme"
        await mw(req)

    asyncio.run(one_request())
    assert seen == [b"acme"]
