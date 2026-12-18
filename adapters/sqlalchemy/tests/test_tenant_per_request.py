"""#475: a tenant must not carry from one request into the next.

`set_tenant` sets a `ContextVar` and nothing resets it. A WSGI server that
serves requests one after another on one thread runs them in that thread's
own context, so a tenant one request set and never reset is still set when
the next request runs. A request that binds none is then served under it:
`require_tenant` never refuses, and the row is sealed under the other
tenant's key, readable by that tenant and by no other.

The adapter has no framework to hook, so the README's per-request pattern
(a WSGI wrapper around `tenant_scope`) is what is tested, through a real
engine, on one reused thread in two ways the issue measured: wsgiref's
server, and a one-worker `ThreadPoolExecutor` (gunicorn `gthread`). The
first test reproduces the leak with a bare `set_tenant`, so the second is
known to run on a thread that would leak.
"""

from __future__ import annotations

import http.client
import io
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, make_server
from wsgiref.util import setup_testing_defaults

import pytest
import sqlalchemy as sa
from fieldseal import Fieldseal
from fieldseal.errors import FieldsealError
from sqlalchemy.engine import Engine

from fieldseal_sqlalchemy import FieldsealNotSupported, set_tenant, tenant_scope

# These tests call the deprecated `set_tenant` on purpose: it is the
# application code the scope has to undo. Its warning is tested in
# test_deprecations.py.
pytestmark = pytest.mark.filterwarnings(
    "ignore:fieldseal_sqlalchemy.set_tenant:DeprecationWarning")

Patients = tuple[Engine, sa.Table, Fieldseal]
App = Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]
Serve = Callable[[str, dict[str, str]], str]


def with_tenant(app: App, tenant_for: Callable[[dict[str, Any]], Any]) -> App:
    """The README's pattern, verbatim: each request inside `tenant_scope`."""
    def wrapped(environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        with tenant_scope(tenant_for(environ)):
            return app(environ, start_response)
    return wrapped


def tenant_header(environ: dict[str, Any]) -> str | None:
    return environ.get("HTTP_X_TENANT")


def notes_app(engine: Engine, table: sa.Table, *, bare: bool) -> App:
    """`/write?id=N` seals a tenant-bound note. With `bare`, the app binds
    the request's tenant with `set_tenant` and never resets it."""
    def app(environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        if bare and environ.get("HTTP_X_TENANT"):
            set_tenant(environ["HTTP_X_TENANT"])
        row_id = int(parse_qs(environ["QUERY_STRING"])["id"][0])
        try:
            with engine.begin() as c:
                c.execute(table.insert(), {"id": row_id, "note": f"note {row_id}"})
            body = b"ok"
        except FieldsealNotSupported:
            body = b"refused"
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [body]
    return app


class _Quiet(WSGIRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass


def _wsgiref(app: App) -> Iterator[Serve]:
    server = make_server("127.0.0.1", 0, app, handler_class=_Quiet)
    server.timeout = 0.2
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            server.handle_request()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()

    def serve(path: str, headers: dict[str, str]) -> str:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1],
                                          timeout=10)
        try:
            conn.request("GET", path, headers={**headers, "Connection": "close"})
            return conn.getresponse().read().decode()
        finally:
            conn.close()

    try:
        yield serve
    finally:
        stop.set()
        thread.join(5)
        server.server_close()


def _pool(app: App) -> Iterator[Serve]:
    pool = ThreadPoolExecutor(max_workers=1)

    def call(path: str, headers: dict[str, str]) -> str:
        p, _, q = path.partition("?")
        environ: dict[str, Any] = {"PATH_INFO": p, "QUERY_STRING": q,
                                   "wsgi.input": io.BytesIO()}
        for k, v in headers.items():
            environ["HTTP_" + k.upper().replace("-", "_")] = v
        setup_testing_defaults(environ)
        return b"".join(app(environ, lambda *a: None)).decode()

    try:
        yield lambda path, headers: pool.submit(call, path, headers).result(10)
    finally:
        pool.shutdown(wait=True)


RUNNERS = {"wsgiref": _wsgiref, "thread-pool": _pool}


@pytest.fixture(params=list(RUNNERS))
def serve_on_one_thread(request: pytest.FixtureRequest
                        ) -> Iterator[Callable[[App], Serve]]:
    started: list[Iterator[Serve]] = []

    def start(app: App) -> Serve:
        it = RUNNERS[request.param](app)
        started.append(it)
        serve = next(it)
        return lambda path, headers=None: serve(path, headers or {})  # type: ignore[misc]

    yield start
    for it in started:
        for _ in it:
            pass


def _note_under(engine: Engine, table: sa.Table, row_id: int,
                tenant: str) -> str | None:
    with tenant_scope(tenant), engine.connect() as c:
        try:
            return c.execute(sa.select(table.c.note)
                             .where(table.c.id == row_id)).scalar_one()
        except FieldsealError:
            return None


def test_a_bare_set_tenant_leaks_into_the_next_request(
        patients: Patients, serve_on_one_thread: Any) -> None:
    """#475 reproduced: request 2 binds no tenant and is not refused; its
    row is sealed under acme's key, and its real tenant could not read it."""
    engine, t, _ = patients
    serve = serve_on_one_thread(notes_app(engine, t, bare=True))
    assert serve("/write?id=1", {"X-Tenant": "acme"}) == "ok"
    assert serve("/write?id=2") == "ok"
    assert _note_under(engine, t, 2, "acme") == "note 2"
    assert _note_under(engine, t, 2, "beta") is None


def test_each_request_in_tenant_scope_does_not_leak(
        patients: Patients, serve_on_one_thread: Any) -> None:
    engine, t, _ = patients
    serve = serve_on_one_thread(
        with_tenant(notes_app(engine, t, bare=False), tenant_header))
    assert serve("/write?id=1", {"X-Tenant": "acme"}) == "ok"
    assert serve("/write?id=2") == "refused"
    assert serve("/write?id=3", {"X-Tenant": "beta"}) == "ok"
    assert _note_under(engine, t, 1, "acme") == "note 1"
    assert _note_under(engine, t, 3, "beta") == "note 3"
    assert _note_under(engine, t, 3, "acme") is None


def test_the_scope_also_undoes_a_bare_set_tenant_inside_the_request(
        patients: Patients, serve_on_one_thread: Any) -> None:
    """Application code that still calls `set_tenant` inside the request is
    undone when the wrapper's scope exits, since `reset` restores the value
    from before the scope whatever was set in between."""
    engine, t, _ = patients
    serve = serve_on_one_thread(
        with_tenant(notes_app(engine, t, bare=True), lambda environ: None))
    assert serve("/write?id=1", {"X-Tenant": "acme"}) == "ok"
    assert serve("/write?id=2") == "refused"
