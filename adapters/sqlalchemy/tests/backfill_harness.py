"""What the backfill tests share: a table, an application over it, and ways
to stop a run (`docs/31` §12.9).

An `App` is one process's declarations with its own `MetaData`, engine and
client, so a test that changes a declaration builds a second one over the same
database.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable, Iterable
from typing import Any

import sqlalchemy as sa
from fieldseal.keyprovider import StaticKeyProvider

from fieldseal_sqlalchemy import (
    Encrypted,
    IndexColumn,
    fieldseal_table,
    tenant_scope,
)
from fieldseal_sqlalchemy.backfill import (
    clear,
    earlier,
    plan,
    runner,
    sample,
    state,
    verify,
)
from fieldseal_sqlalchemy.backfill.plan import Limits

from .conftest import (
    DEK,
    INDEX_KEY,
    KEY_ID,
    client_kwargs,
    email_index,
    install,
    url,
)

T_PERSON = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4b50"
U_EMAIL = "018f6c2e6a407a1e9a3b6c1d2e3f4b51"
U_NOTE = "018f6c2e6a407a1e9a3b6c1d2e3f4b52"

#: Fast enough that the rate never binds, in batches of at most ten rows.
FAST = Limits(batch_size=10, rows_per_second=1_000_000)

#: The columns `App.raw` reads and `App.seed` writes.
NAMES = ("id", "email", "email_bidx", "email_new", "email_old", "note",
         "note_bidx", "note_old", "tenant", "region", "touched")


NEW_KEY, NEWER_KEY = bytes(range(16, 32)), bytes(range(32, 48))


class TwoVersions:
    """A key provider that holds several data keys, one of them active, and
    the tests' one index key."""

    def __init__(self, active: bytes = KEY_ID) -> None:
        self.deks = {KEY_ID: DEK, NEW_KEY: bytes(range(64, 96)),
                     NEWER_KEY: bytes(range(96, 128))}
        self.active = active
        self._static = StaticKeyProvider(
            key_id=KEY_ID, tenant_dek=DEK, tenant_index_key=INDEX_KEY)

    def encryption_key(self, ctx: Any) -> Any:
        if ctx.purpose != "encrypt":
            return self._static.encryption_key(ctx)
        return self.deks[self.active], self.active

    def decryption_keys(self, header: Any) -> Any:
        dek = self.deks.get(bytes(header.key_id))
        return [] if dek is None else [dek]

    def index_key(self, ctx: Any, version: int) -> Any:
        return self._static.index_key(ctx, version)


class Kill(BaseException):
    """The process dying: nothing in the frontend catches it."""


def person(md: sa.MetaData, *, index: dict[str, Any] | None = None,
           email_new: dict[str, Any] | None = None, has_index: bool = True,
           note_index: dict[str, Any] | None = None,
           note_bound: bool = True, tenant_type: Any = None,
           extra: Iterable[Any] = ()) -> sa.Table:
    """`email` is not tenant-bound and `note` is; each has a legacy column.

    `email_new` is an index over `email` the declaration may leave out: its
    column is in the database either way.
    """
    index = {} if index is None else index
    columns: list[Any] = [
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("email", Encrypted(str, column=U_EMAIL)),
        sa.Column("email_old", sa.Text),
        sa.Column("note", Encrypted(str, column=U_NOTE,
                                    tenant_bound=note_bound)),
        sa.Column("note_bidx", IndexColumn(email_index(
            source="note", **(note_index or {})))),
        sa.Column("note_old", sa.Text),
        sa.Column("tenant", tenant_type or sa.String(50)),
        sa.Column("region", sa.String(50)),
        sa.Column("touched", sa.Integer, onupdate=lambda: 99),
        sa.Column("email_bidx", IndexColumn(email_index(**index))
                  if has_index else sa.LargeBinary),
        sa.Column("email_new", sa.LargeBinary if email_new is None
                  else IndexColumn(email_index(
                      **{"index_id": "v2", "building": True, **email_new}))),
        *extra]
    return sa.Table("bf_person", md, *columns, info=fieldseal_table(T_PERSON))


class App:
    """One process: its `Table`, its installed engine and its client."""

    def __init__(self, engine: sa.Engine, *, mode: str = "permissive",
                 client: dict[str, Any] | None = None,
                 table: Callable[..., sa.Table] = person,
                 **declared: Any) -> None:
        self.md = sa.MetaData()
        self.t = table(self.md, **declared)
        self.engine = engine
        self.client = install(engine, metadata=self.md, client={
            **client_kwargs(), "read_mode": mode, **(client or {})})
        self.site = plan.site(engine)

    # -- the database, with no adapter --------------------------------------

    def sql(self, text: str, *rows: dict[str, Any]) -> Any:
        with self.engine.begin() as c:
            done = c.execute(sa.text(text), list(rows) or None)
            return done.all() if done.returns_rows else done.rowcount

    def raw(self, column: str) -> dict[Any, Any]:
        """The stored values of one column, by id."""
        rows = self.sql(f"SELECT id, {column} FROM {self.t.fullname}")
        return {i: bytes(v) if isinstance(v, memoryview) else v
                for i, v in sorted(rows)}

    def stored(self) -> dict[str, dict[Any, Any]]:
        return {n: self.raw(n) for n in NAMES}

    def seed(self, column: str, values: Iterable[Any], *,
             tenant: Any = None, start: int = 0) -> None:
        """One row per value of `column`, with ids from `start`."""
        rows = [{"id": i, "v": v, "t": tenant(i) if callable(tenant)
                 else tenant} for i, v in enumerate(values, start)]
        self.sql(f"INSERT INTO bf_person (id, {column}, tenant) "
                 "VALUES (:id, :v, :t)", *rows)

    # -- the application ----------------------------------------------------

    def values(self, column: str, tenant: Any = None) -> dict[Any, Any]:
        """What the application reads, by id."""
        t = self.t
        with tenant_scope(tenant), self.engine.connect() as c:
            q = sa.select(t.c.id, t.c[column]).order_by(t.c.id)
            if tenant is not None:
                q = q.where(t.c.tenant == tenant)
            return {i: v for i, v in c.execute(q)}

    def find(self, column: str, value: Any, tenant: Any = None) -> list[Any]:
        t = self.t
        with tenant_scope(tenant), self.engine.connect() as c:
            q = sa.select(t.c.id, t.c[column]).where(t.c[column] == value)
            if tenant is not None:
                q = q.where(t.c.tenant == tenant)
            return sorted(i for i, v in c.execute(
                q, execution_options={"fieldseal_candidates": True})
                if v == value)

    # -- runs ---------------------------------------------------------------

    def plan(self, columns: Iterable[str] | None = ("email",),
             sources: dict[str, str] | None = None,
             tenant: str | None = None) -> plan.Plan:
        return plan.encrypt_plan(
            self.site, self.t.fullname,
            None if columns is None else list(columns), sources, tenant)

    def begin(self, **kw: Any) -> tuple[plan.Plan, state.Run]:
        p = self.plan(**kw)
        return p, earlier.new_run(p, warn=self.said.append)

    @property
    def said(self) -> list[str]:
        return self.__dict__.setdefault("_said", [])

    def go(self, *, limits: Limits = FAST, hooks: runner.Hooks | None = None,
           **kw: Any) -> runner.Outcome:
        p, run = self.begin(**kw)
        return drive(p, run, limits=limits, hooks=hooks)

    def reindex(self, *targets: tuple[str, str], tenant: str | None = None,
                limits: Limits = FAST, hooks: runner.Hooks | None = None
                ) -> runner.Outcome:
        p, run = self.begin_reindex(*targets, tenant=tenant)
        return drive(p, run, limits=limits, hooks=hooks)

    def begin_reindex(self, *targets: tuple[str, str],
                      tenant: str | None = None
                      ) -> tuple[plan.Plan, state.Run]:
        """By default of `email`'s index `v2`, which is `email_new`."""
        p = plan.reindex_plan(self.site, self.t.fullname,
                              targets or [("email", "v2")], tenant)
        return p, earlier.new_run(p, warn=self.said.append)

    def rotate(self, columns: Iterable[str] | None = ("email",),
               tenant: str | None = None, *, limits: Limits = FAST,
               hooks: runner.Hooks | None = None) -> runner.Outcome:
        p, run = self.begin_rotate(columns, tenant)
        return drive(p, run, limits=limits, hooks=hooks)

    def begin_rotate(self, columns: Iterable[str] | None = ("email",),
                     tenant: str | None = None
                     ) -> tuple[plan.Plan, state.Run]:
        p = plan.rotate_plan(self.site, self.t.fullname,
                             None if columns is None else list(columns),
                             tenant)
        return p, earlier.new_run(p, warn=self.said.append)

    def clear_plan(self, columns: Iterable[str] | None = ("note",),
                   tenant: str | None = "tenant", *,
                   scope: str | None = None, scope_hex: str | None = None,
                   all_rows: bool = False, check: bool = False) -> plan.Plan:
        return plan.clear_plan(
            self.site, self.t.fullname,
            None if columns is None else list(columns), tenant,
            plan.Scope(scope, scope_hex, all_rows), check=check)

    def clear(self, *args: Any, hooks: runner.Hooks | None = None,
              **kw: Any) -> runner.Outcome:
        p = self.clear_plan(*args, **kw)
        return drive(p, earlier.new_run(p, warn=self.said.append),
                     hooks=hooks)

    def clear_check(self, *args: Any, **kw: Any) -> clear.CheckResult:
        return clear.check(self.clear_plan(*args, check=True, **kw), FAST)

    def check(self, *targets: tuple[str, str], tenant: str | None = None,
              n: int = sample.DEFAULT_N, **kw: Any) -> sample.SampleResult:
        p = plan.reindex_plan(self.site, self.t.fullname,
                              targets or [("email", "v2")], tenant,
                              check=True)
        return sample.run(p, n, FAST, **kw)

    def verify(self, columns: Iterable[str] | None = ("email",),
               sources: dict[str, str] | None = None,
               tenant: str | None = None, in_place: Iterable[str] = (),
               n: int = sample.DEFAULT_N, **kw: Any) -> verify.VerifyResult:
        return verify.run(verify.plan(
            self.site, self.t.fullname,
            None if columns is None else list(columns), sources, tenant,
            list(in_place)), n, FAST, **kw)

    def resume(self, run_id: str, *, limits: Limits = FAST,
               hooks: runner.Hooks | None = None, scope: str | None = None
               ) -> runner.Outcome:
        run = self.run(run_id)
        return drive(plan.plan_for(self.site, run, plan.Scope(scope)), run,
                     limits=limits, hooks=hooks, resumed=True)

    def run(self, run_id: str) -> state.Run:
        with self.engine.connect() as c:
            found = state.load_run(c, run_id)
        assert found is not None
        return found

    def runs(self) -> list[Any]:
        return self.sql("SELECT run_id, status FROM fieldseal_backfill_runs "
                        "ORDER BY started_at, run_id")

    def killed(self, after: int, **kw: Any) -> str:
        """A run that died between two batches, still `running`."""
        p, run = self.begin(**kw)
        try:
            drive(p, run, hooks=kill_after(after))
        except Kill:
            return run.run_id
        raise AssertionError("the run ended before it was killed")

    def abandon(self, run_id: str) -> None:
        with self.engine.begin() as c:
            assert state.abandon(c, run_id)

    def column_counts(self, run_id: str) -> dict[str, dict[str, int]]:
        with self.engine.connect() as c:
            return state.load_column_counts(c, run_id)

    def failures(self) -> list[tuple[str, str, str]]:
        """`(row_key, column_uuid, error_code)`, in key order."""
        return sorted((json.loads(k)[0], u, code) for k, u, code in self.sql(
            "SELECT row_key, column_uuid, error_code "
            "FROM fieldseal_backfill_failures"))


#: The two shapes: where the old values are, and how a run is told.
SHAPES = {"in_place": ("email", None),
          "two_columns": ("email_old", {"email": "email_old"})}


def plaintext(value: Any) -> Any:
    """A legacy value as the in-place column stores it."""
    return value.encode() if isinstance(value, str) else value


class Shape:
    def __init__(self, name: str) -> None:
        self.column, self.sources = SHAPES[name]
        self.in_place = self.sources is None

    def seed(self, app: App, values: list[Any], **kw: Any) -> None:
        app.seed(self.column, [plaintext(v) if self.in_place else v
                               for v in values], **kw)


def drive(p: plan.Plan, run: state.Run, *, limits: Limits = FAST,
          hooks: runner.Hooks | None = None, resumed: bool = False,
          clock: Callable[[], float] = time.monotonic,
          sleep: Callable[[float], None] = lambda s: None) -> runner.Outcome:
    return runner.Runner(p, run, limits, resumed=resumed, clock=clock,
                         sleep=sleep, hooks=hooks).run()


def kill_after(n: int) -> runner.Hooks:
    """Dies between batch `n` and the next."""
    def between(seq: int) -> None:
        if seq == n:
            raise Kill
    return runner.Hooks(between_batches=between)


def emails(n: int, tag: str = "row") -> list[str]:
    return [f"{tag}-{i:03d}@backfill.example" for i in range(n)]


def in_thread(fn: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    box: dict[str, Any] = {}

    def body() -> None:
        try:
            box["value"] = fn()
        except BaseException as e:  # noqa: BLE001 - reported by the test
            box["error"] = e

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    return thread, box


def reset(engine: sa.Engine) -> None:
    """The table and the state tables, new and empty."""
    md = sa.MetaData()
    sa.Table("bf_person", md,
             sa.Column("id", sa.Integer, primary_key=True,
                       autoincrement=False),
             *(sa.Column(n, sa.LargeBinary) for n in (
                 "email", "email_bidx", "email_new", "note", "note_bidx")),
             *(sa.Column(n, sa.Text) for n in ("email_old", "note_old")),
             sa.Column("tenant", sa.String(50)),
             sa.Column("region", sa.String(50)),
             sa.Column("touched", sa.Integer))
    md.drop_all(engine)
    md.create_all(engine)
    state.state_metadata.drop_all(engine)
    with engine.begin() as c:
        state.init(c)


def leaks(text: str, app: App, values: Iterable[str]) -> list[str]:
    """What of the table's contents `text` holds (BF-16): a plaintext, an
    envelope or an index value, raw, in hex or in base64."""
    found = [v for v in values if v in text]
    for column in ("email", "email_bidx", "email_new", "note", "note_bidx"):
        for v in app.raw(column).values():
            if not isinstance(v, bytes) or len(v) < 2:
                continue
            # a two-byte index value is four hex digits, which a UUID or a
            # hash in the output holds by chance; its repr is not
            forms = [repr(v)[2:-1]]
            if len(v) > 8:
                forms += [v.hex(), base64.b64encode(v).decode()]
            found += [column for f in forms if len(f) > 3 and f in text]
    return found


def database_url(tmp: Any) -> str:
    u = url()
    return f"sqlite:///{tmp / 'backfill.sqlite'}" if u == "sqlite://" else u
