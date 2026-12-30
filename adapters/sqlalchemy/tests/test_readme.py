"""The README's "Rows you already have", run as printed: the backfill
command, and the loop that stands in for the jobs it does not have yet
(`docs/31` §9, §12).

The code is taken from the README, so the text cannot drift from what is tested.
The quickstart is run from the built wheel by `tools/release/smoke.py`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import textwrap
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from fieldseal import FieldContext, read_header
from fieldseal.cache import CachePolicy
from fieldseal.keyprovider import (
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)
from sqlalchemy.engine import Engine

from fieldseal_sqlalchemy import (
    Encrypted,
    IndexColumn,
    fieldseal_table,
    tenant_scope,
)

from .conftest import (
    C_EMAIL,
    C_NOTE,
    DB,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
)

README = Path(__file__).parents[1] / "README.md"
MakeEngine = Callable[..., Engine]


def _write_back() -> Callable[..., int]:
    (code,) = [b for b in re.findall(r"^```python\n(.*?)^```$",
                                     README.read_text("utf-8"), re.M | re.S)
               if "def write_back(" in b]
    scope: dict[str, Any] = {}
    exec(compile(code, str(README), "exec"), scope)
    found: Callable[..., int] = scope["write_back"]
    return found


write_back = _write_back()


def _table(md: sa.MetaData, *, second_index: bool = False) -> sa.Table:
    """Plaintext columns, and the encrypted ones added beside them."""
    extra = [sa.Column("email_v2", IndexColumn(email_index(
        source="email_enc", index_id="v2", normalize="identity",
        building=True)))] if second_index else []
    return sa.Table(
        "fs_legacy", md,
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("tenant_id", sa.String(10)),
        sa.Column("email", sa.String(100)),
        sa.Column("born", sa.Date),
        sa.Column("email_enc", Encrypted(str, column=C_EMAIL)),
        sa.Column("email_bidx", IndexColumn(email_index(source="email_enc"))),
        sa.Column("born_enc",
                  Encrypted(dt.date, column=C_NOTE, tenant_bound=True)),
        *extra,
        info=fieldseal_table(T_PATIENT))


ROWS = [{"id": i, "tenant_id": "ab"[i % 2],
         # a backslash escape, which a `::bytea` cast would rewrite
         "email": None if i % 9 == 0 else f"Zoë\\101-{i}@Example.com",
         "born": dt.date(2000, 1, 1 + i % 28)} for i in range(1, 251)]


def _raw(engine: Engine, *columns: str) -> list[tuple[Any, ...]]:
    with engine.connect() as c:
        found = c.exec_driver_sql(
            f"SELECT {', '.join(columns)} FROM fs_legacy ORDER BY id").all()
    return [tuple(bytes(v) if isinstance(v, memoryview) else v for v in r)
            for r in found]


@pytest.fixture
def clean(make_engine: MakeEngine) -> Any:
    """Drops the table after the test, through an engine of its own."""
    yield
    if DB == "postgres":
        engine = make_engine()
        with engine.begin() as c:
            c.exec_driver_sql("DROP TABLE IF EXISTS fs_legacy")


def test_the_loop_encrypts_a_plaintext_column(
        make_engine: MakeEngine, md: sa.MetaData, clean: None) -> None:
    t = _table(md)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    client = install(engine, metadata=md, client=client_kwargs())
    with engine.begin() as c:
        c.execute(sa.insert(t), ROWS)

    todo = t.c.email_enc.is_(None) & t.c.email.is_not(None)
    held = sum(r["email"] is not None for r in ROWS)
    assert write_back(engine, t, {"email_enc": "email"}, where=todo) == held
    for tenant in "ab":
        with tenant_scope(tenant):
            write_back(engine, t, {"born_enc": "born"},
                       where=t.c.tenant_id == tenant)

    for (sealed, index), row in zip(_raw(engine, "email_enc", "email_bidx"),
                                    ROWS, strict=True):
        if row["email"] is None:
            assert sealed is None and index is None
        else:
            assert client.is_ciphertext(sealed) and len(index) == 2
    with engine.connect() as c:
        assert [tuple(r) for r in c.execute(
            sa.select(t.c.id, t.c.email_enc).order_by(t.c.id))] == \
            [(r["id"], r["email"]) for r in ROWS]
        for tenant in "ab":
            with tenant_scope(tenant):
                got = c.execute(sa.select(t.c.id, t.c.born_enc).where(
                    t.c.tenant_id == tenant)).all()
            assert {r.id: r.born_enc for r in got} == {
                r["id"]: r["born"] for r in ROWS if r["tenant_id"] == tenant}

    # run again after a newer write, it leaves that write alone
    with engine.begin() as c:
        c.execute(sa.update(t).where(t.c.id == sa.bindparam("pk")),
                  [{"pk": 1, "email_enc": "newer@example.com"}])
    assert write_back(engine, t, {"email_enc": "email"}, where=todo) == 0
    with engine.connect() as c:
        assert c.scalar(sa.select(t.c.email_enc).where(t.c.id == 1)) == \
            "newer@example.com"


class _Wrapper:
    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        return wrapped


OLD, NEW = b"\x01" * 16, b"\x02" * 16


def _provider(active: int) -> EnvelopeKeyProvider:
    return EnvelopeKeyProvider(
        wrapper=_Wrapper(),
        directory=InMemoryKeyDirectory([WrappedKeySet(
            scope=b"",
            versions=(WrappedKeyVersion(1, OLD, b"\x11" * 32),
                      WrappedKeyVersion(2, NEW, b"\x22" * 32)),
            active_version=active,
            index_keys=(WrappedIndexKey(1, b"\x33" * 32),))]),
        cache=CachePolicy(max_age=dt.timedelta(minutes=5),
                          max_uses=1_000_000, capacity=16))


def _install(engine: Engine, md: sa.MetaData, active: int) -> None:
    client = install(engine, metadata=md, client={
        **client_kwargs(), "key_provider": _provider(active)})
    ctx = FieldContext(table_uuid=uuid.UUID(T_PATIENT).bytes,
                       column_uuid=uuid.UUID(C_EMAIL).bytes)
    asyncio.run(client.warm([ctx, ctx.for_index("exact"),
                             ctx.for_index("v2")]))


def test_the_loop_fills_a_building_index_and_rotates_a_key(
        make_engine: MakeEngine, md: sa.MetaData, clean: None) -> None:
    t = _table(md)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    _install(engine, md, active=1)
    with engine.begin() as c:
        c.execute(sa.insert(t), [
            {"id": r["id"], "email_enc": r["email"]} for r in ROWS])
        c.exec_driver_sql("ALTER TABLE fs_legacy ADD COLUMN email_v2 "
                          + ("bytea" if DB == "postgres" else "BLOB"))
    old = _raw(engine, "email_enc", "email_bidx", "email_v2")
    assert {read_header(r[0]).key_id for r in old if r[0]} == {OLD}
    assert {r[2] for r in old} == {None}

    # the next deployment: version 2 active, a second index building
    after = sa.MetaData()
    t = _table(after, second_index=True)
    again = sa.create_engine(engine.url, hide_parameters=True)
    _install(again, after, active=2)
    held = sum(r["email"] is not None for r in ROWS)
    lacking = t.c.email_v2.is_(None) & t.c.email_enc.is_not(None)
    count = sa.select(sa.func.count()).where(lacking)
    with again.connect() as c:
        assert c.scalar(count) == held
    same = {"email_enc": "email_enc"}
    assert write_back(again, t, same, where=lacking) == held
    with again.connect() as c:
        assert c.scalar(count) == 0
    filled = _raw(again, "email_enc")
    # and every row again, from where a stopped run left off
    assert write_back(again, t, same) == len(ROWS)
    assert write_back(again, t, same, after=200) == len(ROWS) - 200
    assert all(a[0] is None or a != b
               for a, b in zip(filled, _raw(again, "email_enc"), strict=True))

    new = _raw(again, "email_enc", "email_bidx", "email_v2")
    assert {read_header(r[0]).key_id for r in new if r[0]} == {NEW}
    assert [r[1] for r in new] == [r[1] for r in old]
    assert all((r[2] is None) == (r[0] is None) for r in new)
    with again.connect() as c:
        assert list(c.scalars(sa.select(t.c.email_enc).order_by(t.c.id))) == [
            r["email"] for r in ROWS]
    again.dispose()


def test_the_loop_does_not_undo_a_write_made_meanwhile(
        make_engine: MakeEngine, md: sa.MetaData, clean: None) -> None:
    """A write that starts after the page is read waits for the batch, and is
    the value left. Without the lock it is lost."""
    t = _table(md)
    engine = make_engine()
    md.drop_all(engine)
    md.create_all(engine)
    install(engine, metadata=md, client=client_kwargs())
    with engine.begin() as c:
        c.execute(sa.insert(t), [{"id": 1, "email_enc": "old@example.com"}])

    def write() -> None:
        with engine.begin() as c:
            c.execute(sa.update(t).where(t.c.id == sa.bindparam("pk")),
                      [{"pk": 1, "email_enc": "new@example.com"}])

    writer = threading.Thread(target=write)
    waited: list[bool] = []

    @sa.event.listens_for(engine, "before_cursor_execute")
    def between(conn: Any, cursor: Any, statement: str, *a: Any) -> None:
        # the loop's own UPDATE: its page is read, and nothing is written yet
        if (statement.startswith("UPDATE") and not waited
                and threading.current_thread() is threading.main_thread()):
            writer.start()
            writer.join(timeout=1)
            waited.append(writer.is_alive())

    write_back(engine, t, {"email_enc": "email_enc"})
    writer.join(timeout=30)
    assert waited == [True]
    with engine.connect() as c:
        assert c.scalar(sa.select(t.c.email_enc)) == "new@example.com"


@pytest.mark.skipif(DB != "sqlite", reason="the README's engine is SQLite")
def test_the_backfill_command_runs_as_printed(tmp_path: Path) -> None:
    blocks = {b.splitlines()[0]: b for b in (
        textwrap.dedent(found[2]) for found in re.finditer(
            r"^( *)```(?:python|sh)\n(.*?)^\1```$",
            README.read_text("utf-8"), re.M | re.S))}
    app = tmp_path / "app"
    app.mkdir()
    old = "    id: Mapped[int] = mapped_column(primary_key=True)\n"
    models = blocks["# app/models.py"]
    assert models.count(old) == 1
    (app / "models.py").write_text(models.replace(
        old, old + "    email_legacy: Mapped[str | None]\n"), "utf-8")
    (app / "backfill.py").write_text(blocks["# app/backfill.py"], "utf-8")
    db = blocks["# app/db.py"]
    keys = db[db.index("keys = "):db.index("engine = ")]
    (app / "keys.py").write_text(
        "import os\nfrom fieldseal.keyprovider import StaticKeyProvider\n"
        + keys, "utf-8")
    with sqlite3.connect(tmp_path / "app.db") as c:
        c.executescript(
            "CREATE TABLE patient (id INTEGER PRIMARY KEY, email_legacy TEXT, "
            "email BLOB, email_bidx BLOB); INSERT INTO patient "
            "(email_legacy) VALUES ('ada@example.com'), (NULL)")
    env = {**os.environ, "FIELDSEAL_KEY_ID": "00" * 16,
           "FIELDSEAL_DEK": "11" * 32, "FIELDSEAL_INDEX_KEY": "22" * 32}
    script = "\n".join(b for first, b in blocks.items()
                       if first.startswith("fieldseal-sqlalchemy "))
    lines = [shlex.split(line) for line in
             script.replace("\\\n", " ").splitlines() if line]
    assert [line[1:3] for line in lines] == [
        ["lock", "app.models:Base"], ["backfill", "init"],
        ["backfill", "encrypt"], ["backfill", "verify"],
        ["backfill", "reindex"],
        ["backfill", "reindex"]]

    def tool(args: list[str]) -> str:
        done = subprocess.run(
            [sys.executable, "-c", "import sys; from fieldseal_sqlalchemy"
             ".cli import main; sys.exit(main())", *args],
            cwd=tmp_path, env=env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout

    lock, init, encrypt, verify, fill, check = (args for _, *args in lines)
    for args in (lock, init):
        tool(args)
    assert '"values_written": 1' in tool(encrypt)
    assert '"strict_gate": true' in tool(verify)
    with sqlite3.connect(tmp_path / "app.db") as c:
        rows = c.execute("SELECT length(email), length(email_bidx) "
                         "FROM patient ORDER BY id").fetchall()
        c.execute("ALTER TABLE patient ADD COLUMN email_v2 BLOB")
    assert rows == [(126, 2), (None, None)]

    # *Fill a new index*: the second index, declared, locked and filled
    index = models[models.index("    email_bidx:"):].rstrip("\n")
    second = index.replace("email_bidx", "email_v2").replace(
        'source="email"', 'source="email", index_id="v2", building=True')
    with (app / "models.py").open("a", encoding="utf-8") as f:
        f.write(second + "\n")
    tool(lock)
    assert '"index_complete": true' in (out := tool(fill))
    assert '"values_written": 1' in out
    assert '"matched": 1, "mismatched": 0' in tool(check)
    assert '"values_written": 0' in tool(fill)
