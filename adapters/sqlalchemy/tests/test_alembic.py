"""Migrations Alembic generates over encrypted and index columns (#590).

Each test runs `alembic revision --autogenerate` and `alembic upgrade`
through Alembic's own commands, in a project whose `env.py` passes
`fieldseal_sqlalchemy.alembic.render_item`, as the README says.
"""

from __future__ import annotations

import io
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import alembic
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from fieldseal import read_header
from fieldseal.errors import NotCiphertext
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, registry

from fieldseal_sqlalchemy import Encrypted, IndexColumn, fieldseal_table
from fieldseal_sqlalchemy.alembic import render_item

from .conftest import (
    C_EMAIL,
    C_NOTE,
    DB,
    T_PATIENT,
    client_kwargs,
    email_index,
    install,
)

ENV = '''
from alembic import context

given = context.config.attributes
with given["engine"].connect() as connection:
    context.configure(
        connection=connection, target_metadata=given["metadata"],
        render_as_batch=connection.dialect.name == "sqlite", **given["options"])
    with context.begin_transaction():
        context.run_migrations()
'''

TABLE = "fs_migrated"
# A backslash escape, which a `::bytea` cast rewrites with no error.
LEGACY = "Zoë\\101@Example.com"


class Project:
    """An Alembic project over one engine. `options` go to
    `context.configure()`."""

    def __init__(self, path: Path, engine: Engine) -> None:
        self.engine = engine
        self.options: dict[str, Any] = {"render_item": render_item}
        self.versions = path / "versions"
        self.versions.mkdir(parents=True)
        (path / "env.py").write_text(ENV, "utf-8")
        shutil.copy(Path(alembic.__file__).parent
                    / "templates/generic/script.py.mako", path)
        self.config = Config(stdout=io.StringIO())
        self.config.set_main_option("script_location", str(path))

    def _given(self, metadata: Any = None) -> None:
        self.config.attributes.update(
            engine=self.engine, metadata=metadata, options=self.options)

    def generate(self, metadata: sa.MetaData) -> Path:
        self._given(metadata)
        script: Any = command.revision(self.config, "m", autogenerate=True)
        return Path(script.path)

    def upgrade(self) -> None:
        self._given()
        command.upgrade(self.config, "head")

    def downgrade(self) -> None:
        self._given()
        command.downgrade(self.config, "base")

    def check(self, metadata: sa.MetaData) -> None:
        """Raises if autogenerate would write anything more."""
        self._given(metadata)
        command.check(self.config)


@pytest.fixture
def project(tmp_path: Path, make_engine: Callable[..., Engine]
            ) -> Iterator[Project]:
    engine = make_engine()

    def drop() -> None:
        with engine.begin() as conn:
            for name in (TABLE, "alembic_version"):
                conn.execute(sa.text(f"DROP TABLE IF EXISTS {name}"))

    drop()
    yield Project(tmp_path / "migrations", engine)
    drop()


def _table(*columns: sa.Column[Any]) -> sa.Table:
    return sa.Table(
        TABLE, sa.MetaData(),
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        *columns, info=fieldseal_table(T_PATIENT))


def _email() -> list[sa.Column[Any]]:
    return [sa.Column("email", Encrypted(str, column=C_EMAIL)),
            sa.Column("email_bidx", IndexColumn(email_index()), index=True)]


def _more() -> list[sa.Column[Any]]:
    return [sa.Column("note", Encrypted(bytes, column=C_NOTE)),
            sa.Column("email_v2", IndexColumn(email_index(
                index_id="v2", normalize="identity", building=True)))]


def _edit(script: Path, old: str, new: str) -> None:
    text = script.read_text("utf-8")
    assert old in text
    script.write_text(text.replace(old, new), "utf-8")


def _raw(engine: Engine, column: str) -> Any:
    with engine.connect() as conn:
        value = conn.exec_driver_sql(f"SELECT {column} FROM {TABLE}").scalar()
    return bytes(value) if isinstance(value, memoryview) else value


def _round_trip(engine: Engine, table: sa.Table) -> None:
    """Write, look up and read one row through the installed adapter."""
    install(engine, metadata=table.metadata, client=client_kwargs())

    class Row:
        pass

    registry(metadata=table.metadata).map_imperatively(Row, table)
    row: Any = Row
    with Session(engine) as session:
        session.execute(sa.insert(table), [
            {"id": 1, "email": "Ada@Example.com", "note": b"\x00\xff"}])
        session.commit()
        found = session.scalars(
            sa.select(row).where(row.email == "ada@example.com")).one()
        assert (found.email, found.note) == ("Ada@Example.com", b"\x00\xff")
    for column in ("email", "note"):
        assert read_header(_raw(engine, column)).suite_id == 0xFF01
    assert _raw(engine, "email_bidx") and _raw(engine, "email_v2")


def test_a_generated_create_table_runs(project: Project) -> None:
    table = _table(*_email(), *_more())
    text = project.generate(table.metadata).read_text("utf-8")
    assert text.count("sa.LargeBinary()") == 4
    assert "Encrypted" not in text and "IndexColumn" not in text
    assert C_EMAIL not in text and "import fieldseal" not in text
    project.upgrade()
    project.check(table.metadata)
    _round_trip(project.engine, table)
    project.downgrade()
    assert not sa.inspect(project.engine).has_table(TABLE)


def test_a_generated_add_column_runs(project: Project) -> None:
    project.generate(_table(*_email()).metadata)
    project.upgrade()
    table = _table(*_email(), *_more())
    text = project.generate(table.metadata).read_text("utf-8")
    assert "add_column" in text and "create_table" not in text
    assert "Encrypted" not in text and "IndexColumn" not in text
    project.upgrade()
    project.check(table.metadata)
    _round_trip(project.engine, table)
    project.downgrade()


def test_a_migration_runs_beside_an_installed_application(
        project: Project) -> None:
    """An `env.py` that imports the application's engine, `install()` and
    all, and migrates on it. SQLite is made to copy the table's rows."""
    before = _table(*_email())
    project.generate(before.metadata)
    project.upgrade()
    install(project.engine, metadata=before.metadata, client=client_kwargs())
    with project.engine.begin() as conn:
        conn.execute(sa.insert(before), [{"id": 1, "email": "ada@example.com"}])
    stored = _raw(project.engine, "email")
    after = _table(*_email(), *_more())
    script = project.generate(after.metadata)
    if DB == "sqlite":
        _edit(script, "schema=None)", "schema=None, recreate='always')")
    project.upgrade()
    project.check(after.metadata)
    assert _raw(project.engine, "email") == stored
    with project.engine.connect() as conn:
        assert conn.scalar(sa.select(before.c.email)) == "ada@example.com"


def test_a_text_column_made_encrypted_keeps_its_values(
        project: Project) -> None:
    """In place: Postgres refuses the script as generated, and needs the
    README's `postgresql_using`. SQLite's batch mode casts to BLOB."""
    plain = _table(sa.Column("email", sa.String(100)))
    project.generate(plain.metadata)
    project.upgrade()
    with project.engine.begin() as conn:
        conn.execute(sa.text(
            f"INSERT INTO {TABLE} (id, email) VALUES (1, :v)"), {"v": LEGACY})
    table = _table(*_email())
    script = project.generate(table.metadata)
    if DB == "postgres":
        with pytest.raises(sa.exc.ProgrammingError, match="cast automatically"):
            project.upgrade()
        _edit(script, "type_=sa.LargeBinary(),",
              "type_=sa.LargeBinary(), "
              "postgresql_using=\"convert_to(email, 'UTF8')\",")
    project.upgrade()
    project.check(table.metadata)
    assert _raw(project.engine, "email") == LEGACY.encode()
    # still plaintext: refused until it is written again
    install(project.engine, metadata=table.metadata, client=client_kwargs())
    with project.engine.connect() as conn, pytest.raises(NotCiphertext):
        conn.execute(sa.select(table.c.email)).all()


def test_without_the_hook_the_script_does_not_run(project: Project) -> None:
    """What the hook is for. If Alembic learns to print these types, this
    fails, and the hook and the README's section can be looked at again."""
    project.options = {}
    text = project.generate(_table(*_email()).metadata).read_text("utf-8")
    assert "fieldseal_sqlalchemy.types.Encrypted()" in text
    assert "fieldseal_sqlalchemy.types.IndexColumn()" in text
    with pytest.raises(NameError, match="fieldseal_sqlalchemy"):
        project.upgrade()


def test_the_sqlalchemy_prefix_is_the_environments(project: Project) -> None:
    project.options["sqlalchemy_module_prefix"] = "sqlalchemy."
    text = project.generate(_table(*_email()).metadata).read_text("utf-8")
    assert text.count("sqlalchemy.LargeBinary()") == 2


def test_everything_else_is_left_to_alembic() -> None:
    context = SimpleNamespace(opts={"sqlalchemy_module_prefix": None})
    encrypted = Encrypted(str, column=C_EMAIL)
    assert render_item("type", encrypted, context) == "LargeBinary()"
    assert render_item("type", sa.LargeBinary(), context) is False
    assert render_item("type", sa.String(5), context) is False
    assert render_item("column", sa.Column("email", encrypted), context) is False
