"""One transaction at a time on the engine the setup returned (`docs/31`
§12.5, PROCEDURE §5.2 step 2).

**SQLite.** A batch has to hold the write lock from its start. SQLAlchemy has
no setting that begins a transaction with `BEGIN IMMEDIATE`, and sent through
SQLAlchemy it fails where the application's engine has begun one already. So
it is issued on the driver's connection, in `sqlite3`'s manual mode, once
whatever the driver had open is ended. The driver's settings are put back
before the connection returns to the pool.

**PostgreSQL.** `READ COMMITTED`, set on the connection whatever the engine's
default is: under a snapshot, §4's comparison would read an earlier run as it
was and not as it ended (#308).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import OperationalError

from .base import BackfillError


class Database:
    """The engine, and how a transaction of the frontend's begins on it."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.sqlite = engine.dialect.name == "sqlite"

    @contextmanager
    def reading(self) -> Iterator[Connection]:
        """A connection for reads that need no lock."""
        with self.engine.connect() as conn:
            yield conn

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        """One transaction: committed if the block ends, else rolled back."""
        with self.engine.connect() as conn:
            if not self.sqlite:
                conn = conn.execution_options(isolation_level="READ COMMITTED")
                with conn.begin():
                    yield conn
                return
            begun = conn.begin()
            driver: Any = conn.connection.dbapi_connection
            before = (driver.autocommit, driver.isolation_level)
            try:
                driver.autocommit = sqlite3.LEGACY_TRANSACTION_CONTROL
                driver.isolation_level = None
                if driver.in_transaction:
                    driver.rollback()
                try:
                    driver.execute("BEGIN IMMEDIATE")
                except sqlite3.Error as e:
                    raise OperationalError("BEGIN IMMEDIATE", None, e
                                           ) from None
                with begun:
                    yield conn
            finally:
                if begun.is_active:
                    begun.rollback()
                driver.isolation_level = before[1]
                driver.autocommit = before[0]


def check_engine(engine: Any) -> None:
    """Refuse an engine no job can run on (`docs/31` §12.3)."""
    dialect = engine.dialect
    if dialect.name not in ("sqlite", "postgresql"):
        raise BackfillError(
            f"the engine's database is {dialect.name}. The procedure is "
            "written for SQLite and PostgreSQL (tools/backfill/PROCEDURE.md "
            "§3).")
    if dialect.is_async:
        raise BackfillError(
            f"the engine's driver, {dialect.driver}, is asynchronous. A "
            "backfill does one thing at a time: in the setup function, build "
            "a synchronous engine on the same database (sqlite:/// or "
            "postgresql+psycopg://) and install that (docs/31 §12.3).")
    if dialect.name == "sqlite" and dialect.driver != "pysqlite":
        raise BackfillError(
            f"the engine's driver, {dialect.driver}, is not Python's sqlite3, "
            "which is the one this frontend begins a batch's transaction on "
            "(docs/31 §12.5). Build the engine from a sqlite:/// URL.")
    if engine.get_execution_options().get("schema_translate_map"):
        raise BackfillError(
            "the engine has a schema_translate_map. The job reads and writes "
            "the table under the schema it declares, which is not the one "
            "your application uses through that map. In the setup function, "
            "build an engine without it. For a table that declares no "
            "schema, on PostgreSQL, make the one schema to convert that "
            "engine's whole search_path, and run init and the job once for "
            "each, so that each has its own state tables (docs/31 §12.3).")
