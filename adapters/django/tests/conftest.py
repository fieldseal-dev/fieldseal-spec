"""Fixtures shared across the Django adapter's tests."""

from __future__ import annotations

import contextlib
import sys

import pytest
from django.db import DEFAULT_DB_ALIAS, connection, connections
from django.test.utils import override_settings

from .migration_cases import Case, guard_off


def set_on_connection(mp: pytest.MonkeyPatch, name: str, value: object,
                      alias: str = DEFAULT_DB_ALIAS) -> None:
    """Set `name` on the connection wrapper for `alias` until `mp` undoes.

    Through the wrapper's own `__dict__`, so the undo puts back exactly what
    was there, and deletes the entry if there was none. `mp.setattr` on the
    wrapper or on the `connection` proxy writes the same entry, but pytest
    < 9.2 records the old value with a plain lookup, which finds the class
    attribute, and its undo writes that onto the instance (pytest #10644).
    The copy then hides the class attribute for the rest of the session, so
    a later test that patches the class reads the stale value. The entry
    also wins over the class here, so the relabel holds whatever an earlier
    test left behind.
    """
    mp.setitem(vars(connections[alias]), name, value)


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    made: list[Case] = []
    stack = contextlib.ExitStack()

    def make(old: str = "", change="", graph=None) -> Case:
        c = Case(tmp_path, old, change, graph)
        made.append(c)
        stack.enter_context(
            override_settings(MIGRATION_MODULES={"app252": c.package}))
        return c

    try:
        yield make
    finally:
        try:
            for c in made:
                # Unapplying may cross a plain AlterField a test applied with
                # the guard off; the guard has been asserted by then.
                with guard_off():
                    c.migrate("zero")
        finally:
            # A squashed migration's own row outlives `migrate zero`.
            with connection.cursor() as cur:
                cur.execute("DELETE FROM django_migrations "
                            "WHERE app = 'app252'")
            stack.close()
            for name in list(sys.modules):
                if name.startswith("m252_"):
                    del sys.modules[name]
