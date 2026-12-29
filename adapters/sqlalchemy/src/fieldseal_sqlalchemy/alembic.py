"""Encrypted columns in a migration Alembic generates (`docs/31` §9, #590).

In a migration, an encrypted column and an index column are both
`sa.LargeBinary()`: that is the type they are stored under, and the
declaration stays out of a script that outlives it. The lockfile (§2.4) is
what compares declarations. Left alone, `alembic revision --autogenerate`
prints both types with no arguments, and the script fails when it runs.

Alembic is not a dependency: nothing here imports it. `alembic` in
`from alembic import op` is still Alembic, since Python 3 has no implicit
relative imports.
"""

from __future__ import annotations

from typing import Any, Literal

from .types import Encrypted, IndexColumn


def render_item(type_: str, obj: Any, autogen_context: Any
                ) -> str | Literal[False]:
    """Alembic's `render_item` hook, for `context.configure()` in `env.py`.

    An `Encrypted` or `IndexColumn` type renders as `sa.LargeBinary()`, under
    the `sqlalchemy_module_prefix` the environment sets. Everything else gets
    `False`, which leaves it to Alembic, so an application with a
    `render_item` of its own calls this one first or last.
    """
    if type_ == "type" and isinstance(obj, (Encrypted, IndexColumn)):
        prefix = autogen_context.opts["sqlalchemy_module_prefix"] or ""
        return f"{prefix}LargeBinary()"
    return False
