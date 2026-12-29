"""The backfill frontend (`docs/31` §12), over `tools/backfill/PROCEDURE.md`
version 5: `fieldseal-sqlalchemy backfill`.

Built so far (#562): `init`, `encrypt`, `resume` and `abandon`. `reindex`,
`verify`, `rotate` and `clear` are not built yet.

`state_metadata` is the `MetaData` of the three state tables. Add it to
Alembic's `target_metadata`, or autogenerate proposes to drop them.
"""

from .base import PROCEDURE_VERSION, BackfillError
from .state import state_metadata

__all__ = ["PROCEDURE_VERSION", "BackfillError", "state_metadata"]
