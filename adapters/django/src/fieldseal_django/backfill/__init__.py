"""The Django backfill frontend (`tools/backfill/PROCEDURE.md`, version 5).

A frontend is a thin program over one adapter. Everything that decides what a
run stores is the procedure's; what is here is the Django spelling of it: the
state tables through a raw cursor, the batch as one `atomic()` block, the
legacy value read through `Encrypted.from_db_value` or the ORM, every
`encrypt` write through `FieldsealQuerySet.bulk_update`, every `reindex`
write an `UPDATE` of the target index column alone (PROCEDURE §13.3, D-6),
every `rotate` write an `UPDATE` of the envelope column alone with the
core's `rotate` output (PROCEDURE §7.3, D-2), and every `clear` write an
`UPDATE` that sets a scope's index columns to NULL (PROCEDURE §14).

Built: the `encrypt` job, the `rotate` job (§7), the `reindex` job (§13)
and its sample check (§13.5), the `clear` job and its check (§14), and
`verify` (§8), which reads only: its census classifies by §6.2's table
through `encrypt.classify`, the function a run's batch calls, and counts
each `current` value by key.
"""

from __future__ import annotations

#: The `procedure_version` this frontend implements and writes.
PROCEDURE_VERSION = 5


class BackfillError(Exception):
    """A refusal or a stop the operator has to act on.

    The message is this package's own text. It never carries a database or
    core error message, because either can quote a value (PROCEDURE §9
    item 5).
    """
