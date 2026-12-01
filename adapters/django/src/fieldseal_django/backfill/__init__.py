"""The Django backfill frontend (`tools/backfill/PROCEDURE.md`, version 5).

A frontend is a thin program over one adapter. Everything that decides what a
run stores is the procedure's; what is here is the Django spelling of it: the
state tables through a raw cursor, the batch as one `atomic()` block, the
legacy value read through `Encrypted.from_db_value` or the ORM, every
`encrypt` write through `FieldsealQuerySet.bulk_update`, every `reindex`
write an `UPDATE` of the target index column alone (PROCEDURE §13.3, D-6),
and every `clear` write an `UPDATE` that sets a scope's index columns to
NULL (PROCEDURE §14).

Built so far: the `encrypt` job, the `reindex` job (§13) and its sample
check (§13.5), and the `clear` job and its check (§14). `rotate` and the
census by key wait on a header accessor no core exports yet (PROCEDURE §11,
D-1); `verify` is not built.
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
