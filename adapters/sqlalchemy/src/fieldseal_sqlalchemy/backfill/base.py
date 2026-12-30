"""What every module of the frontend shares: the procedure's version and the
one refusal type."""

from __future__ import annotations

#: `tools/backfill/PROCEDURE.md`'s version. A run row written under another
#: one is refused on resume (PROCEDURE §3).
PROCEDURE_VERSION = 5


class BackfillError(Exception):
    """A refusal or a stop, with a message for the operator.

    Never carries a plaintext value, an envelope, an index value or key
    material (PROCEDURE §9 item 5).
    """
