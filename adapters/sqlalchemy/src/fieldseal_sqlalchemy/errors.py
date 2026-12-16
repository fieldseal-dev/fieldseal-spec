"""Adapter-level exceptions (`docs/31` §2.1, §5, §10).

The core's `fieldseal.errors` taxonomy (spec §9) covers what the core refuses.
These cover what this adapter refuses: SQLAlchemy paths that would write
plaintext, mis-serve a query, or leave an index out of step with its source if
the adapter stayed quiet. Spec §10.2: throw, never degrade.

Every refusal the engine hook decides is raised from `before_execute`, which
SQLAlchemy does not wrap, so the caller catches these classes themselves and no
message carries the row's parameters (`docs/31` §2.1, measured in §1). The type
guards below the hook are defence in depth; a refusal there reaches the caller
as a `StatementError` whose `.orig` is one of these.
"""

from __future__ import annotations

from fieldseal.errors import FieldsealError


class FieldsealAdapterError(FieldsealError):
    """Base for every refusal this adapter adds to the core's §9 set.

    It subclasses the core's base so that code catching `FieldsealError`
    around a write does not miss an adapter refusal: to a caller both mean the
    value was not stored the way it asked.
    """


class FieldsealNotSupported(FieldsealAdapterError):
    """A SQLAlchemy path this adapter cannot serve correctly (spec §10.2).

    The message names the path and, where there is one, the supported form.
    It never carries a value (spec §9).
    """


class FieldsealUnindexable(FieldsealNotSupported):
    """A value an index's normalizer cannot take, under
    `on_unindexable="refuse"` (`docs/31` §10, `docs/09` §7.2).

    New in this adapter: SQLAlchemy has no form layer for Django's
    `ValidationError`. `user_message` is `docs/12` §10.2's message for the
    person who typed the value; `str(e)` is the engineer's, naming the column,
    the code point and its position in code points.
    """

    def __init__(self, message: str, *, label: str, user_message: str) -> None:
        super().__init__(message)
        self.label = label
        self.user_message = user_message


class FieldsealConfigurationError(FieldsealAdapterError):
    """A declaration or an installation this adapter refuses at construction
    or at `install()` (`docs/31` §5). A startup refusal lists every finding at
    once, each with its FS-S id, in `findings`."""

    def __init__(self, message: str, *,
                 findings: tuple[tuple[str, str], ...] = ()) -> None:
        super().__init__(message)
        self.findings = findings
