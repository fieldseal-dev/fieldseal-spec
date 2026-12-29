"""Changing a column into an `Encrypted(..., storage="binary")` one (#252), and
refusing a change of an `Encrypted` column's identity (#288), of a blind
index's declaration (#303), or out of `Encrypted` (#319).

**What goes wrong without this module.** A migration's plain `AlterField` from
`CharField(...)` to `Encrypted(CharField(...))` changes the column type to
`bytea` on PostgreSQL, and Django's schema editor converts the rows with
`USING "col"::bytea` (`_using_sql` in `django/db/backends/postgresql/
schema.py`) whenever the two fields' data types differ. That cast reads the
text as `bytea` *input*, not as characters:

- a backslash escape is decoded (`a\\101b` is stored as `aAb`), and a leading
  `\\x` is read as hex (`\\x41` is stored as `A`), with no error. The adapter's
  permissive read then returns the rewritten value as if it were the legacy
  one, and the in-place backfill encrypts it and indexes it;
- any other backslash (`C:\\path`) fails the migration;
- on PostgreSQL 18 an integer becomes its big-endian bytes, and an integer
  whose bytes are ASCII digits reads back as a different integer with no
  error (825373492 is stored as `1234`); every other non-string type has no
  cast and fails.

Measured on PostgreSQL 17.11 and 18.6 (#252). Nothing the field can do stops
it: `_using_sql` consults only the two fields' data types, so the field has no
way to supply its own `USING` expression.

**What this module adds.**

- `ConvertToEncrypted`, an `AlterField` whose state change is identical and
  whose SQL is right: on PostgreSQL it converts a string column with
  `convert_to(col, 'UTF8')`, which is exactly spec §3.6's `string` rendering,
  and refuses every other inner type; on SQLite it is a plain `AlterField`,
  whose table rebuild keeps each value's storage class and whose legacy values
  the field already reads (#251).
- `refuse_unsafe_alter_fields`, a `pre_migrate` receiver. Before `migrate`
  runs any DDL it walks the plan with the states Django's executor will use,
  forwards or backwards, and refuses (spec §10.2: where a path would silently
  return wrong results, the adapter MUST throw):

  - on every backend, an `AlterField` between two `Encrypted` declarations
    that changes the `column_uuid`, the inner field's spec §3.6 logical type,
    `tenant_bound` or `storage` (#288), and a `ConvertToEncrypted` that would
    refuse when it runs;
  - on PostgreSQL, a plain `AlterField` that would cast a column between
    `bytea` and another type with an `Encrypted` field on either side (#252).
    `makemigrations` writes the plain `AlterField`, so without the receiver
    the default path is the corrupting one;
  - on every backend, an `AlterField` that changes a blind index's
    declaration (#303): between two `Encrypted` declarations that both carry
    a `BlindIndex`, its `index_id`, `idf`, `normalize` or `truncate_bits`,
    its `time_cost` or `memory_kib` under Argon2id, or its `suite_id` when
    both sides state one; between two `EncryptedIndex` fields, `source`.
    Since #327 the comparison is per `index_id` across `index=` and
    `building=`: adding or removing a building index and the switch (a
    serving index replaced by one already declared building) pass, a
    building declaration changed under the same id does not. Per migration,
    the walk also compares the declaration each `EncryptedIndex` column
    stores (its stated `index_id`, or the serving index when it states none)
    and refuses a migration that moves one, which is what an unstated
    `index_id` does across the switch;
  - on every backend, an `AlterField` (a `ConvertToEncrypted` included) that
    takes the column out of `Encrypted` in the direction it runs (#319):
    forwards from `Encrypted` to a plain field, or unapplying a change from a
    plain field into `Encrypted`.

  Every problem in the plan is reported in one refusal.

**What #288 adds.** Four attributes are the stored value's identity, and an
`AlterField` that changes one leaves every envelope written under an identity
the field no longer has. Since #283 a change to the first three runs no SQL
at all (`column_uuid`, `tenant_bound` and the inner field are in
`non_db_attrs`); a `storage` change does run SQL (a table rebuild on SQLite,
the bytea/text cast of #252 on PostgreSQL), which converts no value into the
new form: a changed `column_uuid` is a key the
field no longer derives (spec §6.1), a changed logical type is a different
rendering (§3.6), a changed `tenant_bound` a different tenant in the key and
context (§6; docs/12 §4), a changed `storage` a different §3.3 form. The
receiver refuses them under `migrate --fake` as well, since `pre_migrate` does
not say the run is fake, and when a migration is unapplied, which is the same
change reversed. What passes: a change that keeps the logical type
(`max_length`, `EmailField` to `CharField`) and a change to
`unindexable_noun` or any other attribute the stored bytes and the decrypt
context do not depend on (a change to `index` is #303's, below); and a
`SeparateDatabaseAndState` whose `state_operations` carry the `AlterField`,
the operator's statement that the values were re-encrypted some other way
(only its database operations are checked). `tenant_bound` is compared as
declared, so a change between unstated and a value is refused: the model's
`FieldsealMeta` decides an unstated one, and a migration state does not carry
it.

**What #303 adds.** The index half. A change to a blind index's declaration
runs no SQL either (`index` and `source` are in `non_db_attrs`), and the
stored index values stay those of the old declaration. Spec §7.8 says the
IDF, the normalize function, the truncation length and the key-derivation
context, `index_id` and the declared `suite_id` (§7.2) included, MUST NOT
change once written; an equality lookup then derives the new value, matches
none of the stored ones and returns no rows, the silent empty result spec
§10.2 says the adapter must refuse. Refused, by the same walk and with the
same escape hatch: both sides `Encrypted` with a `BlindIndex` and any of
`index_id`, `idf`, `normalize`, `truncate_bits` differing; `time_cost` and
`memory_kib`, as declared, when both sides use `argon2id` (a change between
unstated and a value is refused, which may over-refuse); `suite_id`, only when
both sides state one; and two `EncryptedIndex` fields whose `source` differs.
Not refused: adding a `BlindIndex` where there was none, removing one, a
change to `projected_population`, `cardinality_override`, `skewed`,
`on_unindexable` or `unindexable_override`, and a `suite_id` going from
unstated to a value or back. The last is what #213 made every project with an
index generate, an `AlterField` that records the suite the index was always
derived under, and unapplying it must work too. The supported route to a
changed index is a new one beside it (#315): the new declaration under a new
`index_id` in `building=[...]` (#327), filled by the backfill's `reindex` job
(#328, `tools/backfill/PROCEDURE.md` §13), then the switch. The message names
it step by step (#329); the escape hatch is the statement that the index was
rebuilt under the new declaration by other means.

**What #319 adds.** The exit. An `AlterField` from `Encrypted` to a plain
field leaves the stored envelopes where they are, and the field stops
decrypting them: reads return the envelope (its bytes, its base64 text, or on
PostgreSQL a cast's text form of it) as the value with no error, and writes
store plaintext beside them. Measured for the bytes, from
`Encrypted(BinaryField())` to `BinaryField`, on SQLite and PostgreSQL 17
(`tests/test_alter_field_out_of_encrypted.py`); the base64 and cast forms
follow from the column types and were not measured. The likeliest way there is an
`Encrypted(...)` wrapper lost in a refactor or a merge, then `makemigrations`.
Refused in the direction the plan runs, by the same walk and with the same
escape hatch (a `SeparateDatabaseAndState` whose `state_operations` carry
it: the operator's statement that the values were decrypted by other means,
or that the column never held an envelope). Unapplying a change into
`Encrypted` is the same exit and is refused too, `ConvertToEncrypted`
included, even before any value was encrypted: the walk cannot see the
rows. Going into `Encrypted` passes, and so does unapplying a change out of
it: a legacy value is then read as plaintext only in `permissive`, and
`strict` raises `NOT_CIPHERTEXT`; it is also how a project that applied such
a change before #319 gets back. On PostgreSQL a string column out of
`binary` storage (refused forwards by #252 already, so applied only past it)
cannot go back that way as written: the unapply would cast `varchar` into
`bytea`, #252's refusal. Rewrite that migration's `AlterField` as
`ConvertToEncrypted` (same arguments) first; unapplying it then converts the
text with `convert_to`. The Prisma adapter refuses the equivalent at
`prisma generate` (#317).

**What #579 adds.** An index that comes to serve rows written without it. While
an index is undeclared no write derives it, so restoring it (the column kept,
or dropped and added again) serves lookups that miss every row written in
between, with no error; a first index declared in `index=` over a column that
already holds rows is the same thing. The two states the plan starts and ends
in are compared (`_unfilled_indexes`), and unlike the checks above the rows
are looked at: an index that the start did not already keep up to date is
refused when its source column holds a value. A building index is refused only
over a kept index column that holds values, which a `reindex` run would take
for its own (`tools/backfill/PROCEDURE.md` §13.2). An empty table, a table the
plan creates and a fresh database pass. Same escape hatch.

The walk starts for a plan with any `AlterField` in it, on every backend
(since #319: one to a plain field may be leaving `Encrypted`, and only the
state before it says so), or with an operation that can bring an index column
back (#579).

**Scope.** The refusal guards `migrate` only. A deployment that ships a new
declaration without running `migrate`, or a declaration change with no
migration generated for it, is not stopped: the refusal prevents the loss only
when a failed `migrate` stops the deploy. A fresh database, test databases
included, runs the whole history, so a historical `AlterField` that changed
one of the four is refused there although the table is empty (docs/12 §6).

Neither runs any cryptography: the conversion is the database's own text
encoding, and the backfill (`tools/backfill/PROCEDURE.md`) does the
encrypting afterwards.
"""

from __future__ import annotations

import contextlib
import re
import uuid as _uuid
from collections.abc import Callable, Iterator
from typing import Any

from django.db import (
    OperationalError,
    ProgrammingError,
    connections,
    transaction,
)
from django.db.migrations.operations import (
    AddField,
    AlterField,
    DeleteModel,
    RemoveField,
    RenameField,
    RenameModel,
    SeparateDatabaseAndState,
)
from django.db.models import NOT_PROVIDED

from .codec import logical_type
from .errors import FieldsealNotSupported

_ISSUE = "https://github.com/fieldseal-dev/fieldseal-spec/issues/252"
_ISSUE_288 = "https://github.com/fieldseal-dev/fieldseal-spec/issues/288"
_ISSUE_303 = "https://github.com/fieldseal-dev/fieldseal-spec/issues/303"
_ISSUE_319 = "https://github.com/fieldseal-dev/fieldseal-spec/issues/319"
_ISSUE_579 = "https://github.com/fieldseal-dev/fieldseal-spec/issues/579"

#: The PostgreSQL column types `convert_to` reads as characters: what
#: Django's `CharField` family (`varchar(n)`, or `varchar` with no length)
#: and `TextField` (`text`) create.
_PG_TEXT_TYPE = re.compile(r"^(varchar(\(\d+\))?|text)$")


def _encrypted_binary(field: Any) -> bool:
    from .fields import Encrypted

    return isinstance(field, Encrypted) and field.storage == "binary"


def _is_encrypted(field: Any) -> bool:
    from .fields import Encrypted

    return isinstance(field, Encrypted)


def _is_encrypted_index(field: Any) -> bool:
    from .fields import EncryptedIndex

    return isinstance(field, EncryptedIndex)


def _leaves_encrypted(before: Any, after: Any, backwards: bool) -> bool:
    """Whether an `AlterField` from `before` to `after` takes the column out
    of `Encrypted` in the direction the plan runs it (#319): forwards from
    `Encrypted` to a plain field, or unapplying a change from a plain field
    into `Encrypted`. The stored envelopes stay, the field stops decrypting
    them, and writes store plaintext beside them. Going into `Encrypted` is
    the conversion and is not this refusal's: there a legacy value is read
    as plaintext only in `permissive`, and `strict` raises."""
    if backwards:
        return _is_encrypted(after) and not _is_encrypted(before)
    return _is_encrypted(before) and not _is_encrypted(after)


def casts_into_or_out_of_bytea(old: Any, new: Any, connection: Any) -> bool:
    """Whether a plain `AlterField` from `old` to `new` would run Django's
    cast between `bytea` and another type, with an `Encrypted` field on
    either side.

    Symmetric on purpose: the same pair is the backwards direction of the
    reverse migration. And not limited to a `binary` field: `bytea::text`
    writes `\\x…` hex text, so a `BinaryField` changed into
    `Encrypted(BinaryField(), storage="base64")` stores `\\x4142` for `AB`,
    which is no more the value than `aAb` is.
    """
    if not (_is_encrypted(old) or _is_encrypted(new)):
        return False
    old_type, new_type = old.db_type(connection), new.db_type(connection)
    bytea = connection.data_types["BinaryField"]
    return bool(old_type != new_type and bytea in (old_type, new_type))


class ConvertToEncrypted(AlterField):  # type: ignore[misc]
    """An `AlterField` into, or back out of, `Encrypted(..., storage="binary")`
    that converts the rows as text rather than as `bytea` input (#252).

    **Out of `Encrypted` is refused by `migrate` since #319**, in either
    direction: this operation written from `Encrypted` to a plain field, and
    unapplying one written into it. Neither decrypts anything. The code for
    that direction stays, and runs only past the refusal (with the
    `pre_migrate` receiver disconnected).

    Use it in place of the `AlterField` `makemigrations` writes, with the same
    arguments::

        from fieldseal_django.operations import ConvertToEncrypted

        operations = [
            ConvertToEncrypted(
                model_name="patient",
                name="email",
                field=fieldseal_django.fields.Encrypted(
                    models.EmailField(max_length=254), column_uuid="…"),
            ),
        ]

    **What it does, by backend.**

    - **PostgreSQL**, a `CharField` or `TextField` (or subclass) inner field
      over a `varchar` or `text` column: the column becomes `bytea` with
      `USING convert_to(col, 'UTF8')`, which yields the value's UTF-8 bytes,
      spec §3.6's `string` rendering, whatever the text holds. Backwards
      (refused by `migrate`, above), `convert_from(col, 'UTF8')` restores
      the text, and fails loudly on a value that is not UTF-8, which an
      envelope is likely to be. Any other
      inner type is refused: PostgreSQL's text form of a date, a timestamp or
      a numeric is not §3.6's rendering, and no cast from an integer is. Use
      the two-column shape for those (`docs/12` §7).
    - **SQLite**: a plain `AlterField`. The table rebuild copies each value in
      its old storage class, and the field reads those (#251).
    - **Any other backend**: refused, because nothing about it is measured.

    A column that is `bytea` on both sides (a `BinaryField` changed into
    `Encrypted(BinaryField())`) needs no conversion and gets a plain
    `AlterField` everywhere.

    **Private API.** The conversion replaces the schema editor's
    `_using_sql` for the one field being altered, because that method is
    where Django decides the `USING` clause and it takes nothing from the
    field. Everything else `alter_field` does -- dropping a `CharField`'s
    `_like` index before the type change, the nullability, the defaults --
    stays Django's. `tests/test_convert_to_encrypted.py` pins the method's
    shape, so a Django release that renames it fails there rather than here.
    An installed Django is not this repository's CI, so the operation also
    checks at run time: it refuses when the method is gone, and when
    `alter_field` returns without having consulted the replacement for the
    field -- a Django that still has the method but no longer calls it, whose
    `::bytea` cast would then have run. That refusal is raised inside the
    migration's transaction, so on PostgreSQL the `ALTER` rolls back with it
    (unless the migration sets `atomic = False`).
    """

    def describe(self) -> str:
        return (f"Convert field {self.name} on {self.model_name} to or from "
                "Encrypted (binary), as text")

    def reduce(self, operation: Any, app_label: str) -> Any:
        """Never merge with a later `AlterField` of the same field.

        `AlterField.reduce` would replace this operation with the later one,
        so squashing a conversion followed by any change to the encrypted
        declaration would leave a plain `AlterField` from the plain field:
        the cast this operation exists to avoid (refused on PostgreSQL at
        `migrate`, but the squash would be unusable there). Returning False
        tells the optimizer it cannot reduce across the pair.

        A later `RenameField` of the same field is moved ahead of the
        conversion, as `AlterField.reduce` does, but the conversion keeps its
        class: Django 5.2 rebuilds it as a hard-coded `AlterField(...)`, which
        would leave the same plain `AlterField` (6.1 keeps the subclass).
        """
        if (isinstance(operation, AlterField)
                and self.is_same_field_operation(operation)):
            return False
        if (isinstance(operation, RenameField)
                and self.is_same_field_operation(operation)
                and self.field.db_column is None):
            return [operation, ConvertToEncrypted(
                model_name=self.model_name, name=operation.new_name,
                field=self.field, preserve_default=self.preserve_default)]
        return super().reduce(operation, app_label)

    def database_forwards(self, app_label: str, schema_editor: Any,
                          from_state: Any, to_state: Any) -> None:
        to_model = to_state.apps.get_model(app_label, self.model_name)
        if not self.allow_migrate_model(schema_editor.connection.alias,
                                        to_model):
            return
        from_model = from_state.apps.get_model(app_label, self.model_name)
        from_field = from_model._meta.get_field(self.name)
        to_field = to_model._meta.get_field(self.name)
        using = self._using_expression(app_label, from_field, to_field,
                                       schema_editor.connection)
        if not self.preserve_default:
            to_field.default = self.field.default
        try:
            with _using_sql(schema_editor, to_field, using):
                schema_editor.alter_field(from_model, from_field, to_field)
        finally:
            if not self.preserve_default:
                to_field.default = NOT_PROVIDED

    def database_backwards(self, app_label: str, schema_editor: Any,
                           from_state: Any, to_state: Any) -> None:
        self.database_forwards(app_label, schema_editor, from_state, to_state)

    def _refuse_declaration(self, app_label: str, old: Any, new: Any) -> None:
        """Raise if `old` to `new` is not a conversion this operation is for,
        on any backend: these mean the migration itself is wrong, which is
        true under `--fake` as well."""
        where = f"{app_label}.{self.model_name}.{self.name}"
        if _is_encrypted(old) == _is_encrypted(new):
            raise FieldsealNotSupported(
                f"ConvertToEncrypted on {where}: one side must be a plain "
                "field and the other Encrypted(..., storage=\"binary\"). For "
                "a change between two Encrypted declarations use AlterField; "
                "for a change between storage formats there is no in-place "
                "route, so use the two-column shape (docs/12 §7).")
        sealed = new if _is_encrypted(new) else old
        if sealed.storage != "binary":
            raise FieldsealNotSupported(
                f"ConvertToEncrypted on {where}: it converts into and out of "
                "storage=\"binary\" only. From a text column a plain "
                "AlterField into a base64 column leaves the legacy text as "
                "it is; from a bytea column there is no in-place route, so "
                "use the two-column shape (docs/12 §7).")

    def _using_expression(self, app_label: str, old: Any, new: Any,
                          connection: Any) -> str | None:
        """The `USING` expression for `old` to `new`, or None for Django's
        own; raises for a pair this operation has no correct conversion for.
        """
        where = f"{app_label}.{self.model_name}.{self.name}"
        self._refuse_declaration(app_label, old, new)
        sealed, plain = (new, old) if _is_encrypted(new) else (old, new)
        if old.db_type(connection) == new.db_type(connection):
            return None
        if connection.vendor == "sqlite":
            return None
        if connection.vendor != "postgresql":
            raise FieldsealNotSupported(
                f"ConvertToEncrypted on {where}: the {connection.vendor} "
                "backend is not measured, so this operation does not claim a "
                "conversion for it. Use the two-column shape (docs/12 §7).")
        inner_type = logical_type(sealed.inner)
        plain_type = plain.db_type(connection)
        if inner_type != "string" or not _PG_TEXT_TYPE.match(plain_type or ""):
            raise FieldsealNotSupported(
                f"ConvertToEncrypted on {where}: on PostgreSQL it converts "
                "a varchar or text column holding a string (a CharField or "
                "TextField inner field) only, and this one is "
                f"{plain_type} holding §3.6 {inner_type}. PostgreSQL's text "
                "form of a date, a timestamp or a number is not spec §3.6's "
                "rendering, so there is no in-place route for it: use the "
                f"two-column shape (docs/12 §7; {_ISSUE}).")
        if new is sealed:
            return "convert_to(%(column)s, 'UTF8')"
        return "convert_from(%(column)s, 'UTF8')"


@contextlib.contextmanager
def _using_sql(schema_editor: Any, field: Any,
               expression: str | None) -> Iterator[None]:
    """Make `schema_editor` convert `field`'s column with `expression`."""
    if expression is None:
        yield
        return
    original = getattr(schema_editor, "_using_sql", None)
    if original is None:
        raise FieldsealNotSupported(
            "ConvertToEncrypted: this Django's PostgreSQL schema editor has "
            "no _using_sql, which is where the operation sets the "
            "conversion. Refusing rather than letting Django's ::bytea cast "
            f"run ({_ISSUE}).")

    consulted = False

    def using_sql(new_field: Any, old_field: Any) -> str:
        nonlocal consulted
        if new_field is field:
            consulted = True
            return f" USING {expression}"
        return str(original(new_field, old_field))

    schema_editor._using_sql = using_sql
    try:
        yield
    finally:
        del schema_editor._using_sql
    if not consulted:
        # Reached only when `alter_field` returned normally. The type change
        # ran without the conversion, so with Django's own cast: #252. The
        # migration's transaction rolls the ALTER back with this raise.
        raise FieldsealNotSupported(
            "ConvertToEncrypted: this Django's PostgreSQL schema editor did "
            "not consult _using_sql while altering the column, so the "
            "conversion was not applied and Django's own cast ran instead. "
            "Refusing; in an atomic migration the change is rolled back "
            f"({_ISSUE}).")


# -- the migrate-time refusal ------------------------------------------------

#: The plan last checked. `pre_migrate` is sent once per installed app with a
#: models module, each time with the same plan list, and one walk is enough.
_last_plan: list[Any] | None = None


def refuse_unsafe_alter_fields(sender: Any, *, using: str = "default",
                               plan: list[Any] | None = None,
                               **kwargs: Any) -> None:
    """`pre_migrate` receiver: refuse the plan before any DDL runs if

    - on any backend, an `AlterField` in it changes an `Encrypted` column's
      `column_uuid`, its inner field's spec §3.6 logical type, its
      `tenant_bound` or its `storage`, between two `Encrypted` declarations,
      in either direction (#288);
    - on any backend, an `AlterField` in it changes a blind index's
      declaration: `index_id`, `idf`, `normalize`, `truncate_bits`,
      `time_cost` or `memory_kib` (Argon2id only) or `suite_id` (when both
      sides state one) between two `Encrypted` declarations that both carry
      a `BlindIndex`, or `source` between two `EncryptedIndex` fields (#303);
    - on PostgreSQL, a plain `AlterField` in it would cast an `Encrypted`
      column into or out of `bytea` (#252);
    - on any backend, a `ConvertToEncrypted` in it would refuse when it ran
      (#252);
    - on any backend, an `AlterField` or `ConvertToEncrypted` in it takes
      the column out of `Encrypted` in the direction it runs: forwards to a
      plain field, or unapplying a change into `Encrypted` (#319);
    - on any backend, the plan leaves a blind index serving, or being built,
      over stored values it was not kept up to date with (#579).

    Every problem in the plan is in the one refusal.
    """
    global _last_plan
    if not plan or plan is _last_plan:
        return
    _last_plan = plan
    connection = connections[using]
    worth = _worth_a_walk(connection, bool(plan[0][1]))
    if not any(_has_operation(m.operations, worth) for m, _ in plan):
        return
    # Every problem in the plan, not only the first: fixing one and running
    # again to meet the next is a slow way to learn a plan's faults, and a
    # rollback across merged branches can hold more than one (#319).
    problems: list[str] = []
    try:
        problems.extend(_unsafe_alter_fields(plan, connection))
    except Exception as e:
        # A later operation's error must not lose a refusal already found:
        # before the plan was walked to the end, the first one was raised
        # before anything after it was looked at.
        if not problems:
            raise
        raise FieldsealNotSupported("\n\n".join(problems)) from e
    if problems:
        raise FieldsealNotSupported("\n\n".join(problems))


def _worth_a_walk(connection: Any, backwards: bool = False
                  ) -> Callable[[Any], bool]:
    """Which operations make the plan worth walking, on this backend.

    Since #319 every `AlterField` is, on every backend (a
    `ConvertToEncrypted` is one): an `AlterField` to a plain field may be
    taking the column out of `Encrypted`, and only the state before it says
    whether it does. Until then a plan whose `AlterField`s all ended in a
    plain field was not walked off PostgreSQL. The walk itself is cheap (it
    renders a state only in `_allowed`, for an operation it is about to
    refuse). `connection` is kept for the day a backend decides again.

    Since #579 so is an operation that can bring an index column back: an
    `AddField` of one, or unapplying a `RemoveField`, which does not say what
    it removed.
    """
    del connection

    def worth(op: Any) -> bool:
        return (isinstance(op, AlterField)
                or (isinstance(op, RemoveField) if backwards else
                    isinstance(op, AddField) and _is_encrypted_index(op.field)))

    return worth


def _has_operation(operations: list[Any],
                   worth: Callable[[Any], bool]) -> bool:
    for op in operations:
        if isinstance(op, SeparateDatabaseAndState):
            if _has_operation(op.database_operations, worth):
                return True
        elif worth(op):
            return True
    return False


def _unsafe_alter_fields(plan: list[Any],
                         connection: Any) -> Iterator[str]:
    """Walk `plan` with the states Django's executor will give each
    migration, and describe each unsafe `AlterField` in it."""
    from django.db.migrations.executor import MigrationExecutor
    from django.db.migrations.state import ProjectState

    backwards = bool(plan[0][1])
    executor = MigrationExecutor(connection)
    loader = executor.loader
    if any((m.app_label, m.name) not in loader.graph.nodes for m, _ in plan):
        # `migration_plan` rebuilds its graph without replacements when the
        # target is a migration a squash replaced, so the plan names the
        # replaced migrations; build ours the same way.
        loader.replace_migrations = False
        loader.build_graph()
    full_plan = executor.migration_plan(loader.graph.leaf_nodes(),
                                        clean_start=True)
    applied = {loader.graph.nodes[key] for key in loader.applied_migrations
               if key in loader.graph.nodes}
    to_run = {m for m, _ in plan}
    # The plan's migrations in the order they are applied, for #579.
    ordered = [m for m, _ in full_plan if m in to_run]
    told: set[tuple[str, str, str]] = set()
    state = ProjectState(real_apps=loader.unmigrated_apps)
    if backwards:
        # As `_migrate_all_backwards`: each migration is unapplied against
        # the state before it in `full_plan` order, built from every applied
        # migration ahead of it, including those on other branches.
        for migration, _ in full_plan:
            if not to_run:
                break
            if migration in to_run:
                before = state
                state = state.clone()
                _advance(migration.app_label, migration.operations, state)
                to_run.remove(migration)
                yield from _scan_migration(migration, before, connection,
                                           backwards, told)
            elif migration in applied:
                _advance(migration.app_label, migration.operations, state)
        start = ProjectState(real_apps=loader.unmigrated_apps)
        end = start.clone()
        for migration, _ in full_plan:
            if migration not in applied:
                continue
            _advance(migration.app_label, migration.operations, start)
            if migration not in ordered:
                _advance(migration.app_label, migration.operations, end)
        yield from _unfilled_indexes(ordered, start, end, connection,
                                     backwards, told)
        return
    # As `_create_project_state(with_applied_migrations=True)` and then
    # `_migrate_all_forwards`: every applied migration, then the plan's in
    # `full_plan` order, each advancing the state the next one starts from.
    for migration, _ in full_plan:
        if migration in applied:
            _advance(migration.app_label, migration.operations, state)
    start = state.clone()
    for migration, _ in full_plan:
        if not to_run:
            break
        if migration in to_run:
            to_run.remove(migration)
            yield from _scan_migration(migration, state, connection,
                                       backwards, told)
    yield from _unfilled_indexes(ordered, start, state, connection,
                                 backwards, told)


def _scan_migration(migration: Any, state: Any, connection: Any,
                    backwards: bool, told: set[tuple[str, str, str]]
                    ) -> Iterator[str]:
    """`_scan` one migration from `state`, advancing it, then compare which
    index each `EncryptedIndex` of the migration's app stores before and
    after it (#327).

    Per migration rather than per operation, because which index a column
    that states no `index_id` stores depends on another field, its
    source's `index=`, and `makemigrations` writes the source's
    `AlterField` (the switch) and the column's own (stating the id) as two
    operations, source first. Compared per operation, the switch would be
    refused in the very migration that also makes the column say which
    index it keeps. What is refused is added to `told`, for #579's check."""
    app_label = migration.app_label
    before = _stored_indexes(state, app_label)
    refused: set[tuple[str, str]] = set()
    yield from _scan(migration, migration.operations, state, connection,
                     backwards, refused)
    told |= {(app_label, *key) for key in refused}
    after = _stored_indexes(state, app_label)
    escaped = _state_only_names(migration.operations)
    # Follow each column through the migration's renames, so a column
    # renamed (or on a model renamed) beside the switch is still compared,
    # and drop the ones the migration removes: a column added again under
    # the same name is new and empty, and holds nothing to repoint.
    moved = _follow(migration.operations, set(before))
    for key, (old_id, source, _) in before.items():
        now = moved.get(key)
        if now is None or now not in after:
            continue
        new_id, new_source, field = after[now]
        if old_id is None or new_id is None or old_id == new_id:
            continue
        model_name, name = now
        involved = {key, (key[0], source), (model_name, name),
                    (model_name, new_source)}
        # Escaped, or already refused as the source's own change of its
        # serving index (#303): one fault, one message.
        if involved & (escaped | refused):
            continue
        op = AlterField(model_name, name, field)
        if not _allowed(op, app_label, state, connection):
            continue
        told |= {(app_label, *key), (app_label, *now)}
        yield _repoint_message(migration, model_name, name, new_source,
                               field, old_id, new_id, backwards)


def _unfilled_indexes(migrations: list[Any], start: Any, end: Any,
                      connection: Any, backwards: bool,
                      told: set[tuple[str, str, str]]) -> Iterator[str]:
    """Each blind index the plan leaves serving, or being built, over stored
    values that were not all written with it (#579).

    `migrations` are the plan's, in the order they are applied, and `start`
    and `end` the states before and after the plan, in the direction it runs.
    Nothing between the two serves a request, so only they are compared, and
    `start` is what the database holds now: its names are the ones the rows
    are looked up under. A column is followed between them through renames."""
    index_columns = {
        (app, *key): stored
        for app in {m.app_label for m in migrations}
        for key, stored in _stored_indexes(end, app).items()}
    escaped = {(m.app_label, *key) for m in migrations
               for key in _state_only_names(m.operations)}
    for column, (index_id, source_name, _) in sorted(
            index_columns.items(), key=lambda item: item[0]):
        app_label, model_name, name = column
        fields = end.models[app_label, model_name].fields
        # A plan can end between two migrations that take a field and its
        # index column away one at a time: no source left is no index served.
        source = fields.get(source_name)
        if index_id is None or source is None or not _is_encrypted(source):
            continue
        # A column that states an index its source no longer declares: no
        # write derives it and no lookup reads it.
        if all(d.index_id != index_id for d in _declared_indexes(source)):
            continue
        serving = source.index is not None and source.index.index_id == index_id
        source_was = _in_start(migrations, start, app_label,
                               (model_name, source_name), backwards)
        # A column the plan adds holds no value, and one that is not
        # encrypted yet gets its indexes from the backfill that encrypts it.
        if source_was is None or not _is_encrypted(source_was[1]):
            continue
        column_was = _in_start(migrations, start, app_label,
                               (model_name, name), backwards)
        if column_was is not None and _kept_up(
                column_was[1], source_was, source, index_id):
            continue
        involved = {column, (app_label, model_name, source_name),
                    (app_label, *source_was[0])}
        if column_was is not None:
            involved.add((app_label, *column_was[0]))
        if involved & (escaped | told):
            continue
        holds = source_was[0] if serving else (
            None if column_was is None else column_was[0])
        if holds is None or not _holds_a_value(
                start, app_label, holds, connection):
            continue
        yield _unfilled_message(
            app_label, end.models[app_label, model_name].name, name,
            source_name, index_id, serving,
            kept=column_was is not None and _holds_a_value(
                start, app_label, column_was[0], connection),
            backwards=backwards)


def _in_start(migrations: list[Any], start: Any, app_label: str,
              key: tuple[str, str], backwards: bool
              ) -> tuple[tuple[str, str], Any] | None:
    """The (model, field) that `key`, a column of the state the plan ends
    in, is in the one it starts from, with its field there; None for a
    column the plan adds."""
    operations = [op for m in migrations if m.app_label == app_label
                  for op in m.operations]
    if backwards:
        was = _follow(operations, {key})[key]
        found = [] if was is None else [was]
    else:
        model_fields = {(model, field)
                        for (app, model), state in start.models.items()
                        if app == app_label for field in state.fields}
        found = [k for k, now in _follow(operations, model_fields).items()
                 if now == key]
    for model, field in found:
        model_state = start.models.get((app_label, model))
        if model_state is not None and field in model_state.fields:
            return (model, field), model_state.fields[field]
    return None


def _kept_up(column: Any, source: tuple[tuple[str, str], Any], now: Any,
             index_id: str) -> bool:
    """Whether every write under the starting state filled `column` with the
    index `index_id` as `now` declares it."""
    from .fields import resolved_index_id

    (_, source_name), before = source
    if not _is_encrypted_index(column) or column.source != source_name:
        return False
    was = {d.index_id: d for d in _declared_indexes(before)}.get(index_id)
    if was is None or resolved_index_id(column, before) != index_id:
        return False
    declared = {d.index_id: d for d in _declared_indexes(now)}[index_id]
    return not _declaration_changes(was, declared)


def _holds_a_value(start: Any, app_label: str, key: tuple[str, str],
                   connection: Any) -> bool:
    """Whether any row of the database holds a value in this column of the
    starting state. No table or no column is no value: `migrate --fake` and a
    history that never ran here are not this check's to judge."""
    model_name, name = key
    model = start.clone().apps.get_model(app_label, model_name)
    if not AlterField(model_name, name, model._meta.get_field(name)
                      ).allow_migrate_model(connection.alias, model):
        return False
    table, column = model._meta.db_table, model._meta.get_field(name).column
    quote = connection.ops.quote_name
    # Qualified, because SQLite reads an unknown bare name in double quotes
    # as a string.
    where = f"{quote(table)}.{quote(column)}"
    try:
        with (transaction.atomic(using=connection.alias),
              connection.cursor() as cursor):
            cursor.execute(f"SELECT 1 FROM {quote(table)} "
                           f"WHERE {where} IS NOT NULL LIMIT 1")
            return cursor.fetchone() is not None
    except (OperationalError, ProgrammingError):
        return False


def _unfilled_message(app_label: str, model: str, name: str, source: str,
                      index_id: str, serving: bool, *, kept: bool,
                      backwards: bool) -> str:
    doing = "unapplying this plan" if backwards else "this plan"
    if serving:
        what = (
            f"{app_label}.{model}: {doing} makes the blind index "
            f"{index_id!r} serve lookups on {source} through {name}, over "
            "rows written while it was not declared. No write derived it "
            "then, so a row written in that time has no index value"
            + (", or the one of its old value" if kept else "")
            + ", and an equality lookup would miss it with no error: the "
            "silent empty result spec §10.2 says the adapter MUST refuse. ")
    else:
        what = (
            f"{app_label}.{model}: {doing} builds the blind index "
            f"{index_id!r} of {source} in {name}, a column that already "
            "holds values which were not kept up to date with it. A reindex "
            "run fills an index value that is missing and never rewrites one "
            "that is present (tools/backfill/PROCEDURE.md §13.2), so the "
            "wrong ones would stay. ")
    empty = (f"remove {name} in one migration and add it again in the same "
             "or a later one, so it starts empty" if kept
             else f"add {name} as a new, empty column")
    route = (
        f"To bring the index in: (1) {empty}; (2) declare the index in "
        f"{source}'s building=[...], not in index=, with index_id="
        f"{index_id!r} stated on {name}, and deploy, so every write derives "
        "it; (3) run manage.py fieldseal_backfill reindex "
        f"{app_label}.{model} --target {source}={index_id}; (4) once all "
        "four conditions of tools/backfill/PROCEDURE.md §13.4 hold, move the "
        "declaration into index=. ")
    return (
        f"{what}{route}If every row's index value was written by other "
        "means, record the change in a SeparateDatabaseAndState whose "
        "state_operations carry it, which is your statement that it was. "
        "Nothing has run: migrate refused the plan before any DDL "
        f"({_ISSUE_579}).")


def _follow(operations: list[Any], keys: set[tuple[str, str]]
            ) -> dict[tuple[str, str], tuple[str, str] | None]:
    """Where each (model, field) in `keys` is after `operations`, as the
    state moves: through `RenameField` and `RenameModel` (also in a
    `SeparateDatabaseAndState`'s `state_operations`, which are what move the
    state), or None once a `RemoveField` or `DeleteModel` removed it."""
    where: dict[tuple[str, str], tuple[str, str] | None] = {
        k: k for k in keys}

    def walk(ops: list[Any]) -> None:
        for op in ops:
            if isinstance(op, SeparateDatabaseAndState):
                walk(op.state_operations)
                continue
            for k, now in where.items():
                if now is None:
                    continue
                model, name = now
                if isinstance(op, RenameField):
                    if (model, name) == (op.model_name_lower, op.old_name):
                        where[k] = (model, op.new_name)
                elif isinstance(op, RenameModel):
                    if model == op.old_name_lower:
                        where[k] = (op.new_name_lower, name)
                elif isinstance(op, RemoveField):
                    if (model, name) == (op.model_name_lower, op.name):
                        where[k] = None
                elif isinstance(op, DeleteModel):
                    if model == op.name_lower:
                        where[k] = None

    walk(operations)
    return where


def _stored_indexes(state: Any, app_label: str
                    ) -> dict[tuple[str, str], tuple[str | None, str, Any]]:
    """Each `EncryptedIndex` of `app_label` in `state`, keyed by (model,
    field), as (the index id it stores, its source's name, the field)."""
    from .fields import EncryptedIndex, resolved_index_id

    out = {}
    for (app, model_name), model_state in state.models.items():
        if app != app_label:
            continue
        for name, field in model_state.fields.items():
            if not isinstance(field, EncryptedIndex):
                continue
            source = model_state.fields.get(field.source)
            stored = (resolved_index_id(field, source)
                      if _is_encrypted(source) else None)
            out[(model_name, name)] = (stored, field.source, field)
    return out


def _state_only_names(operations: list[Any]) -> set[tuple[str, str]]:
    """(model, field) for each field operation a `SeparateDatabaseAndState`
    carries in its `state_operations`: the escape hatch, the operator's
    statement that the column holds what the new state says."""
    out: set[tuple[str, str]] = set()
    for op in operations:
        if not isinstance(op, SeparateDatabaseAndState):
            continue
        for inner in op.state_operations:
            model = getattr(inner, "model_name_lower", None)
            name = getattr(inner, "name", None)
            if model is not None and isinstance(name, str):
                out.add((model, name))
            if isinstance(inner, RenameField):
                out.add((inner.model_name_lower, inner.new_name))
        out |= _state_only_names(op.state_operations)
    return out


def _repoint_message(migration: Any, model_name: str, name: str,
                     source: str, field: Any, old_id: str, new_id: str,
                     backwards: bool) -> str:
    where = (f"{migration.app_label}.{migration.name}: "
             f"{'unapplying it ' if backwards else ''}moves {name} on "
             f"{model_name}")
    if backwards:
        old_id, new_id = new_id, old_id
    unstated = field.index_id is None
    why = (
        f"{name} states no index_id, so it stores whichever index is "
        f"{source}'s index= (the serving one), and this migration changes "
        "that. "
        if unstated else "")
    fix = (
        f"If this is the switch (an index moved from building= to index=), "
        f"keep {name} on the index it holds: state "
        f"index_id={old_id!r} on it, in this migration or an earlier one, "
        f"and point the new serving index's own column at {new_id!r}. "
        if unstated else "")
    return (
        f"{where} from the blind index {old_id!r} of {source} to "
        f"{new_id!r}. {why}The column holds values derived under "
        f"{old_id!r}; nothing rebuilds them, so from here every write "
        f"derives {new_id!r} into it beside them, and a lookup served from "
        "it misses the rows written before, with no error: the silent "
        "empty result spec §10.2 says the adapter MUST refuse, and spec "
        "§7.8 says an index's key-derivation context (its index_id, §7.2) "
        f"MUST NOT change once written. {fix}If the column was rebuilt "
        f"under {new_id!r} by other means, record the change in a "
        "SeparateDatabaseAndState whose state_operations carry it, which "
        "is your statement that it was; the supported rebuild is a new "
        "column in building=[...] filled by the reindex job "
        "(tools/backfill/PROCEDURE.md §13). Nothing has run: migrate "
        f"refused the plan before any DDL ({_ISSUE_303}).")


def _advance(app_label: str, operations: list[Any], state: Any) -> None:
    """Apply `operations` to `state` as `Migration.mutate_state` does, and
    after each `RenameField` point the model's `EncryptedIndex` fields whose
    `source` named the old field at the new name.

    `RenameField.state_forwards` does not follow a custom attribute such as
    `source`, and makemigrations writes the `RenameField` and then an
    `AlterField` of the index with the new name. The stored index does not
    depend on the source's name (`EncryptedIndex.derive`), so with `source`
    kept current in the walk's state a rename compares as no change, and a
    name used again later for another field is not confused with the one
    renamed away from it (#303, the PR #316 reviews). The walk's state is
    its own, and the moved field is a clone: no migration's field changes.
    """
    from .fields import EncryptedIndex

    for op in operations:
        if isinstance(op, SeparateDatabaseAndState):
            # Its `state_forwards` applies its state operations only.
            _advance(app_label, op.state_operations, state)
            continue
        op.state_forwards(app_label, state)
        if not isinstance(op, RenameField):
            continue
        model_state = state.models.get((app_label, op.model_name_lower))
        if model_state is None:
            continue
        for name, field in list(model_state.fields.items()):
            if (isinstance(field, EncryptedIndex)
                    and field.source == op.old_name):
                moved = field.clone()
                moved.source = op.new_name
                AlterField(op.model_name, name, moved).state_forwards(
                    app_label, state)


def _scan(migration: Any, operations: list[Any], state: Any,
          connection: Any, backwards: bool,
          refused: set[tuple[str, str]] | None = None) -> Iterator[str]:
    """Check each operation against `state`, advancing it as `_advance`
    does. Each (model, field) refused is added to `refused`."""
    app_label = migration.app_label
    for op in operations:
        if isinstance(op, SeparateDatabaseAndState):
            # The database operations run against a copy of the state, and
            # only the state operations move the real one.
            yield from _scan(migration, op.database_operations,
                             state.clone(), connection, backwards, refused)
            _advance(app_label, op.state_operations, state)
            continue
        problem = None
        if isinstance(op, ConvertToEncrypted):
            problem = _check_conversion(migration, op, state, connection,
                                        backwards)
        elif isinstance(op, AlterField):
            problem = _check(migration, op, state, connection, backwards)
        if problem:
            if refused is not None:
                refused.add((op.model_name_lower, op.name))
            yield problem
        _advance(app_label, [op], state)


def _allowed(op: AlterField, app_label: str, state: Any,
             connection: Any) -> bool:
    """As `AlterField.database_forwards`: a model Django would not migrate on
    this database (unmanaged, proxy, swapped, another vendor, or routed away,
    with the `model` hint routers receive) gets no DDL. Rendering is the
    expensive part, so callers ask only for an operation they would refuse.
    """
    model = state.clone().apps.get_model(app_label, op.model_name)
    return bool(op.allow_migrate_model(connection.alias, model))


def _check_conversion(migration: Any, op: ConvertToEncrypted, state: Any,
                      connection: Any, backwards: bool) -> str | None:
    """The refusal `op` would raise when it ran, raised before the plan
    starts instead, so no earlier migration in it has committed; and, in
    either direction, a conversion that takes the column out of `Encrypted`
    (#319).

    The operation's own refusals do not depend on the direction, and
    backwards swaps the two fields. On a backend that is not measured
    only the declaration's refusals are raised here; the backend's own one
    stays where it was, when the operation runs, so `migrate --fake` can
    still record a column an operator converted by hand there."""
    app_label = migration.app_label
    model_state = state.models.get((app_label, op.model_name_lower))
    if model_state is None:
        return None
    old = model_state.fields.get(op.name)
    if old is None:
        return None
    # The exit first: it is refused whatever the operation's own checks say,
    # and their remedies (a plain AlterField, the two-column shape into
    # Encrypted) would only meet it on the next run.
    if _leaves_encrypted(old, op.field, backwards):
        if not _allowed(op, app_label, state, connection):
            return None
        return _exit_message(migration, op, old, backwards)
    try:
        if connection.vendor in ("postgresql", "sqlite"):
            op._using_expression(app_label, old, op.field, connection)
        else:
            op._refuse_declaration(app_label, old, op.field)
    except FieldsealNotSupported as e:
        if not _allowed(op, app_label, state, connection):
            return None
        return (f"{app_label}.{migration.name}: {e} Nothing has run: "
                "migrate refused the plan before any DDL.")
    return None


def _check(migration: Any, op: AlterField, state: Any, connection: Any,
           backwards: bool) -> str | None:
    """The refusals for a plain `AlterField`: a column taken out of
    `Encrypted` (#319), the identity change (#288) and the index declaration
    change (#303), on every backend, and the bytea cast, on PostgreSQL only
    (#252). When more than one applies the message carries each, but for
    the first: the other two need `Encrypted` on both sides, and its remedy
    is not the cast's (`ConvertToEncrypted` out of `Encrypted` is refused
    too)."""
    app_label = migration.app_label
    model_state = state.models.get((app_label, op.model_name_lower))
    if model_state is None:
        return None
    old = model_state.fields.get(op.name)
    new = op.field
    if old is None:
        return None
    if _leaves_encrypted(old, new, backwards):
        if not _allowed(op, app_label, state, connection):
            return None
        return _exit_message(migration, op, old, backwards)
    changes = _identity_changes(old, new)
    index_changes = _index_changes(old, new)
    casts = (connection.vendor == "postgresql"
             and casts_into_or_out_of_bytea(old, new, connection))
    if not changes and not index_changes and not casts:
        return None
    if not _allowed(op, app_label, state, connection):
        return None
    problems = []
    if changes:
        problems.append(_identity_message(
            migration, op, changes, backwards,
            indexed=bool(getattr(old, "indexes", None)
                         or getattr(new, "indexes", None))))
    if index_changes:
        problems.append(_index_message(
            migration, op, index_changes, backwards,
            stale=any(c[0] in ("column_uuid", "tenant_bound")
                      for c in changes),
            model=model_state.name,
            renamed=not _in_app(app_label, model_state.name),
            source=_source_of(old if backwards else new, op.name),
            repoint=_is_index_column(new)))
    if casts:
        problems.append(_cast_message(migration, op, old, connection,
                                      backwards))
    return " ".join(problems)


def _uuid_text(field: Any) -> str:
    return str(_uuid.UUID(bytes=field.column_uuid))


def _identity_changes(old: Any, new: Any) -> list[tuple[str, str, str, str]]:
    """What an `AlterField` from `old` to `new` changes of the identity the
    stored values were written under, as (attribute, old, new, why).

    Only between two `Encrypted` declarations: from or to a plain field is
    the conversion (#252), whose rows hold no envelope or are being made into
    one by the backfill. Each attribute here is one the stored bytes or the
    decrypt context depend on (#288):

    - `column_uuid` is the key-derivation and AAD identity (spec §6.1); it
      is compared as the 16 bytes parsed, not as the string written.
    - the inner field's spec §3.6 logical type is the rendering the
      envelopes hold. A change inside one type (`max_length`, `EmailField` to
      `CharField`) keeps the rendering and is not a change here.
    - `storage`, the spec §3.3 form the envelope is stored in. It always
      holds a resolved value (`Encrypted.__init__` defaults it to `"binary"`).
    - `tenant_bound`, as declared: the tenant is part of the key and AAD
      context (spec §6; docs/12 §4). `None` means the model's
      `FieldsealMeta` decides, which a migration state does not carry, so a
      change between `None` and a value is refused too: it may be a change,
      and the refusal has an escape hatch where a silent pass has none.
    """
    if not (_is_encrypted(old) and _is_encrypted(new)):
        return []
    changes = []
    if old.column_uuid != new.column_uuid:
        changes.append((
            "column_uuid", _uuid_text(old), _uuid_text(new),
            "spec §6.1 binds each value's key derivation and context to "
            "column_uuid, so every stored value, written under the old one, "
            "no longer decrypts (fieldseal_gen_uuids calls a changed "
            "column_uuid a data-loss event)"))
    old_type, new_type = logical_type(old.inner), logical_type(new.inner)
    if old_type != new_type:
        changes.append((
            "inner logical type",
            f"{old_type} ({type(old.inner).__name__})",
            f"{new_type} ({type(new.inner).__name__})",
            "spec §3.6 fixes each type's rendering, and the stored envelopes "
            "hold the old type's, so a read fails or misreads them"))
    if old.tenant_bound != new.tenant_bound:
        changes.append((
            "tenant_bound",
            _tenant_text(old.tenant_bound), _tenant_text(new.tenant_bound),
            "the tenant is part of the key and context a value is encrypted "
            "under (spec §6; docs/12 §4), so values written under one "
            "setting do not decrypt under the other"))
    if old.storage != new.storage:
        changes.append((
            "storage", old.storage, new.storage,
            "spec §3.3 gives the envelope a binary or a base64 text form, "
            "and nothing converts the stored values into the new one: on "
            "SQLite the table rebuild copies each value in its old storage "
            "class, "
            "so every read fails with NOT_CIPHERTEXT in strict, and in "
            "permissive a column changed from base64 to binary returns the "
            "envelope's base64 text as the plaintext value"))
    return changes


def _tenant_text(declared: bool | None) -> str:
    return ("not declared (the model's FieldsealMeta decides)"
            if declared is None else str(declared))


def _identity_message(migration: Any, op: AlterField,
                      changes: list[tuple[str, str, str, str]],
                      backwards: bool, *, indexed: bool = False) -> str:
    where = (f"{migration.app_label}.{migration.name}: "
             f"{'unapplying ' if backwards else ''}AlterField {op.name} on "
             f"{op.model_name}")
    # Backwards, the migration's declaration is the state the column leaves
    # and the state before it the one it arrives at.
    parts = []
    for attribute, before, after, why in changes:
        if backwards:
            before, after = after, before
        parts.append(f"{attribute} from {before} to {after}: {why}")
    # The column_uuid and the tenant are in the blind index's key-derivation
    # context too (`for_index`, spec §7.2), so re-encrypting the values is
    # not all the escape hatch states. The `reindex` job (#315) is no route
    # here: it classifies a present index value as `current` (PROCEDURE.md
    # §13.2), and every stale value is present (#329).
    index_note = (
        " The column's blind index is derived under the same column_uuid "
        "and tenant (spec §7.2), so its stored values go stale with the "
        "column's. The reindex job does not repair them: it fills an index "
        "value that is missing and never rewrites one that is present "
        "(tools/backfill/PROCEDURE.md §13.2). In the two-column shape the "
        "new column's indexes are derived as each value is written to it; "
        "values re-encrypted in place by other means need their index "
        "values rebuilt by the same means."
        if indexed and any(c[0] in ("column_uuid", "tenant_bound")
                           for c in changes) else "")
    return (
        f"{where} changes an Encrypted column's identity: "
        f"{'; and '.join(parts)}. Nothing converts the stored values into "
        "the new identity, and migrate --fake would record the change "
        "without running anything, so the values already written would be "
        "silently lost to reads, where spec §10.2 says the adapter MUST "
        "throw. If the values were "
        "re-encrypted by other means, record the change in a "
        "SeparateDatabaseAndState whose state_operations carry this "
        "AlterField, which is your statement that they were; otherwise use "
        f"the two-column shape (docs/12 §7).{index_note} Nothing has run: "
        f"migrate refused the plan before any DDL ({_ISSUE_288}).")


def _index_changes(old: Any, new: Any) -> list[tuple[str, str, str]]:
    """What an `AlterField` from `old` to `new` changes of a blind index's
    declaration, as (attribute, old, new): the parts of it spec §7.8 says
    MUST NOT change once an index is written (#303).

    Between two `Encrypted` declarations that both carry a `BlindIndex`: a
    declaration added or removed is not a change here (adding one leaves the
    column to be filled by a backfill; a changed one is rebuilt beside the
    old under a new `index_id`, #315, which the message names, #329).
    Between two `EncryptedIndex` fields: `source`. The walk's state keeps the
    old side's `source` following renames of the field it names (`_advance`),
    so a rename passes and a repoint is refused. A swap of two names by three
    renames makes no `AlterField` and is not seen: a known limit.

    - `index_id`, `idf`, `normalize` and `truncate_bits` are named by §7.8
      or are part of the key-derivation context (§7.2).
    - `time_cost` and `memory_kib` are the Argon2id cost (§7.3) and are
      compared only when both sides use `argon2id`: under another IDF
      the core refuses a declaration carrying them at startup anyway, and a
      changed `idf` is reported on its own. They are compared as declared,
      so a change between unstated and a value is refused although the
      effective cost may be the same: the default is the adapter's to
      change, and a refusal has the escape hatch where a silent pass has
      none.
    - `suite_id` only when both sides state one. `None` means "not stated"
      (#213): every project with an index generated an `AlterField` that
      records the suite the index was always derived under, and unapplying
      it goes from a value to `None`, so neither direction is a change.
    """
    from .fields import EncryptedIndex

    if isinstance(old, EncryptedIndex) and isinstance(new, EncryptedIndex):
        # Which index the column stores (`index_id`) is compared per
        # migration (`_scan_migration`), because it can depend on the
        # source's declaration (#327).
        if old.source != new.source:
            return [("source", old.source, new.source)]
        return []
    if not (_is_encrypted(old) and _is_encrypted(new)):
        return []
    changes = []
    # #327: compared per `index_id` across `index=` and `building=`. Moving
    # an index between the two (the switch) is no change of it, and adding
    # or removing a building index changes no index that was written.
    before_all = {d.index_id: d for d in _declared_indexes(old)}
    after_all = {d.index_id: d for d in _declared_indexes(new)}
    serving = (old.index is not None and new.index is not None
               and old.index.index_id == new.index.index_id)
    for index_id in sorted(before_all.keys() & after_all.keys()):
        if serving and index_id == old.index.index_id:
            continue  # compared below, with today's wording
        for attribute, a, b in _declaration_changes(
                before_all[index_id], after_all[index_id]):
            changes.append((f"index {index_id!r}'s {attribute}", a, b))
    before, after = old.index, new.index
    if before is None or after is None:
        return changes
    if not serving and after.index_id in before_all:
        # The serving index is now one that was declared already: the
        # switch, compared above under its own id.
        return changes
    return [*_declaration_changes(before, after), *changes]


def _declared_indexes(field: Any) -> tuple[Any, ...]:
    """A field's indexes, serving first. A field of a migration state is a
    reconstructed `Encrypted`, so it has `indexes`; `getattr` keeps a field
    pickled by another version of this package readable."""
    indexes = getattr(field, "indexes", None)
    if indexes is not None:
        return tuple(indexes)
    return () if field.index is None else (field.index,)


def _declaration_changes(before: Any, after: Any
                         ) -> list[tuple[str, str, str]]:
    """What differs between two `BlindIndex` declarations, of what spec
    §7.8 says MUST NOT change once an index is written (#303)."""
    changes = []
    for attribute in ("index_id", "idf", "normalize", "truncate_bits"):
        a, b = getattr(before, attribute), getattr(after, attribute)
        if a != b:
            changes.append((attribute, str(a), str(b)))
    if before.idf == after.idf == "argon2id":
        for attribute in ("time_cost", "memory_kib"):
            a, b = getattr(before, attribute), getattr(after, attribute)
            if a != b:
                changes.append((attribute, _declared_text(a),
                                _declared_text(b)))
    if (before.suite_id is not None and after.suite_id is not None
            and before.suite_id != after.suite_id):
        changes.append(("suite_id", _suite_text(before.suite_id),
                        _suite_text(after.suite_id)))
    return changes


def _suite_text(value: object) -> str:
    """A suite as hex; `BlindIndex` leaves validating it to the core at
    startup, so a hand-written migration may hold another type."""
    return f"{value:#06x}" if isinstance(value, int) else repr(value)


def _declared_text(value: int | None) -> str:
    return "not declared" if value is None else str(value)


def _in_app(app_label: str, name: str) -> bool:
    """Whether the app has a model of this name now. The `reindex` command
    line names the model as this migration's state does, and a model renamed
    since is not found under it (#329 review)."""
    from django.apps import apps

    try:
        apps.get_model(app_label, name)
    except LookupError:
        return False
    return True


def _is_index_column(field: Any) -> bool:
    from .fields import EncryptedIndex

    return isinstance(field, EncryptedIndex)


def _source_of(field: Any, name: str) -> str:
    """The encrypted field whose index a refused `AlterField` changes: the
    field itself, or an `EncryptedIndex`'s `source`."""
    from .fields import EncryptedIndex

    return field.source if isinstance(field, EncryptedIndex) else name


def _index_message(migration: Any, op: AlterField,
                   changes: list[tuple[str, str, str]],
                   backwards: bool, *, model: str, source: str,
                   repoint: bool = False, renamed: bool = False,
                   stale: bool = False) -> str:
    """The #303 refusal, naming the rebuild route #315 built (#329).

    `model` is the model's name as its state spells it, for the `reindex`
    command line (`APP.Model`); `source` is the encrypted field whose index
    changed, in the state the column arrives at, which is the `--target`
    field and the one whose `building=[...]` holds the new declaration.

    `stale`: the same `AlterField` changes the column's `column_uuid` or
    `tenant_bound`, so the index goes stale with the column and the route is
    not its own: a `reindex` run would read the source under the new identity
    and fail (PROCEDURE.md §13.3). The #288 message, which comes first, says
    how its values are rebuilt (#340 re-review)."""
    where = (f"{migration.app_label}.{migration.name}: "
             f"{'unapplying ' if backwards else ''}AlterField {op.name} on "
             f"{op.model_name}")
    parts = []
    for attribute, before, after in changes:
        if backwards:
            before, after = after, before
        parts.append(f"{attribute} from {before} to {after}")
    # Unapplying, the stored values are this migration's declaration's, so
    # that is the one to keep; forwards, the one before it.
    keep = ("keep this migration's declaration as it is" if backwards else
            "drop this AlterField, put the old declaration back as it was")
    rename_note = (f" ({migration.app_label}.{model} is the model's name in "
                   "this migration and is not in the app now: use the name it "
                   "has now)" if renamed else "")
    # A repointed index column: the old source's index is that field's own,
    # and it may still need it (#329 review).
    retire = ("the old source keeps its own index for as long as it needs "
              "equality, and its declaration and column go once it does not"
              if repoint else "remove the old declaration and its column")
    route = (
        "The column's identity changes in this AlterField too, so its index "
        "goes stale with it and the reindex route is not this index's: a "
        "reindex run reads each source value under the new identity "
        "(tools/backfill/PROCEDURE.md §13.3) and never rewrites an index "
        "value that is present (§13.2). Rebuild the index values as the "
        "identity refusal above says. "
        if stale else
        "A declaration changed under the same index_id is never the route: "
        "the index_id names one declaration (spec §7.8) and is part of the "
        "index key's derivation context (§7.2). The route is a new index "
        "beside the old one (tools/backfill/PROCEDURE.md §13; docs/12 §1.3, "
        f"§7): (1) {keep}, and declare the new one "
        f"in {source}'s building=[...] under a new index_id, with its own "
        f"column, Encrypted.index_column({source!r}, index_id=...); "
        "(2) deploy, so every writer derives both while the old one serves "
        "every lookup; (3) run manage.py fieldseal_backfill reindex "
        f"{migration.app_label}.{model} --target {source}=<new index_id>, "
        "then a second reindex run, started after the first completed, that "
        "writes nothing and fails nothing, then the sample check, the same "
        f"command with --check{rename_note}; (4) once all four conditions of "
        "tools/backfill/PROCEDURE.md §13.4 hold, move the new declaration "
        "into index= (the switch), with index_id= stated on every index "
        f"column; (5) {retire}. ")
    return (
        f"{where} changes a blind index's declaration: {'; and '.join(parts)}"
        ". By spec §7.8 the IDF, the normalize function, the truncation "
        "length and the key-derivation context (the index_id and the "
        "declared suite_id, §7.2) MUST NOT change once an index is written. "
        "This AlterField runs no SQL, so the stored index values stay those "
        "of the old declaration; an equality lookup derives its value under "
        "the new one, matches none of them and returns no rows, the silent "
        "empty result spec §10.2 says the adapter MUST refuse, and migrate "
        f"--fake would record the change without running anything. {route}"
        "If the index column was instead rebuilt under the new declaration by "
        "other means, record the change in a SeparateDatabaseAndState whose "
        "state_operations carry this AlterField, which is your statement "
        "that it was. Nothing has run: migrate refused the plan before any "
        f"DDL ({_ISSUE_303}).")


def _cast_message(migration: Any, op: AlterField, before: Any,
                  connection: Any, backwards: bool) -> str:
    """The #252 message. `before` is the field in the state ahead of the
    migration; unapplying, the column goes from `op.field` back to it."""
    app_label = migration.app_label
    old, new = (op.field, before) if backwards else (before, op.field)
    where = (f"{app_label}.{migration.name}: "
             f"{'unapplying ' if backwards else ''}AlterField {op.name} on "
             f"{op.model_name}")
    sealed = new if _is_encrypted(new) else old
    plain = old if sealed is new else new
    if (not _is_encrypted(plain) and _encrypted_binary(sealed)
            and logical_type(sealed.inner) == "string"
            and _PG_TEXT_TYPE.match(plain.db_type(connection) or "")):
        # Out of Encrypted is #319's refusal, checked first, so this is the
        # way into it.
        fix = ("Replace it with fieldseal_django.operations."
               "ConvertToEncrypted, with the same arguments: it converts the "
               "text with convert_to(col, 'UTF8'), the value's spec §3.6 "
               "bytes.")
    else:
        fix = ("There is no in-place route for this column on PostgreSQL: "
               "use the two-column shape (docs/12 §7).")
    return (
        f"{where} changes the column from {old.db_type(connection)} to "
        f"{new.db_type(connection)}, and on PostgreSQL Django converts it "
        "with a cast between bytea and text. Into bytea, the cast reads text "
        "as bytea input: a backslash escape or a leading \\x is decoded with no "
        "error (a\\101b is stored as aAb, \\x41 as A), other backslashes fail "
        "the migration, and on PostgreSQL 18 an integer becomes its "
        "big-endian bytes, which can read back as a different integer. Out "
        "of bytea, it writes the bytes as \\x... hex text. "
        f"{fix} Nothing has run: migrate refused the plan before any DDL "
        f"({_ISSUE}).")


def _exit_message(migration: Any, op: AlterField, before: Any,
                  backwards: bool) -> str:
    """The #319 message. `before` is the field in the state ahead of the
    migration; unapplying, the column goes from `op.field` back to it."""
    sealed, plain = (op.field, before) if backwards else (before, op.field)
    kind = "ConvertToEncrypted" if isinstance(op, ConvertToEncrypted) \
        else "AlterField"
    where = (f"{migration.app_label}.{migration.name}: "
             f"{'unapplying ' if backwards else ''}{kind} {op.name} on "
             f"{op.model_name}")
    stored = ("the envelope's base64 text" if sealed.storage == "base64"
              else "the envelope bytes (or, where the column's type "
              "changes, a text form of them)")
    if kind == "ConvertToEncrypted":
        # What it would do out of Encrypted depends on the backend and the
        # column (convert_from, a plain AlterField, or its own refusal); none
        # of it decrypts, which is all the message needs to say.
        what = (
            "ConvertToEncrypted does not decrypt either: where it converts a "
            "string column on PostgreSQL, its convert_from fails the "
            "migration on an envelope that is not UTF-8 text and keeps one "
            "that is as text, and once the column is plain, reads return "
            "each envelope as the value and writes store plaintext beside "
            "them")
    else:
        what = (f"Nothing decrypts the stored values: reads return {stored} "
                "as the value with no error, and writes store plaintext "
                "beside them")
    fake = ("mark it unapplied" if backwards else "record the change")
    return (
        f"{where} takes the column out of Encrypted, from "
        f"Encrypted({type(sealed.inner).__name__}) to "
        f"{type(plain).__name__}. {what}, where spec §10.2 says the adapter "
        f"MUST throw. migrate --fake would {fake} without running anything, "
        "and is refused too. To decrypt the column on purpose, use the "
        "two-column shape in reverse (docs/12 §7): add a plain column, copy "
        "the decrypted values into it through your app's model (a "
        "RunPython's historical model carries no FieldsealMeta and cannot "
        "decrypt), then remove the Encrypted field. If the column holds no "
        "envelope (nothing was ever written through the Encrypted field), "
        "or its values were decrypted "
        f"by other means, edit {migration.name} so that a "
        "SeparateDatabaseAndState carries the operation in its "
        "state_operations, which is your statement that they were, with any "
        "column change your database needs as RunSQL (and reverse_sql) in "
        "its database_operations. Nothing has run: migrate refused the plan "
        f"before any DDL ({_ISSUE_319}).")
