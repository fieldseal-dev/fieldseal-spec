"""`Encrypted` and its index sibling (docs/12 §1, §2).

Composition over Django's field types -- the Rails `encrypts` shape `docs/04`
§8 recommends -- rather than a parallel hierarchy of `EncryptedCharField`,
`EncryptedEmailField`, and so on. The inner field keeps its own
`to_python`, validators and form widget; this field owns only the trip to and
from storage.

**Hook placement is load-bearing and was verified, not guessed** (`docs/04`
§1): the write transform lives in `get_db_prep_value`, which is the one hook
both the save path and the lookup path traverse. `get_prep_value` is too
early -- it runs for lookups whose right-hand side must stay plaintext --
and `pre_save` is too late for anything but the index sibling, which needs
the instance and so can only run there.
"""

from __future__ import annotations

import base64
import binascii
import functools
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.constants import OnConflict
from django.db.models.expressions import Case
from django.db.models.fields import NOT_PROVIDED
from django.db.models.functions import Cast
from django.db.models.sql.compiler import SQLInsertCompiler, SQLUpdateCompiler
from django.utils.functional import cached_property
from fieldseal.errors import CommitmentInvalid, InvalidArgument, KeyUnavailable

from . import codec, unindexable
from .columnref import EncryptedCol
from .context import build_context
from .declarations import BlindIndex, parse_uuid
from .errors import FieldsealConfigurationError, FieldsealNotSupported
from .signals import record_plaintext_read
from .tenantlookup import note_tenant_bound_read

if TYPE_CHECKING:  # pragma: no cover - typing only
    from fieldseal import FieldContext

#: Lookups that must never reach the database against a randomized ciphertext
#: column. Spec §7.10 lists the honest fallback for each; §10.2 requires the
#: adapter to raise rather than let one through, because every one of them
#: would compile to valid SQL and return a confidently wrong answer.
REFUSED_LOOKUPS = {
    "contains": "substring search over ciphertext matches nothing",
    "icontains": "substring search over ciphertext matches nothing",
    "startswith": "prefix search needs a §7.9 prefix index, not declared here",
    "istartswith": "prefix search needs a §7.9 prefix index, not declared here",
    "endswith": "suffix search has no blind-index construction",
    "iendswith": "suffix search has no blind-index construction",
    "iexact": "case folding belongs to the normalizer, not the query",
    "gt": "ordering over ciphertext is meaningless; see spec §7.10",
    "gte": "ordering over ciphertext is meaningless; see spec §7.10",
    "lt": "ordering over ciphertext is meaningless; see spec §7.10",
    "lte": "ordering over ciphertext is meaningless; see spec §7.10",
    "range": "ordering over ciphertext is meaningless; see spec §7.10",
    "regex": "pattern matching over ciphertext matches nothing",
    "iregex": "pattern matching over ciphertext matches nothing",
    "search": "full-text search over ciphertext matches nothing",
    "year": "date parts are not recoverable from ciphertext",
    "month": "date parts are not recoverable from ciphertext",
    "day": "date parts are not recoverable from ciphertext",
}


# Set by `FieldsealQuerySet.bulk_update` on each index-column expression it
# built from attributes it had just derived; read by
# `Encrypted._refuse_stale_index_write`. On the expression, not the query:
# see that method.
DERIVED_MARK = "_fieldseal_derived_index"


def _is_bulk_update_case(value: Any) -> bool:
    """Whether `value` has the shape Django's `bulk_update` writes a column
    with: a `Case`, wrapped in a `Cast` on backends that set
    `requires_casted_case_in_updates` (PostgreSQL)."""
    if isinstance(value, Cast):
        value = value.get_source_expressions()[0]
    return isinstance(value, Case)


class _IndexedHook:
    """A method that exists only on an `Encrypted` field with a blind index,
    serving or building (#327).

    Django decides whether to call a field hook with `hasattr`, and its
    PostgreSQL INSERT compiler gives up the UNNEST bulk insert for any field
    that has `get_placeholder_sql`. Raising `AttributeError` on a column
    without an index keeps that path for every model that has nothing for
    the hook to check. A building index is written on every write like the
    serving one, so it can go stale the same way and the hook stays.
    """

    def __init__(self, func: Any) -> None:
        self.func = func

    def __set_name__(self, owner: Any, name: str) -> None:
        self.name = name

    def __get__(self, obj: Any, objtype: Any = None) -> Any:
        if obj is None:
            return self
        if obj.index is None and not obj.building:
            raise AttributeError(self.name)
        return self.func.__get__(obj, objtype)


def _refuse_db_default(label: str, kwargs: dict[str, Any]) -> None:
    """Refuse `db_default` on an encrypted column or its index column (#469).

    Django renders a `db_default` into the table definition once, so the
    database would hold one envelope, under one key, and copy it into every
    row that leaves the column out; on an indexed column the index sibling
    is derived from Django's `DatabaseDefault` placeholder rather than the
    value, so an equality lookup misses those rows. `None` is refused too:
    it changes nothing on the encrypted column, but its index sibling is
    then derived from the placeholder as well, so a NULL value gets a
    non-NULL index (spec §10.2).

    Refused at declaration, as the issue asks. A migration that states one
    stops loading with this message. A value on the encrypted column never
    applied, because a migration's historical model carries no
    `FieldsealMeta` and encrypting the default for the DDL raised there.
    `None` on any of these fields applied as `DEFAULT NULL`, which needs no
    repair, and a value on the index column applied as that value, which
    the operator drops by hand (docs/12 §1.4).
    """
    if kwargs.get("db_default", NOT_PROVIDED) is NOT_PROVIDED:
        return
    raise FieldsealConfigurationError(
        f"{label} declares db_default, which fieldseal refuses (#469). The "
        "database would hold the default as one value, encrypted once when "
        "the table was built, and copy it into every row that leaves the "
        "column out: one envelope for all of them, under one key, and a "
        "blind index that does not match their value. Use default= on the "
        "Encrypted field instead; the adapter encrypts it on every write. "
        "Remove db_default from any migration that states it as well "
        "(docs/12 §1.4)."
    )


class Encrypted(models.Field):
    """Wraps an inner field; stores its value as a fieldseal envelope.

        email = Encrypted(models.EmailField(), column_uuid="018f3c2e-...")
    """

    description = "fieldseal-encrypted value"

    #: What the schema editor may ignore when it asks whether an `AlterField`
    #: changes the column (`_field_should_be_altered`, the only reader of
    #: `non_db_attrs` in Django 5.2.19 and 6.1.3, the versions checked; it
    #: is private API, and `tests/test_alter_field_rebuild.py` would notice a
    #: release that stopped honouring it). The column is `bytea` (`text` for `base64`)
    #: whatever the inner field is, so the inner field and everything this
    #: class adds about the plaintext and its keys are not the column's.
    #: `storage`, `null`, `unique`, `db_column` and Django's other column
    #: attributes still count. Without this, two identical declarations
    #: compared unequal, because the inner field is a `Field` instance and
    #: `Field.__eq__` compares creation order, and SQLite rebuilt the table
    #: for every `AlterField` on an encrypted column (#283). `building`
    #: (#327) is there for the same reason as `index`: adding a building
    #: index, or the switch that moves one into `index=`, changes no column.
    non_db_attrs = (*models.Field.non_db_attrs, "inner", "column_uuid",
                    "index", "building", "tenant_bound", "unindexable_noun")

    def __init__(
        self,
        inner: models.Field[Any, Any],
        *,
        column_uuid: str | bytes,
        index: BlindIndex | None = None,
        building: list[BlindIndex] | tuple[BlindIndex, ...] | None = None,
        tenant_bound: bool | None = None,
        storage: str = "binary",
        unindexable_noun: str = "value",
        **kwargs: Any,
    ) -> None:
        if not isinstance(inner, models.Field):
            raise FieldsealConfigurationError(
                "Encrypted() takes a Django field instance as its first "
                f"argument, e.g. Encrypted(models.EmailField(), ...); got "
                f"{type(inner).__name__}"
            )
        _refuse_db_default(f"Encrypted({type(inner).__name__}(...))", kwargs)
        if inner.has_db_default():
            # The inner field never joins the model, so its db_default would
            # be ignored and the column would silently have none.
            _refuse_db_default(
                f"Encrypted({type(inner).__name__}(...))'s inner field",
                {"db_default": inner.db_default})
        if storage not in ("binary", "base64"):
            raise FieldsealConfigurationError(
                f"storage must be 'binary' or 'base64', got {storage!r}"
            )
        # Spec §3.6 / §10.2: a column whose type has no pinned rendering is
        # refused here, at declaration, rather than rendered by str() and
        # discovered when another language reads it differently.
        kind = codec.logical_type(inner)
        if kind is None:
            raise FieldsealConfigurationError(codec.unmapped_message(inner))
        #: The spec §3.6 logical type this column's plaintext is rendered as.
        self.logical_type = kind
        self.inner = inner
        self.column_uuid = parse_uuid(column_uuid, "column_uuid")
        self.column_uuid_raw = column_uuid
        #: The serving index (spec §7.5): the one equality lookups use.
        self.index = index
        #: Building indexes (spec §7.8's rebuild, #315, #327): derived and
        #: written on every write of this column, never queried. A tuple,
        #: so a declaration cannot be changed in place after the fact.
        if isinstance(building, BlindIndex):
            raise FieldsealConfigurationError(
                "Encrypted(building=...) takes a list of BlindIndex "
                "declarations; got a single BlindIndex. Write "
                "building=[BlindIndex(...)].")
        self.building: tuple[BlindIndex, ...] = tuple(building or ())
        for decl in (index, *self.building):
            if decl is not None and not isinstance(decl, BlindIndex):
                raise FieldsealConfigurationError(
                    "Encrypted(index=..., building=[...]) takes BlindIndex "
                    f"declarations; got {type(decl).__name__}")
        self.tenant_bound = tenant_bound
        self.storage = storage
        #: What this column holds, for the `docs/12` §10.2 refusal message.
        #: "We can't save this **name** yet" reads very differently from "this
        #: value" to the person whose name it is, and §10.2's requirement 2 is
        #: precisely about how that sentence lands.
        self.unindexable_noun = unindexable_noun

        # The inner field's own kwargs stay with the inner field. What this
        # field takes are the storage-level ones: a ciphertext column is
        # nullable or not, and that is about all it can honour.
        kwargs.setdefault("editable", inner.editable)
        kwargs.setdefault("blank", inner.blank)
        kwargs.setdefault("null", inner.null)
        kwargs.setdefault("verbose_name", inner.verbose_name)
        super().__init__(**kwargs)
        # The inner field's messages, so a code its validators raise reads as
        # it would on the inner field alone (#476 review). `run_validators`
        # replaces a validator's message with `self.error_messages[code]`,
        # and `self` is this field, which runs the inner validators. Messages
        # passed to `Encrypted` itself still win. Set after `__init__` rather
        # than passed to it, so `deconstruct()` records only what the
        # declaration states and no migration changes.
        own: dict[str, Any] = getattr(self, "_error_messages", None) or {}
        defaults: dict[str, Any] = getattr(self, "error_messages", {})
        self.error_messages = {**defaults, **inner.error_messages, **own}

    # -- Django plumbing ---------------------------------------------------

    def deconstruct(self) -> tuple[str, str, list[Any], dict[str, Any]]:
        """Capture the surrogate UUIDs into migrations (`docs/12` §1.1).

        The UUIDs must survive into the migration file, because that is what
        makes a rename safe: the column can be renamed, the model can be
        renamed, and the identifier the key derivation binds to does not move.

        The inner field is a keyword argument, not a positional one, so the
        schema editor can drop it with `non_db_attrs` when it compares two
        declarations (#283): it removes keyword arguments only. A migration
        written with the inner field first still loads, because `__init__`
        takes it either way.
        """
        name, path, args, kwargs = super().deconstruct()
        kwargs["inner"] = self.inner
        kwargs["column_uuid"] = self.column_uuid_raw
        if self.index is not None:
            kwargs["index"] = self.index
        if self.building:
            kwargs["building"] = list(self.building)
        if self.tenant_bound is not None:
            kwargs["tenant_bound"] = self.tenant_bound
        if self.storage != "binary":
            kwargs["storage"] = self.storage
        if self.unindexable_noun != "value":
            kwargs["unindexable_noun"] = self.unindexable_noun
        return name, path, args, kwargs

    def contribute_to_class(
        self, cls: type[models.Model], name: str, **kwargs: Any
    ) -> None:
        super().contribute_to_class(cls, name, **kwargs)
        # The inner field never joins the model -- it has no column and must
        # not appear in queries -- but it needs enough identity to render
        # errors and coerce values.
        self.inner.set_attributes_from_name(name)
        self.inner.model = cls

    def get_internal_type(self) -> str:
        return "TextField" if self.storage == "base64" else "BinaryField"

    # -- the blind indexes (#327) -----------------------------------------

    @property
    def indexes(self) -> tuple[BlindIndex, ...]:
        """Every blind index declared on this column, the serving one first,
        then the building ones in declaration order."""
        serving = () if self.index is None else (self.index,)
        return (*serving, *self.building)

    def index_declaration(self, index_id: str | None) -> BlindIndex | None:
        """The declaration an `EncryptedIndex` with this `index_id` stores.

        `None` is the serving index, which is what an `EncryptedIndex` that
        states no `index_id` stores: every model written before building
        indexes existed means that. A stated id is looked up across
        `index=` and `building=`, so a sibling that names its index keeps
        storing it when the switch moves it between the two.
        """
        if index_id is None:
            return self.index
        for decl in self.indexes:
            if decl.index_id == index_id:
                return decl
        return None

    def db_type(self, connection: Any) -> str | None:
        if self.storage == "base64":
            return connection.data_types.get("TextField")
        return connection.data_types.get("BinaryField")

    @functools.cached_property
    def validators(self) -> list[Any]:
        """The inner field's validators, then any passed to this field (#476).

        `Field.clean()` runs `self.validators`, and so does everything built
        on a model field's validators (DRF's `ModelSerializer` copies them).
        Django's own property lists only this field's, which is empty, so
        `Encrypted(models.EmailField())` let `full_clean()` accept
        `"not-an-email"` and an address past the inner `max_length`. The
        form path never showed it, because `formfield()` hands back the inner
        field's form field, which carries its own.

        The inner field's list is the one it builds itself, so a validator
        Django adds there lazily (an `IntegerField`'s range for the database
        in use) is in it.
        """
        return [*self.inner.validators, *self.default_validators,
                *self._validators]

    def validate(self, value: Any, model_instance: Any) -> None:
        """Refuse an unindexable value here, where a form can still render it.

        **This is where `docs/12` §10.1 wants the failure**, and the reason is
        not tidiness. The index can only be derived in `pre_save`, which is
        the one hook that receives the instance -- and `pre_save` runs *inside*
        the INSERT, so a `ValidationError` raised there propagates out of
        `Model.save()`, whose `transaction.atomic(savepoint=False)` marks the
        connection for rollback. The caller then gets their field error and a
        transaction they cannot use, which is not a form error in any sense
        that helps.

        `validate()` runs from `full_clean()`, which every `ModelForm` calls
        before `save()`. So the form path fails before the database is
        touched, and `pre_save` stays as the backstop for code that calls
        `create()` directly -- where the transaction consequence is real and
        is documented in the package README rather than pretended away.

        **The inner field's own `validate()` runs last** (#476), so its
        `choices` hold and a field type that checks more there does too. It
        runs after the unindexable check, so that refusal keeps its §10.2
        wording, and only for a value that is not empty: `null` and `blank`
        are this field's to decide, because a caller can set them here apart
        from the inner field (`__init__` only defaults them from it), and
        `super().validate()` above has already decided them.
        """
        super().validate(value, model_instance)
        if value is None:
            return
        from fieldseal import normalize
        from fieldseal.errors import InvalidArgument

        # Every index, building ones included: `pre_save` derives each of
        # them, so a value one of them refuses fails the write either way,
        # and here it fails as a form error.
        for decl in self.indexes:
            if decl.on_unindexable == "bucket":
                continue
            try:
                normalize(decl.normalize, self.index_operand(value))
            except InvalidArgument as e:
                raise ValidationError(
                    unindexable.validation_error(
                        decl.normalize, value, self.unindexable_noun)
                ) from e

        # `editable` as Django's own `Field.validate()` reads it: a field the
        # caller made read-only is not validated, whatever the inner says.
        if self.editable and value not in self.empty_values:
            self.inner.validate(value, model_instance)

    def index_operand(self, value: Any) -> Any:
        """What to hand `blind_index` for this column.

        **Text goes to the core as text.** `docs/09` §7.1 (G16 part A) makes
        an index API accept the language's string type precisely because the
        encoding step can destroy information before the core is entered --
        and while CPython's `str.encode` raises on a lone surrogate rather
        than substituting, that is a property of CPython rather than of this
        adapter, and it would surface as a `UnicodeEncodeError` nobody
        catches instead of the §9 `INVALID_ARGUMENT` the refusal path expects.
        Passing the `str` keeps the refusal where the information still is.

        Everything else goes through the codec, which is what the write path
        encrypts, so an index and its ciphertext are derived from the same
        rendering of the same value.

        **Only a `string` column's value is text.** A `DecimalField` written
        as `"1.50"` is encrypted as spec §3.6's `1.5`; passing the raw `str`
        here indexed `"1.50"` instead, and a lookup for the value missed the
        row (#133 review; Prisma's `operandOf` has the same guard).
        """
        if self.logical_type == "string" and isinstance(value, str):
            return value
        return codec.to_bytes(self.inner, value)

    # -- context -----------------------------------------------------------

    def _is_tenant_bound(self) -> bool:
        if self.tenant_bound is not None:
            return self.tenant_bound
        meta = getattr(self.model, "fieldseal", None)
        return bool(getattr(meta, "tenant_bound", False))

    def fieldseal_context(self, purpose: str = "encrypt") -> FieldContext:
        meta = getattr(self.model, "fieldseal", None)
        if meta is None:
            raise FieldsealConfigurationError(
                f"{self.model.__name__} carries an Encrypted field but no "
                "`fieldseal = FieldsealMeta(table_uuid=...)` declaration "
                "(docs/12 §1; system check fieldseal.E004)"
            )
        return build_context(
            table_uuid=meta.table_uuid_bytes,
            column_uuid=self.column_uuid,
            tenant_bound=self._is_tenant_bound(),
            model=self.model.__name__,
            field=self.name,
            purpose=purpose,
        )

    # -- value path (docs/12 §2) -------------------------------------------

    def get_db_prep_value(
        self, value: Any, connection: Any, prepared: bool = False
    ) -> Any:
        """Encrypt on the way to the database.

        `get_db_prep_save` routes here for ordinary values and short-circuits
        on expressions, which is exactly the behaviour §6's expression row
        depends on: an `F()` right-hand side never reaches this method, so the
        refusal has to live in `get_db_prep_save` instead.
        """
        if value is None:
            return None
        blob = _client().encrypt(codec.to_bytes(self.inner, value),
                                 self.fieldseal_context())
        if self.storage == "base64":
            return base64.b64encode(blob).decode("ascii")
        return blob

    def get_db_prep_save(self, value: Any, connection: Any) -> Any:
        """Refuse the expressions the *database* would compute; allow the ones
        that merely carry literals.

        Django's base implementation returns anything with `as_sql` untouched
        and lets the compiler render it, which is how `update(field=F(...))`
        would reach the column as a raw SQL reference -- the database copying
        one ciphertext into another column, or worse, computing over it.

        But not every expression is that. `bulk_update()` builds a
        `Case/When` whose results are `Value(...)` literals, and `Value.as_sql`
        calls `output_field.get_db_prep_save` on the literal (Django
        `expressions.py`, `for_save=True`), which re-enters this method with
        the plain value and encrypts it. Refusing the whole class would take
        `bulk_update` -- a supported row of `docs/12` §6, and the write path
        `docs/15` requires backfill to use -- down with it.

        So the test is on the *written* expression, not on its conditions: a
        `When` may reference any column it likes, because that reference
        decides which row is updated rather than what is stored in it.
        """
        if hasattr(value, "as_sql"):
            self._assert_literal_expression(value)
            return value
        return super().get_db_prep_save(value, connection)

    def _assert_literal_expression(self, expr: Any) -> None:
        """Allow expressions that only *carry* literals; refuse the rest.

        `Cast` is on the list because Django puts it there itself:
        `bulk_update` wraps each `Value` in a `Cast` when the backend sets
        `requires_casted_case_in_updates`, which **PostgreSQL does and SQLite
        does not** (`django/db/backends/postgresql/features.py`). The same
        `bulk_update()` call therefore builds a different expression tree per
        backend, and a walker that only knew `Value` and `Case` passed on
        SQLite and refused on Postgres. That divergence is exactly what
        `docs/12` §8 requires a two-backend CI run to catch, and it is what
        caught this.

        A cast is safe here for a specific reason, not by analogy: it coerces
        the *representation* of a parameter the database already received as
        an opaque blob, and the inner `Value.as_sql` has already routed that
        parameter through `get_db_prep_value` and encrypted it. A general
        `Func` is not safe -- `Upper(Value("x"))` would compile `UPPER(%s)`
        over the ciphertext -- so the allow-list stays closed, and a `Cast`
        whose source is an `F()` still refuses, because the recursion finds a
        column reference rather than a literal.
        """
        from django.db.models.expressions import Case, Value
        from django.db.models.functions import Cast

        if isinstance(expr, Value):
            # Only a `Value` whose `output_field` is this field encrypts:
            # `Value.as_sql` prepares its literal through its own
            # `output_field`, and that is how Django's `bulk_update`, which
            # builds `Value(attr, output_field=field)`, reaches
            # `get_db_prep_value`. A `Value("x")` a caller builds resolves to
            # a `CharField` instead and its literal went to the database as
            # it was: plaintext in the column, and a row that then failed to
            # read (#242 review, measured on `update()` and `bulk_update()`).
            # `Value(None)` is SQL NULL whatever its field, and is what a
            # `Case` with no default carries.
            if (expr.value is not None and getattr(
                    expr, "_output_field_or_none", None) is not self):
                raise FieldsealNotSupported(
                    f"{self.model.__name__}.{self.name} is encrypted, and "
                    "this `Value(...)` does not carry the column as its "
                    "`output_field`, so Django would send its literal to the "
                    "database without encrypting it. Pass the value itself, "
                    "not a `Value` wrapping it (spec §10.2)."
                )
            return
        if isinstance(expr, Case):
            # `case.condition` is deliberately NOT inspected. A `When`
            # condition decides *which rows* are updated; only `result` and
            # `default` decide *what is stored*. A condition may therefore
            # reference any column, encrypted or not, without the database
            # ever computing over ciphertext on the write side --
            # `test_a_when_condition_may_reference_any_column` pins it, so the
            # asymmetry is asserted rather than merely intended. This check
            # is about what is stored. Which rows a condition on an
            # encrypted column picks is a matching question, and
            # `FieldsealQuerySet.update()` refuses it, because an UPDATE has
            # no rows to re-verify and the blind index would pick the
            # colliding ones too (#466).
            for case in expr.cases:
                self._assert_literal_expression(case.result)
            if expr.default is not None:
                self._assert_literal_expression(expr.default)
            return
        if isinstance(expr, Cast):
            for source in expr.get_source_expressions():
                self._assert_literal_expression(source)
            return
        raise FieldsealNotSupported(
            f"{self.model.__name__}.{self.name} is encrypted, so "
            f"{type(expr).__name__} cannot be its right-hand side: the "
            "database would have to compute over ciphertext, and the result "
            "would be written to the column without ever passing through "
            "encryption. `update(field=F(...))`, arithmetic, and database "
            "functions are refused rather than silently storing a wrong or "
            "plaintext value (spec §10.2; docs/12 §6). Read the rows, compute "
            "in Python, and write back with `bulk_update()`, which is "
            "supported because it carries literals."
        )

    # The compile-time half of #240 (see `_refuse_stale_index_write`). Bound
    # through `_IndexedHook` so that `hasattr(field, "get_placeholder_sql")`
    # is false on a column without a blind index: Django's Postgres INSERT
    # compiler drops its UNNEST bulk insert for any field that has the hook,
    # and a column with no index has nothing to check.

    def _placeholder_sql(
            self, value: Any, compiler: Any, connection: Any) -> Any:
        """Check the whole statement, then render the value as Django would.

        This is the one field hook that receives the *compiler*, so it is
        the only place a field can see which other columns a statement
        writes. That is what closes #240's residue one layer down, the way
        `_IndexedLookup` closed the read side (#118): `FieldsealQuerySet`
        derives the index for `update()`, `bulk_update()` and upserts, but
        `Model._base_manager` is a plain `QuerySet`, so on that route the
        statement wrote the new envelope and left the index as it was.

        Django 6 calls this from the UPDATE and INSERT compilers and from
        `Value.as_sql`; the rendering below is what each does without the
        hook.
        """
        self._refuse_stale_index_write(compiler)
        if hasattr(value, "as_sql"):
            return compiler.compile(value)
        if value is None:
            return "NULL", ()
        return "%s", (value,)

    def _placeholder(self, value: Any, compiler: Any,
                     connection: Any) -> str:
        """Django 5.2's spelling of the same hook. Django 6 ignores it, and
        does not warn about it, because the class defines both names.

        Unlike Django 5.2's own `Value.as_sql`, which renders a `None` it
        prepares as the literal `NULL`, this placeholder binds it as a
        parameter, so a `bulk_update` `CASE` branch carries a bound NULL.
        Measured equivalent on SQLite; not run against Postgres on 5.2.
        """
        self._refuse_stale_index_write(compiler)
        return "%s"

    def _refuse_stale_index_write(self, compiler: Any) -> None:
        """Refuse a statement that would write this column, or its index,
        and leave the two disagreeing (#240; spec §10.2).

        Four shapes, each a silent stale index without this check on
        `Model._base_manager` or any other plain `QuerySet`:

        - an UPDATE that sets this column without every index column of it
          (`update(email=...)`, `bulk_update([...], ["email"])`);
        - an UPDATE that sets the index column to the `Case` that
          `bulk_update` builds from each instance's attribute, which still
          holds the old value's index (`bulk_update([...], ["email",
          "email_bidx"])`). `FieldsealQuerySet.bulk_update` derives those
          attributes first and marks the expressions it built
          (`DERIVED_MARK`), which this check honours. The mark is on the
          expression rather than the query because Django moves the
          expression itself into the parent table's UPDATE under multi-table
          inheritance, where a mark on the child's query would not follow;
        - an upsert whose `update_fields` name this column without its index
          column, or an index column without this column: the conflict
          branch would update one and not the other.

        `Model.save()` also writes through `_base_manager`, with the index
        `pre_save` just derived, a plain value, and passes. So does setting
        the index column to a plain value or any expression other than
        `bulk_update`'s: that is an explicit act on a non-editable column,
        as on `FieldsealQuerySet.update`, not the silent case.

        Run once per statement and field: Django reaches this hook once per
        value, and `bulk_update` of N objects has N + 1.

        **What has been written when it raises.** Nothing, for a statement
        on one table. Under multi-table inheritance a column on the parent
        is written by a second UPDATE, which Django compiles only after it
        has executed the child table's; outside `atomic()` the child's
        columns are then already written. That shape needs
        `FIELDSEAL["CLIENT"]` (the adapter's own client refuses an indexed
        column inherited through multi-table inheritance), and `atomic()`
        around the call undoes it. Raised from inside the compiler, the
        refusal also marks an enclosing `atomic()` for rollback, as
        `update(field=F(...))` does on this route.
        """
        done = compiler.__dict__.setdefault("_fieldseal_index_checked", set())
        if self in done:
            return
        siblings = index_siblings(self.model).get(self.name, ())
        query = compiler.query
        model = self.model.__name__
        remedy = (
            f"Write through {model}'s FieldsealManager, which derives the "
            "index with the column, or call `save()` on each instance, which "
            "derives it on any manager, including a data migration's "
            "historical model (#240)."
        )
        if isinstance(compiler, SQLUpdateCompiler):
            written = {field: value for field, _, value in query.values}
            if self in written:
                for sibling in siblings:
                    if sibling not in written:
                        raise FieldsealNotSupported(
                            f"This UPDATE sets {model}.{self.name} without "
                            f"its blind index {sibling.name!r}, so the index "
                            "would keep pointing at the old value and an "
                            "equality lookup would silently miss the row "
                            f"(spec §10.2). {remedy}"
                        )
                    value = written[sibling]
                    if (_is_bulk_update_case(value)
                            and not getattr(value, DERIVED_MARK, False)):
                        raise FieldsealNotSupported(
                            f"This UPDATE sets {model}.{sibling.name} from "
                            "each instance's attribute, which is how a plain "
                            "manager's `bulk_update()` writes it: the "
                            "instance still holds the index of its old "
                            f"{self.name!r}, so the row would keep a stale "
                            "index and an equality lookup would silently "
                            f"miss it (spec §10.2). {remedy}"
                        )
        elif (isinstance(compiler, SQLInsertCompiler)
                and query.on_conflict == OnConflict.UPDATE):
            updated = set(query.update_fields)
            for sibling in siblings:
                if (self in updated) == (sibling in updated):
                    continue
                named, missing = ((self.name, sibling.name)
                                  if self in updated
                                  else (sibling.name, self.name))
                raise FieldsealNotSupported(
                    f"This upsert updates {model}.{named} on conflict "
                    f"without {missing!r}, so a conflicting row would keep "
                    f"an index that does not match {self.name!r} and an "
                    "equality lookup would silently miss it (spec §10.2). "
                    f"Name both in `update_fields`. {remedy}"
                )
        done.add(self)

    get_placeholder_sql = _IndexedHook(_placeholder_sql)
    get_placeholder = _IndexedHook(_placeholder)

    def from_db_value(self, value: Any, expression: Any, connection: Any) -> Any:
        if value is None:
            return None
        client = _client()
        # Built once, before anything can be refused, so a context failure
        # never takes the place of the refusal below.
        ctx = self.fieldseal_context()
        if self.storage == "base64":
            # A `base64` column holds text (spec §3.3): an envelope is its
            # base64, and anything else is a legacy plaintext (#245).
            #
            # Decode strictly -- a non-validating `b64decode` silently
            # swallows legacy text (`Zm9v` became `foo`) and raised a raw
            # `binascii.Error` for what it could not decode, which is not a
            # `FieldsealError` at all. Only a decode the core recognizes as
            # an envelope is decrypted; every other stored text goes to the
            # core as its own UTF-8, so spec §10.3's answer is the stored
            # text's: `NOT_CIPHERTEXT` in strict, passed through and counted
            # in permissive and readonly. Recognition applies to what is
            # handed to the core (spec §3.4), never to an unrecognized
            # decode, so a decode that happens to be a reserved-version blob
            # is passed over rather than raised on.
            if not isinstance(value, str):
                # Not text, whatever it holds: not an envelope (SQLite can
                # leave a BLOB in a TEXT column). Strict refuses it unread,
                # with the core's `NOT_CIPHERTEXT` for an empty operand.
                if client.read_mode == "strict":
                    blob = b""
                else:
                    # Still a plaintext read: the core's count (spec §10.3)
                    # is the cut-over gate (spec §11.1, `docs/15` §1.1,
                    # `PROCEDURE.md` §8), and this row must show in it,
                    # and in this field's signal and count (#246).
                    client.decrypt(b"", ctx)
                    record_plaintext_read(client, self.model, self.name)
                    raise FieldsealNotSupported(
                        f"a {type(value).__name__} value in base64 column "
                        f"{self.name!r} is not text, so it is not an "
                        "envelope (#245). Convert the column with the "
                        "two-column shape, naming the legacy column with "
                        "`--source`, rather than in place.")
            else:
                try:
                    decoded: bytes | None = base64.b64decode(
                        value, validate=True)
                except (binascii.Error, ValueError):
                    # `binascii.Error` is a `ValueError`; a non-ASCII `str`
                    # raises one too.
                    decoded = None
                blob = (decoded if decoded is not None
                        and client.is_ciphertext(decoded)
                        else value.encode("utf-8"))
        elif self.storage == "binary" and not isinstance(
                value, bytes | bytearray | memoryview):
            # Not an envelope whatever it holds (`_render_legacy`). Strict
            # refuses it unread: the core's NOT_CIPHERTEXT for an empty
            # operand, so a value the inner field cannot read changes nothing.
            if client.read_mode == "strict":
                blob = b""
            else:
                try:
                    blob = self._render_legacy(value, connection)
                except FieldsealNotSupported:
                    # Still a plaintext read: the core's count (spec §10.3)
                    # is what says a backfill is done (spec §11.1, `docs/15`
                    # §1.1, `PROCEDURE.md` §8), and these are the rows it
                    # must not hide. An empty operand is the core's
                    # pass-through, counted there, and signalled for this
                    # field (#246).
                    client.decrypt(b"", ctx)
                    record_plaintext_read(client, self.model, self.name)
                    raise
        else:
            blob = _to_bytes_from_db(value)
        try:
            plain = client.decrypt(blob, ctx)
        except (CommitmentInvalid, KeyUnavailable) as e:
            if ctx.tenant_id is not None:
                note_tenant_bound_read(e)
            raise
        # Spec §10.3's pass-through, per model and field (`docs/12` §4,
        # #246): `decrypt` returned, and its operand was not an envelope, is
        # exactly the read the core just counted -- a reserved version
        # raised above, so it never gets here. Signalled before the codec
        # runs, so a value it refuses still shows. Strict never passes
        # plaintext through, so the steady state pays no second recognition.
        passed_through = (client.read_mode != "strict"
                          and not client.is_ciphertext(blob))
        if passed_through:
            record_plaintext_read(client, self.model, self.name)
        return codec.from_bytes(
            self.inner, plain,
            label=f"{self.model.__name__}.{self.name}",
            decrypted=not passed_through)

    def _render_legacy(self, value: Any, connection: Any) -> bytes:
        """A `binary` column's value that is not bytes, as spec §3.6 bytes.

        This adapter only ever writes bytes, so such a value is never an
        envelope: it is a legacy value whose storage class SQLite kept when
        `AlterField` rebuilt the column. A `CharField` changed to
        `Encrypted(CharField)` holds TEXT inside a column declared `BLOB`, an
        `IntegerField` INTEGER, a `FloatField` REAL (#251). Postgres `bytea`
        only ever yields bytes, so this never runs there.

        The value is read the way the inner field read it before the
        `AlterField` -- the backend's converters for the inner field, then
        the field's own, in the compiler's order -- and rendered by the codec,
        as a write would render it. The core then sees the bytes an
        encryption of the value would have started from, and passes them
        through as spec §10.3 has it (strict never calls this). Handing it
        the text's UTF-8 instead would be right for a string and a date only:
        Django keeps a datetime on SQLite as `2026-10-05 12:34:56.123456`,
        which is not §3.6's rendering, and an INTEGER or REAL is not text.
        """
        expression = self.inner.get_col(self.model._meta.db_table)
        converters = (connection.ops.get_db_converters(expression)
                      + self.inner.get_db_converters(connection))
        stored = type(value).__name__
        refusal = FieldsealNotSupported(
            f"a {stored} value in binary column {self.name!r} is not an "
            f"envelope, and {type(self.inner).__name__} could not read it")
        # A converter's error may quote the legacy value, so it is neither
        # chained nor kept as `__context__`: the refusal is raised after the
        # `except` block (spec §9: an error message never includes plaintext).
        converted = True
        try:
            for converter in converters:
                value = converter(value, expression, connection)
        except Exception:  # noqa: BLE001 - the backend's own coercion
            converted = False
        if not converted:
            raise refusal
        if value is None:
            # SQLite's date parser returns None for text that is not a date.
            raise refusal
        return codec.to_bytes(self.inner, value)

    def value_to_string(self, obj: models.Model) -> str:
        """`dumpdata` emits base64 ciphertext (`docs/04` §1 gotcha).

        Without this, serialization reaches for the field's Python value and
        writes **plaintext** into a fixture -- a silent leak into a file that
        gets committed, copied to laptops and attached to tickets.
        """
        value = self.value_from_object(obj)
        if value is None:
            return ""
        blob = _client().encrypt(codec.to_bytes(self.inner, value),
                                 self.fieldseal_context())
        return base64.b64encode(blob).decode("ascii")

    # -- forms and validation ----------------------------------------------

    def to_python(self, value: Any) -> Any:
        """Coerce through the inner field -- but refuse a fixture round-trip.

        `loaddata` is **not supported** and must not appear to be. Django's
        deserializer routes every fixture value through this hook, and
        `value_to_string` writes base64 ciphertext, so a fixture reloaded
        through the ordinary path arrives here as the base64 of an envelope,
        passes as ordinary text, is stored, and is encrypted **again** by
        `get_db_prep_value`. The row then reads back as the base64 of the
        original envelope instead of the plaintext, with no error at any
        point -- the silent wrong answer spec §10.2 forbids, arriving through
        the one path that looked safe because `dumpdata` was fixed.

        Measured 2026-08-25: `email` and `note` both came back double
        encrypted while an `IntegerField` column survived, so the corruption
        is per-inner-type and a smoke test on the wrong column reports
        success.

        The detection below uses the core's `is_ciphertext`, which spec §3.4
        defines as total over arbitrary input, rather than a pattern this
        adapter invented: a value only trips it if it base64-decodes to
        something carrying `fmt_ver` 0x01, a registered suite id and a
        plausible length. **It is still a recognition heuristic**, and it is
        used here in the fail-closed direction only -- the worst case is
        refusing to accept a plaintext that a user typed and that happens to
        be valid base64 for a valid envelope, which is a refusal rather than
        a corruption. Supporting `loaddata` properly is harder than it looks,
        because this same hook sees user-typed plaintext and fixture
        ciphertext with nothing but the value to tell them apart; the
        supported route for moving encrypted data is `tools/backfill`
        (docs/15).
        """
        if isinstance(value, str) and self._looks_like_a_fixture_envelope(value):
            raise FieldsealNotSupported(
                f"{self.model.__name__}.{self.name}: this value is an "
                "encrypted envelope, not a plaintext one. `loaddata` and "
                "fixture loading are not supported for encrypted columns in "
                "v0: the fixture holds ciphertext, this hook cannot tell it "
                "apart from a plaintext a user typed, and storing it would "
                "encrypt it a second time and return base64 instead of the "
                "value on the next read -- silently. `dumpdata` still emits "
                "ciphertext so fixtures never leak plaintext; to move "
                "encrypted data between databases use the backfill tooling "
                "(docs/15) or copy the ciphertext column directly."
            )
        return self.inner.to_python(value)

    def _looks_like_a_fixture_envelope(self, value: str) -> bool:
        import binascii

        try:
            blob = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            return False
        return bool(_client().is_ciphertext(blob))

    def formfield(self, **kwargs: Any) -> Any:
        return self.inner.formfield(**kwargs)

    @property
    def fieldseal_index_field(self) -> EncryptedIndex:
        """The sibling column this field's equality lookups compile against:
        the one that stores the serving index, `index=` (spec §7.5: one
        equality per column). A building index's column is never returned,
        whatever order the siblings are declared in (#327).

        System check E001 already guarantees it exists whenever a BlindIndex
        is declared, so a failure here is a configuration the checks would
        have refused at startup.
        """
        serving = None if self.index is None else self.index.index_id
        if serving is not None:
            for f in self.model._meta.fields:
                if (isinstance(f, EncryptedIndex) and f.source == self.name
                        and resolved_index_id(f, self) == serving):
                    return f
        raise FieldsealConfigurationError(
            f"{self.model.__name__}.{self.name} declares a BlindIndex but no "
            f"sibling index column stores it (system check fieldseal.E001)"
        )

    def get_col(self, alias: Any, output_field: Any = None) -> Any:
        """A reference to the column that refuses to be computed on (#577).

        As `Field.get_col`, with `EncryptedCol` in place of Django's `Col`:
        every query that names the column gets its reference here, whatever
        manager built it.
        """
        if alias == self.model._meta.db_table and (
                output_field is None or output_field == self):
            return self.cached_col
        return EncryptedCol(alias, self, output_field)

    @cached_property
    def cached_col(self) -> Any:
        return EncryptedCol(self.model._meta.db_table, self)

    def get_lookup(self, lookup_name: str) -> Any:
        if lookup_name in ("exact", "in"):
            if self.index is None and self.building:
                raise FieldsealNotSupported(
                    f"`{self.model.__name__}.{self.name}__{lookup_name}` is "
                    "not available yet: this column declares only building "
                    "indexes (building=[...]), which are written on every "
                    "write but never queried until the switch moves one "
                    "into index= (spec §7.8; tools/backfill/PROCEDURE.md "
                    "§13). Until then there is no index to match against, "
                    "and a direct comparison of the randomized ciphertext "
                    "would return an empty queryset rather than an error, "
                    "which spec §10.2 forbids. Filter in Python after "
                    "fetching, or finish the reindex and switch."
                )
            if self.index is None:
                raise FieldsealNotSupported(
                    f"`{self.model.__name__}.{self.name}__{lookup_name}` is "
                    "not available: this column declares no BlindIndex, so "
                    "there is no index to match against, and the ciphertext "
                    "is randomized -- a direct comparison matches nothing and "
                    "would return an empty queryset rather than an error, "
                    "which spec §10.2 forbids. Declare a BlindIndex and "
                    "backfill, or filter in Python after fetching."
                )
            return _INDEXED_LOOKUPS[lookup_name]
        reason = REFUSED_LOOKUPS.get(lookup_name)
        if reason is not None:
            raise FieldsealNotSupported(
                f"`{self.model.__name__}.{self.name}__{lookup_name}` is not "
                f"available on an encrypted column: {reason}. The column "
                "holds a randomized envelope, so this lookup would compile "
                "to valid SQL and return a confidently wrong answer -- spec "
                "§10.2 requires the adapter to raise instead. See spec §7.10 "
                "for the honest fallback for each lookup."
            )
        return super().get_lookup(lookup_name)


class EncryptedIndex(models.BinaryField):
    """The blind-index sibling column (`docs/12` §1.2).

    A real, explicit field rather than a hidden auto-injected one, for the two
    reasons `docs/12` gives: `SQLInsertCompiler.as_sql` iterates fields in
    declaration order and this field's `pre_save` must run after the
    encrypted field's, which is only visible if the column is in the source;
    and `makemigrations` then emits ordinary DDL with no magic.
    """

    description = "fieldseal blind index"

    #: As `Encrypted.non_db_attrs` (#283): `source` names the encrypted field
    #: this column indexes, and the column is `bytea` whatever it names, so
    #: renaming that field must not make SQLite rebuild the table for it.
    #: `index_id` (#327) names which of its indexes, and is no more the
    #: column's than `source` is.
    non_db_attrs = (*models.BinaryField.non_db_attrs, "source", "index_id")

    def __init__(self, source: str, *, index_id: str | None = None,
                 **kwargs: Any) -> None:
        _refuse_db_default(f"Encrypted.index_column({source!r})", kwargs)
        self.source = source
        #: Which of the source's index declarations this column stores, by
        #: its `index_id`, serving or building (#327). `None` is the
        #: serving index, `index=`, which keeps every model written before
        #: building indexes valid. Name it explicitly on a column whose
        #: source has building indexes: the switch moves the serving index,
        #: and an unstated id would follow it to a column that holds the
        #: other index's values (the migrate walk refuses that, #303).
        self.index_id = index_id
        kwargs.setdefault("editable", False)
        kwargs.setdefault("null", True)
        super().__init__(**kwargs)

    def deconstruct(self) -> tuple[str, str, list[Any], dict[str, Any]]:
        """`source` as a keyword, so `non_db_attrs` can drop it; a migration
        written with it first still loads, as `Encrypted`'s inner field.
        `index_id` only when stated, so a migration written before it
        existed and one written after for the same model are the same."""
        name, path, args, kwargs = super().deconstruct()
        kwargs["source"] = self.source
        if self.index_id is not None:
            kwargs["index_id"] = self.index_id
        return name, path, args, kwargs

    @property
    def source_field(self) -> Encrypted:
        field = self.model._meta.get_field(self.source)
        if not isinstance(field, Encrypted):
            raise FieldsealConfigurationError(
                f"{self.model.__name__}.{self.name} indexes "
                f"{self.source!r}, which is not an Encrypted field"
            )
        return field

    def get_lookup(self, lookup_name: str) -> Any:
        if lookup_name in ("exact", "in"):
            raise FieldsealNotSupported(
                f"`{self.model.__name__}.{self.name}__{lookup_name}` is not "
                "available yet. This column stores a *truncated* blind index, "
                "so spec §7.4 makes collisions certain by design and spec "
                "§7.5 makes re-verification mandatory: matching on it alone "
                "returns rows whose plaintext differs from the value asked "
                "for. The lookup is refused rather than served without that "
                "step. The column is written correctly in the meantime, so no "
                "backfill is needed when L2 lands."
            )
        return super().get_lookup(lookup_name)

    def pre_save(self, model_instance: models.Model, add: bool) -> Any:
        """Derive the index from the *sibling plaintext* on the instance.

        `pre_save` is the only field hook that receives the instance
        (`docs/04` §1, verified), which is why the index lives here and the
        ciphertext does not.
        """
        return self.derive(getattr(model_instance, self.source, None))

    def derive(self, value: Any) -> Any:
        """The index for `value`, the source column's application value.

        Separate from `pre_save` because Django does not call `pre_save` on
        every write: `QuerySet.update()` and `bulk_update()` never do, and
        `save(update_fields=...)` does only for the fields it names. Those
        paths wrote the envelope and left this column as it was, so the row
        could no longer be found by its new value (#240). The queryset calls
        this for them.
        """
        source = self.source_field
        if value is None:
            # Spec §10.2: each index is NULL exactly when its source is,
            # building ones included.
            return None
        # Under the declaration this column names, never always the serving
        # one: two siblings of one source derive under their own (#327).
        decl = source.index_declaration(self.index_id)
        if decl is None:
            named = ("declares no serving BlindIndex (index=)"
                     if self.index_id is None else
                     f"declares no BlindIndex with index_id "
                     f"{self.index_id!r} in index= or building=")
            raise FieldsealConfigurationError(
                f"{self.model.__name__}.{self.name} indexes "
                f"{self.source!r}, which {named} (system check "
                "fieldseal.E001)"
            )
        ctx = source.fieldseal_context().for_index(decl.index_id)
        try:
            # `bucket` never reaches the except: the core returns the column's
            # reserved marker rather than raising (docs/09 §7.2), so the row
            # saves and stays findable with no adapter special-casing.
            return _client().blind_index(source.index_operand(value), ctx)
        except InvalidArgument as e:
            # docs/12 §10.1: `refuse` must arrive as a field error the person
            # who typed the value can act on, not as a 500 and not as a
            # silently missing index. §10.2 shapes the wording.
            raise ValidationError(
                {self.source: unindexable.validation_error(
                    decl.normalize, value, source.unindexable_noun)}
            ) from e


class _IndexedLookup(models.Lookup):
    """Compile an equality on the encrypted column onto its index sibling.

    `docs/12` §3.2's route, and the reason it is a `Lookup` rather than a
    queryset-level rewrite: compiling to a `Col` for the sibling composes with
    `Q`, joins and subqueries for free, where a textual rewrite would have to
    reimplement each of them.

    **This class is only half of L2.** What it produces is a *candidate* set:
    spec §7.4 mandates collisions in a truncated index, so the rows it matches
    are a superset of the answer. `FieldsealQuerySet` performs the §7.5
    re-verification that narrows them, and the two are not separable -- which
    is why system check **E008** requires the manager.
    """

    def _index_values(self, values: list[Any]) -> list[bytes]:
        from .apps import get_client

        field = self.lhs.output_field
        decl = field.index
        ctx = field.fieldseal_context().for_index(decl.index_id)
        client = get_client()
        out = []
        for v in values:
            try:
                out.append(client.blind_index(codec.to_bytes(field.inner, v), ctx))
            except InvalidArgument as e:
                # docs/12 §10.1: a lookup for a value this column refuses
                # "raises the same ValidationError -- never returns an empty
                # queryset". The same wording as the write path, because the
                # reader is the same person: a search box is a form field too,
                # and an empty result page would tell them their name does not
                # exist here rather than that we cannot spell it yet.
                raise ValidationError(
                    {field.name: unindexable.validation_error(
                        decl.normalize, v, field.unindexable_noun)}
                ) from e
        return out

    def _sibling_sql(self, compiler: Any) -> tuple[str, list[Any]]:
        # Three ways the statement that fetches the rows can be one spec
        # §7.5 will never run on. Ordered narrowest diagnosis first:
        # cross-model names a remedy the others cannot (`filter the owner`),
        # and `unlayered` (no queryset of ours anywhere) is a plainer fault
        # than `boundary` (a queryset of ours, on the wrong side of a
        # subquery). A traversal from a plain manager trips the first two.
        self._refuse_cross_model(compiler)
        self._refuse_unlayered(compiler)
        self._refuse_across_subquery_boundary(compiler)
        self._refuse_unrecorded(compiler)
        sibling = self.lhs.output_field.fieldseal_index_field
        col = sibling.get_col(self.lhs.alias, output_field=sibling)
        sql, params = compiler.compile(col)
        return str(sql), list(params)

    def _refuse_cross_model(self, compiler: Any) -> None:
        """Refuse compiling for any model but the column's own.

        A lookup compiles wherever a join can reach the column --
        `Visit.objects.filter(patient__email=...)` -- including from models
        whose manager is a plain one this package never sees. Spec §7.5
        re-verification runs only on the queryset that owns the encrypted
        column, so a cross-model compilation would serve the §7.4 bucket,
        unverified, as results: the spec §10.2 wrong answer. This is the
        backstop for every queryset; `FieldsealQuerySet` additionally refuses
        the same traversal at filter() time with the friendlier message.
        Multi-table-inheritance children are the owning model for this
        purpose: their (verifying) queryset materializes rows that carry the
        column.
        """
        field = self.lhs.output_field
        owner = field.model._meta.concrete_model
        querying = compiler.query.model._meta.concrete_model
        if owner is querying or owner in querying._meta.get_parent_list():
            return
        raise FieldsealNotSupported(
            f"`{querying.__name__}` filters on the encrypted column "
            f"{owner.__name__}.{field.name} through a relation. The join "
            "would match its blind-index sibling, but spec §7.5 "
            "re-verification runs on the queryset that owns the encrypted "
            "column and cannot run from here, so the join would serve "
            "unverified index candidates as results -- which spec §10.2 "
            f"forbids. Filter {owner.__name__} directly instead and join on "
            "the result: embed bucket semantics with "
            f"filter(...__in={owner.__name__}_qs.candidates()), or "
            "materialize verified primary keys and use "
            "filter(...__pk__in=[...])."
        )

    def _refuse_unlayered(self, compiler: Any) -> None:
        """Refuse compiling from a query no verifying queryset owns.

        `_refuse_cross_model` above is this same argument one relation out,
        and the traversal is not the only way to be outside the §7.5 layer.
        `Model._base_manager` is a plain `django.db.models.Manager` returning
        a plain `QuerySet` -- Django builds it that way deliberately, so its
        own internals are not filtered by a custom default manager -- so on
        the **owning** model `Patient._base_manager.filter(email=v)` compiles
        this lookup with no queryset layer anywhere above it, and the
        cross-model backstop passes by design, because the owner *is* the
        querying model. Measured before this refusal existed ([#118]): the
        whole §7.4 bucket served as the answer, `exclude()` dropping it
        entire, and nothing raised on either.

        Django reaches that manager itself, twice over: `ForeignKey
        .validate` applies `limit_choices_to` through
        `_base_manager.complex_filter`, and `forms.models
        .apply_limit_choices_to_to_formfield` builds its `Exists(...)`
        subquery from `_base_manager` too -- so an ordinary `full_clean()`
        and a `ModelForm`'s choice list both arrive here, on a model whose
        FK limits choices by an encrypted column.

        The mark is `FieldsealQuerySet`'s, set in its `__init__` and carried
        by every clone, and `Query.clone` copies `__dict__` so it survives
        into subqueries and into the `Query` subclasses `chain()` swaps in.
        Its *absence* is the signal, and it is not the same as
        `fieldseal_verify = False`: that is a caller opting out of §7.5 with
        `.candidates()` and taking it on, which stays served. Absent means
        nobody was ever there to opt out.
        """
        if getattr(compiler.query, "fieldseal_verify", None) is not None:
            return
        field = self.lhs.output_field
        owner = field.model._meta.concrete_model
        raise FieldsealNotSupported(
            f"`{owner.__name__}.{field.name}` is filtered from a queryset "
            "that carries no fieldseal layer -- `Model._base_manager`, which "
            "Django builds as a plain Manager so its own internals are not "
            "filtered by a custom default manager, or a QuerySet built "
            "directly from a plain one. The lookup would compile onto the "
            "blind-index sibling and select the whole spec §7.4 bucket, but "
            "spec §7.5 re-verification runs in FieldsealQuerySet._fetch_all, "
            "which is not on this queryset -- so the collisions §7.4 "
            "mandates would be served as the answer, and in a negated "
            "position dropped from it with nothing able to put them back. "
            "Spec §10.2 requires raising instead. Use "
            f"`{owner.__name__}.objects` (system check fieldseal.E008 "
            "already requires a verifying default manager there), or "
            f"`{owner.__name__}.objects.filter(...).candidates()` to take "
            "on §7.5 yourself. A `limit_choices_to` over an encrypted "
            "column reaches here through ForeignKey.validate() and cannot "
            "be served at all."
        )

    def _refuse_across_subquery_boundary(self, compiler: Any) -> None:
        """Refuse compiling for a *verifying* query that is a subquery.

        The mark says a `FieldsealQuerySet` owns this `Query`. It does not
        say that queryset is the one answering the statement, and those come
        apart at exactly one place: `Exists(qs)` and `Subquery(qs)` take
        `qs.query` and never touch the queryset again, so the lookup
        compiles against an inner query whose mark is real while the rows
        are fetched by an enclosing statement that may have no layer at all.
        `_refuse_unlayered` reads the inner query and passes.

        Found by the review round on [#121], measured from the plain
        manager with a forged collision:
        `_base_manager.filter(Exists(objects.filter(pk=OuterRef("pk"),
        email=v)))` returned the §7.4 bucket, and the `exclude()` form
        returned G24's subtractive wrong answer -- so the shape
        `_refuse_unlayered` refuses could be rewritten as a correlated
        `Exists` and served. `FieldsealQuerySet` refuses this embedding at
        `filter()`/`annotate()` time (`_refuse_embedded_index`), which is
        why the same subquery under a verifying *outer* was already
        refused; this is that rule at the layer every enclosing queryset
        passes, including the ones that never reach the first.

        Stated on `verify` alone rather than `verify and indexed`: §7.5 runs
        in `_fetch_all` on rows the queryset materializes, and a subquery's
        rows never leave the database, so a queryset that expects to verify
        cannot do it from here whatever its index mark says. `.candidates()`
        (`verify = False`) is untouched -- `filter(...__in=qs.candidates())`
        is the shape three refusal messages recommend, and bucket semantics
        embed fine in a positive position. So is a combination that holds
        such a bucket and no obligation (`plain | bucket`, #558): its `verify`
        stands for the filters still to come.
        """
        from .query import is_verifying

        query = compiler.query
        field = self.lhs.output_field
        if not (getattr(query, "subquery", False)
                and getattr(query, "fieldseal_verify", False)):
            return
        if (field in getattr(query, "fieldseal_opted_out", ())
                and not is_verifying(query)):
            return
        owner = field.model._meta.concrete_model
        raise FieldsealNotSupported(
            f"`{owner.__name__}.{field.name}` is filtered inside a subquery "
            "on a queryset that expects to re-verify. Spec §7.5 "
            "re-verification runs in FieldsealQuerySet._fetch_all, over the "
            "rows the queryset materializes -- and a subquery's rows never "
            "leave the database, so the enclosing statement is answered "
            "from the spec §7.4 bucket. In a negated position "
            "(`exclude(Exists(...))`, `NOT EXISTS`) the bucket removes rows "
            "that belong in the answer and nothing downstream can put them "
            "back (spec §10.2, G24 [#100]). Materialize the verified rows "
            "first and embed their primary keys "
            f"(Exists({owner.__name__}.objects.filter("
            "pk__in=[o.pk for o in qs]))), or embed `.candidates()` in a "
            "positive position and take spec §7.5 on yourself."
        )

    def _refuse_unrecorded(self, compiler: Any) -> None:
        """Refuse a comparison its queryset has no obligation for, and any
        `UPDATE` or `DELETE` by one that has to be re-verified.

        The mark says a `FieldsealQuerySet` owns this `Query`; the obligations
        on it say which comparisons that queryset walked. A `Query` can gain
        one behind its back -- `qs.query.add_q(...)`, `query.combine(...)`,
        `query.where = ...`, a query pickled before the obligations were on
        it -- and it would be served as the answer, or, negated, drop rows.
        So there must be as many obligations on the field as comparisons, and
        this one must be in the WHERE, and under ANDs alone, since a row
        that another branch matched is not the re-check's to drop:
        `lookup & plain.order_by(Case(When(...)))` takes the right side's
        ordering, which nothing walked.
        `.candidates()`, and the fields a `.candidates()` side of `&` or `|`
        filtered on, are a caller having opted out.

        An `UPDATE` or `DELETE` has no rows to re-verify, whoever opted out.
        `FieldsealQuerySet` refuses both before this; a plain queryset that
        was given the query (`QuerySet(Model, query=qs.query)`) does not.
        """
        from .query import (
            _VerifiedQuery,
            conjoined_lookups,
            index_lookups,
            is_verifying,
            refuse_unchecked_write,
            writes,
        )

        query = compiler.query
        if writes(query) and not is_verifying(query):
            refuse_unchecked_write("An UPDATE, DELETE or INSERT")
        if not query.fieldseal_verify:
            return
        field = self.lhs.output_field
        name = f"{field.model.__name__}.{field.name}"
        # A verifying query is a `_VerifiedQuery`, or the private copy our
        # queryset reads through. Django changes its class for an UPDATE and a
        # DELETE, and to a bare `Query` to select the rows of an UPDATE that
        # reaches a parent table, and on MySQL those of a joined DELETE. A
        # `Query` subclass from elsewhere never becomes one.
        if (is_verifying(query) and not isinstance(query, _VerifiedQuery)
                and not getattr(query, "fieldseal_reading", False)):
            raise FieldsealNotSupported(
                "This UPDATE, DELETE or unverified read selects its rows by "
                f"the encrypted column {name}, and the database answers it, "
                "where spec §7.5 re-verification cannot run. It would return, "
                "write to or delete rows whose value differs (spec §7.4 mandates "
                "them), and on a tenant-bound column another tenant's. It "
                "was reached through a queryset with no fieldseal layer that "
                "was given another queryset's `query`, or as part of another "
                "statement. Materialize the "
                "verified rows first and act on their primary keys."
            )
        if field in getattr(query, "fieldseal_opted_out", ()):
            return
        recorded = sum(ob.field == field for ob in
                       getattr(query, "fieldseal_obligations", ()))
        compared = [node for node in index_lookups(query)
                    if node.lhs.output_field == field]
        if (len(compared) <= recorded
                and any(node is self for node in conjoined_lookups(query))):
            return
        raise FieldsealNotSupported(
            f"This query compares the encrypted column {name}, and the "
            "queryset it belongs to never recorded that it has to re-verify "
            "the result (spec §7.5), so the spec §7.4 bucket would be served "
            "as the answer, or, in a negated position, removed from it. The "
            "condition was put on the `Query` directly (`query.add_q`, "
            "`query.combine`, `query.where`), was OR-ed or negated there, is "
            "in the ordering of a plain "
            "queryset on the right of `&`, or the query was pickled by an "
            "earlier version of this package. Put the condition on the "
            f"queryset, `{field.model.__name__}.objects"
            f".filter({field.name}=...)`, or rebuild the pickled query."
        )


class EncryptedExact(_IndexedLookup):
    lookup_name = "exact"

    def as_sql(self, compiler: Any, connection: Any) -> tuple[str, list[Any]]:
        lhs_sql, lhs_params = self._sibling_sql(compiler)
        if self.rhs is None:
            return f"{lhs_sql} IS NULL", list(lhs_params)
        (value,) = self._index_values([self.rhs])
        return f"{lhs_sql} = %s", [*lhs_params, value]


class EncryptedIn(_IndexedLookup):
    lookup_name = "in"

    def as_sql(self, compiler: Any, connection: Any) -> tuple[str, list[Any]]:
        values = self._index_values([v for v in self.rhs if v is not None])
        if not values:
            # Spec §7.10 membership over an empty set matches nothing, and
            # must keep matching nothing rather than degrading to `IN ()`,
            # which is a syntax error on most backends.
            return "1 = 0", []
        lhs_sql, lhs_params = self._sibling_sql(compiler)
        placeholders = ", ".join(["%s"] * len(values))
        return f"{lhs_sql} IN ({placeholders})", [*lhs_params, *values]


_INDEXED_LOOKUPS = {"exact": EncryptedExact, "in": EncryptedIn}


def resolved_index_id(sibling: Any, source: Any) -> str | None:
    """The `index_id` an `EncryptedIndex` stores: its own when stated, else
    the serving index's of `source` (or `None` when there is none).

    Takes the two fields rather than reading `sibling.source_field`, so the
    migrate walk (#303) can resolve the fields of a migration state too.
    """
    if sibling.index_id is not None:
        return str(sibling.index_id)
    serving = getattr(source, "index", None)
    return None if serving is None else str(serving.index_id)


@functools.cache
def index_siblings(model: Any) -> dict[str, tuple[EncryptedIndex, ...]]:
    """Each indexed encrypted column's name, mapped to its index columns.

    A tuple, because a source has one index column per declared index, the
    serving one and each building one (#327), and each is a column that goes
    stale on its own. Cached per
    model class: the fields are fixed once the class is prepared, and the
    `pre_save` receiver asks on every `save(update_fields=...)` of every
    model in the project.
    """
    out: dict[str, list[EncryptedIndex]] = {}
    for f in model._meta.concrete_fields:
        if isinstance(f, EncryptedIndex):
            out.setdefault(f.source, []).append(f)
    return {source: tuple(fields) for source, fields in out.items()}


def refuse_unindexed_update_fields(
        model: Any, update_fields: Any, deferred: bool) -> None:
    """A save restricted to some fields, naming an indexed column, must name
    every index column of it too.

    Django calls `pre_save` only for the fields `update_fields` names, and
    the set cannot be extended from a signal, so the adapter cannot add the
    missing half. Writing the column alone leaves an index that does not
    match its ciphertext: the row is not found by its value, and nothing
    raises (#240; spec §10.2).

    `deferred` says the restriction is Django's own: `save()` on an instance
    loaded with `only()` or `defer()` saves the loaded fields only. The
    caller wrote no `update_fields`, so the message must not tell them to
    remove it.
    """
    names = set(update_fields)
    for source, siblings in index_siblings(model).items():
        if source not in names:
            continue
        for sibling in siblings:
            if sibling.name in names or sibling.attname in names:
                continue
            why = (
                "An encrypted column and its blind index are written "
                "together: Django derives the index only for a field it is "
                "saving, so this write would leave the index pointing at a "
                "different value than the ciphertext holds, and an equality "
                "lookup would silently miss the row (spec §10.2)."
            )
            if deferred:
                raise FieldsealNotSupported(
                    f"`save()` on a {model.__name__} loaded with `only()` "
                    "or `defer()` saves only the loaded fields, and those "
                    f"include {source!r} without {sibling.name!r}. {why} "
                    f"Load {sibling.name!r} as well, or load the instance "
                    "without `only()`/`defer()`."
                )
            raise FieldsealNotSupported(
                f"`save(update_fields=[...])` on {model.__name__} names "
                f"{source!r} without {sibling.name!r}. {why} Add "
                f"{sibling.name!r}, or call `save()` without `update_fields`."
            )


def index_column(source: str, **kwargs: Any) -> EncryptedIndex:
    """`email_bidx = index_column("email")` -- the declaration in `docs/12` §1."""
    return EncryptedIndex(source, **kwargs)


# Attached for the `Encrypted.index_column(...)` spelling docs/12 §1 uses.
Encrypted.index_column = staticmethod(index_column)


def _to_bytes_from_db(value: Any) -> bytes:
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytearray):
        return bytes(value)
    return value


def _client() -> Any:
    from .apps import get_client

    return get_client()
