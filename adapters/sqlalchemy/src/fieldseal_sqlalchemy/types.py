"""The declaration surface and the column types (`docs/31` §2, §2.1).

`Encrypted` and `IndexColumn` are `TypeDecorator`s over `LargeBinary`, and
neither encrypts or derives anything. `docs/31` §1 measured why: a type's
`process_bind_param` runs for a WHERE parameter exactly as for a write, so a
type that encrypted there would turn `where(P.email == v)` into a silent miss.
The engine hook (`hook.py`) seals values on write; the types only

- bind what the hook sealed (`Sealed`, `IndexValue`) or `None`, and refuse
  anything else, below every entry point (§2.1 items 2 and 3);
- refuse `literal_binds` rendering, which `LargeBinary` would otherwise do
  inline for valid UTF-8 bytes (§1);
- decrypt on read (§2.1 item 4).

**`cache_ok = True` is honest.** SQLAlchemy builds a type's cache key from the
attributes named by its `__init__` parameters (`docs/31` §1, confirmed in
source). Those are the declaration only: hashable, stable, and never a key, a
tenant or a client. What `install()` attaches (`_slot`) is not an
`__init__` parameter, and the tenant is read at bind and result time, so one
cached statement serves every tenant.

**Lookups (`docs/31` §3.1).** `E == v` and `E.in_(vs)` build the same
predicate over the source's **serving** index column, with each plaintext held
in a `LookupValue` under the private `Lookup` type; `I == v` on that index
column builds the identical predicate. Nothing is derived when the expression
is built, and nothing at bind time either: the engine hook derives each
lookup it has checked (`lookups.py`) and `Lookup` binds only that, as
`Encrypted` binds only what the hook sealed. So a lookup the hook did not see
cannot run, and an index is derived once per execution, which is what an
Argon2id index costs. Every other operator is refused when the expression is
built: one that reached the database would compare envelope bytes and return
nothing, which spec §10.2 forbids.
"""

from __future__ import annotations

import uuid as _uuid
import weakref
from collections.abc import Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from fieldseal.blindindex import CardinalityOverride
from sqlalchemy import Table
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql import operators
from sqlalchemy.sql.elements import (
    BinaryExpression,
    BindParameter,
    ClauseElement,
    ColumnClause,
    Null,
)
from sqlalchemy.sql.selectable import Alias
from sqlalchemy.types import LargeBinary, TypeDecorator

from . import codec
from .errors import FieldsealConfigurationError, FieldsealNotSupported

if TYPE_CHECKING:  # pragma: no cover - typing only
    from sqlalchemy.engine import Dialect

    from .binding import ColumnBinding, IndexBinding

#: The recorded act that relaxes a default-deny gate (spec §7.6, docs/09
#: §7.2): `Override(reason=..., approved_by=..., date=...)`. The core's own
#: class, so what is declared is what the core validates.
Override = CardinalityOverride

TABLE_INFO_KEY = "fieldseal_table"

_B = TypeVar("_B")


def fieldseal_table(table_uuid: str | _uuid.UUID) -> dict[str, str]:
    """The `info` a table with encrypted columns must carry (`docs/31` §2).

    `__table_args__ = {"info": fieldseal_table("018f…")}`, or
    `Table(..., info=fieldseal_table("018f…"))`. The UUID is a literal in
    code (spec §6.1): never derived from a class, table or column name, which
    a rename would change, leaving every stored value undecryptable. It is
    checked at `install()` (FS-S001), with every other finding.
    """
    return {TABLE_INFO_KEY: str(table_uuid)}


def _is_null(other: tuple[Any, ...]) -> bool:
    return len(other) == 1 and (other[0] is None or isinstance(other[0], Null))


#: The operators a comparator lets through unchanged: the NULL tests, which
#: compile to `IS [NOT] NULL` on the stored column and are exact under spec
#: §10.2's NULL-preservation invariant.
_NULL_OPS = (operators.is_, operators.is_not, operators.eq, operators.ne)


def _refuse_operator(label: str, op: Any) -> FieldsealNotSupported:
    name = getattr(op, "__name__", repr(op))
    if op in (operators.ne, operators.not_in_op):
        # Spec §10.2 (G24): not liftable, and the message must not name the
        # hatch that lifts other refusals.
        return FieldsealNotSupported(
            f"`{name}` on {label}: a blind index matches a bucket of values, "
            "so excluding a match would drop rows that hold other values and "
            "nothing could put them back (spec §7.10, §10.2). Find the rows "
            "that match with `==` or `in_()`, then exclude their primary "
            "keys.")
    return FieldsealNotSupported(
        f"`{name}` on {label}: a column holding envelopes cannot be compared, "
        "ordered, grouped or passed to a function in SQL, because the "
        "database sees only ciphertext under a fresh nonce (spec §10.2). "
        "`== value` and `in_([values])` are served through the column's "
        "blind index, and `== None`, `is_(None)` and `is_not(None)` exactly. "
        "For a range or a pattern, read the rows and filter in Python after "
        "decryption (spec §7.10).")


class LookupValue:
    """One plaintext a query looks for, and the index it is looked up in.

    Compared and hashed by identity: the hook approves this very object for
    one execution. Its `repr` does not show the value, and is this object's
    alone: a result cache keyed by SQLAlchemy's `to_offline_string()`, as its
    dogpile example is, tells two lookups apart by nothing else (#575). It is
    a UUID and not a counter, which another process sharing the cache would
    count through as well."""

    __slots__ = ("value", "slot", "_id")

    def __init__(self, value: Any, slot: _Slot[IndexBinding]) -> None:
        self.value = value
        self.slot = slot
        self._id = _uuid.uuid4()

    def __repr__(self) -> str:
        return f"<fieldseal lookup value {self._id}>"


#: What the hook derived for the statement now executing, by lookup value.
#: Replaced at every statement on an installed engine, so it never outlives
#: the one it was derived for, its tenant included.
DERIVED: ContextVar[Mapping[LookupValue, bytes]] = ContextVar(
    "fieldseal_sqlalchemy_derived", default=MappingProxyType({}))


class Lookup(TypeDecorator[Any]):
    """The type of a lookup's bind parameter: binds the index value the hook
    derived for it, and refuses anything else (`docs/31` §3.1)."""

    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Dialect) -> Any:
        derived = DERIVED.get().get(value) if isinstance(value, LookupValue) \
            else None
        if derived is None:
            raise FieldsealNotSupported(
                "a lookup on an encrypted column reached the database without "
                "passing the adapter's statement check: the statement ran on "
                "an engine install() never touched, or the lookup was added "
                "to it after the check. Put the lookup in the select's own "
                "where() (docs/31 §3.1).")
        return derived

    def process_literal_param(self, value: Any, dialect: Dialect) -> str:
        raise FieldsealNotSupported(
            "a lookup value cannot be rendered inline with literal_binds "
            "(docs/31 §2.1)")


class _ColumnComparison(BinaryExpression[Any]):
    """`==` or `!=` between a guarded column and another column, refused when
    it is compiled rather than when it is built.

    SQLAlchemy compares columns with `==` internally and asks the result for
    its truth value: a result row's key lookup on a cached statement
    (`CursorResult`'s `_adapt_to_context`) and `RETURNING`'s column scan
    (`crud._scan_cols`, `c not in implicit_returning`). That truth value is
    `BinaryExpression`'s own, column identity, which this keeps, so those
    paths are served. In SQL the comparison would set two envelopes side by
    side, which never match, so compiling it is refused.
    """

    __visit_name__ = "fieldseal_column_comparison"
    inherit_cache = True


@compiles(_ColumnComparison)
def _refuse_column_comparison(element: _ColumnComparison, compiler: Any,
                              **kw: Any) -> str:
    label = next((_label_of(side.type) for side in (element.left,
                  element.right) if hasattr(side.type, "_slot")),
                 "an encrypted column")
    raise FieldsealNotSupported(
        f"a comparison of {label} with another column: each holds envelopes "
        "under a fresh nonce, so the two never match and the query would "
        "return nothing with no error (spec §10.2). Joining or comparing on "
        "encrypted columns is not served (docs/31 §3).")


def _label_of(t: Any) -> str:
    binding = getattr(getattr(t, "_slot", None), "binding", None)
    if binding is not None:
        return str(binding.label)
    return f"an {type(t).__name__} column"


def _is_column(other: tuple[Any, ...]) -> bool:
    return (len(other) == 1 and isinstance(other[0], ColumnClause)
            and not isinstance(other[0], BindParameter))


class _GuardedComparator(TypeDecorator.Comparator[Any]):
    """Lets the NULL tests through, defers a column-to-column `==`/`!=` to
    compile time (`_ColumnComparison`), rewrites `==` and `in_()` over plain
    values onto the index `_index()` names, and refuses every other
    operator."""

    def _label(self) -> str:
        return _label_of(self.type)

    def operate(self, op: Any, *other: Any, **kwargs: Any) -> Any:
        if op in _NULL_OPS and _is_null(other):
            return super().operate(op, *other, **kwargs)
        if op in (operators.eq, operators.ne) and _is_column(other):
            return _ColumnComparison(self.expr, other[0], op)
        if op is operators.eq and len(other) == 1:
            index = self._index()
            return _predicate(index, op, self._value(other[0], index))
        if op is operators.in_op and len(other) == 1:
            index = self._index()
            return _predicate(index, op, [
                self._value(v, index) for v in self._members(other[0])])
        raise _refuse_operator(self._label(), op)

    def _index(self) -> Any:
        """The index column a lookup on this column compares."""
        raise NotImplementedError

    def _table_column(self) -> Any:
        """The column itself, of an installed table or an alias of it. A
        subquery's or a CTE's column, or a label, is refused: its index would
        have to come from the same row, which nothing there says."""
        col = self.expr._deannotate()
        table = getattr(col, "table", None)
        while isinstance(table, Alias):
            table = table.element
        if not isinstance(col, ColumnClause) or not isinstance(table, Table):
            raise FieldsealNotSupported(
                f"a lookup on {self._label()} through a subquery, a CTE or a "
                "label. Put the lookup on the table or the mapped class "
                "itself, inside the subquery (docs/31 §3.1).")
        return col

    def _value(self, value: Any, index: Any) -> LookupValue:
        if value is None:
            raise FieldsealNotSupported(
                f"None among the values of in_() on {self._label()}: SQL's IN "
                "never matches NULL. Use `is_(None)` for the rows without a "
                "value (docs/31 §3.1).")
        if isinstance(value, ClauseElement) \
                or hasattr(value, "__clause_element__"):
            raise FieldsealNotSupported(
                f"a lookup on {self._label()} takes a plain Python value, not "
                f"a SQL expression ({type(value).__name__}): the index is "
                "derived from the plaintext in Python, and the database never "
                "has it (docs/31 §3.1).")
        return LookupValue(value, index.type._slot)

    def _members(self, values: Any) -> list[Any]:
        if isinstance(values, (str, bytes, Mapping)) \
                or isinstance(values, ClauseElement) \
                or hasattr(values, "__clause_element__") \
                or not isinstance(values, Iterable):
            raise FieldsealNotSupported(
                f"in_() on {self._label()} takes a list of plain Python "
                f"values, not {type(values).__name__}: each is looked up "
                "through the blind index (docs/31 §3.1).")
        return list(values)

    def reverse_operate(self, op: Any, other: Any, **kwargs: Any) -> Any:
        if op in _NULL_OPS and _is_null((other,)):
            return super().reverse_operate(op, other, **kwargs)
        if op in (operators.eq, operators.ne) and _is_column((other,)):
            return _ColumnComparison(other, self.expr, op)
        raise _refuse_operator(self._label(), op)


def _predicate(index: Any, op: Any, value: Any) -> Any:
    """`index = value` or `index IN (values)`, built by SQLAlchemy's own
    operators, under the comparator that would refuse them."""
    return TypeDecorator.Comparator.operate(
        index.comparator, op, BindParameter(
            None, value, type_=Lookup(), unique=True,
            expanding=op is operators.in_op))


class _EncryptedComparator(_GuardedComparator):
    """`docs/31` §3.1, L2 (b): a lookup is rewritten onto the serving index.

    The index is found from the declarations of the column's own table, so an
    expression may be built before `install()` runs, as one at module level
    is. Executed without `install()`, it is refused."""

    def _index(self) -> Any:
        col = self._table_column()
        building = False
        for sibling in col.table.c:
            if not isinstance(sibling.type, IndexColumn) \
                    or sibling.type.declaration.source != col.key:
                continue
            if not sibling.type.declaration.building:
                return sibling
            building = True
        if building:
            raise _still_building(self._label())
        raise FieldsealNotSupported(
            f"a lookup on {self._label()}, which declares no blind index. "
            "Declare an IndexColumn(BlindIndex(source=...)) beside it, or "
            "read the rows and compare in Python after decryption (docs/31 "
            "§3.1).")


class _IndexComparator(_GuardedComparator):
    """`docs/31` §3.1, L2 (a): `index == plaintext`, the same predicate."""

    def _index(self) -> Any:
        col = self._table_column()
        if col.type.declaration.building:
            raise _still_building(self._label())
        return col


def _still_building(label: str) -> FieldsealNotSupported:
    return FieldsealNotSupported(
        f"a lookup on {label}, whose blind index is declared building=True: "
        "rows the reindex has not reached hold NULL there, so the answer "
        "would be short. It is served once the index is switched to serving "
        "(tools/backfill/PROCEDURE.md §13.4, docs/31 §2.3).")


class _Slot(Generic[_B]):
    """Where `install()` puts a column's binding.

    A holder, not an attribute, because SQLAlchemy copies a `TypeDecorator`
    (`dialect_impl`, `Column._copy`) by its `__dict__`, and memoizes the
    per-dialect copy whose bind processor runs. A copy made before `install()`
    would otherwise keep `None` for good; every copy shares the one slot.
    """

    __slots__ = ("_binding", "__weakref__")

    def __init__(self) -> None:
        self._binding: _B | None = None
        UNBOUND.add(self)

    @property
    def binding(self) -> _B | None:
        return self._binding

    @binding.setter
    def binding(self, value: _B | None) -> None:
        self._binding = value
        if value is None:
            UNBOUND.add(self)
        else:
            UNBOUND.discard(self)


#: Every live slot that `install()` has not bound. Once anything is
#: installed, the engine guard refuses a statement reaching one of these
#: (`install._engine_guard`, #457), and walks no statement while it is empty,
#: so an application that declares everything before `install()` pays nothing
#: for the check.
UNBOUND: weakref.WeakSet[_Slot[Any]] = weakref.WeakSet()


class Sealed:
    """What the hook puts in place of a plaintext: the envelope, and the
    binding of the one column it was sealed for. Its `repr` shows neither."""

    __slots__ = ("envelope", "binding")

    def __init__(self, envelope: bytes, binding: ColumnBinding) -> None:
        self.envelope = envelope
        self.binding = binding

    def __repr__(self) -> str:
        return "<fieldseal sealed value>"


class IndexValue:
    """An index value the hook derived, for one sibling column only."""

    __slots__ = ("value", "binding")

    def __init__(self, value: bytes, binding: IndexBinding) -> None:
        self.value = value
        self.binding = binding

    def __repr__(self) -> str:
        return "<fieldseal index value>"


def _unconverted(column: TypeDecorator[Any], dialect: Dialect) -> Any:
    """A result processor that hands the driver's own value to the type.
    Where a dialect's `returns_native_bytes` is false, as psycopg2's is,
    `LargeBinary` calls `bytes()` on it first (#580)."""
    def process(value: Any) -> Any:
        return column.process_result_value(value, dialect)
    return process


class Encrypted(TypeDecorator[Any]):
    """An encrypted column (`docs/31` §2): `Encrypted(str, column="<uuid>")`.

    `value_type` (a Python type) fixes the spec §3.6 logical type (§2.2); an
    unmapped one is refused here, at declaration (FS-S005). `column` is the
    column's surrogate UUID, a literal (spec §6.1). `tenant_bound=True` binds
    every value to the tenant bound by `tenant_scope` (§4).
    """

    impl = LargeBinary
    cache_ok = True
    comparator_factory = _EncryptedComparator

    def __init__(self, value_type: type[Any], column: str,
                 tenant_bound: bool = False) -> None:
        kind = codec.logical_type_of(value_type)
        if kind is None:
            msg = codec.unmapped_message(value_type)
            raise FieldsealConfigurationError(
                f"FS-S005: {msg}", findings=(("FS-S005", msg),))
        if not isinstance(tenant_bound, bool):
            raise FieldsealConfigurationError(
                "tenant_bound must be True or False")
        super().__init__()
        self.value_type = value_type
        self.column = column
        self.tenant_bound = tenant_bound
        self.logical_type = kind
        #: Set by `install()`: the client and the column's context. Not an
        #: `__init__` parameter, so never part of the statement cache key.
        self._slot: _Slot[ColumnBinding] = _Slot()

    @property
    def python_type(self) -> type[Any]:
        return self.value_type

    def process_bind_param(self, value: Any, dialect: Dialect) -> Any:
        if value is None:
            return None
        binding = self._slot.binding
        if isinstance(value, Sealed) and binding is not None \
                and value.binding is binding:
            return value.envelope
        label = binding.label if binding is not None else "an Encrypted column"
        if binding is None:
            reason = (
                "fieldseal_sqlalchemy.install() has not bound this column, so "
                "no value is ever sealed for it: install() the metadata that "
                "holds its table on the engine that runs the statement")
        else:
            reason = (
                "a plain value reached the encrypted column's bind processor, "
                "so the engine hook did not seal it: the statement ran on an "
                "engine install() never touched, or bound the column through "
                "a path the hook does not see (a text() with a typed bind "
                "parameter, a bindparam under another name, or a query "
                "parameter)")
        raise FieldsealNotSupported(
            f"{label}: {reason}. Nothing was written (docs/31 §2.1).")

    def process_literal_param(self, value: Any, dialect: Dialect) -> str:
        raise FieldsealNotSupported(
            "an encrypted value cannot be rendered inline with literal_binds: "
            "LargeBinary would print valid UTF-8 bytes into the SQL text "
            "(docs/31 §1, §2.1)")

    def process_result_value(self, value: Any, dialect: Dialect) -> Any:
        if value is None:
            return None
        binding = self._slot.binding
        if binding is None:
            raise FieldsealNotSupported(
                "an Encrypted column was read before "
                "fieldseal_sqlalchemy.install() bound it, so there is no "
                "client to decrypt it with (docs/31 §4.1)")
        return binding.decrypt(value)

    def result_processor(self, dialect: Dialect, coltype: object) -> Any:
        return _unconverted(self, dialect)


@dataclass(frozen=True, kw_only=True)
class BlindIndex:
    """An index declaration (`docs/31` §2, §2.3), carried by `IndexColumn`.

    Every argument is keyword-only. `source` names the encrypted column of the
    same table the index is derived from, by its column key. `suite_id` is
    required and has no default (spec §7.2, #213): it is handed to the core's
    `IndexDeclaration` unchanged, never filled in from the client's write
    suite, and it is fixed for the life of the index (spec §7.8).
    `building=True` makes the index building: derived on every write of its
    source, never queried (§2.3).

    Validation is the core's: `install()` hands each declaration to
    `validate_index_declaration` and reports its refusal as FS-S003. Nothing
    here re-checks the §7.4 band or the §7.6 gate, so there is one answer to
    each question.
    """

    source: str
    suite_id: int
    index_id: str = "exact"
    idf: str = "argon2id"
    normalize: str = "nfc-casefold-v1"
    truncate_bits: int = 15
    projected_population: int | None = None
    time_cost: int | None = None
    memory_kib: int | None = None
    cardinality_override: CardinalityOverride | None = None
    skewed: bool = False
    on_unindexable: str = "refuse"
    unindexable_override: CardinalityOverride | None = None
    index_key_version: int = 1
    building: bool = False

    def __post_init__(self) -> None:
        if self.on_unindexable not in ("refuse", "bucket"):
            raise FieldsealConfigurationError(
                f"on_unindexable must be 'refuse' or 'bucket', got "
                f"{self.on_unindexable!r} (docs/09 §7.2)")
        if not isinstance(self.building, bool):
            raise FieldsealConfigurationError("building must be True or False")


class IndexColumn(TypeDecorator[Any]):
    """The blind-index sibling of an encrypted column (`docs/31` §2): an
    explicit column holding spec §7.11's raw bytes, `ceil(b/8)` long.

    It binds only what the hook derived, so an application cannot assign index
    bytes and no write can set a sibling without its source.
    """

    impl = LargeBinary
    cache_ok = True
    comparator_factory = _IndexComparator

    def __init__(self, declaration: BlindIndex) -> None:
        if not isinstance(declaration, BlindIndex):
            raise FieldsealConfigurationError(
                "IndexColumn takes a BlindIndex(...) declaration, got "
                f"{type(declaration).__name__}")
        super().__init__()
        self.declaration = declaration
        self._slot: _Slot[IndexBinding] = _Slot()

    def process_bind_param(self, value: Any, dialect: Dialect) -> Any:
        if value is None:
            return None
        binding = self._slot.binding
        if isinstance(value, IndexValue) and binding is not None \
                and value.binding is binding:
            return value.value
        label = binding.label if binding is not None else "an IndexColumn"
        raise FieldsealNotSupported(
            f"{label}: an index column binds only the value the engine hook "
            "derived from its source in the same statement. An application "
            "cannot assign index bytes, and no write can set an index without "
            "its source (docs/31 §2.1). Nothing was written.")

    def process_literal_param(self, value: Any, dialect: Dialect) -> str:
        raise FieldsealNotSupported(
            "an index value cannot be rendered inline with literal_binds: a "
            "short index value is often valid UTF-8, and LargeBinary would "
            "print it into the SQL text (docs/31 §2.1)")

    def process_result_value(self, value: Any, dialect: Dialect) -> Any:
        if value is None or isinstance(value, bytes | bytearray | memoryview):
            return None if value is None else bytes(value)
        # `bytes(3)` is three zero bytes (#580)
        binding = self._slot.binding
        label = binding.label if binding is not None else "an IndexColumn"
        raise FieldsealNotSupported(
            f"{label}: the stored value is not an index value: the database "
            f"returned {type(value).__name__}, not bytes. An index column "
            "holds only what the adapter derives, so this one held something "
            "else before it was declared; empty it and fill it again (docs/31 "
            "§2.4)")

    def result_processor(self, dialect: Dialect, coltype: object) -> Any:
        return _unconverted(self, dialect)
