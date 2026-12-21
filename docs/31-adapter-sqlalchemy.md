# SQLAlchemy Adapter Technical Specification

**Date:** 2026-12-05 · **Status:** Draft 1, written before the code (`docs/26` §2.1, WS-M). The first increment is built (2026-12-12): §2's types, §2.1's engine hook and refusals, §2.2's codec, §4's tenant context and §5's startup checks except FS-S010. §2.4's lockfile, §3's lookups, §7's warm-up, the backfill frontend and the coverage report are not built yet. Every behaviour of SQLAlchemy this design leans on is marked *measured* (on the spike described in §1) or *design* (to be pinned by a test when the adapter is built) · **Purpose:** the engineering design for `adapters/sqlalchemy` (package `fieldseal-sqlalchemy`, module `fieldseal_sqlalchemy`), targeting **SQLAlchemy 2.1 only** (2.1.10, the latest release on 2026-12-05; 2.0, at 2.0.59, is out of v0 by §11 decision 1) on the Python core of `docs/10`. It follows Hibernate (`docs/29`) in `docs/26`'s order, and it starts before Hibernate's backfill frontend exists, on the owner's decision of 2026-12-05. `docs/04` §2 is checked against SQLAlchemy's own source and behaviour in §1 before any level is claimed here, as `docs/26` §6 requires.

**Conformance target (spec §10.1):** L0 (the core's) · L1 ✅ · L2 (a) ✅ and (b) ✅, both with mandatory re-verification · L3 ⚠️ tenant through a contextvar, spec §10's documented side channel · L3-row ❌ not in v0 (§4) · L4 ❌ (§7).

**Hard rule (spec §11.3, AD-1):** zero cryptography in this package. It builds the core's `Fieldseal` client (§4.1) and calls `encrypt`, `decrypt` and `blind_index` on it, and `warm` or `warm_blocking` (§7); the client's configuration reflection, `client.indexes`, `client.read_mode` and `client.write_suite` (`docs/09` §2); `validate_index_declaration` and `index_registry_key` (`docs/09` §7) for the startup checks (§5); `normalize` for spec §7.5's comparison; and `first_unassigned` with `UNICODE_VERSION` for §10's message. Each is a call spec §11.3 permits. CI greps `src/` for crypto imports, as it does for every adapter.

**What this document does not cover:** the backfill frontend `docs/26` §5 item 4 requires of every Phase 2 adapter. §9 says what exists meanwhile, and it gets its own design step once this document is accepted.

---

## 1. `docs/04` §2 checked against SQLAlchemy 2.1.10

Read from the installed `sqlalchemy` 2.1.10 package, and where a claim is about behaviour rather than a signature, measured on a spike: Python 3.13.18, SQLite 3.45.1, `sqlalchemy[asyncio]` 2.1.10 with greenlet 3.5.6 and aiosqlite 0.22.1, a `TypeDecorator` over `LargeBinary` that recorded every call. The spike scripts are kept with the task notes, not in the repository; the adapter's test suite is where the measurements become pins (§8). Postgres drivers were **not** measured. Each line is *confirmed*, *corrected*, *incomplete*, or *not checked* with the reason.

| `docs/04` §2 claim | Result |
|---|---|
| `TypeDecorator.process_bind_param` runs on writes **and** query parameters; `process_result_value` on reads | **Confirmed by measurement.** `process_bind_param` ran on: a flush `INSERT` and `UPDATE`, ORM bulk insert (`session.execute(insert(P), [dicts])`), ORM bulk update by primary key (`session.execute(update(P), [dicts])`), `update(P).where(…).values(email=…)`, `Session.merge`, Core `conn.execute(insert(t), rows)`, SQLite's upsert `set_` (literal and `excluded`), a `text()` with `.bindparams(bindparam("x", type_=Enc))`, **and the parameter of `where(P.email == "x")`**. That last one is the hazard: a type that encrypted there encrypted the query parameter under a fresh nonce, and the query returned 0 rows with nothing raised. The type cannot tell a write from a query parameter; §2.1 is the design that follows |
| "Deterministic-encryption equality filters work with zero query rewriting" | Already annotated in `docs/04` as inapplicable under a randomized-only registry. Measured as the silent 0-row result above |
| Mapper events `before_insert`/`before_update` fire only on the session flush, not on the ORM bulk paths | **Confirmed by measurement**: both fired on flush and `merge`, neither on ORM bulk insert or bulk update by primary key. The source says the same ("only applies to the session flush operation"). This is why §2.1 seals in an engine hook and not in a mapper event |
| `text()` converts only with a typed bind parameter; `conn.exec_driver_sql()` bypasses everything | **Confirmed by measurement.** An untyped `text()` insert and `exec_driver_sql` both stored the plaintext: SQLite kept it as TEXT in the `BLOB` column |
| Query rewriting through `hybrid_property` with `@x.inplace.comparator` | **Incomplete.** The type itself carries a comparator: `TypeDecorator.comparator_factory`. Measured, it receives `==`, `!=`, `in_`, `is_`, `== None` (as `eq`), `between`, `.desc()`, `.distinct()`, a reflected operand (`"x" == P.email`), and works the same for an ORM attribute, an `aliased()` entity and `table.c.email`. A rewrite of `==` onto the sibling index column worked on all three. It does **not** receive a bare `order_by(P.email)`, `group_by(P.email)`, or the column as a function argument (`func.lower`, `func.count`, `func.min`). §3 uses the type's comparator, not a hybrid, so that the entity and Core spellings share one rewrite, and closes what it cannot see with a statement check |
| `cache_ok`: the type's attributes enter the statement cache key; a type that holds a key id or a tenant gets the wrong cache entry | **Confirmed in source**: the cache key is built from the attributes named by `__init__`'s parameters. §4 keeps the tenant out of the type and reads it at bind and result time, and §8 tests that one cached statement serves two tenants correctly |
| Async: "Awaiting a KMS client [inside a type processor] raises `MissingGreenlet`"; `await_only` is an unsupported escape hatch, not verified from inside a type processor | **Corrected.** The helper is `sqlalchemy.util.await_` in 2.1 (`await_only` is the old name: a plain alias with no warning in 2.1, whose deprecation is planned for 2.2). Measured from inside `process_bind_param`: under a **sync** `Session` it raises `MissingGreenlet`; under **`AsyncSession`** with aiosqlite it **works**, because the type processor runs inside the greenlet the async session spawned. L4 stays ❌, for §7's reason. Spec §10's L4 paragraph and `AGENTS.md`'s ORM list carried the same wording: filed as [#400](https://github.com/fieldseal-dev/fieldseal-spec/issues/400), fixed by [#401](https://github.com/fieldseal-dev/fieldseal-spec/pull/401) |
| (setup, not a `docs/04` claim) | In 2.1 greenlet is installed only with the `sqlalchemy[asyncio]` extra; a plain `pip install sqlalchemy==2.1.10` gave no greenlet. The adapter's test extra names `sqlalchemy[asyncio]` |
| In-place mutations are not detected | **Not checked.** No logical type in §2.2 is mutable in place (`bytes`, not `bytearray`), so it does not arise |
| The identity map holds plaintext; `expire_on_commit=False` extends that | **Not checked**; true by construction of a decrypting type, and documented as spec §10.2's cache carve-out (§6) |
| `UniqueConstraint` on ciphertext is useless with a random nonce | Not a behaviour claim; refused at startup (FS-S002) |
| Backfill: `session.execute(update(User), [dicts])` goes through the type layer | **Confirmed by measurement** (bulk update by primary key, above). Under §2.1 it is also the path the engine hook seals |
| Primary key not available in `before_insert` with database-generated keys (`docs/04` §1 table; spec §6.4's justification, item 2) | **Not checked**: L3-row is not in v0 (§4) |

Also measured, and used below:

- A load then a flush with nothing changed issues no `UPDATE`.
- An engine `before_execute` listener with `retval=True` sees the parameters of a flush `INSERT` (every column, including the index sibling as `None`), a flush `UPDATE` (the changed columns only), ORM bulk insert, bulk update by primary key, and a Core executemany; a single row arrives in `params` as a dict with `multiparams == []`, several arrive as a list in `multiparams`. An index value added there was stored on all of them. **It does not see `update(P).where(…).values(email=…)`**: those values live in the statement, not in the parameters, and with the index derived in the hook the measured row ended with the new email and the old index. §2.1 refuses that shape.
- `SessionEvents.do_orm_execute` can run the statement and return a filtered result; a crude filter dropped a collision row.
- An execution option set in `do_orm_execute` (`orm_execute_state.update_execution_options`) reaches the engine's `before_execute` in its `execution_options`, under a sync session and under `AsyncSession`.
- A `ContextVar` set before an `AsyncSession` call is visible inside `process_bind_param` and `process_result_value`.
- `echo=True` logs the parameters **after** type processing: envelopes, never plaintext. With `hide_parameters=True`, which §2.1 requires, it logs `[SQL parameters hidden due to hide_parameters=True]` instead, for every statement.
- *Corrected* (review of [#448](https://github.com/fieldseal-dev/fieldseal-spec/pull/448), 2026-12-12): at DEBUG (`echo="debug"`, or the `sqlalchemy.engine` logger at DEBUG) SQLAlchemy also logs **every result row, after result processing**: decrypted plaintext. `hide_parameters` hides bind parameters only. The adapter refuses such an engine (FS-S011, §5) and checks the logger again at every statement, since its level can change after `install()`.
- Compiling with `literal_binds` renders a `LargeBinary` value inline when its bytes are valid UTF-8 (`b"ab"` became `'ab'`), and raises `CompileError` only for invalid UTF-8. A `literal_binds` compile is therefore not refused by the impl.
- `insert(P).from_select(["id", "email"], select(Q.id, Q.plain))` never calls `process_bind_param`: the source travels in `stmt.select`, not in parameters, and the row was stored as `'PLAINTEXT'` (SQLite type `text`) with the index `NULL`, nothing raised.
- An exception raised inside a type's bind processor reaches the caller wrapped in `StatementError` (the original in `.orig`), and with the engine's default `hide_parameters=False` its message lists **every parameter of the row**, plaintext of other columns included. With `hide_parameters=True` the message says the parameters are hidden. An exception raised in a `before_execute` listener reaches the caller unwrapped, with no parameters, from a Core execute, an ORM bulk execute and a flush alike.
- `connection.exec_driver_sql()` does not fire `before_execute` (its 2.1.10 docstring says so; measured): only `before_cursor_execute` sees it.
- Legacy `Query.first()` compiles `LIMIT ? OFFSET ?`; `session.scalars(select(...)).first()` adds no limit.
- 2.1's `OperatorClass` checks: `like` on a column whose impl is `LargeBinary` warns now and is announced to raise `InvalidRequestError` in a later release.

## 2. Declaration surface and value path

```python
from fieldseal_sqlalchemy import Encrypted, BlindIndex, IndexColumn, fieldseal_table

class Patient(Base):
    __tablename__ = "patient"
    __table_args__ = {"info": fieldseal_table("018f3c2e-7a1b-7c3d-8e4f-000000000001")}  # REQUIRED

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)        # not bound in v0 (§4)

    email: Mapped[str | None] = mapped_column(
        Encrypted(str, column="018f3c2e-7a1b-7c3d-8e4f-000000000002"))
    email_bidx: Mapped[bytes | None] = mapped_column(
        IndexColumn(BlindIndex(source="email", index_id="exact", suite_id=0xFF01,
                               idf="hmac-sha512", normalize="nfc-casefold-v1",
                               truncate_bits=15, projected_population=100_000)))

    note: Mapped[str | None] = mapped_column(
        Encrypted(str, column="018f3c2e-7a1b-7c3d-8e4f-000000000003", tenant_bound=True))
```

- **Surrogates in code** (spec §6.1), as `docs/12` §1.1: the table and column UUIDs are literals, never derived from class, table or column names. A Core `Table` takes the same `info=fieldseal_table(...)` argument.
- **`Encrypted(python_type, column=, tenant_bound=False)`** is a `TypeDecorator` over `LargeBinary`. The Python type fixes the logical type (§2.2) and an unmapped one is refused at construction (spec §10.2: at declaration). Its `__init__` parameters are all hashable and stable, so `cache_ok = True` is honest (§1).
- **The index sibling is an explicit column**, as `docs/12` §1.2 and `docs/29` §2 argue: the DDL is visible, and a query can name it. Storage is spec §7.11's raw bytes, `ceil(b/8)` long, `LargeBinary`.
- **`suite_id` is required, keyword-only, and has no default** (spec §7.2, #213). It is handed to the core's `IndexDeclaration` unchanged and validated there; an unregistered suite is FS-S003 (§5), carrying the core's reason after `Patient.email_bidx`. It is never the client's write suite, and it is fixed for the life of the index (spec §7.8).

### 2.1 Where encryption happens, and why not in the type

§1 measured the hazard: `process_bind_param` runs for a WHERE parameter exactly as for a write, so a type that encrypted there would turn `where(P.email == v)` into a silent miss. Mapper events would tell writes apart, but they never fire on the ORM bulk paths, which are the paths a backfill uses. So the adapter splits the job, as `docs/29` §2.1 does for Hibernate, at the one layer every SQLAlchemy write passes through:

1. **An engine hook seals on write.** `install()` (§4.1) registers `before_execute(retval=True)` on the engine. For an `Insert` or `Update` whose target table carries encrypted columns, it walks the parameter sets (`params`, or each dict in `multiparams`), and for each key that is an encrypted column it renders the value (§2.2), encrypts it under the column's context, and replaces it with a `Sealed` value holding the plaintext and the envelope, whose `repr` shows neither. In the same pass it derives **every** declared index of that source, serving and building, from the same rendered bytes and writes an `IndexValue` under each sibling's key, `None` when the source is `None` (spec §10.2's NULL-preservation invariant). *Measured* for flush insert and update, ORM bulk insert, bulk update by primary key and Core executemany (§1).
2. **The encrypted type binds only what was sealed.** `process_bind_param` returns a `Sealed` value's envelope, binds `None` as `NULL`, and **refuses anything else** with `FieldsealNotSupported`. A plain value at an encrypted column's binding is a query parameter the comparator (§3) did not rewrite, or a write path the hook did not see, and binding it would either write plaintext or mis-serve a query. Whatever the entry point, this guard sits below it: a statement executed on an engine `install()` never touched, a `text()` with a typed bind parameter, a `bindparam` under a name the hook does not recognise. `process_literal_param` refuses too, and that refusal is **necessary**, not cosmetic: `LargeBinary` renders valid UTF-8 bytes inline under `literal_binds` and raises `CompileError` only for invalid UTF-8 (§1).
3. **The index type binds only what the hook derived.** The sibling column's type binds an `IndexValue` or `None` and refuses anything else, so an application cannot assign index bytes, and no write can set a sibling without its source. Its comparator is §3's L2 (a) surface. It and §3.1's query type refuse in `process_literal_param` as well: a 2-byte index value is often valid UTF-8, so `literal_binds` would otherwise render it.

**Refusals are raised in the hook, not at bind time** (§1). SQLAlchemy wraps an exception raised in a bind processor in `StatementError`, and by default that message lists every parameter of the row, plaintext included, into logs and error trackers. So with `install()` in place every refusal is decided in `before_execute`, which is not wrapped and carries no parameters: the seal's own refusals (a missing tenant, an unindexable value, §10), the statement check (§3.3), and each lookup term's plaintext, checked there before it binds (§3.1). The caller gets `FieldsealNotSupported` (or its subclass) itself. The guards in items 2 and 3 stay as defence in depth, and a guard refusal reaches the caller as a `StatementError` whose `.orig` is `FieldsealNotSupported`. Because it would carry the row's parameters, `install()` refuses an engine created without `hide_parameters=True` (FS-S011, §5). An engine `install()` never touched is refused as soon as a statement on it reaches a bound column (§5).
4. **The encrypted type decrypts on read.** `process_result_value` decrypts under the column's context (§4) and parses (§2.2), so entity loads, projections (`select(P.email)`) and Core result rows decrypt alike.

What the hook does not see, and what is therefore refused rather than served:

- **Inline values naming an encrypted or index column**, `update(P).where(…).values(email=…)` and `insert(P).values(email=…)` including the multi-row `values([…])` form. A literal value reaches the guard (2) and is refused there. Two do not: `values(email=None)` binds `NULL`, which the guard allows, and would leave the old index in place; and `values(email=P.other)` or any SQL expression never binds through the type and would store bytes under the wrong context. So the hook also inspects the statement and refuses inline values on encrypted and index columns, with a message naming the parameter form (`session.execute(update(P), [{"id": …, "email": …}])`), which it seals. *Design*: the statement's inline values are held in attributes SQLAlchemy does not document (`_values` and `_multi_values` on 2.1.10); the hook reads them, and a behaviour test pins that it still finds them, so an upgrade that moves them goes red rather than silently serving.
- **`INSERT … SELECT`** (`insert(P).from_select([...], select(...))`). The values never bind through the type (§1), so plaintext is stored silently and the index left `NULL`. Copying envelopes from another encrypted column is no safer: from another table or column they land under the wrong context, and a copied value without its index leaves the index `NULL`, so equality lookups miss the row. The hook refuses any `Insert` whose `select` names an encrypted or index column among its target columns. *Design*: the target columns are held in `_select_names`, which SQLAlchemy does not document. It holds column **keys**, not names (with `Column("email_enc", key="email")` it holds `'email'`), so the hook resolves each through `stmt.table.c[key]`. It refuses if it cannot read them, and a behaviour test pins that it is still there and holds keys.
- **An upsert's `set_`** (`on_conflict_do_update` on SQLite and Postgres, `on_duplicate_key_update` on MySQL) may copy from the proposed row only, and must name the source and all its indexes together: `set_={"email": stmt.excluded.email, "email_bidx": stmt.excluded.email_bidx}`. The proposed row came through the hook, so the copy is sealed and indexed. Anything else naming an encrypted or index column in `set_` is refused: a literal by the guard, the rest by the hook's statement check.
- **A write to anything but the installed `Table` or an alias of it** (review of [#448](https://github.com/fieldseal-dev/fieldseal-spec/pull/448), where each of these stored plaintext). The hook finds a write's table by unwrapping aliases (`t.alias()`, ORM `aliased(P)`) to the installed `Table`, so a write through an alias is sealed and checked like any other. Any other target whose name is an installed table's, a `sa.table()` stand-in, a `Table` of another `MetaData` or schema, or a join over one, binds through columns that are not the adapter's, and is refused. A table that only shares the bare name of an installed one in another schema is refused too: fail closed. Names are compared **without quotes, by their last dotted segment and case-folded** (re-review of #448): SQLite matches identifiers case-insensitively even when quoted, and a `quoted_name(..., False)` reaches the database unquoted, so `sa.table("FS_PATIENT")` or `quoted_name("public.fs_patient", False)` is the installed table. Case-folding also refuses a write to a table that differs from an installed one only in case and is a separate table on the database (`"FS_PATIENT"` quoted on Postgres): fail closed, since SQLite cannot tell the two apart. **A write to any table named by `quoted_name(..., quote=False)` is refused** (third review of #448), unless it is an installed `Table` declared that way: such a name reaches the SQL raw, so whitespace, a comment or a spaced schema (`" fs_patient"`, `"fs_patient/**/"`, `"public . fs_patient"`) makes it the installed table while no folding of the name can say so. Strings naming columns (in `set_`, `.values()` and `from_select`) are resolved by **physical name as well as key**: SQLAlchemy renders an unmatched `set_` name as given, with only a warning, so `set_={"email_enc": …}` for `Column("email_enc", key="email")` is the same column and is checked as it. For the same reason **every `set_` key must name a column of the table exactly**, by key, by exact physical name, or as the `Column` itself (a bare `column("email_enc")` resolves by its name); any other key, a case or quoting variant, a `literal_column()`, or another table's column, is refused, since the adapter cannot tell which column the database will write. `.values()` refuses an unmatched string key itself ("Unconsumed column names"), but not an expression key: `type_coerce(t.c.email, LargeBinary)` or a label has no column key and is rendered as the column it wraps, and stored plaintext until the fourth review of #448. So a `.values()` key that is not a column counts as writing every column inside it, and is refused as an inline value when one is guarded. Such a key is also held to the `set_` rule above (fifth review): a key with no column inside it, a bare `bindparam("email")`, is refused, and so is one wrapping a column with no table unless that column names one of the target's exactly, since `type_coerce(literal_column('"email"'))` or `type_coerce(column("EMAIL"))` resolved to nothing and stored plaintext. A column of another table is a `.values()` key too (sixth review): on a single-table dialect SQLAlchemy matches a bare one to the target by its `.key` and renders a wrapped one by its bare name, so `{other.c.email: None}` wrote the installed table's `email` unchecked; a bare one now counts as writing the target's column of that key or physical name, and a wrapped one is refused. Names are compared with **every** installation's tables, not only the engine's own (fourth review): each hook knew only its own, so a `sa.table()` stand-in for a table installed with another `MetaData` was served on that engine and stored plaintext. An engine `install()` never saw refuses such a stand-in too, and any `quote=False` write target (§5). The cost, accepted by the owner on 2026-12-16 as fail-closed like the case-only twin: once any engine installs a table, a table that shares its name becomes unwritable through Core and the ORM on every other engine in the process, an engine never installed and one pointed at another database included, because the adapter cannot tell a same-named table elsewhere from the installed one; reads are served. Two installations whose same-named tables live in different schemas (`public.t`, `s2.t`) are unaffected, since each is its installation's own `Table`.
- **A write nested in another statement** (re-review of #448). A data-modifying CTE (`select(update(t)….returning(…).cte())`, `insert(o).from_select(…, select(<cte>))`, or one added with `add_cte()`) executes as a `SELECT` or as a write to another table, so the checks above never saw it, and its values are inline. The hook walks every statement it is given and refuses an `INSERT` or `UPDATE` on an installed table anywhere inside it. A read-only CTE is served. A write built with `lambda_stmt()` is refused the same way, with its own message: the hook does not read a lambda statement's values (third review of #448). Both refusals hold **even for a write that sets only plain columns**, since the hook does not look inside the nested or lambda statement's values to tell; the owner accepted this for the first increment (2026-12-16). A lambda `SELECT` or `DELETE`, and a lambda write to a table that is not installed, are served.
- **A multi-table `UPDATE`** (re-review of #448): `update(o).where(o.c.id == t.c.id).values({t.c.email: o.c.plain})` compiles on MySQL to `UPDATE o, t SET t.email = o.plain`, a write to `t` whose target is `o`. The hook refuses any value keyed by a column of an installed table other than the statement's own target.
- **Server-side values** on an encrypted or index column (`server_default`, `server_onupdate`, `Computed`, `Identity`) and Python-side `default`/`onupdate` are refused at startup (FS-S006). A Python-side default is evaluated after `before_execute`, so it would reach the guard as a plain value; refusing it at startup says why.

Measured, and pinned by `SQLAlchemyBehaviourTest` so an upgrade that changes it goes red: the parameter shapes above; that a flush `UPDATE` carries only the changed columns, so an unchanged source is not re-encrypted and its index **not re-derived** (no Argon2id cost, spec §7.3), and an index the hook adds is stored; that a load and a flush with no change issue no `UPDATE`; that the hook misses inline values and `INSERT … SELECT` (the reasons for those refusals); and that a bind processor's exception is wrapped with the row's parameters while a hook's is not.

**A consequence for building indexes (§2.3).** Hibernate writes every column on an update, so there a building index is filled by the next write of any attribute of the row (`docs/29` §2.3). Here an `UPDATE` carries the changed columns only, so a building index is derived when its **source** is written, and not otherwise. Rows nobody writes, and rows whose other columns change, stay `NULL` until a `reindex` run.

### 2.2 The codec (spec §3.6)

| Python type | Logical type | Notes |
|---|---|---|
| `str` | `string` | A lone surrogate is refused; read with a strict UTF-8 decoder |
| `bytes` | `bytes` | `bytearray` and `memoryview` are refused on write: the declaration says `bytes` |
| `int` | `int` | `bool` is refused (it is an `int` subclass in Python). An int with more digits than `sys.get_int_max_str_digits()` (4,300 by default) is refused with `FieldsealNotSupported` on write and on read, naming the limit: spec §3.6's `int` is unbounded, so the remedy is to raise the limit ([#484](https://github.com/fieldseal-dev/fieldseal-spec/issues/484)) |
| `decimal.Decimal` | `decimal` | Canonical by value: `Decimal("1.50")` is written `1.5` and read back as `Decimal("1.5")`; NaN and infinities refused |
| `float` | `float` | ECMAScript `Number::toString`, not Python's `repr` (`1e+16` and `1e-07` there are `10000000000000000` and `1e-7` here); `-0.0` kept; NaN and infinities refused |
| `bool` | `boolean` | |
| `datetime.date` | `date` | A `datetime` is refused (it is a `date` subclass) |
| `datetime.datetime`, aware | `datetime` | Rendered in UTC with six fractional digits; read back aware, at UTC. A naive value is refused on write, whatever the application's time zone settings |

Refused at declaration: every other type, including `uuid.UUID`, `datetime.time`, `timedelta`, enums, `dict`, `list` and JSON. An application that needs one stores a `str` it renders itself (spec §3.6).

The table is the Django adapter's mapping (`docs/12` §2), written for Python types rather than Django fields, and the codec must produce the same bytes. **It is a copy** of `fieldseal_django`'s framework-free rendering and parsing, in this package (§11 decision 2): no change to the Python core's surface and no shared package. **The guard against the two copies drifting is the vectors:** each adapter's test suite runs the whole `codec/` family (`MANIFEST.adapter_files`) through its own codec, hash- and status-checked, with the skip count asserted (§8), so a rendering that changes in one copy goes red there. Extraction is revisited when a third Python adapter arrives.

**Binary storage only in v0.** The Django adapter's `storage="base64"` text option is not offered: every database SQLAlchemy targets has a binary type, and a text column brings collation hazards to the index sibling (spec §7.11).

### 2.3 Rebuilding an index: serving and building (spec §7.8, [#331](https://github.com/fieldseal-dev/fieldseal-spec/issues/331))

As `docs/29` §2.3 and `docs/12` §1.3, with SQLAlchemy's spelling. `tools/backfill/PROCEDURE.md` §13 names the roles and leaves the declaration to the binding doc.

```python
email_bidx: Mapped[bytes | None] = mapped_column(
    IndexColumn(BlindIndex(source="email", index_id="exact", suite_id=0xFF01, idf="hmac-sha512",
                           normalize="nfc-casefold-v1", truncate_bits=15,
                           projected_population=100_000)))            # serves every lookup
email_bidx_v2: Mapped[bytes | None] = mapped_column(
    IndexColumn(BlindIndex(source="email", index_id="exact-v2", suite_id=0xFF01, idf="hmac-sha512",
                           normalize="identity", truncate_bits=15,
                           projected_population=100_000, building=True)))  # derived, never queried
```

- `building=True` makes an index building; a source has at most one serving index and any number of building ones, each under its own `index_id`. Only building indexes over a source is allowed (a first index being filled). FS-S003 refuses two serving indexes over one source and one `index_id` twice over one source, building or not.
- **Every write of the source derives every index** (§2.1, with its consequence for unwritten rows).
- **Lookups use the serving index only.** The comparator (§3) rewrites onto the serving sibling; a source with no serving index refuses equality, saying the index is still building and naming `PROCEDURE.md` §13.4. An L2 (a) predicate on a building sibling is refused, and `fieldseal_candidates` does not lift it: a bucket drawn from a column the reindex has not filled is short, not wide.
- **The switch** is a declaration change (remove `building=True` from the new index; delete the old one or mark it building), and waits for `PROCEDURE.md` §13.4's four conditions. Nothing in this adapter checks them. The lockfile (§2.4) records each index column's declaration and not its role, so it accepts the switch, and refuses a building declaration changed under its column as it refuses any other.
- A building index refuses unindexable values as any index does (§10), with `docs/29` §2.3's consequence.

### 2.4 A changed declaration: the committed lockfile ([#317](https://github.com/fieldseal-dev/fieldseal-spec/issues/317)'s design)

Changing an `Encrypted` or `BlindIndex` declaration produces no migration. A changed column UUID, table UUID or `tenant_bound` leaves every stored value undecryptable (spec §6.1, §6); a changed Python type leaves envelopes in the old type's rendering (§3.6); a changed index declaration makes equality lookups silently return no rows (spec §7.8, §10.2). The guard is the Prisma adapter's committed lockfile (`docs/13` §1), adopted with its format and its comparison rules, keyed by physical table and column so that it covers Core-only users and users without Alembic (§11 decision 4). An Alembic check may later be added on top of it; it would read the same lock.

**Where it runs.** SQLAlchemy has no generate step, so the lock is written by a command and compared at startup:

- **`fieldseal-sqlalchemy lock <module>:<attribute> --lockfile <path>`** imports the named `MetaData` (or declarative base, whose `metadata` it takes), compares its declarations with the lockfile, and on no refusal rewrites the lock: entries added, removed entries dropped, the file byte-identical when nothing changed. It is how a declaration enters the lock, and the lock is committed. `--check` compares and writes nothing, for CI.
- **`install(..., lockfile=<path>)`** (§4.1) compares the installed metadata with the lockfile as part of the startup checks (FS-S010, §5) and **writes nothing**: a production process does not edit files in its deployment. `lockfile=` is required and must be an absolute path; a relative one is refused (FS-S010), because the process's working directory is not a place to look for one. The command's `--lockfile` is a path on the command line and resolves as any other.

Both run one comparison. The command refuses exactly what `install()` refuses, so running it is never a way past the guard: the only ways past are those below, each visible in a diff.

**The file.** `docs/13` §1's format, field for field (`version: 1`, `tables`, per table `tableUuid`, per column `kind`, `columnUuid`, `valueType`, `storage`, `tenantBound`, and per index `source` (the source's physical name, read and not compared, as there), the source's `sourceColumnUuid` and `sourceTenantBound`, `indexId`, `suiteId`, `idf`, `normalize`, `truncateBits` and the Argon2id cost as derived), with one difference: `schema` is replaced by `metadata`, the `<module>:<attribute>` the lock belongs to, so that two `MetaData` objects in one project cannot share a lock and erase each other's baseline. The command checks it, because it is given that name; `install()` receives a `MetaData` object, which has no such name, so it does not. A lock written for another `MetaData` fails there only when its columns differ, as columns the lock does not hold; one that happens to record the same columns passes. `valueType` is the §3.6 logical type the Python type maps to (§2.2). `storage` is always `binary` in v0. The file holds only what is compared, with stable key order and a trailing newline, and is compared as parsed.

**Keyed by physical names.** A table is keyed by `Table.fullname` (its schema and name, `auth.users`), a column by `Column.name`, never by the mapped attribute or `Column.key`. Renaming a mapped attribute while keeping its column name is no change.

**Compared, refused, let through.** As `docs/13` §1, rule for rule: compared are a table's UUID (from one value to another), an encrypted column's UUID, logical type, storage and `tenant_bound`, an index's source identity, `index_id`, `suite_id`, `idf`, `normalize`, `truncate_bits` and Argon2id cost, and a column that changes kind; refused as well is an encrypted declaration removed from a column still in the metadata. Let through: a column or table removed from the metadata, an index declaration removed, and any attribute not listed, such as `projected_population` and `on_unindexable`. The index records its source's identity, not its name, so a changed source identity is refused on the column and on each index over it, and the repoint and identity-change notes of [#342](https://github.com/fieldseal-dev/fieldseal-spec/issues/342) carry over unchanged. Every refused change is reported at once, naming the table and column (and the mapped class and attribute where there is one), the attribute's old and new value, and why, with `docs/13` §1's routes: a changed index is a new index under a new `index_id`, declared building (§2.3); an identity change needs the values re-encrypted by other means.

**Added entries.** The command adds them. `install()` refuses an encrypted or index column the lock does not hold, saying to run the command and commit the lock: a column that is not in the committed lock is unprotected, and at startup that is the one moment it can still be said. This is stricter than the Prisma generator, which adds at generate; here nothing else would.

**The escape hatch.** Delete the entry from the lockfile (the message names its path, e.g. `tables["patient"].columns["email_bidx"]`) and run the command again. That is the operator's reviewable statement, in a diff, that the stored values were rebuilt or re-encrypted by other means. A changed table UUID is accepted by deleting the table's entry.

**What this does not cover.** As `docs/13` §1: a column renamed physically in the same edit as a change to its identity reads as one removed and another added, and passes unless an index is over it; removing a column and later adding it back differently passes; deleting the whole lockfile resets the baseline, and shows in review as a deleted file. A deployment that ships an old lock with new code is refused at startup, which is the intended failure. `install()` cannot see a declaration it was not given: a `Table` with encrypted columns that is not in the installed metadata is neither checked nor sealed, and its first write is refused by the guard (§2.1). Nor does the lock catch two mappings of one physical table, `docs/29` §9's hazard (measured on Hibernate: each declares a serving index over the same column under a different id, and each misses the rows the other wrote):

- one `MetaData` cannot hold two tables with the same name (`Table 't' is already defined`), so the case cannot arise inside one lock;
- two `MetaData` objects mapping one table have two locks, each consistent with itself;
- a table keyed `users` and another keyed `public.users` are different keys to the lock and may be one table in the database.

These are limitations, documented in the README.

## 3. Query path

Spec §10.1 gives SQLAlchemy L2 (a) and (b). Both are one mechanism here, and both are verified by default.

### 3.1 The rewrite

The encrypted type's `comparator_factory` handles `==` and `in_` with a non-`None` operand by returning the same predicate over the **serving** sibling, with a bind parameter of a separate, adapter-private query type that derives the index from the plaintext at bind time, under the column's context and the current tenant (§4). Measured on an ORM attribute, an `aliased()` entity and `table.c` (§1). `in_` is spec §7.10's membership form: one `IN` over the N index values. `== None` and `is_(None)`/`is_not(None)` are not rewritten: they compile to `IS [NOT] NULL` on the envelope column itself, exact under spec §10.2's NULL-preservation invariant, in any position, negation and `OR` included. The operand must be a plain value of the column's Python type, or a list of them for `in_`: a column or SQL expression operand is refused when the expression is built, including `P.email == Q.email` (a join whose two indexes use different keys, so it would return no rows silently), `P.email.in_(select(...))`, `P.email == func.lower(...)`, `bindparam()` and `literal()`. Every other operator the comparator receives raises `FieldsealNotSupported` with spec §7.10's honest-fallback text; `!=`, `between`, `.desc()` and `.distinct()` were measured reaching it (§1), and the rest of the operator set (`not_in`, the ordering comparisons, `.asc()`, `.collate()`) is to be pinned. `like` and its family meet 2.1's `OperatorClass` check first (§1), which warns today and is to raise later; the comparator refuses them in case they reach it, and a test pins that each is refused by one layer or the other.

The query type derives the index at bind time, so a refusal raised there would reach the caller wrapped in `StatementError`, with the reason in `.orig` (§2.1); the parameters in its message are empty for a literal operand, so nothing leaks, but the caller would not get `FieldsealUnindexable` itself. So the engine hook checks each lookup term before it binds, in the statement check (§3.3): a `tenant_bound` source with no tenant set, and a value the index cannot take (§10), are refused there.

- **L2 (b), transparent:** `select(Patient).where(Patient.email == "ada@example.com")`.
- **L2 (a), explicit:** `select(Patient).where(Patient.email_bidx == "ada@example.com")`. The sibling's comparator takes the operand as a **plaintext of the source's logical type** (never as index bytes) and produces the identical predicate. It exists so that a query can name the index on purpose; it is verified the same way.

Spec §10's L2 paragraph names `hybrid_property` with a `Comparator` as SQLAlchemy's route to (b). The type's own comparator is the same mechanism one layer down, and it covers Core `Table` columns, which a hybrid on a mapped class does not.

### 3.2 Re-verification (spec §7.5)

The rewritten predicate returns a bucket; a row whose value differs but collides under §7.4's truncation must be dropped. A `do_orm_execute` listener that `install()` registers on the session class does it:

- It finds the statement's index terms (the query type's bind parameters carry the plaintext, the source column and the index), runs the statement, and returns a result containing only the rows whose decrypted source value equals the queried value under **the index's own normalizer**, through the core's `normalize` (G19), never a reimplementation. *Measured* in crude form: an `IteratorResult` built from the filtered rows dropped a collision row and behaved as a normal result to `.scalars().all()`.
- The result is materialized before it is returned. `.first()`, `.one()`, `.one_or_none()` and `.scalar()` therefore act on verified rows; the cost is bounded by the bucket (spec §7.4).
- It marks its own execution with a token, an execution option set through `orm_execute_state.update_execution_options` and unique to that execution (*measured*: the option reaches the engine hook, §1). The engine hook's statement check (§3.3) refuses any statement with an index term that carries no open token. That is the layer below the listener, and it is what stops a Core `connection.execute(select(t).where(t.c.email == v))`, which no session listener sees, from returning an unverified bucket. As in `docs/29` §3.1, the token is a counter scoped to one execution, so a query issued by application code during the load (an event listener, a lazy load) carries none; it guards against code that runs inside the window by accident, not against code that forges the option on purpose.
- **`execution_options(fieldseal_candidates=True)`** is spec §10.2's escape hatch: the unverified bucket, documented as such. It lifts the verification refusals below except negation (G24), subtraction and the bulk mutations.

**The surface is conjunctive.** Under `AND`, every returned row must satisfy each index term, so per-term verification is exact (`docs/12` §3.2). The listener therefore refuses, naming the term and the reason:

| Shape with an index term | Behaviour | Why |
|---|---|---|
| plain `select(Entity)` or a projection that includes each term's source column, `AND` of positive terms | **verified** | |
| a projection without a term's source column (`select(P.id).where(P.email == v)`), or `load_only`/`defer` dropping it | **refused** | nothing to verify against |
| `limit`, `offset`, `fetch`, `slice`, and legacy `Query.first()`, which compiles `LIMIT ? OFFSET ?` (§1) | **refused** | applied by the database before verification: a short page, then a misaligned one (spec §7.5). `session.scalars(select(...)).first()` adds no limit, and returns the first verified row |
| `yield_per`, `stream`, `stream_scalars`, `partitions` | **refused in v0** | the filtered result is materialized; a streaming filter is not designed yet |
| `func.count()`, any aggregate, `group_by`, `having` over the filtered rows | **refused** | answered from SQL over candidates. The documented form counts the verified rows in Python |
| the term under `or_` | **refused**; `fieldseal_candidates` lifts it | a candidate may be present because another branch matched |
| the term under `not_`, `~`, or as `!=` after negation (SQLAlchemy negates a rewritten `==` into `!=`) | **refused, not lifted** | spec §10.2 (G24): an exclusion's false negatives are not recoverable |
| the term inside a subquery, `exists()`, a CTE, `union`/`intersect`/`except_`, `relationship` `.any()`/`.has()`, or a correlated scalar subquery | **refused**; `fieldseal_candidates` lifts it except for `except_` and any subtractive position | the inner statement is answered by the database |
| the term in an ORM `update(P).where(…)` or `delete(P).where(…)` by criteria | **refused, not lifted** | the statement writes to or destroys every row in the bucket |
| the term over an entity joined in but not selected | **refused** | its rows never reach the filter |

### 3.3 Refusals (spec §10.2: throw, never degrade)

Three layers, one below the other, because an entry point list is the failure mode (`docs/12` §3.2):

1. **The comparator** (§3.1) refuses every operator but `==`, `in_` and the NULL tests, and any operand that is not a plain value, when the expression is built.
2. **The statement check**, in the engine's `before_execute`, walks every statement with `sqlalchemy.sql.visitors.iterate` (a public API) before it compiles, and refuses:

| Shape over an encrypted column `E` or an index column `I` | Behaviour | Why |
|---|---|---|
| `E` in `order_by`, `group_by`, `distinct(E)`, a window's `partition_by`/`order_by`, or as an argument to any function or aggregate: `func.lower(E)`, `func.min(E)`, `func.length(E)`, `func.count(distinct(E))` | **refused** | Reads envelope bytes (spec §10.2, G20). The comparator never sees these (§1) |
| plain `func.count(E)` | **served** | Spec §10.2's carve-out: it reads null-ness only |
| `select(E)`, `E` as a selected column | **served** | Decrypted by the type |
| an encrypted bind parameter anywhere but an `INSERT`'s values or an `UPDATE`'s `SET` | **refused** | A query parameter the comparator did not rewrite (a `text()` typed with `Encrypted`, a hand-built `bindparam`); the guard would refuse it later, this names it first |
| `I` in a predicate without the verifying token or `fieldseal_candidates` (§3.2) | **refused** | An unverified bucket (spec §7.5), as from a Core connection |
| `I` declared building, in any predicate | **refused** | Spec §7.8 (§2.3) |
| `order_by(I)` | **served** | Deterministic and meaningless, as `docs/12` §3.2 allows |
| inline values or an upsert `set_` naming `E` or `I` | **refused**, except §2.1's `excluded` pair | §2.1 |
| `INSERT … SELECT` naming `E` or `I` among its target columns | **refused** | §2.1: the values never bind through the types |
| a lookup term over a `tenant_bound` source with no tenant, or with a value its index cannot take | **refused**, here rather than at bind time | §3.1, §10 |

3. **The guards** (§2.1, items 2 and 3) refuse any plain value bound to an encrypted or index column, below every entry point. As in `docs/29` §2.1, no configured path is expected to reach them once the hook and the statement check are installed, so they are tested directly and counted as defence in depth, not as a second refusal of a shape.

**What no layer can reach**, documented rather than claimed: `connection.exec_driver_sql()`, an untyped `text()`, `literal_column()` and `text()` fragments inside a statement, and DDL. Their parameters never bind through the types, and their text names columns the walk cannot resolve. Results of an untyped `text()` come back as envelopes, not plaintext. The package README lists them with the remediation. `exec_driver_sql` does not fire `before_execute` at all (§1); only `before_cursor_execute` sees it, with a string the hook would have to parse, which it does not try.

## 4. Context assembly and modes

- **Table and column** come from `fieldseal_table(...)` and `Encrypted(column=...)`, fixed at declaration. The `FieldContext` for each column is built once, at `install()`.
- **Tenant (L3):** a `ContextVar`, with the Django adapter's API: `tenant_scope(tenant_id)`, `get_tenant`, `require_tenant`, and `set_tenant`, deprecated (the next bullet), which here takes the column's label (`require_tenant(label)`) where Django's takes the model and field names. A `str` becomes its UTF-8 bytes, `bytes` is used as is. It is read **at bind time and at result time**, never stored on a type or in a statement, so one cached compiled statement serves every tenant (§1, `cache_ok`). A column declared `tenant_bound=True` with no tenant set **fails closed**, on read and on write. **An empty tenant is refused ([#484](https://github.com/fieldseal-dev/fieldseal-spec/issues/484), 2026-12-18):** `set_tenant` and `tenant_scope` raise `FieldsealConfigurationError` for `""` and `b""`, and a read or write of a `tenant_bound` column raises `FieldsealNotSupported` when the context variable holds `b""` some other way. Spec §6.2 keeps a present, empty `tenant_id` apart from an absent one, and the core still accepts it, but `""` is what a tenant lookup returns when it falls back (a missing header, an unset variable): every request whose lookup fell back would write under the one tenant `""`, sharing one key across tenants with nothing raised, and the Python core's `EnvelopeKeyProvider` maps it to the key scope of no tenant at all (`_scope_of`). Use `None` for no tenant. **Rows written under an empty tenant before this change** are not readable through the adapter; read them through the core with `FieldContext(tenant_id=b"")` and the column's table and column UUIDs, and write them again under their real tenant. *Measured*: a tenant set before an `AsyncSession` call is visible inside the type processors (§1). This is spec §10's documented side channel, so L3 is ⚠️: SQLAlchemy's type processors receive only a dialect, so nothing the ORM carries per operation reaches a read. The write hook could read the tenant from the connection's execution options instead, but a read could not, and two sources for one context would disagree.
- **The tenant per request** ([#475](https://github.com/fieldseal-dev/fieldseal-spec/issues/475), 2026-12-17). `set_tenant` sets the `ContextVar` until its token is reset. A WSGI server that runs requests one after another on one thread runs them in that thread's own context, so a tenant one request set and never reset is still set in the next, and a request that binds none is served under it rather than refused: its row is sealed under the other tenant's key. #475 measured it on wsgiref, gunicorn `sync`, gunicorn `gthread` with one thread and with four (whenever the pool hands the next request to the same thread), and waitress; a new thread per request, asyncio tasks and `tenant_scope` were not affected. The refusal message and the README therefore recommend only `tenant_scope`, around the request or unit of work, and `set_tenant` is deprecated, as in the Django adapter: it still binds, and warns with `DeprecationWarning` from the caller's line, naming `tenant_scope`; its removal is left to a later release (`tests/test_deprecations.py`). The adapter has no framework to hook, so it ships no middleware; the README gives a few-line WSGI wrapper, and `tests/test_tenant_per_request.py` runs that wrapper through a real engine on one reused thread (wsgiref's server, and a one-worker `ThreadPoolExecutor`), first reproducing the leak with a bare `set_tenant`. A response body produced after the wrapper returns (a streamed iterable) runs outside the scope, and a tenant-bound read there is refused.
- **The tenant across the unit of work** (review of [#448](https://github.com/fieldseal-dev/fieldseal-spec/pull/448)). The hook seals a flush when it runs, under the tenant bound then, and a `Session` holds pending changes between assignment and flush; a value assigned under tenant A and autoflushed under B would be sealed under B, so A could not read it and B would. Django saves at once and has no such gap. So each assignment to a mapped `tenant_bound` attribute records the tenant bound at that moment, and a `before_flush` listener refuses a flush whose pending change was assigned under another tenant. An assignment with no tenant bound records nothing. A class mapped to an installed table after `install()` ran is watched too, from SQLAlchemy's `mapper_configured` event (re-review of #448), and the same event runs FS-S007, FS-S008 and FS-S009 on it, refusing it when mappers are configured (third review of #448). SQLAlchemy marks the mapper configured before the event fires and skips it on the next `configure_mappers()`, so the adapter marks it unconfigured again before raising, and every later configure fails too (fourth review; pinned). Two paths are documented, not checked: `bulk_save_objects` does not flush and seals at once, under the tenant bound when it is called; and `Session.merge()` sets the merged object's attributes under the tenant bound when it is called, firing the same attribute events as an assignment, with nothing that names the source object or its tenant, so an object built under A and merged under B is sealed under B.
- **Row (L3-row): not in v0.** Spec §10.1 gives SQLAlchemy ⚠️ with client-generated primary keys. The hook sees the primary key in a flush `INSERT`'s parameters when the application assigned it, so binding it on write is easy. Reading is not: `process_result_value` has no row, so a row-bound column would have to be decrypted after the row is assembled, which a Core result and a projection never pass through an ORM event to allow. Deferred to the increment that designs that read.
- **Read mode** is the client's, fixed at construction (`docs/09` §2).

### 4.1 Client construction

The adapter builds the `Fieldseal` client, because only it knows the declared indexes, and the core's construction-time validation (spec §7.4's band, §7.6's gate) must run against those:

```python
from pathlib import Path
from sqlalchemy import create_engine
from fieldseal_sqlalchemy import install

engine = create_engine(url, hide_parameters=True)  # required (FS-S011)

install(
    engine,                         # or an AsyncEngine; the hooks go on its sync_engine
    metadata=Base.metadata,         # every Table with encrypted columns
    lockfile=Path(__file__).with_name("fieldseal.lock.json"),  # absolute; committed; compared, never written (§2.4)
    client=dict(key_provider=keys, allowed_suites={0xFF01}, write_suite=0xFF01, read_mode="strict"),
)
```

`install()` runs the startup checks (§5), the lockfile comparison among them, builds the client with the declared indexes, and registers the engine hook and the session listener. A prebuilt `Fieldseal` is accepted as `client=` for a deployment that must own its wiring, and its `indexes` must then equal the declared set **exactly**, each index's declared suite included (FS-S004): `docs/12` §5's E006 argument, that only one direction of a mismatch is loud.

**Forgetting `install()` fails loudly, and the failure can leak**: with no hook, no value is ever sealed, so the first write of an encrypted column is refused by the guard; with no client, the first read raises. The guard's refusal is a `StatementError`, and on an engine created without `hide_parameters=True` its message lists every parameter of the row, plaintext included (§1, §2.1). `install()` is what refuses such an engine (FS-S011). **An engine `install()` never saw** still decrypts, because the binding lives on the type, but with no hook and no startup checks: at DEBUG it logged decrypted rows (re-review of #448). So once anything is installed, a listener on the `Engine` class refuses any statement on an uninstalled engine that touches a table with bound encrypted or index columns, through its `Table`, a mapped class, or a typed bind, `select(t.c.id)` and `count()` over it included, since the walk checks every column of each table in the statement; an `execution_options()` copy of an installed engine counts as installed, and `install()` refuses such a copy itself (#457): the copy shares its engine's installation, so installed for a `MetaData` of its own it could serve none of it. The same listener refuses such a statement on an engine installed for **another `MetaData`** (third review of #448): that engine's hook knows only its own tables, so a write to a table bound by another installation went through unsealed. Each installation records its bindings, and a bound column that is not one of the engine's own is refused. An untyped write target named like any installed table, a `sa.table()` stand-in or a `Table` of another `MetaData`, is refused on such an engine as well (fourth review of #448). An untyped `text()` on such an engine is not seen; the README says so. **A table or column added after `install()`**, a new `Table` in the installed `MetaData` or a column added with `extend_existing=True`, is never bound, and neither is a table of a `MetaData` never installed. Its parameters and reads were refused by the type's guard, but an inline value of another type, `values(email=literal(b"…", LargeBinary))`, bound through nothing of the adapter's and was stored as written, on SQLite and Postgres (#457). So once anything is installed the same listener refuses, on any engine, a statement that reaches an encrypted or index column no installation bound, every statement over such a table included; DDL is served, since it writes no value. The listener walks no statement for this while every encrypted and index column alive in the process is bound, so declaring everything before `install()` costs nothing. *Design*, pinned by tests.

## 5. Startup checks

Run by `install()`, after `configure_mappers()` where an ORM registry is present; a failure is a `FieldsealConfigurationError` naming the table and column, and the mapped class and attribute where there is one. Ids are this adapter's own.

| Id | Condition |
|---|---|
| FS-S001 | A table with an encrypted column and no `fieldseal_table(...)`, a table or column UUID that is not a UUID, or two columns of one table with the same UUID |
| FS-S002 | An encrypted or index column that is a primary key, `unique`, in a `UniqueConstraint` or a unique `Index`, a foreign key or the target of one, or a mapper's `version_id_col` (spec §7.10, G12) |
| FS-S003 | A `BlindIndex` whose `source` is not an encrypted column of the same table; a sibling whose type is not `IndexColumn`; two serving indexes over one source; one `index_id` twice over one source; or an index declaration the core refuses (spec §7.4, §7.6, `docs/09` §7.2, an unregistered `suite_id`, spec §7.2), carrying the core's reason |
| FS-S004 | A prebuilt client whose index registry differs from the declared one (the core's whole validated declaration, the suite included) |
| FS-S005 | An `Encrypted` column whose Python type §2.2 does not map, caught at construction and repeated here for a type built some other way |
| FS-S006 | A `default`, `onupdate`, `server_default`, `server_onupdate`, `Computed` or `Identity` on an encrypted or index column (§2.1) |
| FS-S007 | A `relationship(order_by=...)` or a mapper's default ordering naming an encrypted column: applied inside SQLAlchemy's loader, where the statement check sees the statement but not which declaration put the column there, so it is named at startup |
| FS-S008 | An encrypted or index column in a `composite()`, or on a mapped class in an inheritance hierarchy (§9) |
| FS-S009 | A `column_property` or `query_expression` whose expression reads an encrypted column other than as a bare column |
| FS-S010 | The lockfile (§2.4): a relative `lockfile=` path; the file missing, unparseable, or of an unknown version or shape; a compared declaration changed or an encrypted declaration removed from a column still present; or an encrypted or index column the lock does not hold. Every finding is reported at once. A lock naming another `metadata` is refused by the command only (§2.4) |
| FS-S011 | An engine created without `hide_parameters=True` (§2.1): a refusal that reaches a bind processor would carry the row's plaintext in its message; or an engine whose logger is at DEBUG, which logs every decrypted result row (§1). The hook checks the logger again at every statement; it is enabled for DEBUG through a parent logger too |

## 6. Coverage matrix (AD-2)

Published in the package README, each row citing the tests that prove it; `scripts/coverage_report.py` fails if a cited test is missing or not green (`docs/14` §4). The rows as designed:

| Path | Behaviour |
|---|---|
| flush insert and update, `merge`, cascades | ✅ encrypts; indexes derived |
| ORM bulk insert and bulk update by primary key (`session.execute(insert/update(P), [dicts])`) | ✅ encrypts; indexes derived |
| Core `connection.execute(insert/update(t), rows)` | ✅ encrypts; indexes derived |
| upsert with `set_` copying `excluded` for the source and every index | ✅ |
| inline `.values()` or another upsert `set_` naming an encrypted or index column, by key or physical name | 🛑 refused |
| any write above through an alias (`t.alias()`, `aliased(P)`) | ✅ as without |
| an upsert `set_` key that names no column of the table exactly (case or quoting variant, `literal_column()`, another table's column) | 🛑 refused |
| a write to a target named like an installed table that is not it or an alias of it (`sa.table()`, another `MetaData` or schema, a case or quoting variant, a join), on any engine | 🛑 refused |
| an `INSERT` or `UPDATE` on an installed table nested in another statement (data-modifying CTE, `add_cte()`), even one setting only plain columns | 🛑 refused |
| an `INSERT` or `UPDATE` on an installed table built with `lambda_stmt()`, even one setting only plain columns | 🛑 refused |
| a write to any table named by `quoted_name(..., quote=False)`, unless it is an installed `Table` declared so | 🛑 refused |
| a `.values()` key that is an expression over an encrypted or index column (`type_coerce()`, a label) | 🛑 refused |
| a non-string `.values()` key naming no column exactly (bare `bindparam()`, a quoted, case-variant or raw name, `literal_column()`) | 🛑 refused |
| a `.values()` key that is another table's column: bare, naming a guarded column of the target by key or name | 🛑 refused as an inline value |
| a `.values()` key wrapping another table's column (`type_coerce(other.c.x, …)`) | 🛑 refused |
| a multi-table `UPDATE` setting an installed table's column | 🛑 refused |
| a pending change assigned under one tenant and flushed under another | 🛑 refused at flush (§4); ⚠️ through `merge()`, documented |
| a statement on an engine `install()` never saw, or installed for another `MetaData`, that touches a table bound elsewhere | 🛑 refused (§5) |
| a statement on any engine that reaches an encrypted or index column no `install()` bound (a `Table` or an `extend_existing=True` column added after `install()`, a `MetaData` never installed), once anything is installed | 🛑 refused (§4.1, #457); DDL served |
| `install()` on an `execution_options()` copy of an engine | 🛑 refused (§4.1, #457) |
| `INSERT … SELECT` naming an encrypted or index column | 🛑 refused |
| entity loads, relationship loads, projections, Core result rows | ✅ decrypts |
| `AsyncSession`, `AsyncConnection` | ✅ as their sync counterparts; the tenant contextvar crosses the greenlet (§1) |
| `where(E == v)`, `where(E.in_(vs))` (L2 b), `where(I == v)` (L2 a) | ✅ verified |
| `execution_options(fieldseal_candidates=True)` | ⚠️ unverified bucket, by request |
| Core `connection.execute(select(...))` with an index term | 🛑 refused without `fieldseal_candidates` |
| §3.2's shapes (pagination, projection without the source, aggregates, `OR`, negation, subqueries, set operations, bulk `update`/`delete` by criteria) | 🛑 refused as tabled |
| any other operator on `E`, or a column, expression, subquery or function operand (`P.email == Q.email`, `in_(select(...))`, `func.*`) | 🛑 refused |
| legacy `Query.first()` with an index term | 🛑 refused (it adds `LIMIT`); `session.scalars(...).first()` ✅ |
| `E` in ordering, grouping, `distinct`, functions, aggregates | 🛑 refused; plain `func.count(E)` served |
| `E == None`, `E.is_(None)`, `E.is_not(None)` | ✅ served exactly |
| a building index | ✅ derived when its source is written; 🛑 refused in any predicate |
| an index's declared suite | ✅ derived under it; 🛑 unregistered or mismatched, refused at startup |
| a changed declaration, or one the committed lock does not hold | 🛑 refused at startup and by the lock command (§2.4) |
| two mappings of one physical table | ⚠️ not caught by the lock (§2.4), documented |
| `literal_binds` compile with an encrypted, index or lookup value | 🛑 refused |
| a refusal's error message | ✅ no parameters: raised in the hook, and FS-S011 requires `hide_parameters=True` for the guards |
| `exec_driver_sql` (fires no `before_execute`), untyped `text()`, `literal_column` | 🛑 **cannot intercept**: documented hazard |
| identity map, `expire_on_commit=False`, any result cache the application adds (dogpile recipes) | ⚠️ hold plaintext (spec §10.2), documented |
| SQL echo and logging | ✅ parameters hidden (`hide_parameters=True`, FS-S011, §1). The cost: echo, and the message of every database error, lose their parameters for all columns, not only encrypted ones. Row logging at DEBUG: 🛑 refused at startup and at every statement. Logging the application does with values it reads: not the adapter's to see, documented |
| L3-row | ❌ not in v0 (§4) |

## 7. Warm-up, async and L4

The types and the hook call the core synchronously, inside the statement's execution, while a connection is checked out. Under an envelope provider nothing in that path may block on the KMS (spec §11.2), so the cache is warmed first: `fieldseal_sqlalchemy.contexts(metadata, tenants=...)` builds the context for every declared column and index, and the application awaits `client.warm(contexts)` in an async application or calls `client.warm_blocking(contexts)` in a sync one. As in `docs/12` §7, a tenant-bound column needs its tenants named, and a call that omits them names the columns it skipped.

**L4 stays ❌, for a reason that holds under both sessions** ([#400](https://github.com/fieldseal-dev/fieldseal-spec/issues/400)). Under a sync `Session`, awaiting inside a type processor raises `MissingGreenlet`. Under `AsyncSession`, §1 measured that it works, but the await runs while the statement executes, with a pooled connection checked out inside an open transaction. A KMS round trip there is exactly the pool exhaustion spec §11.1's justification describes; the greenlet only stops it from blocking the event loop. Spec §11.1 also forbids network I/O in the value-path operations, and the Python core's only coroutine is `warm` (`docs/10`, by design). That this adapter serves sync sessions too is its own design choice, not a reason for the level: an adapter that supported only `AsyncSession` would meet the same hazard.

## 8. Test plan

- **Path matrix:** one test per §6 row, on **SQLite and Postgres** (`FIELDSEAL_TEST_DB=sqlite|postgres`), and an **async leg** (aiosqlite and asyncpg) for the rows that have an async spelling. CI runs all three.
- **Refusals:** every 🛑 row asserts `FieldsealNotSupported` (or the startup error) by type, raised as itself from the hook. A guard refusal, tested directly (§3.3), asserts `StatementError` with `.orig` a `FieldsealNotSupported`. Each refusal test also asserts that the message holds no plaintext, and a bite check builds the engine without `hide_parameters=True`, so FS-S011 must fire.
- **SQLAlchemy behaviour pins** (`SQLAlchemyBehaviourTest`): §1's measurements and §2.1's, including those this design refuses because of (the hook missing inline values and `INSERT … SELECT`, `_values`, `_multi_values` and `_select_names` still present, a bind processor's exception wrapped with the row's parameters, and `Engine.hide_parameters`, which FS-S011 reads and SQLAlchemy does not document, still readable on an `Engine` and on `AsyncEngine.sync_engine`), so an upgrade that changes any of them goes red.
- **Statement cache across tenants:** one statement executed under two tenants, with SQLAlchemy's compiled cache on, stores and reads each under its own tenant. A bite check puts the tenant on the type.
- **The declared suite (#213):** an index declared under `0xFF02` with the write suite at `0xFF01`, stored bytes compared with a core client's derivation under each.
- **Serving and building indexes (#331):** as `docs/29` §8, adjusted for §2.1's consequence (an unfilled building index is filled by a write of its source, not of the row).
- **Re-verification:** two plaintexts that collide at a small `b`, found by brute force; the default drops the collision, `fieldseal_candidates` returns it, and the Core path refuses.
- **Codec:** the whole `codec/` family through the adapter's codec, hash- and status-checked, with the skip count asserted.
- **Cross-language:** a producer that writes rows through the real session path and emits a `fieldseal-vectors/cross/v3` document; CI adds `sqlalchemy` to `CROSS_PRODUCERS`.
- **Lockfile (#317's cases):** every compared attribute changed alone, refused at `install()` and by the command, each naming its path; the let-through cases accepted; an unrecorded column refused at `install()` and added by the command; the escape hatch; a relative `lockfile=` path; a lock naming another `metadata`, refused by the command, and at `install()` as unheld columns; an unchanged metadata rewriting the lock byte-identical. The Prisma adapter's lockfile tests are the list to port.
- **Coverage report and bite checks**, as `docs/29` §8.

## 9. Deliberate non-goals (v0)

No L3-row binding (§4); no `OR`, negation or pagination over an index term; no streaming of a verified result; no encrypted columns in composites or inheritance hierarchies; no base64 storage; no inline `.values()` or `INSERT … SELECT` on an encrypted column; no legacy `Query.first()` over an index term; SQLAlchemy 2.1 only (§11 decision 1). Alembic is not integrated: an `Encrypted` column autogenerates as `LargeBinary`, and declarations are compared by the lockfile (§2.4), not across migrations.

**The backfill frontend is not designed here.** It implements `tools/backfill/PROCEDURE.md` (its §6.1 says each binding doc states which shapes it supports, which this document leaves to that design step), and `docs/26` §5 item 4 makes it part of WS-M's definition of done. Until it exists, a migration writes through the hook with `session.execute(update(P), [dicts])` in batches, which encrypts and indexes (§1, §2.1); a bulk `update` by criteria is refused (§3.2). With no frontend there is no `reindex` job, so a building index is filled from another frontend over the same database, such as the Django adapter's `manage.py fieldseal_backfill reindex`.


## 10. Unindexable values (`docs/09` §7.2, normative for this adapter)

As `docs/12` §10 and `docs/29` §10:

| `on_unindexable` | Write | Lookup |
|---|---|---|
| `"refuse"` (default) | The hook raises `FieldsealUnindexable` before the statement compiles, naming the column, the character and its position in code points (from `first_unassigned`), in `docs/12` §10.2's message shape. It is new here, a subclass of `FieldsealNotSupported` carrying the core's `InvalidArgument`: SQLAlchemy has no form layer for Django's `ValidationError`. Raised inside a flush, it rolls the session's transaction back as any statement error there does | `where(E == v)` for such a value raises the same, from the hook before the statement binds (§3.1); never an empty result |
| `"bucket"` | The core returns the column's reserved marker; the row is written | The core derives the same marker; re-verification narrows |

`"bucket"` requires an override with a reason, an approver and a date, refused through the core's declaration validation (FS-S003) if absent; its cost is `docs/12` §10.4's.

## 11. Decisions (owner, 2026-12-05)

Decided on PR #399:

1. **SQLAlchemy versions: 2.1 only for v0.** Every measurement in §1 is on 2.1.10, and 2.0 would need its own behaviour pins and CI leg. Revisited if users ask for 2.0.
2. **The codec: a copy of `fieldseal_django`'s mapping in this package.** No change to the Python core's surface (`docs/09`, `docs/10`) and no shared package. Drift is caught by running the whole `codec/` family through each adapter's codec (§2.2, §8). Extraction is revisited when a third Python adapter arrives.
3. **Where encryption happens: sealed in the engine hook, with the types as guards** (§2.1). Encrypting in the type gives the silent 0-row `where(P.email == v)` that §1 measured, which spec §10.2 forbids. The undocumented `_values` and `_multi_values` stay pinned by `SQLAlchemyBehaviourTest`.
4. **Declaration-change guard: a committed lockfile like Prisma's (#317)**, keyed by physical table and column, so that it covers Core-only users and those without Alembic. Designed in §2.4, before the code. An Alembic check may come later on top of it.
5. **Spec prose: an issue** correcting spec §10's L4 sentence on `MissingGreenlet` (true under a sync `Session` only) and the matching line in `AGENTS.md`'s ORM list: filed as [#400](https://github.com/fieldseal-dev/fieldseal-spec/issues/400), fixed by [#401](https://github.com/fieldseal-dev/fieldseal-spec/pull/401). The level stays ❌ for §7's reason.
