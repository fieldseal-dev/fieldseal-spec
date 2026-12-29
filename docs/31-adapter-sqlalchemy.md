# SQLAlchemy Adapter Technical Specification

**Date:** 2026-12-05 · **Status:** Draft 1, written before the code (`docs/26` §2.1, WS-M). The first increment is built (2026-12-12): §2's types, §2.1's engine hook and refusals, §2.2's codec, §4's tenant context and §5's startup checks. §3's query path is built (2026-12-28, [#553](https://github.com/fieldseal-dev/fieldseal-spec/issues/553)): §3.3's statement check for reads, and equality lookups with §7.5 re-verification. §2.4's lockfile, its command and FS-S010 are built (2026-12-28; §2.4 says where they differ from the design). §7's list of the keys to warm ([#559](https://github.com/fieldseal-dev/fieldseal-spec/issues/559)), §8's cross-language producer ([#560](https://github.com/fieldseal-dev/fieldseal-spec/issues/560)) and §6's coverage report ([#561](https://github.com/fieldseal-dev/fieldseal-spec/issues/561)) are built (2026-12-28). The backfill frontend (§12) is built (2026-12-29). Every behaviour of SQLAlchemy this design leans on is marked *measured* (on the spike described in §1) or *design* (to be pinned by a test when the adapter is built) · **Purpose:** the engineering design for `adapters/sqlalchemy` (package `fieldseal-sqlalchemy`, module `fieldseal_sqlalchemy`), targeting **SQLAlchemy 2.1 only** (2.1.10, the latest release on 2026-12-05; 2.0, at 2.0.59, is out of v0 by §11 decision 1) on the Python core of `docs/10`. It follows Hibernate (`docs/29`) in `docs/26`'s order, and it starts before Hibernate's backfill frontend exists, on the owner's decision of 2026-12-05. `docs/04` §2 is checked against SQLAlchemy's own source and behaviour in §1 before any level is claimed here, as `docs/26` §6 requires.

**Conformance target (spec §10.1):** L0 (the core's) · L1 ✅ · L2 (a) ✅ and (b) ✅, both with mandatory re-verification · L3 ⚠️ tenant through a contextvar, spec §10's documented side channel · L3-row ❌ not in v0 (§4) · L4 ❌ (§7).

**Hard rule (spec §11.3, AD-1):** zero cryptography in this package. It builds the core's `Fieldseal` client (§4.1) and calls `encrypt`, `decrypt` and `blind_index` on it, and `warm` or `warm_blocking` (§7); the client's configuration reflection, `client.indexes`, `client.read_mode` and `client.write_suite` (`docs/09` §2); `validate_index_declaration` and `index_registry_key` (`docs/09` §7) for the startup checks (§5); `normalize` for spec §7.5's comparison; and `first_unassigned` with `UNICODE_VERSION` for §10's message. The backfill frontend (§12) adds `rotate` and `read_header`. Each is a call spec §11.3 permits. CI greps `src/` for crypto imports, as it does for every adapter; the one file it excludes is the backfill's configuration hash (§12.2).

**The backfill frontend** `docs/26` §5 item 4 requires of every Phase 2 adapter is built, and §12 is its design.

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

**Refusals are raised in the hook, not at bind time** (§1). SQLAlchemy wraps an exception raised in a bind processor in `StatementError`, and by default that message lists every parameter of the row, plaintext included, into logs and error trackers. So with `install()` in place every refusal is decided in `before_execute`, which is not wrapped and carries no parameters: the seal's own refusals (a missing tenant, an unindexable value, §10), the statement check (§3.3), and each lookup's index value, derived there before it binds (§3.1). The caller gets `FieldsealNotSupported` (or its subclass) itself. The guards in items 2 and 3 stay as defence in depth, and a guard refusal reaches the caller as a `StatementError` whose `.orig` is `FieldsealNotSupported`. Because it would carry the row's parameters, `install()` refuses an engine created without `hide_parameters=True` (FS-S011, §5). An engine `install()` never touched is refused as soon as a statement on it reaches a bound column (§5).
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

- **`fieldseal-sqlalchemy lock <module>:<attribute> --lockfile <path>`** imports the named `MetaData` (or declarative base, whose `metadata` it takes), compares its declarations with the lockfile, and on no refusal rewrites the lock: entries added, removed entries dropped (an index's kept apart, below), the file byte-identical when nothing changed. It is how a declaration enters the lock, and the lock is committed. `--check` compares and writes nothing, for CI; it fails as well when the command would rewrite the lock.
- **`install(..., lockfile=<path>)`** (§4.1) compares the installed metadata with the lockfile as part of the startup checks (FS-S010, §5) and **writes nothing**: a production process does not edit files in its deployment. `lockfile=` is required and must be an absolute path; a relative one is refused (FS-S010), because the process's working directory is not a place to look for one. The command's `--lockfile` is a path on the command line and resolves as any other.

Both run one comparison. The command refuses exactly what `install()` refuses, so running it is never a way past the guard: the only ways past are those below, each visible in a diff.

**The file.** `docs/13` §1's format, field for field (`version: 1`, `tables`, per table `tableUuid`, per column `kind`, `columnUuid`, `valueType`, `storage`, `tenantBound`, and per index `source` (the source's physical name, read and not compared, as there), the source's `sourceColumnUuid` and `sourceTenantBound`, `indexId`, `suiteId`, `idf`, `normalize`, `truncateBits` and the Argon2id cost as derived), with two differences. One is an attribute more per index, `indexKeyVersion` (below). The other: `schema` is replaced by `metadata`, the `<module>:<attribute>` the lock belongs to, so that two `MetaData` objects in one project cannot share a lock and erase each other's baseline. The command checks it, because it is given that name; `install()` receives a `MetaData` object, which has no such name, so it does not. A lock written for another `MetaData` fails there only when its columns differ, as columns the lock does not hold; one that happens to record the same columns passes. `valueType` is the §3.6 logical type the Python type maps to (§2.2). `storage` is always `binary` in v0. The file holds only what is compared, with stable key order and a trailing newline, and is compared as parsed.

**Keyed by physical names.** A table is keyed by `Table.fullname` (its schema and name, `auth.users`), a column by `Column.name`, never by the mapped attribute or `Column.key`. Renaming a mapped attribute while keeping its column name is no change.

**A physical rename is followed by the UUIDs ([#578](https://github.com/fieldseal-dev/fieldseal-spec/issues/578), 2026-12-28).** As `docs/13` §1: when a recorded table is no longer in the metadata, its entry is compared with a table the lock did not hold that has the same table UUID, or else an encrypted column of the same UUID; within a table, an encrypted column whose name is gone is matched by its UUID, and an index column by its source's UUID and its `index_id`. Before, the entry read as removed and the new one as added, and the command recorded an index changed in the same edit: the old rows decrypted and every lookup missed them. The refusal names both places, and accepting it still means deleting the entry under its old name. A rename alone passes the command, and `install()` waits for it, as for any name the lock does not hold.

**Compared, refused, let through.** As `docs/13` §1, rule for rule: compared are a table's UUID (from one value to another), an encrypted column's UUID, logical type, storage and `tenant_bound`, an index's source identity, `index_id`, `suite_id`, `idf`, `normalize`, `truncate_bits`, `index_key_version` and Argon2id cost, and a column that changes kind; refused as well is an encrypted declaration removed from a column still in the metadata. Let through: a column or table removed from the metadata, an index declaration removed, and any attribute not listed, such as `projected_population` and `on_unindexable`. The index records its source's identity, not its name, so a changed source identity is refused on the column and on each index over it, and the repoint and identity-change notes of [#342](https://github.com/fieldseal-dev/fieldseal-spec/issues/342) carry over unchanged. Every refused change is reported at once, naming the table and column (and the mapped class and attribute where there is one), the attribute's old and new value, and why, with `docs/13` §1's routes: a changed index is a new index under a new `index_id`, declared building (§2.3); an identity change needs the values re-encrypted by other means.

**A removed index is remembered ([#579](https://github.com/fieldseal-dev/fieldseal-spec/issues/579), 2026-12-28).** While an index is undeclared no write derives it, so a row written then has no index value, or the one of its old value, and declaring the index again made lookups miss those rows with nothing raised. As `docs/13` §1: an index removed while its source stays encrypted moves to an optional `retired` object of its table, and an index declared in that column again under any `index_id`, or over the same source under the same `index_id`, is refused, building or not, with the way back: empty the column, delete the `retired` entry, declare the index building, reindex, switch. The record follows a renamed table and goes with its source. `install()` refuses while the lock still holds an index the metadata no longer declares over a source that is still there, because it writes nothing: without that, an application could ship the removal and later the restored index with a lock that never changed. So the switch that deletes an old index needs the command run as well, as every added column does.

**Added entries.** The command adds them. `install()` refuses an encrypted or index column the lock does not hold, saying to run the command and commit the lock: a column that is not in the committed lock is unprotected, and at startup that is the one moment it can still be said. This is stricter than the Prisma generator, which adds at generate; here nothing else would.

**The escape hatch.** Delete the entry from the lockfile (the message names its path, e.g. `tables["patient"].columns["email_bidx"]`) and run the command again. That is the operator's reviewable statement, in a diff, that the stored values were rebuilt or re-encrypted by other means. A changed table UUID is accepted by deleting the table's entry.

**As built (2026-12-28), where the design was silent or wrong.** Each is the stricter reading, tested in `tests/test_lock.py`.

- **`index_key_version` is compared.** The first draft let it through as an attribute not listed, because `docs/13`'s list has no such name: a Prisma declaration cannot give one. A `BlindIndex` here can, spec §7.8 names the index-key version among what MUST NOT change once an index is written, and changing it from 1 to 2 under a provider that holds both keys made a lookup of a stored value return no rows with nothing raised (measured, SQLite and Postgres). Rotating the index key is a new index under a new `index_id` naming the new version (`PROCEDURE.md` §13).
- **The command runs the startup checks that need no engine and no client** (§5's, but FS-S004, FS-S010 and FS-S011) and records nothing while one fails, so a lock never holds a declaration `install()` refuses for another reason.
- **The named module must not call `install()` when it is imported.** `install()` would compare against the lock the command is about to write, and refuse; the command says so. Nothing lets `install()` skip its check while the command runs, since that would be a way past the guard. Declarations go in one module and `install()` in another (README).
- **A `MetaData` that declares no encrypted column does not empty a lock that holds some.** The command refuses, because the usual cause is a module that declares tables and was not imported, and rewriting the lock would erase the baseline. If the tables are really gone, delete the lockfile. A module that imports some of the tables is not caught: the command lists every entry it drops, and `--check` fails.
- **`--check` fails on a lock that is out of date,** entries to drop included, although `install()` lets a removed column or table through: a stale entry is harmless at startup, and CI is where to ask for the commit. A removed index is not harmless (#579, above), and `install()` refuses it too.
- **Parsing is stricter than the Prisma adapter's.** A JSON key given twice in one object is refused, since Python's parser keeps the last and a merge that left both would drop a baseline silently; a UUID that is not one is refused, and one spelled in upper case is equal to its lower-case form. A `null` `tableUuid`, which the format allows and nothing here writes, is a UUID the lock does not hold: refused by `install()`, filled in by the command.
- **`install()` on a second engine compares again,** and runs §5's declaration checks again with it.
- **The command replaces the file in one step** (#575): it writes a temporary file beside it and renames that, so a write that fails halfway leaves the old lock. A read-only lock is still refused, and a symbolic link stays one.
- **The command creates no directory,** since a mistyped path would start a new baseline where nothing reads it, and it looks for the module in the working directory first, which a console script does not do by itself.

**What this does not cover.** As `docs/13` §1: a column renamed physically (a change of case alone included, which on SQLite is the same column) in the same edit as a change to its UUID reads as one removed and another added, and passes unless an index is over it, and so does a table renamed together with its UUID and every column UUID in it; removing a column and later adding it back differently passes; a new index over a column that already has rows passes, declared building or not, and so do an index column renamed in the same edit as its `index_id` and the switch of an index no reindex run has filled (§2.3), and each leaves the old rows out of every lookup with nothing raised (measured; the lock records declarations and cannot see which rows an index was derived for); deleting the whole lockfile resets the baseline, and shows in review as a deleted file. A deployment that ships an old lock with new code is refused at startup, which is the intended failure. `install()` cannot see a declaration it was not given: a `Table` with encrypted columns that is not in the installed metadata is neither checked nor sealed, and its first write is refused by the guard (§2.1). Nor does the lock catch two mappings of one physical table, `docs/29` §9's hazard (measured on Hibernate: each declares a serving index over the same column under a different id, and each misses the rows the other wrote):

- one `MetaData` cannot hold two tables with the same name (`Table 't' is already defined`), so the case cannot arise inside one lock;
- two `MetaData` objects mapping one table have two locks, each consistent with itself;
- a table keyed `users` and another keyed `public.users` are different keys to the lock and may be one table in the database.

These are limitations, documented in the README.

## 3. Query path

Spec §10.1 gives SQLAlchemy L2 (a) and (b). Both are one mechanism here, and both are verified by default.

### 3.1 The rewrite

The encrypted type's `comparator_factory` handles `==` and `in_` with a non-`None` operand by returning the same predicate over the **serving** sibling, with a bind parameter of a separate, adapter-private query type (`Lookup`) that holds the plaintext. **Nothing is derived when the expression is built, nor in the type:** the engine hook derives each lookup it has checked, under the column's context and the tenant bound now (§4), and the type binds only what the hook derived for that execution, as the encrypted type binds only what the hook sealed (§2.1). So an index is derived once per execution (spec §7.3's Argon2id cost is per derivation, and a check that derived beside a type that derived would pay it twice), one cached statement serves every tenant, and a lookup the hook did not see cannot run. It works on an ORM attribute, an `aliased()` entity and `table.c`; on a column of a subquery or a CTE, or on a label, it is refused when built, because nothing there says the index comes from the same row. The serving sibling is found from the **declarations** of the column's own table, so an expression may be built before `install()`, as one at module level is; run without `install()`, it is refused. The lookup's value has a `repr` that shows no plaintext and is never reused, in this process or another: SQLAlchemy's dogpile example keys its result cache on `to_offline_string()`, which is built from it, and with one `repr` for every lookup the second lookup on a column returned the first one's rows ([#575](https://github.com/fieldseal-dev/fieldseal-spec/issues/575)). `in_` is spec §7.10's membership form: one `IN` over the N index values. `== None` and `is_(None)`/`is_not(None)` are not rewritten: they compile to `IS [NOT] NULL` on the envelope column itself, exact under spec §10.2's NULL-preservation invariant, in any position, negation and `OR` included. The operand must be a plain value of the column's Python type, or a list of them for `in_`: a column or SQL expression operand is refused when the expression is built, including `P.email == Q.email` between mapped attributes (a join whose two indexes use different keys, so it would return no rows silently), `P.email.in_(select(...))`, `P.email == func.lower(...)`, `bindparam()` and `literal()`. **One comparison is refused later:** `==` and `!=` with a Core `Column` (`t.c.email == u.c.email`) builds, and is refused by the statement check when it runs and by the compiler if it gets there. SQLAlchemy compares columns with `==` internally and reads the result's truth value (a result row's key lookup, `RETURNING`'s column scan), so refusing it when built broke those paths (review of [#448](https://github.com/fieldseal-dev/fieldseal-spec/pull/448)). `None` among the values of `in_` is refused: SQL's `IN` never matches `NULL`. Every other operator the comparator receives raises `FieldsealNotSupported` with spec §7.10's honest-fallback text; the whole operator set is pinned as refused when built (`test_every_operator_but_equality_is_refused_when_built`), `like` and its family included: they meet 2.1's `OperatorClass` check first (§1), which warns today and is to raise later, and the test accepts a refusal by either layer. The message for `!=` and `not_in` does not name `fieldseal_candidates` (spec §10.2).

Deriving in the hook also decides who raises: a `tenant_bound` source with no tenant set, a value of the wrong Python type, and a value the index cannot take (§10) are refused there, as themselves and not wrapped in `StatementError` (§2.1).

- **L2 (b), transparent:** `select(Patient).where(Patient.email == "ada@example.com")`.
- **L2 (a), explicit:** `select(Patient).where(Patient.email_bidx == "ada@example.com")`. The sibling's comparator takes the operand as a **plaintext of the source's logical type** (never as index bytes) and produces the identical predicate. It exists so that a query can name the index on purpose; it is verified the same way.

Spec §10's L2 paragraph names `hybrid_property` with a `Comparator` as SQLAlchemy's route to (b). The type's own comparator is the same mechanism one layer down, and it covers Core `Table` columns, which a hybrid on a mapped class does not.

### 3.2 Re-verification (spec §7.5)

The rewritten predicate returns a bucket; a row whose value differs but collides under §7.4's truncation must be dropped. A `do_orm_execute` listener that `install()` registers on the session class does it:

- It finds the statement's index terms, runs the statement, and returns a result containing only the rows whose decrypted source value equals the queried value under **the index's own normalizer**, through the core's `normalize` (G19), never a reimplementation. **Where the normalizer refuses a value, that side is compared by its raw plaintext bytes** (spec §7.5's second half): the core's `normalize` raises there and does not fall back, and under `on_unindexable="bucket"` every refused value shares one marker, so without the fallback a lookup on such a column raised on every row it found, and with it the comparison is what tells them apart.
- **It compares the row, not the entity.** The listener adds each term's source column to the statement, checks the value that statement fetched, and takes the column out of the result again. An object already in the session keeps the attributes it was loaded with, so after another transaction changes a row, a query for the new value returns the object still showing the old one: compared by the entity, a true match would be dropped (measured, #553). One consequence: `load_only()` or `defer()` on the source changes nothing, since the entity is not what is read.
- The result is materialized before it is returned. `.first()`, `.one()`, `.one_or_none()` and `.scalar()` therefore act on verified rows; the cost is bounded by the bucket (spec §7.4).
- It marks its own execution with an execution option that holds **the lookups it is verifying**, the objects themselves (*measured*: the option reaches the engine hook, §1). The engine hook's statement check (§3.3) refuses any index term that is not among them. That is the layer below the listener, and it is what stops a Core `connection.execute(select(t).where(t.c.email == v))`, which no session listener sees, from returning an unverified bucket. So a query issued by application code during the load carries none, even one that runs the same statement, and a term another `do_orm_execute` listener adds is not vouched for; it guards against code that runs inside the window by accident, not against code that forges the option on purpose (`docs/29` §3.1's limit).
- **`execution_options(fieldseal_candidates=True)`** is spec §10.2's escape hatch: the unverified bucket, documented as such. It lifts the verification refusals below except those marked *not lifted*. **Those are refused in the engine hook, not only in the listener** (#553): a Core `connection.execute()` with the option set never reaches a session listener, and there `delete(t).where(t.c.email == v)` would have deleted the whole bucket. The listener and the hook ask one function, so they cannot disagree, and the messages of the refusals that are not lifted do not name the option (spec §10.2, G24).
- **A lookup on a `tenant_bound` column needs the application's own tenant filter** (review of #554). The index is derived under the tenant, but it is `b` bits long, so another tenant's row lands in the bucket with probability 2^-b each, and cannot be decrypted under this one. With 20,000 rows of another tenant at `b` = 15, about half of the lookups raised `CommitmentInvalid` (measured); under an envelope provider that has loaded only this tenant's keys the error is `KeyUnavailable` (measured, [#556](https://github.com/fieldseal-dev/fieldseal-spec/issues/556)). The adapter does not know which plaintext column names the tenant, and does not drop a row that fails to decrypt, since a damaged row can fail the same way. The README says to add `P.tenant_id == tenant` to the `where`. The listener adds a hint to the message of either error (`tenantlookup.py`), on a copy with the same type, code, traceback and cause, when the value that failed was read from a tenant-bound column under a lookup on one. The note that a tenant-bound value failed is kept beside the error (a `ContextVar`, cleared when a lookup starts reading), not on it, so a stored object that failed an earlier read is not taken for this lookup's (review of [#564](https://github.com/fieldseal-dev/fieldseal-spec/pull/564)). Under `fieldseal_candidates` the rows are decrypted as the caller fetches them, after the listener has returned, and the core's message stands alone. **The hint is conditional** (second review of [#557](https://github.com/fieldseal-dev/fieldseal-spec/pull/557)): it blames another tenant's row only if the query has no tenant filter, and says what is left when it has one. For `KEY_UNAVAILABLE` a key of the tenant in scope comes first, since that code is also what a filtered lookup of the tenant's own row gives when its data key left the cache. It also says that the failing row can be a related one, loaded by `selectinload` or `joinedload`, which no index matched.

**What decides "lifted" is spec §10.2's own test:** the option lifts a refusal where a wider match gives a wider answer, which the caller can still narrow, and not where it can give a narrower one, or where the adapter cannot tell. A position with no rule of its own is not lifted.

**The surface is conjunctive.** Under `AND`, every returned row must satisfy each index term, so per-term verification is exact (`docs/12` §3.2). The listener therefore refuses, naming the term and the reason:

| Shape with an index term | Behaviour | Why |
|---|---|---|
| plain `select(Entity)` or a projection that includes each term's source column, `AND` of positive terms, in `WHERE` or in an inner join's condition | **verified** | |
| a projection without a term's source column (`select(P.id).where(P.email == v)`) | **refused**; `fieldseal_candidates` lifts it | refused in v0 as the simpler contract, though the listener now fetches the source itself and could serve it (#553); add the column to the select |
| `limit`, `offset`, `fetch`, `slice`, and legacy `Query.first()`, which compiles `LIMIT ? OFFSET ?` (§1) | **refused**; `fieldseal_candidates` lifts it | applied by the database before verification: a short page, then a misaligned one (spec §7.5). `session.scalars(select(...)).first()` adds no limit, and returns the first verified row |
| `yield_per`, `stream_results`, `stream`, `stream_scalars` | **refused in v0** | the filtered result is materialized; a streaming filter is not designed yet. `.partitions()` on the returned result is served: it slices rows already checked |
| `func.count()`, any aggregate, a window function, `group_by`, `distinct` over the filtered rows | **refused**; `fieldseal_candidates` lifts it | answered from SQL over candidates. The documented form counts the verified rows in Python. A function whose name is not on a short list of single-row ones (`lower`, `coalesce`, `length`, …) counts as an aggregate, since the adapter cannot tell, and so does a `text()` or `literal_column()` fragment with a parenthesis in it: `literal_column("count(*)")` counted the bucket (measured, review of #554) |
| `having` over them | **refused, not lifted** | `HAVING count(*) < 3` drops a group because the bucket was wider |
| the term under `or_` | **refused**; `fieldseal_candidates` lifts it | a candidate may be present because another branch matched |
| the term under `not_`, `~`, or as `!=` after negation (SQLAlchemy negates a rewritten `==` into `!=`), under `NOT EXISTS` or `NOT IN (SELECT …)`, or anywhere else but under `AND`, `OR` and the rows below: in `CASE`, compared (`(P.email == v) == false()`), in the select list, in `ORDER BY` | **refused, not lifted** | spec §10.2 (G24): an exclusion's false negatives are not recoverable |
| the term inside `exists()`, an `IN` subquery, a subquery or a CTE in `FROM`, a branch of `union`/`union_all`/`intersect`, `relationship` `.any()`/`.has()`, `from_statement()`, or a `lambda_stmt()` | **refused**; `fieldseal_candidates` lifts it, unless it stands in a position above | the inner statement is answered by the database |
| the term in `except_`, in a scalar subquery, or in a subquery with `LIMIT`, `OFFSET`, `DISTINCT ON`, `GROUP BY`, `HAVING`, an aggregate or a window | **refused, not lifted** | a wider match can push a right row out, or make a comparison with the subquery's value false. Draft 1 of this document let the option lift a correlated scalar subquery; spec §10.2's test does not allow it |
| the term in an outer join's condition, in a subquery on its optional side, or in any join or `FROM` of a select with a `FULL` join, `select_from(join(…))` and a subquery there included (#575) | **refused, not lifted** | `outerjoin(P, …, P.email == v).where(P.id.is_(None))` is a negation: a wrong match hides the row's absence |
| the term beside an aggregate, in a scalar subquery, of the outer select's own columns: `select(E, select(count(P.id)).select_from(V).correlate(P).scalar_subquery())` (#577); correlated with `correlate_except()` instead, one scalar subquery deeper, or with the aggregate in the subquery's `WHERE`, in a branch of a `union()`, `except_()` or `intersect()`, or in a subquery or CTE in its `FROM`, it is the same (review of #611) | **refused**; `fieldseal_candidates` lifts it | SQL computes such an aggregate over the outer rows, which are the bucket, as it does one in the select list itself. SQLite answers from the bucket; Postgres refuses these statements itself. An aggregate of rows the subquery reads for itself is served. One in a `column_property` or a `with_expression()` option is not seen yet ([#613](https://github.com/fieldseal-dev/fieldseal-spec/issues/613)) |
| the term in a subquery or a CTE that an `UPDATE` or a `DELETE` reads from, or in a `CREATE TABLE … AS` or a `CREATE VIEW` (#577) | **refused, not lifted** | the collisions would be written, deleted or kept |
| the term in a loader option's criteria (`with_loader_criteria()`, `joinedload(rel.and_(…))` and its kin), or in a relationship's own join condition | **refused, not lifted**; the second at startup (FS-S012) | the ORM adds it while compiling, after every check. `subqueryload()` beside a lookup is refused as a subquery: use `selectinload()` |
| the term in an ORM `update(P).where(…)` or `delete(P).where(…)` by criteria | **refused, not lifted** | the statement writes to or destroys every row in the bucket |
| the term over an entity joined in but not selected | **refused**; `fieldseal_candidates` lifts it | as a projection without the source |

### 3.3 Refusals (spec §10.2: throw, never degrade)

Three layers, one below the other, because an entry point list is the failure mode (`docs/12` §3.2):

1. **The comparator** (§3.1) refuses every operator but `==`, `in_` and the NULL tests, and any operand that is not a plain value, when the expression is built.
2. **The statement check**, in the engine's `before_execute`, walks every statement before it compiles. **The rule is the list of positions where an encrypted column is served; it is refused in every other one** (#553). Draft 1 listed the refused shapes instead, and measured against it the list missed most of the silent ones: a comparison from the other side (`literal(v) == E`, `plain == E`), a wrapper (`cast`, `type_coerce`, `tuple_`), `E` selected inside a compared subquery, a string label (`order_by("email")`), and the set operations, each of which ran and answered wrongly. `E` is served as:

- **a column that reaches the result**, where its type decrypts it: a selected column, through any subquery or CTE in `FROM`, a branch of `UNION ALL`, a scalar subquery in the select list, or `RETURNING`;
- **the operand of `IS NULL` or `IS NOT NULL`**, and the one argument of a plain `count()`;
- a column of an `EXISTS` subquery's select list, which SQL never reads;
- a write target, and §2.1's `excluded` pair.

An element the walk has no rule for passes "refused" to everything under it, so a construct SQLAlchemy adds later is refused until someone looks at it. What `connection.scalar()` takes that is no SQL element is served: a `Sequence`, and a column default, whose expression, if it has one, is held to the same rule (#575). An index column `I` is served in the same positions and in ordering, grouping and `DISTINCT` (spec §7.10). As a table, with what is worth saying about each:

| Shape over an encrypted column `E` or an index column `I` | Behaviour | Why |
|---|---|---|
| `E` in `order_by`, `group_by`, `distinct(E)`, a window's `partition_by`/`order_by`, or as an argument to any function or aggregate: `func.lower(E)`, `func.min(E)`, `func.length(E)`, `func.count(distinct(E))` | **refused** | Reads envelope bytes (spec §10.2, G20). The comparator never sees these (§1) |
| the same named by a string: `order_by("email")`, `desc("email")`, `group_by("email")` | **refused** | The statement holds a string there and the compiler resolves it, so the walk resolves it as the database will: in `ORDER BY` and `DISTINCT ON` against the select list, then the `FROM`s, so a plain column labelled `email` is served there. In `GROUP BY` and in a window the name means the table's column whatever the select list calls `email`, and it is refused (measured on SQLite and Postgres: `row_number().over(order_by="email")` beside `id.label("email")` numbered the rows in envelope order) |
| the same through a `column("email")` of no table, in any position but `IS [NOT] NULL` and a plain `count()`: `order_by(column("email"))`, `where(column("email") == v)`, and `select(column("email"))`, which returned the envelope | **refused** | It carries no type, so the walk resolves its name, without regard to case, against the select list and the `FROM`s of the statement and of those around it. Outside a sort key, only a `FROM`'s column ends the search: a subquery's own `select(column("email"))` can mean the outer table's. The first ran in envelope order and the second matched nothing (measured, review of #554) |
| `select(E).distinct()`, and `select(distinct(x), E)`, which compiles to the same `SELECT DISTINCT` (#575) | **refused**, unless the table's primary key is selected too | Two rows equal on the key are one stored row with one envelope, so `select(P).join(…).distinct()` is exact (`docs/12` §3.2's rule for a full-row `distinct()`) |
| `E` compared or computed on where the comparator does not see it: `literal(v) == E`, `plain == E`, a join on it, `cast(E, …) == v`, `type_coerce(E, …) > v`, `tuple_(id, E) == …`, `case(…, E)`, `func.coalesce(E, …)` | **refused** | Each compared envelope bytes with a plaintext: no rows, or every row |
| `E` selected by an `IN` subquery, or by a scalar subquery that is compared | **refused** | The database compares what it selects |
| `E` or `I` selected in `union`, `intersect` or `except_`, with `all` or without, but for `union_all` | **refused** | They compare whole rows (`docs/29` §3.3 refuses the same) |
| `E` in a `union_all` beside another column | **refused** | The result takes the first branch's type, so `union_all(select(plain), select(E))` returned envelope bytes (measured, #553) |
| `E` written to another column: `values(plain=type_coerce(E, …))`, `from_select(["plain"], select(E))`, an upsert's `set_={"plain": excluded.email}` | **refused** | Stores an envelope where nothing would decrypt it |
| `E` in a subquery or a CTE that an `UPDATE` or a `DELETE` reads its rows from (`UPDATE … FROM`, `DELETE … USING`) ([#577](https://github.com/fieldseal-dev/fieldseal-spec/issues/577)) | **refused** in the positions a `SELECT` refuses | SQLAlchemy works these `FROM`s out from the statement's columns at compile time, so they are among no element's children and the walk did not enter them: `delete(V)` by a subquery with `cast(E) != v` ran and deleted every row. A lookup there is refused and never lifted (§3.2), and an `INSERT` or `UPDATE` of an installed table in such a CTE is refused as in any other (§2.1): it stored its values as given |
| `E` in the `SELECT` of `select(…).into()`, `CreateTableAs` or `CreateView` (#577) | **as in a `SELECT`** | The statement check passed DDL over. A selected `E` is served: the new table keeps the column's type and reads back decrypted through it. A lookup is refused and never lifted: the table would hold the whole bucket |
| a whole row as one value, `table.table_valued()`, of a table that has `E` or `I` (#577) | **refused**, wherever it goes | No type decrypts what is inside it, so `to_jsonb(row)["email"]` compared, or returned, envelope bytes |
| `E` in a loader option's criteria | **refused** | Read from the option, since the ORM adds it only when it compiles the statement |
| plain `func.count(E)` | **served** | Spec §10.2's carve-out: it reads null-ness only |
| `select(E)`, `E` as a selected column that reaches the result | **served** | Decrypted by the type |
| an encrypted bind parameter anywhere but an `INSERT`'s values or an `UPDATE`'s `SET` | **refused** | A query parameter the comparator did not rewrite (a `text()` typed with `Encrypted`, a hand-built `bindparam`); the guard would refuse it later, this names it first |
| a lookup the listener is not verifying, without `fieldseal_candidates` (§3.2) | **refused** | An unverified bucket (spec §7.5), as from a Core connection |
| a lookup in a position §3.2 marks *not lifted* | **refused**, whatever the options say | §3.2 |
| `I` compared as bytes (`literal(b"…") == I`, `cast(I, …)`) or passed to a function | **refused** | An unverified bucket under another name |
| `I` declared building, in any predicate | **refused** | Spec §7.8 (§2.3) |
| `order_by(I)` | **served** | Deterministic and meaningless, as `docs/12` §3.2 allows |
| inline values or an upsert `set_` naming `E` or `I` | **refused**, except §2.1's `excluded` pair | §2.1 |
| `INSERT … SELECT` naming `E` or `I` among its target columns | **refused** | §2.1: the values never bind through the types |
| a lookup term over a `tenant_bound` source with no tenant, or with a value its index cannot take | **refused**, here rather than at bind time | §3.1, §10 |

3. **The guards** (§2.1, items 2 and 3) refuse any plain value bound to an encrypted or index column, below every entry point. As in `docs/29` §2.1, no configured path is expected to reach them once the hook and the statement check are installed, so they are tested directly and counted as defence in depth, not as a second refusal of a shape.

**What no layer can reach**, documented rather than claimed: `connection.exec_driver_sql()`, an untyped `text()`, `literal_column()` and `text()` fragments inside a statement, and DDL, but for the `SELECT` of a table or view made from one (#577). Their parameters never bind through the types, and their text names columns the walk cannot resolve. Results of an untyped `text()` come back as envelopes, not plaintext. The package README lists them with the remediation. `exec_driver_sql` does not fire `before_execute` at all (§1); only `before_cursor_execute` sees it, with a string the hook would have to parse, which it does not try.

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
| FS-S010 | The lockfile (§2.4): a relative `lockfile=` path; the file missing, unparseable, or of an unknown version or shape; a compared declaration changed or an encrypted declaration removed from a column still present; or an encrypted or index column the lock does not hold. Every finding is reported at once, with §2.4's routes after them. A lock naming another `metadata` is refused by the command only (§2.4) |
| FS-S011 | An engine created without `hide_parameters=True` (§2.1): a refusal that reaches a bind processor would carry the row's plaintext in its message; or an engine whose logger is at DEBUG, which logs every decrypted result row (§1). The hook checks the logger again at every statement; it is enabled for DEBUG through a parent logger too |
| FS-S012 | A `relationship` whose join condition reads an encrypted column in a position §3.3 refuses, or holds a lookup: the ORM adds the join when it compiles the statement, after the statement check has run (#553). The same for a subquery the relationship is mapped to, an `aliased(P, subquery)` that ranks by `E` for one: `joinedload()` adds it as it adds a join (#577) |

## 6. Coverage matrix (AD-2)

The matrix is [the table in the package's `REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/dev/adapters/sqlalchemy/REFERENCE.md#coverage-matrix). Each row cites the tests that prove it, and `scripts/coverage_report.py` scores the table against a test run and fails on a cited test that is missing, failed or was skipped for anything but a platform capability, and on a row that claims behaviour and cites none (`docs/14` §4). CI runs it on the SQLite and the Postgres leg and uploads each report.

**It is the only copy** ([#561](https://github.com/fieldseal-dev/fieldseal-spec/issues/561), 2026-12-28). This section used to hold the rows as designed, without tests, and the two had drifted: a building index, the declared suite, two mappings of one table, raw SQL, the identity map, statement logging and L3-row stood only here, and an index column given a value, a value the index cannot take and a class mapped after `install()` only in the package README. `REFERENCE.md` now has every row of both. What its short wording leaves out, and why the row is as it is:

- **`AsyncSession` and `AsyncConnection`** behave as their sync counterparts because the tenant's context variable crosses SQLAlchemy's greenlet (§1).
- **A pending change flushed under another tenant** is refused at flush (§4). `merge()` is documented instead, since nothing in it names the source object's tenant.
- **A statement on another engine, or over a column no `install()` bound,** is §4.1's, as is the refusal of an `execution_options()` copy (#457).
- **Legacy `Query.first()`** is refused on a lookup because it adds `LIMIT`; `session.scalars(...).first()` adds none and is served.
- **`exec_driver_sql()`** fires no `before_execute` at all, so nothing of the adapter's runs (§1).
- **Statement logging:** `hide_parameters=True` (FS-S011) costs the parameters of every column, not only the encrypted ones, in echo and in the message of every database error. What an application logs of the values it reads is not the adapter's to see.
- **The identity map** holds plaintext longer under `expire_on_commit=False`, and so does any result cache the application adds.
- **Two mappings of one physical table** are not caught by the lock (§2.4).
- **L3-row and L4** are the two ❌ rows, for §4's and §7's reasons. The report has no value between true and false, so spec §10.1's ⚠️ for L3 is recorded as false with a note, as the Prisma adapter's is.

## 7. Warm-up, async and L4

The types and the hook call the core synchronously, inside the statement's execution, while a connection is checked out. Under an envelope provider nothing in that path may block on the KMS (spec §11.2), so the cache is warmed first. `fieldseal_sqlalchemy.contexts(metadata, tenants=...)` returns `(contexts, skipped)`, as `docs/12` §7's function does: the application unpacks it, then awaits `client.warm(contexts)` in an async application or calls `client.warm_blocking(contexts)` in a sync one. **Built 2026-12-28** ([#559](https://github.com/fieldseal-dev/fieldseal-spec/issues/559)), `warm.py`:

- **`contexts` holds one context per encrypted column and one per declared index,** building indexes included, since every write derives them (§2.3). An index key is a sibling of the data key (spec §5.2), so it is listed on its own. The core's `EnvelopeKeyProvider` loads a scope's data and index keys together, whichever of its contexts it is given; the list does not rely on that, since another provider may load only what is named.
- **A tenant-bound column needs its tenants named,** and gets its contexts once for each. With none named it is left out and `skipped` holds its label. The tenant bound by `tenant_scope` at the call does not count as named, so what is warmed does not depend on where the call is made.
- **Refused with `FieldsealConfigurationError`,** because each would return less than was asked for and look complete: a `metadata` that was never installed; an empty tenant (§4, #484) or `None` among the tenants, even where no column is tenant-bound; and `tenants` given as a single `str` or `bytes`, which iterates into one tenant per character.
- **Nothing warms by itself.** `install()` does not call it, and there is no command: a key service that is down would then stop a process that touches no encrypted row (`docs/12` §7's reason). Keys leave the cache by its policy (spec §5.5), so an application warms again before `max_age`.

**L4 stays ❌, for a reason that holds under both sessions** ([#400](https://github.com/fieldseal-dev/fieldseal-spec/issues/400)). Under a sync `Session`, awaiting inside a type processor raises `MissingGreenlet`. Under `AsyncSession`, §1 measured that it works, but the await runs while the statement executes, with a pooled connection checked out inside an open transaction. A KMS round trip there is exactly the pool exhaustion spec §11.1's justification describes; the greenlet only stops it from blocking the event loop. Spec §11.1 also forbids network I/O in the value-path operations, and the Python core's only coroutine is `warm` (`docs/10`, by design). That this adapter serves sync sessions too is its own design choice, not a reason for the level: an adapter that supported only `AsyncSession` would meet the same hazard.

## 8. Test plan

- **Path matrix:** at least one test per row of §6's matrix, on **SQLite and Postgres** (`FIELDSEAL_TEST_DB=sqlite|postgres`), and an **async leg** (aiosqlite and asyncpg) for the rows that have an async spelling. CI runs all three.
- **Refusals:** every 🛑 row asserts `FieldsealNotSupported` (or the startup error) by type, raised as itself from the hook. A guard refusal, tested directly (§3.3), asserts `StatementError` with `.orig` a `FieldsealNotSupported`. Each refusal test also asserts that the message holds no plaintext, and a bite check builds the engine without `hide_parameters=True`, so FS-S011 must fire.
- **SQLAlchemy behaviour pins** (`SQLAlchemyBehaviourTest`): §1's measurements and §2.1's, including those this design refuses because of (the hook missing inline values and `INSERT … SELECT`, `_values`, `_multi_values` and `_select_names` still present, a bind processor's exception wrapped with the row's parameters, and `Engine.hide_parameters`, which FS-S011 reads and SQLAlchemy does not document, still readable on an `Engine` and on `AsyncEngine.sync_engine`), so an upgrade that changes any of them goes red.
- **Statement cache across tenants:** one statement executed under two tenants, with SQLAlchemy's compiled cache on, stores and reads each under its own tenant. A bite check puts the tenant on the type.
- **The declared suite (#213):** an index declared under `0xFF02` with the write suite at `0xFF01`, stored bytes compared with a core client's derivation under each.
- **Serving and building indexes (#331):** as `docs/29` §8, adjusted for §2.1's consequence (an unfilled building index is filled by a write of its source, not of the row).
- **Re-verification:** two plaintexts that collide at the declared `b`, found by search; the default drops the collision, `fieldseal_candidates` returns it, and the Core path refuses. Separately, two values the normalizer refuses on an `on_unindexable="bucket"` column, which take §7.5's other comparison; and a row changed by another transaction after its object was loaded.
- **The shapes §3.2 marks *not lifted*,** each on a `Session` and on a Core connection, with and without `fieldseal_candidates`, and each message checked not to name it.
- **Codec:** the whole `codec/` family through the adapter's codec, hash- and status-checked, with the skip count asserted.
- **Cross-language:** a producer that writes rows through the real session path and emits a `fieldseal-vectors/cross/v3` document; CI adds `sqlalchemy` to `CROSS_PRODUCERS`. *Built 2026-12-28 ([#560](https://github.com/fieldseal-dev/fieldseal-spec/issues/560)):* `tests/cross_produce.py`, read by the Python, TypeScript and Java consumers unchanged. It has a case for each logical type, a tenant-bound column and its index, each normalizer, an index declared under `0xFF02`, the §7.2 marker, and one `argon2id` index. Contexts are read from the bindings and declarations from the client's validated registry. CI produces from SQLite; `tests/test_cross_produce.py` runs the producer on both databases, and alters one value at a time to show that the Python consumer fails.
- **Lockfile (#317's cases):** every compared attribute changed alone, refused at `install()` and by the command, each naming its path; the let-through cases accepted; an unrecorded column refused at `install()` and added by the command; the escape hatch; a relative `lockfile=` path; a lock naming another `metadata`, refused by the command, and at `install()` as unheld columns; an unchanged metadata rewriting the lock byte-identical. The Prisma adapter's lockfile tests are the list to port. Also, on both databases, a row stored under the old declaration and read and looked up under the new one, for each attribute whose change is refused (the value does not decrypt, or the lookup returns nothing) and each that is let through (both still work).
- **Coverage report**, as `docs/29` §8. *Built 2026-12-28 ([#561](https://github.com/fieldseal-dev/fieldseal-spec/issues/561)):* §6. `tests/test_coverage_report.py` runs the script over a table and results broken one way at a time, and each must exit 1. **Bite checks** as a script, which `docs/29` §8 has, are not built.

## 9. Deliberate non-goals (v0)

No L3-row binding (§4); no `OR`, negation or pagination over an index term; no streaming of a verified result; no encrypted columns in composites or inheritance hierarchies; no base64 storage; no inline `.values()` or `INSERT … SELECT` on an encrypted column; no legacy `Query.first()` over an index term; SQLAlchemy 2.1 only (§11 decision 1). No Alembic check of declarations: the lockfile (§2.4) compares them, not a migration. In a migration an encrypted or index column is `sa.LargeBinary()`, the type it is stored under, which keeps the declaration out of a script that outlives it. Autogenerate writes that when `env.py` passes `fieldseal_sqlalchemy.alembic.render_item` to `context.configure()`; Alembic has no hook a package could register by itself for this. Without it, autogenerate writes `Encrypted()` and `IndexColumn()` with no arguments and no import, and the migration fails when it runs (*corrected*, measured 2026-12-28; this section said it wrote `LargeBinary`; [#590](https://github.com/fieldseal-dev/fieldseal-spec/issues/590)).

**The backfill frontend is built (§12).** Until it was, the adapter's README gave a loop that read rows through the adapter and wrote them back with an update by key and a list of rows. Measured on SQLite and Postgres on 2026-12-28, over 250 rows, it encrypted, rotated and filled a building index. It kept no record of progress, stopped at the first value that did not decrypt, fired `onupdate` columns, and could not show what was left. The commands do each of those, so the loop is no longer in the README. A bulk `update` by criteria is still refused (§3.2).

## 10. Unindexable values (`docs/09` §7.2, normative for this adapter)

As `docs/12` §10 and `docs/29` §10:

| `on_unindexable` | Write | Lookup |
|---|---|---|
| `"refuse"` (default) | The hook raises `FieldsealUnindexable` before the statement compiles, naming the column, the character and its position in code points (from `first_unassigned`), in `docs/12` §10.2's message shape. It is new here, a subclass of `FieldsealNotSupported` carrying the core's `InvalidArgument`: SQLAlchemy has no form layer for Django's `ValidationError`. Raised inside a flush, it rolls the session's transaction back as any statement error there does | `where(E == v)` for such a value raises the same class, from the hook before the statement binds (§3.1), in words of its own: nothing was being saved; never an empty result |
| `"bucket"` | The core returns the column's reserved marker; the row is written | The core derives the same marker; re-verification narrows, by raw bytes (§3.2) |

`"bucket"` requires an override with a reason, an approver and a date, refused through the core's declaration validation (FS-S003) if absent; its cost is `docs/12` §10.4's.

## 11. Decisions (owner, 2026-12-05)

Decided on PR #399:

1. **SQLAlchemy versions: 2.1 only for v0.** Every measurement in §1 is on 2.1.10, and 2.0 would need its own behaviour pins and CI leg. Revisited if users ask for 2.0.
2. **The codec: a copy of `fieldseal_django`'s mapping in this package.** No change to the Python core's surface (`docs/09`, `docs/10`) and no shared package. Drift is caught by running the whole `codec/` family through each adapter's codec (§2.2, §8). Extraction is revisited when a third Python adapter arrives.
3. **Where encryption happens: sealed in the engine hook, with the types as guards** (§2.1). Encrypting in the type gives the silent 0-row `where(P.email == v)` that §1 measured, which spec §10.2 forbids. The undocumented `_values` and `_multi_values` stay pinned by `SQLAlchemyBehaviourTest`.
4. **Declaration-change guard: a committed lockfile like Prisma's (#317)**, keyed by physical table and column, so that it covers Core-only users and those without Alembic. Designed in §2.4, before the code. An Alembic check may come later on top of it.
5. **Spec prose: an issue** correcting spec §10's L4 sentence on `MissingGreenlet` (true under a sync `Session` only) and the matching line in `AGENTS.md`'s ORM list: filed as [#400](https://github.com/fieldseal-dev/fieldseal-spec/issues/400), fixed by [#401](https://github.com/fieldseal-dev/fieldseal-spec/pull/401). The level stays ❌ for §7's reason.

## 12. Backfill frontend (`tools/backfill/PROCEDURE.md` version 5)

**Status, 2026-12-28 ([#562](https://github.com/fieldseal-dev/fieldseal-spec/issues/562)): a design, written before code, as §1 to §10 were.** The six choices marked **[decision N]** were decided by the maintainer on 2026-12-28, on [#592](https://github.com/fieldseal-dev/fieldseal-spec/pull/592), as this section proposed them; each gives the alternative that was set aside. Also decided that day: 0.5.0, the adapter's first release, does not wait for the frontend.

The frontend is the fourth over `PROCEDURE.md`, after Django's (`docs/12` §7), Prisma's (`docs/13` §10) and Hibernate's (`docs/29` §11). The procedure is its specification, and nothing it requires changes for this adapter; decision 3 needed one sentence of it clarified ([#608](https://github.com/fieldseal-dev/fieldseal-spec/issues/608), §12.4). This section states only what SQLAlchemy makes particular. Where it is silent, `PROCEDURE.md` and Django's spelling of it apply.

**Measured** in this section means run on 2026-12-28 against `dev` at `218439a`, with §12.4's writes and §9's loop run again at `198c1c2`: SQLAlchemy 2.1.10, Python 3.13.18, SQLite 3.45.1 (`sqlite3`) and Postgres 16.16 (psycopg 3.3.11), Alembic 1.20.1, on both databases unless one is named. The scripts are kept with the task notes, as §1's are. The rest is *design*, to be pinned by tests.

**Built so far:** step 1 of §12.11 ([#618](https://github.com/fieldseal-dev/fieldseal-spec/issues/618), 2026-12-29), which is §12.4's private write path (`backfill/write.py`, and `private_write` in the engine hook) and §12.2's hash file. Two details differ from the prototype §12.4 describes: an approval is given for a block and ends with it, used or not; and an approved statement also clears the lookups derived for an earlier one, so none can bind in it.

Step 2 is built too ([#619](https://github.com/fieldseal-dev/fieldseal-spec/issues/619), 2026-12-29): the command with `init`, `encrypt`, `resume` and `abandon`, over SQLite and Postgres. `tests/test_backfill_scenarios.py` holds the list of `PROCEDURE.md` §10's scenarios to the tests that cite them and names those that wait for a job not built (none, since step 5). Where the code settles what this section left open, or differs from it:

- **One statement per row.** A row's pending columns are sealed one at a time and written together, so its version advances once and a refused value leaves the row's others to be written (`PROCEDURE.md` §6.3 step 2 allows the one statement).
- **A key value that its column's type would not have written stops the run,** with a message that says to correct the row: NULL (which SQLite allows in a key), another storage class, or a UUID with hyphens in an SQLite `CHAR(32)`. The database compares the cursor with the stored form, so the walk could pass rows by without a word.
- **A legacy `Enum` that reads a value it does not declare** raises `LookupError`, which is `RENDERING_REFUSED` there and `INTERNAL` from any other type.
- **A warm-up that fails** is `KEY_UNAVAILABLE`, whatever the key service raised.
- **A mapper whose version column is in another table** (joined inheritance) is not advanced: the statement writes one table. The run says so before it starts, and `Session.merge()` of an object loaded before it can then undo the write (§12.4).

Step 3 is built too ([#620](https://github.com/fieldseal-dev/fieldseal-spec/issues/620), 2026-12-29): `reindex` and `reindex --check`. The lockfile's messages (§2.4) and `encrypt`'s refusals name the command. What the build settled:

- **An index value of another storage class,** which SQLite allows, is `current` to a run, since presence decides (`PROCEDURE.md` §13.2), and a mismatch to the check. It is not read.
- **Of two runs that started in the same second, neither is known to be the later.** So §4's warning of an index declared again needs a run that started in a later second. Ordered by run id, as Django's frontend does, an `encrypt` run and the `reindex` run of a new index that started within one second can draw that warning with nothing wrong (a test here did).
- **The setup function is called with `reindex` for the check too.** It can return a client of any read mode then.

Step 4 is built too ([#621](https://github.com/fieldseal-dev/fieldseal-spec/issues/621), 2026-12-29): `verify`, with `--gate strict`. It classifies with the function `encrypt` uses. What the build settled:

- **Each sampled row is read in a statement and a transaction of its own.** So an application's write between two reads cannot show as a mismatch, and no read transaction stays open to block a commit on SQLite. The cost is one select per sampled row.
- **The census reads no legacy value,** only whether it is NULL, so a value the client cannot convert costs nothing there. In the sample it is a failure with its code.
- **`verify` after `encrypt` finds no mismatch,** for every type of §2.2 the tests convert, on both databases.

Step 5 is built too ([#622](https://github.com/fieldseal-dev/fieldseal-spec/issues/622), 2026-12-29): `rotate`, and `clear` with `clear --check`. Every scenario of `PROCEDURE.md` §10 is now a test here but BF-66, which does not apply (§12.9). What the build settled:

- **A write-key probe that fails is not tried again in its batch.** Every value under that context fails with the probe's code, after one warm-up.
- **`clear`'s select binds the tenant as text, bytes, a 64-bit integer or a UUID,** and not through the column's type, which could refuse or shorten it.
- **`clear`'s select matches a UUID in the two lowercase forms** an SQLite column can hold, 32 hex digits and hyphenated. One stored in uppercase is still the tenant's (§5.5's rendering), the select misses it, and the check finds it.
- **An integer tenant outside 64 bits is refused,** since neither database can hold it.
- **`PROCEDURE.md` §14.1's refusal of an index with no column, or with two, has nothing to refuse:** an `IndexColumn` is the declaration, and `install()` refuses a second one under the same `index_id`.
- **The key of an all-rows `clear` is the column's,** so such a run takes no tenant and names none on resume.

### 12.1 What SQLAlchemy makes particular

- **The hook refuses three of the four writing jobs, and the public path cannot write a column alone.** Measured: an envelope from `rotate`, an index value alone (`reindex`) and an index set to NULL alone (`clear`) are each refused (§2.1). `encrypt` can go through the hook (`update(t)` by key, with a list of rows), and it writes the encrypted column and its indexes, but a Core `update()` also fires every `onupdate` of the table: an `updated_at` changed on every row.
- **An `UPDATE` carries the changed columns only** (§2.1), so Hibernate's reason for a statement of its own, that every update re-encrypts the whole row (`docs/29` §11.1), does not arise.
- **Stored bytes cannot be read through the installed `Table`.** Measured: `select(type_coerce(E, LargeBinary))` is refused (§3.3). A `sa.table()` stand-in with untyped columns is served, with `FOR UPDATE` too.
- **A MetaData takes one client for the life of a process.** Measured: a second `install()` with another client is refused, so one process cannot hold `verify`'s `readonly` client beside a `permissive` one.
- **The adapter knows what the engine was installed for.** Measured: from an installed `Engine` it reaches the `MetaData` and the client, so the user need not pass either.
- **Nothing here needs a mapped class.** Encrypted columns, indexes, keys, tenant and legacy columns are all on the `Table`, so a Core-only table is backfilled as a mapped one is. The one thing only a mapper knows is `version_id_col` (§12.4).

### 12.2 Where it lives [decision 1]

**Inside `fieldseal-sqlalchemy`**, as `src/fieldseal_sqlalchemy/backfill/` and a `backfill` subcommand of the command the package already installs:

```
fieldseal-sqlalchemy backfill encrypt patient --setup app.backfill:setup \
    --source email=email_legacy --tenant tenant_id
```

All three other frontends live inside their adapter, and this one needs what the adapter keeps private: each column's binding (`seal`, `decrypt`, `context`), each index's binding, and the hook. *Set aside:* a separate `fieldseal-sqlalchemy-backfill` package, which would need a public accessor for all of that and one more package in the release.

The subcommands are Django's: `init`, `encrypt`, `rotate`, `reindex`, `clear`, `verify`, `resume`, `abandon`, with `reindex --check` and `clear --check`. Flags keep Django's spelling. A table is named by `Table.fullname` (`patient`, `auth.users`), a column by its key. The `frontend` column holds `sqlalchemy/<version>`.

**AD-1.** The configuration hash is a SHA-256 (`PROCEDURE.md` §4). The hash and the run id are both made in one file, `backfill/confighash.py`, as Prisma's and Hibernate's are. The adapter's CI step passes `--exclude confighash.py` to `ad1_grep.py` and checks that file's contents, so a digest made anywhere else still fails.

### 12.3 What the user gives it [decision 2]

**`--setup <module>:<function>`: a function of the job that returns an installed engine.**

```python
# app/backfill.py
from pathlib import Path
from sqlalchemy import create_engine
from fieldseal_sqlalchemy import install
from app.keys import provider
from app.models import Base          # a module that does not call install()

def setup(job: str):
    engine = create_engine(DATABASE_URL, hide_parameters=True)
    install(engine, metadata=Base.metadata,
            lockfile=Path(__file__).with_name("fieldseal.lock.json"),
            client=dict(key_provider=provider, allowed_suites={0xFF01}, write_suite=0xFF01,
                        read_mode="readonly" if job == "verify" else "permissive"))
    return engine
```

- **It is a function of the job** because the read mode has to be (`PROCEDURE.md` §2 item 4) and a process gets one client (§12.1). `job` is the subcommand's name. `resume` is its own value, since the run's job is in the database and the engine is needed to read it; `permissive` suits every job that can be resumed.
- **`install()` runs in full**, the lockfile comparison included, so a backfill never writes under a declaration the lock does not hold. It also refuses while the lock still lists an index the metadata no longer declares (§2.4, #579), so the `lock` command runs before a backfill that follows a removal.
- **The frontend sets nothing on the client.** It reads the mode, the write suite and the validated index registry from it, and refuses a mode that does not fit the job.
- **It refuses** an engine that was never installed, a dialect other than SQLite and PostgreSQL (`PROCEDURE.md` §3), and an async one (`engine.dialect.is_async`), saying to build a synchronous engine on the same database for this process.

*Set aside:* `lock`'s `<module>:<attribute>`, which names a `MetaData` and has no engine, client or job; and two attributes, an engine and a `MetaData`, which cannot depend on the job.

### 12.4 How it writes [decision 3]

**One private path for all four jobs. The frontend writes with a stand-in of its own, whose columns carry the installed column types, and the hook lets that one statement through because the frontend approved that object.**

1. The frontend builds `sa.table(name, …, schema=…)` with the key columns, the target columns and their index columns. Each encrypted or index column is given **the type object of the installed column**, so it binds through the same guard.
2. It wraps what it writes as the hook does: `Sealed(envelope, binding)`, `IndexValue(value, binding)` or `None`.
3. It registers the `Update` object with the installation, and the hook skips its checks for that object once. This is the shape `lookups.approve` already has: by identity, for one execution. A statement another listener replaces is a different object, and is refused.

Measured with a prototype of item 3: envelopes with their index, an index alone, an index to NULL and the output of `rotate` were each written, alone or as a list of rows; **no `onupdate` fired**; `rowcount` counted the rows of a list, so a missing row shows. The guards still refused a plaintext, bare envelope bytes, and an index value made for another index. A second execution of a spent statement was refused.

| Job | The values | The statement sets |
|---|---|---|
| `encrypt` | `ColumnBinding.seal`, the function the hook calls: one rendering, every index, the envelope | the column, all its indexes, and the version column (below) |
| `rotate` | the core's `rotate`, checked as `PROCEDURE.md` §7.3 says | the column |
| `reindex` | `ColumnBinding.decrypt`, the codec's rendering, then `IndexBinding.derive` for the target | the target index |
| `clear` | `None` | every declared index of the column that is not NULL |

For `encrypt` this is `PROCEDURE.md` §6.3 step 2's second form (D-8): the values are the write path's, and only the statement is the frontend's. The step allows that form where the ORM's own update cannot be relied on to write the column alone, and names `onupdate`'s case since 2026-12-29 ([#608](https://github.com/fieldseal-dev/fieldseal-spec/issues/608); [#398](https://github.com/fieldseal-dev/fieldseal-spec/issues/398) had opened it for Hibernate). It also lets the frontend write a table with no `onupdate` the same way, so there is one path for every job. Sealing value by value first also keeps a failure to its own value: a refusal raised by the hook would stop every row of the list. A database trigger, or a column the server updates by itself, still fires, as for any update.

*Set aside:* `encrypt` through the public path, which needs no clarification and touches `onupdate` columns; and `exec_driver_sql`, which no hook sees. It works, and measured, it stored a plaintext it was handed with nothing raised.

**The version column [decision 4]: `encrypt` advances it, the other jobs do not.** Where a mapper of the table has a `version_id_col`, a Core `update()` leaves it as it is (measured). Two kinds of stale object then differ:

- **A flush is harmless.** It writes the changed columns only, so a session that loaded the row before the batch and then changed another column kept the envelope and its index.
- **`Session.merge()` of a detached object is not.** It copies every attribute, so an object loaded while the target was NULL set the new envelope back to NULL, with nothing raised. With the version advanced it raised `StaleDataError`, and so did the harmless flush.

So `encrypt` sets the version to `mapper.version_id_generator(current)` in the same statement, as Hibernate's does (`docs/29` §11.4 item 3). The cost is that a session open across the batch fails once and has to retry. Nothing is set where the version is the server's (`version_id_generator=False`), and a table with no version column has the window, as it has against any other writer. `rotate`, `reindex` and `clear` change no value the application reads, and D-2 accepts not advancing it. *Set aside:* advancing it in no job, which spares those retries and loses the merge case.

### 12.5 Transactions

One batch is one transaction on one `Connection` the frontend opens. No `Session` is involved.

- **SQLite: `BEGIN IMMEDIATE`, as `PROCEDURE.md` §5.2 step 2 requires, issued on the driver's connection.** SQLAlchemy has no setting that begins one, and sent through SQLAlchemy it fails where the application's engine has already begun a transaction. So the frontend begins on its `Connection`, ends whatever transaction the driver has open, sets the driver connection to `sqlite3`'s manual mode (`isolation_level = None`), and issues it. Measured over three batches, the second rolled back, in six engine configurations (the default; `isolation_level="IMMEDIATE"` and `autocommit=False` in `connect_args`; `BEGIN` and `BEGIN IMMEDIATE` in a `begin` event; an `AUTOCOMMIT` engine), in rollback-journal and WAL modes: every batch held the write lock from its start, the commits and the rollback did what they say, and another writer got in between batches. With the lock held elsewhere it waited in the busy handler. The engine is the setup's own, so nothing of the application's is changed.
- **Without it, on SQLAlchemy's defaults, a `SELECT` opens no transaction,** and a write that landed between a read and the update was overwritten, with nothing raised (measured).
- **Postgres: `READ COMMITTED`, set on the connection** (§4 there, BF-32). Measured: it overrides an engine created with `REPEATABLE READ` or `AUTOCOMMIT`. The select ends `FOR UPDATE`, and a second connection's update of a selected row waited for the commit and then stood.
- The transaction that inserts the run row begins the same way.

### 12.6 Keys, names, tenant, configuration

**Composite keys are supported [decision 5].** Django and Prisma refuse them and Hibernate supports them. Here the frontend works on the `Table`, so it costs a tuple comparison: `tuple_(*key) > tuple_(*last)`. Measured, a two-column key was walked once and in order, through the primary-key index on both databases. The key's order is the catalog's (`PROCEDURE.md` §5.1), from `inspect(engine).get_pk_constraint()`; a `Table` that declared the columns in another order gave another order in `Table.primary_key` (measured). A key holding other columns than the catalog's is refused.

**Key types:** `Integer` is `int`, `Uuid` is `uuid`, `String` and `Text` are `text`; `Enum`, a `TypeDecorator` and every other type are refused. **The cost:** a table keyed by an application's own UUID type (SQLAlchemy's older GUID recipe) cannot be backfilled until it is mapped as `Uuid`. Key values go back into SQL through the column's own type, because `Uuid` is stored as 32 hex digits on SQLite and as a native UUID on Postgres (measured), while `cursor_value` holds §5.1's hyphenated form.

**Names** are the catalog's, read with `get_columns()`. They can differ from the `Table`'s in two ways, both measured: Postgres folds a column named with `quoted_name(…, quote=False)`, and SQLite matches names without regard to case, so `Column("emailLegacy")` reads a column the catalog calls `emaillegacy`. The frontend matches a name as the database does and records the catalog's.

**Tenant.** `--tenant COLUMN` names a column of the row, of type `String` or `Text` (`text`), `LargeBinary` (`binary`), `Integer` (`int`) or `Uuid` (`uuid`). A `ForeignKey` column has its target's type (measured). The frontend renders the stored value as `PROCEDURE.md` §5.5 says and opens `tenant_scope` around that one value's work, so `ColumnBinding.context` reads it as it does for the application. NULL and empty tenants are `CONTEXT_UNAVAILABLE`, decided before the adapter is called. A `TypeDecorator` is refused, because what the application binds from it is not what the column stores: a UUID kept as 32 hex digits and bound with hyphens would be written under a tenant nobody reads.

**Configuration.** Every member of `config` is available: the write suite and each index from the client's validated registry (`index_key_version` included, which a `BlindIndex` here can name, unlike Prisma's and Hibernate's), `logical_type` from the `Encrypted` type, `storage` always `binary`. A `reindex` that rotates the tenant index key can therefore be run here.

### 12.7 The jobs

**`encrypt`, two columns.** Any type of §2.2. The legacy value is read in the batch's select through the legacy column's own type, which is what an application's `select` gives. **The codec coerces nothing** (§2.2), so a value of another type is `RENDERING_REFUSED` with no check of the frontend's. Text is not turned into a number: an operator whose legacy column holds numbers as text declares a `TypeDecorator` that converts them, and its result is what the application would read.

Some reads change a value and keep its type (`PROCEDURE.md` §6.3 step 1, BF-68). Measured:

| Legacy type | Read as another value of the same type |
|---|---|
| `Boolean` on SQLite | any stored value but 0: `2`, `-1`, `0.5`, `'t'` read as `True` |
| `Numeric` on SQLite | a REAL is rounded to the type's scale, 10 places where it has none; an integer past 2^53 changes |
| `Numeric` over `real` or `double precision` on Postgres | rounded the same way |
| `Float` over `numeric` on Postgres | digits a double cannot hold are lost |

So the select returns a `Boolean`, `Numeric` or `Float` legacy column twice, through its type and raw, and the frontend refuses the value where they differ: a raw boolean must be a `bool`, 0 or 1, and two numbers must be equal as decimals, a `float` taken by its `repr`. Measured with that rule: 0.1 in a `Float` and in a `Numeric` passes on both databases, and each numeric case of the table is refused. Every legacy column's `IS NULL` is selected too, and a NULL read where the column holds a value is refused.

**What the check cannot find:** a `TypeDecorator`'s own conversion, whose result is taken as the application's value; and, on SQLite, a date-time stored with more than six fractional digits, which is read cut to six (measured).

**A naive date-time.** SQLAlchemy reads a `DateTime` stored without an offset as a naive `datetime`, which the codec refuses (measured). On SQLite that is every value SQLAlchemy wrote, `timezone=True` or not, so a `datetime` target there needs a `TypeDecorator` that states the zone. The frontend says so at start.

**A value the read cannot convert** fails the fetch of the whole batch, so the frontend then reads that batch's legacy values one row at a time and fails that one alone. Measured, each leaves the transaction usable: `ValueError` (text in a `Date` or `DateTime` on SQLite, a `TypeDecorator` that refuses), `TypeError` (an integer in a `Date` on SQLite), and a driver error with no code of the database's (`infinity` in a Postgres `date`; text that is not UTF-8 on SQLite). These and `ArithmeticError` are `RENDERING_REFUSED`. A driver error that carries a code, `sqlstate` on psycopg or `sqlite_errorcode` on `sqlite3`, is the database's (`PROCEDURE.md` §5.4), and anything else is `INTERNAL`, as in Django's frontend.

**`encrypt`, in place.** `str` and `bytes` columns only, whose stored bytes are already the spec §3.6 rendering, under `permissive`. What the migration did to the column decides it:

| Conversion to the encrypted column | Measured |
|---|---|
| Postgres, `USING convert_to(email, 'UTF8')` | every value kept |
| Postgres, `USING email::bytea` | escapes decoded with no error (`a\101b` became `aAb`, `\x4142` became `AB`); an invalid escape fails the migration |
| Postgres, Alembic's `alter_column` with no `postgresql_using` | refused by Postgres |
| SQLite, Alembic's `batch_alter_table` on a text column | every value kept: Alembic casts to `BLOB` |
| SQLite, a table copied by hand without `CAST(… AS BLOB)`, or a column left as `VARCHAR` | the values stay TEXT, and the adapter's read raises `TypeError` |

So every in-place column on Postgres needs `--acknowledge-in-place-conversion` (`PROCEDURE.md` §6.1, §9 item 6), and none on SQLite, where a text column's value is kept or the failure is loud. (A number cast to `BLOB` can lose digits. It is a number's column, so it is migrated in two columns.) A stored value that is not a BLOB is `RENDERING_REFUSED`, decided from its storage class before the adapter reads it: today the adapter reads a stored integer as that many zero bytes ([#580](https://github.com/fieldseal-dev/fieldseal-spec/issues/580)).

**`rotate`, `reindex`, `clear`** are §12.4's table and the procedure's sections. The write-key probe is `client.encrypt(b"", context)`, once per batch for each column and tenant. `reindex` refuses a target not declared `building=True`. It is also the step that fills an index removed and declared again (§2.4, #579), once the operator has emptied its column: `reindex` fills only values that are missing, and `clear` covers declared indexes only (`PROCEDURE.md` §13.2, §14.1). `clear` with a tenant adds an equality on the tenant column to its select, bound through the column's type, and then compares each row byte for byte.

**`verify`** needs a `readonly` client. Its census is `encrypt`'s classification. Its sample reads each sampled row again by key in one select, legacy value included, decrypts those bytes, and compares the two renderings. `reindex --check` compares the pair its own pass read, as Django's and Hibernate's do, so no row is ever gone.

**A missing key.** A cached key ages out or uses up its budget during a long run. On `KEY_UNAVAILABLE` the frontend calls `client.warm_blocking` for that value's contexts and tries once more, as Hibernate's and Prisma's do. Measured on SQLite with an envelope provider allowing 20 uses: 60 values sealed, each miss cured by one warm. The frontend builds those contexts from the column's binding, as `contexts()` (§7) does, and not with that function: it lists every encrypted column of the `MetaData` and needs the tenants named, and a run covers one table's columns and reads each tenant from its row.

**State tables.** `init` creates them with a `MetaData` of the package's own. **Alembic then proposes to drop them:** `--autogenerate` with the application's `MetaData` alone wrote `op.drop_table('fieldseal_backfill_runs')` (measured). So the package exports that `MetaData`, and the README says to add it to `target_metadata`, which takes a list. With both listed, autogenerate proposed nothing once the tables existed, and before that proposed to create them, which replaces `init`.

### 12.8 What is copied from Django

§11 decision 2, a copy rather than a shared package, still holds at this size. Of Django's 4,577 lines under `backfill/`, five files (815 lines) import no Django themselves, but `report.py` (507 of them) imports two modules that do. That leaves `config.py`, `confighash.py`, `ratelimit.py` and `__init__.py`, 308 lines, to copy nearly as they are. The rest is written against Django's connection, fields and queryset. The worked examples of BF-17 and the shared scenarios guard the copies against drift, as the codec vectors do for §2.2.

### 12.9 Tests

pytest, on the adapter's two CI legs, SQLite and Postgres. Each of `PROCEDURE.md` §10's 69 scenarios is a test that cites its id, but for:

| Scenario | Not applicable | Why |
|---|---|---|
| BF-66 | on both databases | the sample check compares the pair its own pass read (§12.7), so no row is read again |
| BF-27 | on SQLite | no SQLite column is named under §6.1 (§12.7) |
| BF-32, its last sentence | on SQLite | it is about Postgres's isolation level |
| BF-49, two tenant columns | on both | a run names one, with `--tenant` |

BF-67's names half runs on each database with its own way of differing (§12.6). BF-60 runs over a `TypeDecorator` that converts the text (§12.7). BF-58 and BF-64 run their writer in another process on SQLite. §12's measurements become pins, `onupdate` through the public path and not through the private one among them. The approval gets tests of its own: another statement, a second execution, a statement replaced by a listener, and each guard under an approved one. BF-07 runs on a table with no version column, and §12.4's stale flush and stale merge on one that has it.

### 12.10 Not in this design

- **MySQL and every other dialect** the adapter may otherwise run on: out of `PROCEDURE.md` version 5 (§3 there).
- **An async driver.** A backfill is one process doing one thing at a time.
- **A tenant outside the row** (`PROCEDURE.md` §5.5), and replication-lag throttling, which is optional; the start text says it is not active.
- **Reading a legacy value through a mapped attribute** (`column_property`, a hybrid, a validator): the frontend reads the column.

### 12.11 Order of work [decision 6]

One PR into `dev` for each, in Hibernate's order (`docs/29` §11.9). Issues are filed from this list.

1. **Groundwork:** the approved statement in the hook, the AD-1 exclusion, and `rotate` and `read_header` in the preamble's list of core calls. [#580](https://github.com/fieldseal-dev/fieldseal-spec/issues/580) lands before it or with it. No change to what the adapter does for an application.
2. **The machinery and `encrypt`:** `backfill`, `--setup`, `init`, `resume`, `abandon`, the state tables, `config`, the cursor, sizing, the report, both shapes.
3. **`reindex`** and its check. The lockfile's refusals of a changed index and of one declared again (§2.4), which send the operator to another adapter's frontend for this job, name this one from here on.
4. **`verify`.**
5. **`rotate` and `clear`** with its check. `docs/26` §5 item 4's part of WS-M's definition of done is met here.
