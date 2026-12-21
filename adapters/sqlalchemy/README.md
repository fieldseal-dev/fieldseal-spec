# fieldseal-sqlalchemy

> **EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA.** The
> format may change before 1.0, and data may need re-encrypting. This version
> is the first increment of [`docs/31`](../../docs/31-adapter-sqlalchemy.md):
> it encrypts and decrypts, but **encrypted columns cannot be queried yet**,
> and the lockfile that guards declarations against silent change is not
> built. It is not published.

Field-level encryption for SQLAlchemy 2.1 (2.1 only), on the Python core
`fieldseal`. This package contains no cryptography (spec §11.3, AD-1): every
encryption, decryption and blind-index derivation is a call into the core.

## Use

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from fieldseal_sqlalchemy import (
    BlindIndex, Encrypted, IndexColumn, fieldseal_table, install, tenant_scope)


class Base(DeclarativeBase):
    pass


class Patient(Base):
    __tablename__ = "patient"
    __table_args__ = {"info": fieldseal_table("018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a50")}

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str | None] = mapped_column(
        Encrypted(str, column="018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a51"))
    email_bidx: Mapped[bytes | None] = mapped_column(IndexColumn(BlindIndex(
        source="email", suite_id=0xFF01, truncate_bits=15,
        projected_population=100_000)))


engine = create_engine(url, hide_parameters=True)  # required (FS-S011)
client = install(engine, metadata=Base.metadata, client=dict(
    key_provider=keys, allowed_suites={0xFF01}, write_suite=0xFF01,
    read_mode="strict"))
```

`install()` runs the startup checks (`docs/31` §5), builds the core client
with the declared indexes, binds every encrypted and index column, and
registers the engine hook. A misconfiguration raises one
`FieldsealConfigurationError` listing every finding by its FS-S id.

`Encrypted(value_type, column=..., tenant_bound=False)` takes `str`, `bytes`,
`int`, `decimal.Decimal`, `float`, `bool`, `datetime.date` or an aware
`datetime.datetime`, and nothing is coerced: an `int` column takes an `int`.
A `tenant_bound=True` column reads the tenant bound by `tenant_scope`, on
write and on read, and fails closed without one. Bind it around each request
or unit of work; in a WSGI application, a wrapper does it:

```python
from fieldseal_sqlalchemy import tenant_scope

def with_tenant(app, tenant_for):
    def wrapped(environ, start_response):
        with tenant_scope(tenant_for(environ)):
            return app(environ, start_response)
    return wrapped

application = with_tenant(application, lambda environ: environ.get("HTTP_X_TENANT"))
```

A response body produced after the wrapper returns (a streamed iterable) runs
outside the scope, so a tenant-bound read there is refused. The ORM
seals at flush, so a value assigned under one tenant and flushed under another
is refused: flush before leaving the scope, or use one `Session` per tenant.
`Session.merge()` is the exception (see Hazards).

## What is built

| Path | Behaviour |
|---|---|
| flush insert and update, `merge`, cascades | ✅ encrypts; indexes derived |
| ORM bulk insert, bulk update by primary key | ✅ encrypts; indexes derived |
| Core `connection.execute(insert/update(t), rows)` | ✅ encrypts; indexes derived |
| the same through an alias (`t.alias()`, `aliased(P)`) | ✅ encrypts; indexes derived |
| upsert `set_` copying `excluded` for the source and every index | ✅ |
| inline `.values()`, or another upsert `set_`, naming an encrypted or index column by key or physical name, or by an expression over it (`type_coerce()`, a label) | 🛑 refused |
| a non-string `.values()` key that names no column of the table exactly (a bare `bindparam()`, a quoted, case-variant or raw name, a `literal_column()`) | 🛑 refused |
| a `.values()` key that is another table's column, bare and naming a guarded column by key or name, or wrapped in an expression | 🛑 refused |
| an upsert `set_` key that names no column of the table exactly (a case or quoting variant, a `literal_column()`, another table's column) | 🛑 refused |
| a write to a table named like an installed one that is not that `Table` or an alias of it (`sa.table()`, another `MetaData` or schema, a name differing only in case or quoting, a join), on any engine, the installed table's own or another | 🛑 refused: a table that shares its name with an installed one cannot be written through Core or the ORM on any other engine in the process, even in another database (owner's decision, 2026-12-16); reads are served, and same-named tables in different schemas of one Postgres database, each installed, are unaffected |
| a write to any table named by `quoted_name(..., quote=False)`, other than an installed `Table` declared so, on any engine | 🛑 refused |
| an `INSERT` or `UPDATE` on an installed table inside another statement (a data-modifying CTE, `add_cte()`) or built with `lambda_stmt()`, even one that sets only plain columns | 🛑 refused |
| a multi-table `UPDATE` setting a column of an installed table | 🛑 refused |
| a pending change assigned under one tenant and flushed under another, including on a class mapped after `install()` | 🛑 refused, except through `merge()` |
| `INSERT … SELECT` naming an encrypted or index column | 🛑 refused |
| an index column given a value, or set without its source | 🛑 refused |
| entity loads, projections, Core result rows | ✅ decrypts |
| `AsyncSession`, `AsyncConnection` | ✅ |
| `E == None`, `E.is_(None)`, `E.is_not(None)` | ✅ served exactly |
| `E == value`, `E.in_(...)`, `E > value`, `E.like(...)`, `E.desc()` | 🛑 refused when built: lookups (`docs/31` §3) are not built |
| `E == other_column` in SQL | 🛑 refused when compiled |
| `literal_binds` with an encrypted or index value | 🛑 refused |
| a refusal's message | ✅ no row values: raised in the hook, and `hide_parameters=True` is required |
| an engine whose logger is at DEBUG (`echo="debug"`), which logs result rows | 🛑 refused at `install()` and at every statement |
| a statement on an engine `install()` never saw, or installed for another `MetaData`, that touches a table with encrypted or index columns bound elsewhere (`select(t.c.id)` and `count()` over it included) | 🛑 refused |
| a class mapped to an installed table after `install()`, with an FS-S007, FS-S008 or FS-S009 finding | 🛑 refused at every `configure_mappers()`, so it never serves a query |
| a statement on any engine that reaches an encrypted or index column no `install()` bound: a `Table` added to the installed `MetaData` after `install()`, a column added with `extend_existing=True`, or a table of a `MetaData` never installed, once anything is installed | 🛑 refused, every statement over such a table included; DDL is served |
| `install()` on an `execution_options()` copy of an engine | 🛑 refused: install the engine itself, and every copy of it is served |

Not built: the lockfile and its command (§2.4, FS-S010), equality lookups and
their re-verification (§3), `contexts()` and warm-up (§7), the backfill
frontend, the cross producer, and the coverage report (§6).

## Hazards

- **Install every engine that reaches encrypted columns, for the `MetaData`
  that holds them.** A statement on an engine `install()` never saw, or one
  installed for another `MetaData`, is refused when it touches such a table
  through its typed `Table` or class, or writes it through an untyped
  stand-in named like it; an untyped `text()` there is served with no hook
  and no startup checks.
- **Declare every table and column before `install()`.** A `Table` or a
  column added to the installed `MetaData` afterwards is never bound, and
  every statement reaching it is refused until the process starts again
  with it declared before `install()`.
- **`connection.exec_driver_sql()`, an untyped `text()` and
  `literal_column()` cannot be intercepted**: they store what they are given.
- **Some SQL over an encrypted column runs silently**, because the statement
  check of `docs/31` §3.3 is not built: a bare `order_by(E)`,
  `select(...).distinct()` over it, `func.lower(E)`, and a comparison built
  from the other side or through a wrapper, `literal(v) == E`, `P.id == E`,
  `cast(E, String) == v`, `type_coerce(E, ...) == v`,
  `tuple_(P.id, E) == tuple_(...)` and `plain.in_(select(E))`, each of which
  sends `v` as a query parameter and matches nothing. None of these writes;
  each returns envelope order or no rows.
- **Row logging is checked, other logging is not.** At DEBUG SQLAlchemy logs
  every decrypted result row; the adapter refuses that, but an application
  that logs the values it reads logs plaintext (spec §2.3).
- **A bare `set_tenant` outlives the request that called it, so it is
  deprecated.** It binds the tenant until its token is reset. A server that
  runs requests one after another on one thread (wsgiref, gunicorn `sync` and
  `gthread`, waitress) runs them in that thread's context, so a request that
  binds no tenant is served under the previous request's instead of refused,
  and its rows are sealed under that tenant's key
  ([#475](https://github.com/fieldseal-dev/fieldseal-spec/issues/475)). It
  still works, and warns with `DeprecationWarning`; it will be removed in a
  later release. Use `tenant_scope`; until a call is replaced, reset its token
  in a `finally`.
- **`bulk_save_objects` seals at once, under the tenant bound when it is
  called**, not when each object was built; it does not flush, so the
  tenant check above does not see it.
- **`Session.merge()` sets the merged object's attributes under the tenant
  bound when it is called**, not the one the source object was built under,
  so an object built under one tenant and merged under another is sealed
  under the second, as a plain assignment under it would be. Merge inside
  the tenant scope the object was built in.
- **The identity map holds plaintext**, as does any result cache the
  application adds (spec §10.2).

## Develop

```
pip install -e "../../core/python[argon2]"
pip install -e ".[dev]" "psycopg[binary]" asyncpg
FIELDSEAL_TEST_DB=sqlite python -m pytest tests -q
FIELDSEAL_TEST_DB=postgres PGHOST=localhost PGUSER=postgres python -m pytest tests -q
```
