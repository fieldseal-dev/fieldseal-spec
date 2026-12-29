# fieldseal-sqlalchemy

> **EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA.** The
> format may change before 1.0, and data may need re-encrypting. This version
> builds [`docs/31`](../../docs/31-adapter-sqlalchemy.md)'s value path, its
> equality lookups and the lockfile that guards declarations against a silent
> change. It is not published.

Field-level encryption for SQLAlchemy 2.1 (2.1 only), on the Python core
`fieldseal`. This package contains no cryptography (spec §11.3, AD-1): every
encryption, decryption and blind-index derivation is a call into the core.

## Use

Declare the columns in a module that does not call `install()`:

```python
# app/models.py
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from fieldseal_sqlalchemy import (
    BlindIndex, Encrypted, IndexColumn, fieldseal_table)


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
```

Record the declarations in a lockfile, and commit it:

```
fieldseal-sqlalchemy lock app.models:Base --lockfile app/fieldseal.lock.json
```

Install the adapter on the engine:

```python
# app/db.py
from pathlib import Path
from sqlalchemy import create_engine
from fieldseal_sqlalchemy import install
from app.models import Base

engine = create_engine(url, hide_parameters=True)  # required (FS-S011)
client = install(
    engine, metadata=Base.metadata,
    lockfile=Path(__file__).with_name("fieldseal.lock.json"),  # absolute
    client=dict(key_provider=keys, allowed_suites={0xFF01},
                write_suite=0xFF01, read_mode="strict"))
```

`install()` runs the startup checks (`docs/31` §5), compares the declarations
with the lockfile (below), builds the core client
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

## The lockfile

Changing a declaration produces no migration, and some changes break the rows
already stored: under another column UUID they no longer decrypt, and under
another index declaration a lookup finds nothing, with no error. So
`fieldseal.lock.json` records what the stored values were written under. It
holds no secret. Commit it, and ship it with the application.

- **`fieldseal-sqlalchemy lock <module>:<attribute> --lockfile <path>`** writes
  it. Run it when you add or remove an encrypted or index column. It refuses a
  changed declaration, and says why and what to do instead.
- **`--check`** writes nothing, and exits 1 if a declaration changed or the lock
  is out of date. Run it in CI.
- **`install(lockfile=...)`** makes the same comparison at startup and never
  writes. It also refuses a column the lock does not hold, and an index removed
  without running the command.

| Change | |
|---|---|
| a table's or column's UUID, the Python type, `tenant_bound` | 🛑 refused: stored values no longer decrypt, or are misread |
| an index's `source` (its UUID or `tenant_bound`), `index_id`, `suite_id`, `idf`, `normalize`, `truncate_bits`, `index_key_version`, `time_cost`, `memory_kib` | 🛑 refused: stored index values no longer match. Declare a new index beside the old one (`building=True`) |
| `Encrypted` removed from a column that is still in the table | 🛑 refused: it still holds envelopes |
| a mapped attribute or class renamed, its column and table names kept | ✅ |
| `projected_population`, `on_unindexable`, `skewed` | ✅ |
| `building` | ⚠️ accepted, not checked: remove `building=True` only once a reindex run has filled the rows written before ([`PROCEDURE.md`](../../tools/backfill/PROCEDURE.md) §13.4). Until then a lookup misses them, with no error |
| a column or a table removed | ✅; run the command to drop its entry |
| an index removed, its column still encrypted | ✅; run the command, which keeps its entry under `retired`. `install()` refuses until it has |
| that index declared again | 🛑 refused: rows written in between have no index value, or an old one, and a lookup would miss them. Empty its column (drop it, or set it to `NULL`), delete the `retired` entry, declare it `building=True` and fill it |

To accept a refused change after you have re-encrypted or rebuilt the stored
values yourself, delete the entry the message names and run the command again.
The deletion shows in review.

What it does not catch:

- **A column renamed in the database in the same edit as its UUID,** an index
  column renamed in the same edit as its `index_id`, or a table renamed with
  every UUID in it changed: each reads as one removed and another added. Any
  other change made together with a rename is refused.
- **A new index over a column that already has rows:** a lookup finds none of
  the old rows, with no error. Declare the index `building=True` first, and fill
  it.
- **A lock written before every table was imported:** the command lists the
  entries it drops, so read that list. It refuses only when no encrypted column
  is left.
- **Two mappings of one physical table,** in two `MetaData` objects or as `users`
  and `public.users`: each has entries of its own, and each misses the rows the
  other wrote.

The command imports the module you name, so what that module does on import
happens. One that calls `install()` cannot be named, because `install()` needs
the lock the command has not written yet.

## Migrations with Alembic

Pass the adapter's `render_item` where your `env.py` configures Alembic for an
online run:

```python
# migrations/env.py
from fieldseal_sqlalchemy.alembic import render_item

context.configure(connection=connection, target_metadata=target_metadata,
                  render_item=render_item)
```

`alembic revision --autogenerate` then writes an encrypted column and an index
column as `sa.LargeBinary()`, the type both are stored under. Without it, the
script names the adapter's types with no arguments and fails when it runs. If
you have a `render_item` of your own, call this one first and return what it
gives, unless that is `False`.

Alembic does not see a changed declaration, only a changed column type. The
lockfile catches the first.

**To encrypt a text column that already has rows,** add an encrypted column
beside it. If you change its type instead:

- On PostgreSQL the generated `alter_column` is refused until you add
  `postgresql_using="convert_to(email, 'UTF8')"` to it. Do not use the
  `email::bytea` that PostgreSQL's error suggests: it rewrites a value that
  holds a backslash, with no error.
- The rows still hold plaintext, so `read_mode="strict"` refuses them until each
  value is written again through the adapter.
- The generated downgrade changes the type back and decrypts nothing.

## Warm the keys

With a provider that fetches its keys from a key service, such as the core's
`EnvelopeKeyProvider`, no query may call that service (spec §11.2). Until the
keys are loaded, every write, read and lookup of an encrypted column fails with
`KEY_UNAVAILABLE`. So load them first, in each process, once `install()` has
run. `StaticKeyProvider` holds its keys and needs none of this.

`contexts()` lists what to load. Give it the installed `MetaData`, and the
tenants whose rows this process will touch:

```python
from fieldseal_sqlalchemy import contexts

def warm(client, tenants):  # a synchronous application
    needed, skipped = contexts(Base.metadata, tenants=tenants)
    if skipped:
        raise RuntimeError(f"no tenant named for {', '.join(skipped)}")
    client.warm_blocking(needed)
```

In an asynchronous application, await `client.warm(needed)` before opening the
session; `warm_blocking()` refuses to run inside an event loop.

- **`skipped` names the `tenant_bound` columns left out because no tenant was
  named.** The adapter cannot list your tenants, and it does not count the one
  bound by `tenant_scope`. A tenant you do not name stays cold:
  its rows fail with `KEY_UNAVAILABLE`.
- **Warm again before the keys expire.** The provider's `CachePolicy` drops
  them after `max_age`, or a data key after `max_uses` writes, and the next
  query fails. Warming again loads them afresh. Its `capacity` has to hold
  every key version of every tenant you warm, index keys included, or the
  oldest are dropped.
- **Name a new tenant before its first request.** Warming only that tenant is
  enough: the keys already loaded stay.
- **Refused:** a `MetaData` that `install()` has not bound, an empty tenant,
  and a single string as `tenants`, which would be read as one tenant per
  character. Write `tenants=["acme"]`.

## Look up a value

```python
with Session(engine) as session:
    session.scalars(select(Patient).where(Patient.email == "ada@example.com")).all()
    session.scalars(select(Patient).where(Patient.email.in_(["ada@example.com", "bo@example.com"]))).all()
    session.scalars(select(Patient).where(Patient.email_bidx == "ada@example.com")).all()  # the same query
```

Each is rewritten onto the column's blind index. An index value is shared by
several values on purpose (spec §7.4), so the database returns a **bucket**,
and the adapter decrypts it and returns only the rows that match. Four things
follow:

- **Equality is the index's own.** Under the default `nfc-casefold-v1`,
  `ada@example.com` finds `Ada@Example.com` (spec §7.5). The column has that
  one equality and no other.
- **Run lookups through a `Session` or an `AsyncSession`,** and select the
  entity, or its columns with the encrypted one among them, with the lookups
  under `AND`. A Core `connection.execute()` has no step that could check the
  rows, so a lookup there is refused.
- **Pagination on a lookup is refused,** because `LIMIT` would count rows the
  check then drops. Read the rows, which one bucket bounds, and slice them in
  Python. Counting, grouping and `OR` are the same.
- **On a `tenant_bound` column, filter on your plaintext tenant column too:**
  `where(P.ssn == v, P.tenant_id == tenant)`. Another tenant's row can share
  the bucket by chance, and it cannot be decrypted under this tenant, so
  without the filter the whole query fails, more often as the table grows. A
  row loaded with the matched one, by `selectinload` or `joinedload`, fails the
  same way when it is another tenant's, so filter its table too. The error is
  `CommitmentInvalid`, or `KeyUnavailable` when the key provider has not loaded
  the other tenant's keys. Except under `fieldseal_candidates`, its message
  says to check for the filter first, and what else it can be when the filter
  is there. The adapter does not know your tenant column, and it does not skip
  such a row, because a damaged row can look the same.

`execution_options(fieldseal_candidates=True)` returns the unverified bucket,
for a caller that checks each row itself. It does not lift a negation, a
`DELETE` or an `UPDATE` by a lookup, or any other shape where a wrong match
would change the answer beyond repair: find the rows first, then use their
primary keys.

### What a query cannot do (spec §7.10)

| Operation | Supported | Instead |
|---|---|---|
| Equality, `IN` | Yes | |
| `!=`, `NOT IN`, `NOT (…)` | No, and no option lifts it: excluding a bucket drops rows that hold other values | find the matching rows, exclude their primary keys |
| `ORDER BY`, `GROUP BY`, `DISTINCT`, functions and aggregates on the encrypted column | No: every envelope is different | read the rows and do it in Python |
| a plain `count(column)` | Yes: it reads null-ness only | |
| Range, `LIKE`, full text | No | a coarse plaintext bucket column, or decrypt and filter a bounded set |
| Join on encrypted columns, unique constraint, foreign key | No | keep the key in plaintext |

## What is built

Encrypted writes and reads through the ORM and Core, equality lookups on a
blind index, the lockfile and the startup checks. A path the adapter cannot
serve is refused with an error; the few it cannot see are under Hazards.
The full list of paths, each with the tests that prove its behaviour, is in
[`REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/adapters/sqlalchemy/REFERENCE.md).

Not built: the backfill frontend
([`docs/31`](../../docs/31-adapter-sqlalchemy.md) §9).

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
  `literal_column()` cannot be intercepted**: they store what they are given,
  and what they compare or order is envelope bytes. That includes a `text()`
  or `literal_column()` fragment inside a statement the adapter otherwise
  checks: `order_by(text("email"))` runs, in envelope order. Beside a lookup,
  a fragment with a parenthesis is refused without `fieldseal_candidates`,
  since it may count the bucket; any other fragment, a `LIMIT` in
  `order_by(text(...))` included, runs over the bucket unseen.
- **A read through an untyped stand-in is not checked**:
  `sa.table("patient", sa.column("email"))` returns and compares envelope
  bytes. Read through the installed `Table` or the mapped class.
- **An Argon2id index costs 10 to 100 ms for each value looked up** (spec
  §7.3), once per execution, in the thread or the event loop that runs the
  query; `in_()` pays it per value.
- **Query logs are sensitive.** A lookup sends the index value, and which
  index values are asked for, and how often, leaks (spec §2.3).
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
  application adds (spec §10.2). A result cache keyed by the statement and its
  values, as SQLAlchemy's dogpile example is, keeps lookups apart, but it is
  hit only when the same statement object runs again: two lookups built for
  one value have different keys, so set an expiry. The key does not hold the
  tenant bound by `tenant_scope`; put it there yourself.

## Develop

```
pip install -e "../../core/python[argon2]"
pip install -e ".[dev]" "psycopg[binary]" asyncpg
FIELDSEAL_TEST_DB=sqlite python -m pytest tests -q
FIELDSEAL_TEST_DB=postgres PGHOST=localhost PGUSER=postgres python -m pytest tests -q
```

The `docs/14` §4 report, which scores the coverage matrix in `REFERENCE.md`
against a run, under the same `FIELDSEAL_TEST_DB`:

```
python -m pytest tests -q --junitxml=junit.xml
python scripts/coverage_report.py junit.xml > conformance-sqlalchemy-adapter.json
```
