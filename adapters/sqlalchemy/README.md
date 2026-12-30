# fieldseal-sqlalchemy

Encrypt SQLAlchemy columns at rest, and keep looking rows up by them.

> **Experimental release: not independently reviewed, not for production data.**
> The cryptographic design this package implements has not been reviewed by
> anyone outside the project. It is pre-1.0: the stored format may change
> before 1.0, and data written with it now may have to be re-encrypted if
> review changes a construction. Writing refuses until you explicitly arm
> provisional use (spec §4.8). This release is for evaluation and feedback;
> the terms it is published under are in [PRD §8](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/01-prd.md#8-scope-and-phasing).

`fieldseal-sqlalchemy` encrypts the columns you choose inside your application,
before they reach the database, and decrypts them when you read them back. A
blind index keeps `where(Patient.email == ...)` working on an encrypted column.
It works with the ORM and with Core, through a `Session` or an `AsyncSession`.

It is the SQLAlchemy adapter for [Fieldseal](https://fieldseal.dev), an open
specification for field-level encryption. This package contains no cryptography
(spec §11.3): every encryption, decryption and blind-index derivation is a call
into the [`fieldseal`](https://pypi.org/project/fieldseal/) core. In this page,
"spec" is the [specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md)
and `docs/31` is this adapter's [design](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/31-adapter-sqlalchemy.md).

**The backfill command encrypts the rows a table already holds,** and is not in
0.5.0. It fills a new index too, and does not rotate keys yet: for that, use a loop
of your own. Both are in [*Rows you already have*](#rows-you-already-have).

## Requirements

Python 3.12 or later, and SQLAlchemy 2.1 (not 2.0). CI runs the test suite on
PostgreSQL and SQLite.

## Install

```sh
pip install fieldseal-sqlalchemy
```

This also installs the `fieldseal` core and `argon2-cffi`, which the default
blind index needs. Add your database driver, and `sqlalchemy[asyncio]` if you
use `AsyncSession`.

## Quickstart

**1. Create evaluation keys.** This example uses static keys from environment
variables, which is fine for evaluation and wrong for anything else (see
[*Keys*](#keys)):

```sh
export FIELDSEAL_KEY_ID=$(python -c "import secrets; print(secrets.token_hex(16))")
export FIELDSEAL_DEK=$(python -c "import secrets; print(secrets.token_hex(32))")
export FIELDSEAL_INDEX_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
```

Keep them: data written under one set of keys cannot be read under another.

**2. Declare the columns**, in a module that does not call `install()`. Each
encrypted table and column needs a UUID of its own that never changes; make
them with `python -c "import uuid; print(uuid.uuid4())"`.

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

**3. Record the declarations in a lockfile**, and commit it (see
[*The lockfile*](#the-lockfile)):

```sh
fieldseal-sqlalchemy lock app.models:Base --lockfile app/fieldseal.lock.json
```

**4. Install the adapter on the engine:**

```python
# app/db.py
import os
from pathlib import Path
from sqlalchemy import create_engine
from fieldseal.keyprovider import StaticKeyProvider
from fieldseal_sqlalchemy import install
from app.models import Base

keys = StaticKeyProvider(
    key_id=bytes.fromhex(os.environ["FIELDSEAL_KEY_ID"]),              # 16 bytes
    tenant_dek=bytes.fromhex(os.environ["FIELDSEAL_DEK"]),             # 32 bytes
    tenant_index_key=bytes.fromhex(os.environ["FIELDSEAL_INDEX_KEY"]), # 32 bytes, not the DEK
)
engine = create_engine("sqlite:///app.db", hide_parameters=True)  # required (FS-S011)
client = install(
    engine, metadata=Base.metadata,
    lockfile=Path(__file__).with_name("fieldseal.lock.json"),  # absolute
    client=dict(key_provider=keys, allowed_suites={0xFF01},
                write_suite=0xFF01, read_mode="strict",
                arm_provisional_suites=True))  # writing refuses without it; see the warning above
```

**5. Use it** like any other model:

```python
# demo.py
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.db import engine
from app.models import Base, Patient

Base.metadata.create_all(engine)
with Session(engine) as session:
    session.add(Patient(email="ada@example.com"))
    session.commit()
    found = session.scalars(select(Patient).where(Patient.email == "ADA@example.com")).one()
    print(found.email)   # ada@example.com
```

The `email` column now holds a binary envelope of 126 bytes, and `email_bidx`
holds a 2-byte index value, not the address.

## Declaring and installing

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

`client=` takes the core's own arguments. `read_mode="strict"`, the default,
refuses a stored value that is not an envelope; `"permissive"` and
`"readonly"` return it as it is, for a migration only, and warn while active.
The client `install()` returns counts those reads in `client.plaintext_reads`,
over all columns together: unlike the Django and Prisma adapters, this one does
not say which column they came from. `metrics=` and `on_warning=` go in the
same dictionary.

## Keys

- **`StaticKeyProvider`** holds one data key and one index key in memory. It is
  for tests and evaluation only.
- **`EnvelopeKeyProvider`** holds data keys wrapped by your key service (KMS).
  You supply the wrapper and a directory of wrapped keys. Keys are unwrapped
  only when the client is **warmed**, never while a statement runs, so a query
  does not wait on the key service, and a key that is not loaded raises
  `KeyUnavailable`. Warm before you serve traffic, and again before the cached
  keys expire: see [*Warm the keys*](#warm-the-keys).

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
| `building` | ⚠️ accepted, not checked: remove `building=True` only once the rows written before have been filled ([*Rows you already have*](#rows-you-already-have); [`PROCEDURE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/tools/backfill/PROCEDURE.md) §13.4). Until then a lookup misses them, with no error |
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
  Python. Counting, grouping and `OR` are the same. So is a mapped attribute
  that counts: a `column_property()` or a `with_expression()` with an aggregate
  or a window in it, on the class or on one loaded beside it. A function the
  adapter does not know, such as `initcap()`, is taken for an aggregate. Leave
  such an attribute out with `defer()` and read it afterwards. One that counts
  the row's own children in a subquery is served.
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

## Rows you already have

### Encrypt them

`fieldseal-sqlalchemy backfill encrypt` encrypts a table's old plaintext and
fills its indexes. It works in small batches, each its own transaction, so it
can be stopped and resumed. It runs on SQLite and PostgreSQL, and needs a
release after 0.5.0.

**1. Add the encrypted column beside the old one,** with its index column, and
deploy an application that writes both. A row an old process writes behind the
command is missed.

**2. Give it an engine.** The command calls a function of yours with the name of
the job, and uses the engine it returns:

```python
# app/backfill.py
from pathlib import Path
from sqlalchemy import create_engine
from fieldseal_sqlalchemy import install
from app.keys import keys
from app.models import Base   # neither module may call install()


def setup(job):
    engine = create_engine("sqlite:///app.db", hide_parameters=True)
    install(engine, metadata=Base.metadata,
            lockfile=Path(__file__).with_name("fieldseal.lock.json"),
            client=dict(key_provider=keys, allowed_suites={0xFF01},
                        write_suite=0xFF01, arm_provisional_suites=True,
                        read_mode="readonly" if job == "verify" else "permissive"))
    return engine
```

The engine is a synchronous one, also where your application uses an
`AsyncEngine`, and has no `schema_translate_map`. With one schema for each
tenant, run the job once for each, on an engine whose `search_path` is that
schema alone, and run `backfill init` on it first. Each schema needs its own
state tables: they know a table by its UUID, which every schema's copy shares, so
in a shared set one schema's run counts as another's. Tables that declare a schema the map replaces cannot be converted
yet ([#641](https://github.com/fieldseal-dev/fieldseal-spec/issues/641)).

**3. Create its three state tables, once, and run it:**

```sh
fieldseal-sqlalchemy backfill init --setup app.backfill:setup
fieldseal-sqlalchemy backfill encrypt patient --setup app.backfill:setup \
    --source email=email_legacy --acknowledge-preexisting-backups
```

It prints a run id, then a report with the count of every outcome. If Alembic
manages your schema, put `fieldseal_sqlalchemy.backfill.state_metadata` beside
your own `MetaData` in `target_metadata`, or autogenerate proposes to drop the
state tables.

| Option | |
|---|---|
| `--columns a,b` | the encrypted columns to cover; all of them by default |
| `--source COLUMN=OLD` | where each column's plaintext is; without it, the column is encrypted in place |
| `--tenant COLUMN` | the column that holds each row's tenant, for a `tenant_bound` column. It has to store what your application binds |
| `--batch-seconds`, `--batch-size` | how long a batch may hold its locks (1 s), and its most rows (200) |
| `--rows-per-second` | the rate limit (200) |
| `--max-failures` | stop after this many failed values (100) |

`backfill resume RUN_ID` goes on with a run that stopped, and is refused if the
declarations changed since. `backfill abandon RUN_ID` gives a run up, so another
can start.

- **Read the report before you use the new column.** `complete` means it reached
  the end of the table. A value it could not convert is left as it was and
  counted as failed, and `fieldseal_backfill_failures` names its row. Until every
  row is done, a lookup misses the others with no error.
- **The copies you already have keep the plaintext:** every backup, replica and
  export made before. That is what `--acknowledge-preexisting-backups` is about.
- **On SQLite a batch locks the whole database;** on PostgreSQL, its rows. A write
  that waits longer than your timeout fails.
- **A value has to be of the encrypted column's type.** Nothing turns text into
  a number or gives a date-time a zone. Where the old column stores one as the
  other, declare it with a `TypeDecorator` that converts it, and the command reads
  through that.
- **In place, only `str` and `bytes` columns, under `permissive`.** On PostgreSQL
  it also asks for `--acknowledge-in-place-conversion`: a cast to `bytea` can
  have changed text before the command sees it
  ([*Migrations with Alembic*](#migrations-with-alembic)).
- **It advances a mapper's `version_id_col`,** so an object loaded before the run
  and flushed after it raises `StaleDataError` instead of undoing the write.
  `onupdate` columns do not change.

### Check what is left

`backfill verify` reads every row and changes nothing. It counts the values that
are encrypted, by key, and those that are not, then decrypts a random sample and
compares it with the old column. Its client has to be `readonly`, as `setup`
above makes it:

```sh
fieldseal-sqlalchemy backfill verify patient --setup app.backfill:setup \
    --source email=email_legacy --gate strict
```

With `--gate strict` it exits 1 unless nothing is left to encrypt and the sample
found no difference. Before you change `read_mode` to `strict`, you need that
result for every encrypted column of every table the client reads, and
`client.plaintext_reads` at zero in every process over a period you choose.

- **Say where each column came from:** `--source COLUMN=OLD`, or
  `--in-place COLUMN` for one encrypted in place or that never held plaintext.
  Without either, a row that was never converted can look like an empty one, and
  the gate does not pass.
- **Without `--gate`,** it exits 1 only when a sampled value does not decrypt or
  differs from the old column. `--sample N` sets how many rows it takes (1,000).
- **To retire an old key,** its count has to be zero in every table and column the
  key covers. Backups can still hold values under it.
- `--columns` and `--tenant` are `encrypt`'s.

### Fill a new index

A new index, or one that replaces another, starts empty for the rows you already
have. `backfill reindex` fills it from the encrypted values and changes nothing
else. For a second index on `patient.email`:

1. Declare it beside the old one, in its own column, under a new `index_id` and
   with `building=True`: every write fills it, and lookups still use the old one.
   Add its column, update the lockfile, and deploy to every process that writes.
2. Fill the rows written before, then check a random sample of them:

   ```sh
   fieldseal-sqlalchemy backfill reindex patient --setup app.backfill:setup \
       --target email=v2
   fieldseal-sqlalchemy backfill reindex patient --setup app.backfill:setup \
       --target email=v2 --check
   ```

3. Run the first command again. When the first run failed no value, the second
   wrote and failed none, and the check found no mismatch, remove
   `building=True` from the new index, delete the old one or mark it
   `building=True`, and deploy.

- **Switch only then.** A row without the new value is missed by a lookup, with no
  error.
- **It fills what is missing and never corrects what is there.** An index that was
  removed and is declared again needs its column emptied first (see
  [*The lockfile*](#the-lockfile)).
- **`--check` looks only at rows that have the new value.** It exits 1 on a
  mismatch, a failure, or when rows are encrypted and none has it yet. A pass
  says nothing about rows not filled, which is what step 3's second run is for.
  `--sample N` sets how many rows it takes (1,000).
- `--tenant`, the limits, `resume` and `abandon` are `encrypt`'s.

### Rotate keys

The command has no `rotate` job yet. Until it does, write each value again
through the adapter, which this loop does. The test suite runs it on PostgreSQL
and SQLite.

```python
import time
from sqlalchemy import bindparam, select, update


def write_back(engine, table, columns, *, where=None, batch=100, after=None):
    """Read each row's values and write them back through the adapter.

    `columns` maps each encrypted column to the column its value comes from:
    itself, or a plaintext column. Returns the number of rows written.
    """
    key = table.c.id                       # a single-column primary key
    write = update(table).where(key == bindparam("pk"))
    done = 0
    while True:
        read = (select(key.label("pk"), *[table.c[source].label(target)
                                          for target, source in columns.items()])
                .order_by(key).limit(batch).with_for_update())
        if after is not None:
            read = read.where(key > after)
        if where is not None:
            read = read.where(where)
        with engine.connect() as conn:
            if engine.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")  # FOR UPDATE does nothing here
            rows = [dict(row) for row in conn.execute(read).mappings()]
            if not rows:
                return done
            conn.execute(write, rows)
            conn.commit()
        after, done = rows[-1]["pk"], done + len(rows)
        print(f"{done} rows written, last key {after}")
        if engine.dialect.name == "sqlite":
            time.sleep(0.25)  # lets a waiting writer in
```

**Move every row to the current data key:**

```python
write_back(engine, patient, {"email": "email"})
```

Know its limits before you use it on a table that matters:

- **Every writer must already use the new key** before it starts. A row an old
  process writes behind it is missed.
- **It keeps no record of progress.** To go on where it stopped, pass the last
  key it printed as `after=`.
- **It proves nothing about old keys.** Before you destroy one, count what is still
  under it ([*Check what is left*](#check-what-is-left)).
- **Keep the lock.** Without it, a write that lands between the read and the
  write is overwritten with the old value, with no error. The rows of a batch
  (on SQLite, the whole database) stay locked until it commits, and an Argon2id
  index costs 10 to 100 ms for each value, so use a smaller `batch` there.
  `BEGIN IMMEDIATE` needs SQLAlchemy's default SQLite transaction settings.
- **One bad value stops it.** A value that does not decrypt, or that the index
  refuses, raises, and its batch is rolled back; the batches before it stay.
- **A `tenant_bound` column is done one tenant at a time,** with the scope and
  the filter together: `with tenant_scope(tenant):` around the call, and
  `patient.c.tenant_id == tenant` in `where=`.
- **With an envelope key provider, warm first** (see [*Warm the keys*](#warm-the-keys)). A key can
  leave the cache during a long run, which then stops with `KeyUnavailable`:
  warm again, and run it again.
- **It is a Core update.** Columns with `onupdate` change on every row, no ORM
  event runs, and a mapper's `version_id_col` does not advance.

Prefer a new column to changing the type of the old one.
[*Migrations with Alembic*](#migrations-with-alembic) says what a changed type
does on PostgreSQL. On SQLite the old values may then not be bytes. In
`permissive` and `readonly` the adapter reads one that is already of the
column's type, so text in a `str` column and an integer in an `int` one, and
refuses the rest by name. What a `Numeric` or a `DateTime` stored on SQLite is
always refused: give those a new column.

## What is built

Encrypted writes and reads through the ORM and Core, equality lookups on a
blind index, the lockfile and the startup checks. A path the adapter cannot
serve is refused with an error; the few it cannot see are under Hazards.
The full list of paths, each with the tests that prove its behaviour, is in
[`REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/adapters/sqlalchemy/REFERENCE.md).

The backfill command encrypts old rows, fills new indexes and verifies the result.
Not built: its `rotate` and `clear` jobs ([`docs/31`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/31-adapter-sqlalchemy.md) §12).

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
- **Raw SQL is not encrypted: `connection.exec_driver_sql()`, an untyped
  `text()` and `literal_column()` cannot be intercepted**: they store what they are given,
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

## Limitations

The specification requires every implementation to state these. *Hazards*
above has the ones that come from SQLAlchemy.

- **No protection against a compromised application process.** The keys are in
  that process, so anything the application can read, an attacker inside it can
  read.
- **Logs and caches can hold sensitive data.** A lookup sends the index value
  as a query parameter, so database query logs, slow-query logs and replication
  logs record it. The identity map and any result cache hold plaintext.
- **Storage overhead.** Each encrypted value carries 111 bytes of overhead: a
  9-byte value becomes 120 bytes. Across a 20-column, 100-million-row table the
  overhead alone is about 220 GB, before the index columns.
- **Argon2id costs 10 to 100 ms per query term,** and the same on every write
  that derives an index value. It is a security property, not a tuning option.
- **The key service is a hard dependency in the read path.** With
  `EnvelopeKeyProvider`, a KMS outage means `KeyUnavailable` for every key not
  already in the cache.
- **The key cache holds plaintext keys in memory,** exposed to memory dumps,
  core files and swap. Evicted keys are overwritten, but Python copies `bytes`
  freely and cannot lock memory, so this narrows the exposure rather than
  closing it.
- **Equality is the normalizer's.** A lookup matches values that are equal
  after Unicode normalization and case folding, not only identical strings.
- **No row binding.** A value is bound to its table, its column and, where
  declared, its tenant, but not to its row, so someone with database write
  access can swap encrypted values between rows of the same column.
- **No async key lookup inside a query** (level L4): keys are loaded by warming
  the client, never while a statement runs.
- **The backfill command does not rotate keys yet** ([*Rows you already have*](#rows-you-already-have)).

## Learn more

- [Adapter design](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/31-adapter-sqlalchemy.md)
  and the [specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md).
- [Reviewer brief](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/16-reviewer-brief.md):
  if you can review the cryptographic design, this is where to start.
- Bugs and interoperability problems:
  [issues](https://github.com/fieldseal-dev/fieldseal-spec/issues).
  Suspected vulnerabilities:
  [`SECURITY.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/SECURITY.md),
  not a public issue.

## Develop

From a checkout of the repository, in `adapters/sqlalchemy`:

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
