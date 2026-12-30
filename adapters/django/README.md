# fieldseal-django

Encrypt Django model fields at rest, and keep looking rows up by them.

> **Experimental release: not independently reviewed, not for production data.**
> The cryptographic design this package implements has not been reviewed by
> anyone outside the project. It is pre-1.0: the stored format may change
> before 1.0, and data written with it now may have to be re-encrypted if
> review changes a construction. Writing refuses until you explicitly arm
> provisional use (spec §4.8). This release is for evaluation and feedback;
> the terms it is published under are in [PRD §8](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/01-prd.md#8-scope-and-phasing).

`fieldseal-django` encrypts the model fields you choose inside your application,
before they reach the database, and decrypts them when you read them back. The
database, its backups and its replicas hold only ciphertext. A blind index keeps
`filter(email=...)` working on an encrypted column.

It is the Django adapter for [Fieldseal](https://fieldseal.dev), an open
specification for field-level encryption. What this package writes, any
conformant implementation can read, including the
[TypeScript core](https://www.npmjs.com/package/@fieldseal/core) and the
[Prisma adapter](https://www.npmjs.com/package/@fieldseal/prisma).

## Features

- **Transparent.** `save()`, `create()`, `bulk_create()`, `bulk_update()` and
  `update()` encrypt; reads, `values()` and `raw()` results decrypt. Your model
  code and forms keep working with plain values.
- **Equality search on encrypted columns.** `filter(email=...)` and `__in` go
  through a blind index. The index is deliberately lossy, so every candidate row
  is decrypted and re-checked before you get it: you never see a false match.
- **Refuses what it cannot answer.** Ordering, ranges, `startswith`, aggregates
  and `exclude()` over an encrypted column raise an error instead of returning
  a plausible wrong answer.
- **Eight value types**: text, bytes, integers, decimals, floats, booleans,
  dates and datetimes, stored exactly as the Prisma adapter stores them.
- **Tenant binding.** A row encrypted for one tenant cannot be decrypted as
  another tenant's, even by the same application.
- **No cryptography of its own.** Every cipher, key derivation and random draw
  lives in the [`fieldseal`](https://pypi.org/project/fieldseal/) core, which
  is AES-256-GCM with key commitment and a fresh derived key for every write.

## Requirements

Python 3.12 or later, and Django 5.2 or later. CI runs the test suite on
PostgreSQL and SQLite.

## Install

```sh
pip install fieldseal-django
```

This also installs the `fieldseal` core and `argon2-cffi`, which the default
blind index needs.

## Quickstart

**1. Create evaluation keys and add the app.** This example uses static keys
from environment variables, which is fine for evaluation and wrong for anything
else (see *Keys* below). Every `manage.py` command needs them, so set them
first:

```sh
export FIELDSEAL_KEY_ID=$(python -c "import secrets; print(secrets.token_hex(16))")
export FIELDSEAL_DEK=$(python -c "import secrets; print(secrets.token_hex(32))")
export FIELDSEAL_INDEX_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
```

Keep them: data written under one set of keys cannot be read under another.

```python
# settings.py
import os
from fieldseal.keyprovider import StaticKeyProvider

INSTALLED_APPS = [
    # ...
    "fieldseal_django",
    "patients",
]

def fieldseal_keys():
    return StaticKeyProvider(
        key_id=bytes.fromhex(os.environ["FIELDSEAL_KEY_ID"]),              # 16 bytes
        tenant_dek=bytes.fromhex(os.environ["FIELDSEAL_DEK"]),             # 32 bytes
        tenant_index_key=bytes.fromhex(os.environ["FIELDSEAL_INDEX_KEY"]), # 32 bytes, not the DEK
    )

FIELDSEAL = {
    "KEY_PROVIDER": fieldseal_keys,
    "ALLOWED_SUITES": {0xFF01},
    "WRITE_SUITE": 0xFF01,
    "ARM_PROVISIONAL_SUITES": True,   # writing refuses without it; see the warning above
}
```

**2. Get identifiers for your table and columns.** Each encrypted table and
column needs a UUID that never changes:

```sh
python manage.py fieldseal_gen_uuids --count 3
```

**3. Declare the encrypted fields**, pasting in the UUIDs:

```python
# patients/models.py
from django.db import models
from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta

class Patient(models.Model):
    name = Encrypted(
        models.CharField(max_length=200),
        column_uuid="6f1d8a52-3b7e-4c0a-9e21-5d4c7b8a9f10",
    )
    email = Encrypted(
        models.EmailField(),
        column_uuid="0c9e4b7a-2d15-4f6e-8a3b-1e7d5c9f2a64",
        index=BlindIndex(suite_id=0xFF01, projected_population=100_000),   # makes it searchable
    )
    email_bidx = Encrypted.index_column("email")          # must come after `email`

    fieldseal = FieldsealMeta(table_uuid="a3e1f7c2-5b94-4d08-b6e3-9f2a7c1d4e85")
```

**4. Migrate and use it** like any other model:

```sh
python manage.py makemigrations patients && python manage.py migrate
```

```python
Patient.objects.create(name="Ada Lovelace", email="ada@example.com")

Patient.objects.get(email="ADA@example.com").name   # 'Ada Lovelace'
Patient.objects.filter(email__in=["ada@example.com", "grace@example.com"])

Patient.objects.filter(email__startswith="ada")     # raises FieldsealNotSupported
```

The `name` column now holds a binary envelope of 123 bytes, and
`email_bidx` holds a 2-byte index value, not the address.

## Declaring columns

`Encrypted(inner_field, *, column_uuid, index=None, tenant_bound=None,
storage="binary")` wraps an ordinary Django field. The inner field keeps its
validation and form behaviour and decides the value type.

- **`column_uuid`** (required): the column's identifier; see below.
- **`index`**: a `BlindIndex(...)` to make the column searchable by equality
  (see *Blind indexes* below), or `None` (the default) for a column you only
  read and write.
- **`tenant_bound`**: `None` (the default) follows the model's
  `FieldsealMeta(tenant_bound=...)`; `True` or `False` overrides it for this
  column. See *Tenant binding* below.
- **`storage`**: `"binary"` (the default) stores the envelope in a
  `BinaryField`. `"base64"` stores it as text in a `TextField`, for databases
  that cannot hold binary, and costs a third more space.

**The UUIDs are part of the key derivation.** Never change one once a row has
been written, and never derive one from a model or field name: either makes
every existing row in that column unreadable. Startup fails (system check
`fieldseal.E004`) if a model declares an encrypted column without a
`FieldsealMeta`.

**Supported inner fields.** `CharField`, `TextField` and their subclasses
(`EmailField`, `SlugField`, `URLField`, …), `BinaryField`, the `IntegerField`
family, `DecimalField`, `FloatField`, `BooleanField`, `DateField` and
`DateTimeField`. Any other field is refused when the model is declared,
including `UUIDField`, `JSONField`, `TimeField` and `DurationField`; store
those as a `CharField` holding a format your application owns. Three details
follow from storing one canonical form per value:

- `Decimal("1.50")` is read back as `Decimal("1.5")`, which is what lets
  `filter(amount=Decimal("1.50"))` find it.
- A naive `datetime` is refused on write. Datetimes are read back as aware UTC.
- A stored value that is not in canonical form raises on read rather than
  being coerced.

### Encrypting an existing column

Changing a plain field to `Encrypted(...)` makes `makemigrations` write an
`AlterField`. The existing values stay plaintext until the backfill
(`manage.py fieldseal_backfill`) encrypts them, and the migration itself must
not change them.

**On PostgreSQL, replace that `AlterField` for a `binary` column.** Django
converts the column to `bytea` with a `::bytea` cast, which decodes
backslash escapes and a leading `\x` as `bytea` input: `a\101b` would be
stored as `aAb` with no error. `migrate` refuses such a migration before
running any SQL. For a `CharField` or `TextField` (or a subclass), use
`ConvertToEncrypted` with the same arguments; it stores each value's UTF-8
bytes:

```python
import fieldseal_django.operations

operations = [
    fieldseal_django.operations.ConvertToEncrypted(
        model_name="patient",
        name="email",
        field=fieldseal_django.fields.Encrypted(
            models.EmailField(max_length=254), column_uuid="..."),
    ),
]
```

Any other inner field has no in-place route on PostgreSQL: add the
encrypted column beside the plaintext one and backfill from it
(`--source FIELD=LEGACY_FIELD`). The exception is a `BinaryField`, whose
column is `bytea` already, so its `AlterField` needs no conversion. A
`BinaryField` changed into `storage="base64"` is refused: Django would write
the bytes as hex text. On SQLite the plain `AlterField` is fine.

The refusal also applies to migrations written before this release, and on a
fresh database too, test databases included: edit such a migration to use
`ConvertToEncrypted`. `sqlmigrate` is not checked, so do not apply its
output for a plain `AlterField` by hand. Nor is a cast done outside an
`AlterField`: a `RunPython` that calls `schema_editor.alter_field`, a
third-party operation, or `MigrationExecutor.migrate()` called directly.

`migrate` refuses a migration that takes a column out of `Encrypted`, on
every backend: an `AlterField` from `Encrypted(...)` to a plain field (often
an `Encrypted` wrapper lost in a refactor, then `makemigrations`), and
unapplying one into `Encrypted`, `ConvertToEncrypted` included. Nothing
decrypts the column, so reads would return each envelope as the value and
writes would store plaintext beside them. Rolling back a conversion is
refused too, even when nothing has been encrypted yet, because `migrate`
cannot see the rows. If the column holds no envelope, or you decrypted its
values some other way, record the change in a `SeparateDatabaseAndState`
whose `state_operations` carry it, with any column change your database
needs as `RunSQL` in its `database_operations` (#319).

## Blind indexes

A blind index is what makes an encrypted column searchable. Next to the
encrypted column, the adapter stores a short keyed hash of each value in the
`_bidx` column. `filter(email=v)` hashes `v` the same way and looks for
matching hashes. The hash is deliberately truncated, so unrelated values share
hashes: the database returns a few extra rows, and the adapter decrypts every
candidate and drops the ones that do not match before you see them. On a
tenant-bound column, a lookup also needs your own tenant filter: see
[*Filter every lookup by tenant*](#filter-every-lookup-by-tenant).

The options decide what counts as a match, how hard the hashes are to attack,
and how much the index reveals. Choose them before the first write: changing
`suite_id`, `idf`, `time_cost`, `memory_kib`, `normalize`, `truncate_bits` or
`index_id` later changes every stored hash, so the index has to be rebuilt.

```python
email = Encrypted(
    models.EmailField(),
    column_uuid="0c9e4b7a-2d15-4f6e-8a3b-1e7d5c9f2a64",
    index=BlindIndex(
        suite_id=0xFF01,                # required: the suite this index is declared under
        projected_population=100_000,   # required
        idf="argon2id",                 # the defaults, spelled out
        normalize="nfc-casefold-v1",
        truncate_bits=15,
    ),
)
email_bidx = Encrypted.index_column("email")
```

| Option | Default | Accepted values |
|---|---|---|
| `suite_id` | none: **required** | a registered suite identifier, such as `0xFF01` |
| `projected_population` | none: **required** | an integer, at least 16 |
| `normalize` | `"nfc-casefold-v1"` | `"nfc-casefold-v1"`, `"identity"`, `"digits-only-v1"` |
| `idf` | `"argon2id"` | `"argon2id"`, `"hmac-sha512"` |
| `time_cost` | `3` | an integer, at least 3 (Argon2id only) |
| `memory_kib` | `32768` (32 MiB) | an integer, at least 32768 (Argon2id only) |
| `truncate_bits` | `15` | an integer in the range set by `projected_population` |
| `skewed` | `False` | `True`, `False` |
| `cardinality_override` | `None` | `Override(reason=..., approved_by=..., date=...)` |
| `on_unindexable` | `"refuse"` | `"refuse"`, `"bucket"` |
| `unindexable_override` | `None` | `Override(...)`, required for `"bucket"` |
| `index_id` | `"exact"` | 1–32 lowercase letters, digits and hyphens |

### `suite_id`

The cipher suite the index is declared under (spec §7.2). It is required, and
the adapter never takes it from `WRITE_SUITE` or completes it from anything
else: leaving it out, or passing a value the core does not accept (a
non-integer, an unregistered suite), fails `manage.py check` with
`fieldseal.E003`, naming the model field. A project that skips the checks is
refused the same way the first time the client is built.

An index value carries no header, so nothing stored says which suite produced
it. That is why the suite is a declaration rather than a setting. It is fixed
for the life of the index (spec §7.8): changing it, like changing `idf` or
`truncate_bits`, makes a new index that has to be rebuilt. Changing
`WRITE_SUITE` no longer affects any blind index; it changes only the suite new
envelopes are written under. The declared suite need not be the write suite
and need not appear in `ALLOWED_SUITES`.

**Upgrading.** Every `BlindIndex(...)` on a model must now add `suite_id=`, or
startup fails with `fieldseal.E003`. Declare the suite the index was written
under, which for a deployment that has not changed `WRITE_SUITE` is the one in
your settings: stored index bytes are then unchanged and nothing needs
rebuilding. Migrations you have already generated keep loading as they are:
a `BlindIndex(...)` serialized without a suite reads as "not stated", which is
refused on a model and harmless in a historical migration. The next
`makemigrations` writes an `AlterField` that records the suite. It changes no
column, so it runs no SQL on PostgreSQL or SQLite, the backends measured (#283;
before that, SQLite rebuilt the table for it).
If you supply your own `CLIENT`, `fieldseal.E006` compares the declared suite
too.

### `projected_population`

How many *distinct* values you expect the column to hold, not how many rows.
It sets the allowed range for `truncate_bits`, and it gates the index: a
column with fewer than 1,024 distinct values is refused unless you record a
`cardinality_override`, because an index over so few values reveals too much
about which rows are equal.

### `normalize`

How a value is prepared before hashing. Lookups match whatever the normalizer
makes equal:

- `"nfc-casefold-v1"`: Unicode-normalized and case-folded, so
  `Ada@Example.com` matches `ada@example.com`, and `é` matches `e` plus a
  combining accent. Right for emails, usernames and names.
- `"identity"`: the exact value, so matching is case-sensitive. Right for
  codes and identifiers where case matters.
- `"digits-only-v1"`: keeps only the digits 0–9, so `+1 (555) 010-0199`
  matches `15550100199`. Right for phone numbers and similar identifiers.

### `idf`, `time_cost` and `memory_kib`

The index function, and its cost:

- `"argon2id"`: deliberately slow (10–100 ms per value), so someone holding
  the database cannot cheaply try every likely value. Use it for anything
  guessable: emails, phone numbers, national IDs, birth dates.
- `"hmac-sha512"`: microseconds. Only for high-entropy values nobody could
  enumerate, such as random tokens.

`time_cost` (passes) and `memory_kib` set the Argon2id cost. The defaults are
the minimum the specification allows; you can raise either per column, not
lower it. They are refused with `"hmac-sha512"`.

### `truncate_bits`

How many bits of each hash are kept. Fewer bits mean more unrelated values
share a hash: the index reveals less, and each lookup fetches more extra rows
to re-check. The value must satisfy 2 ≤ P / 2<sup>b</sup> < √P, where P is
`projected_population`:

| Distinct values | Allowed `truncate_bits` |
|---|---|
| 5,000 | 7–11 |
| 100,000 | 9–15 |
| 1,000,000 | 10–18 |

The default, 15, fits from 65,536 to about a billion distinct values. A value
outside the range is refused at startup.

### `skewed` and `cardinality_override`

Set `skewed=True` if a few values dominate the column, for example when most
rows share one value. A skewed column is gated like one with fewer than 1,024
distinct values. To index a gated column anyway, pass
`cardinality_override=Override(reason=..., approved_by=..., date=...)`
(`from fieldseal_django import Override`). It records who accepted the risk,
and it is refused with any field left empty.

### `on_unindexable`

For a value containing a character the pinned Unicode version does not
define, which `"nfc-casefold-v1"` cannot hash:

- `"refuse"`: the value fails validation. Right for a login email, where such
  a character usually means something upstream is broken.
- `"bucket"`: the row saves under a reserved hash shared by all such rows in
  the column, and the re-check keeps lookups correct. Right for names, where
  rare characters are legitimate. Needs
  `unindexable_override=Override(...)`, and only applies with
  `"nfc-casefold-v1"`.

### `index_id`

The index's name. It is part of the index key, so changing it means
rebuilding the index, and another implementation that searches this column,
such as a TypeScript service, must use the same value. The default is fine for
most columns.

### `building`

Indexes being rebuilt beside the serving one (spec §7.8). Every write fills
them; no lookup reads them. Each needs its own `index_id` and its own column:

```python
email = Encrypted(
    models.EmailField(), column_uuid="…",
    index=BlindIndex(suite_id=0xFF01, index_id="exact", ...),
    building=[BlindIndex(suite_id=0xFF01, index_id="exact2", ...)],
)
email_bidx = Encrypted.index_column("email", index_id="exact")
email_bidx2 = Encrypted.index_column("email", index_id="exact2")
```

An index column that states no `index_id` stores the serving index. When the
new index is complete, move it into `index=` (the switch); state `index_id` on
every index column first, or `migrate` refuses the switch. Rows written
before the new index was declared are filled by `manage.py fieldseal_backfill
reindex APP.Model --target FIELD=INDEX_ID`
([#328](https://github.com/fieldseal-dev/fieldseal-spec/issues/328); see
`REFERENCE.md`), and the switch waits for the four conditions of
`tools/backfill/PROCEDURE.md` §13.4, which every `reindex` run prints.
Changing an index's declaration in place is refused by `migrate`, and the
message names this route.

A first index over a column that already holds rows takes the same route, and
so does an index you removed and want back: rows written without it have no
index value, so a lookup would miss them. `migrate` refuses to put either
straight into `index=` when the column holds values. To bring an index back,
drop its column too, so that it starts empty.

## Settings

| Key | Required | Meaning |
|---|---|---|
| `KEY_PROVIDER` | yes, without `CLIENT` | A `KeyProvider`, or a callable returning one. |
| `ALLOWED_SUITES` | yes, without `CLIENT` | The cipher suites this deployment accepts. `{0xFF01}` is the only one implemented. |
| `WRITE_SUITE` | yes, without `CLIENT` | The suite new values are written under: `0xFF01`. It does not affect blind indexes, which are derived under the `suite_id` each `BlindIndex` declares. |
| `ARM_PROVISIONAL_SUITES` | to write, without `CLIENT` | `True` to allow writing under a provisional suite. Setting `FIELDSEAL_ARM_PROVISIONAL_SUITES=1` in the environment does the same. Reading never needs it. |
| `READ_MODE` | no | `"strict"` (default), `"permissive"` or `"readonly"`. The last two are for migrating existing plaintext columns, warn while active, and count each plaintext read per model and field (`fieldseal_django.signals`; see `REFERENCE.md`). `python manage.py fieldseal_backfill` encrypts an existing table's plaintext in resumable, rate-limited batches; see `REFERENCE.md` and `tools/backfill/PROCEDURE.md` for what it does and does not cover. |
| `WARM_ON_READY` | no | Load keys at startup; see *Keys* below. |
| `WARM_TENANTS` | no | The tenants to load keys for when warming. |
| `ON_WARNING` | no | A callable that receives each of the core's warnings (a `FieldsealWarning`: the `StaticKeyProvider` one, and `permissive`/`readonly`'s) instead of `warnings.warn`. A handler that raises makes the warning a hard failure when the client is built. |
| `METRICS` | no | An object with `plaintext_read()` and/or `decrypt_error(code)`, called by the core. `plaintext_read()` counts the same reads as the `plaintext_read` signal, without the model and field; see `REFERENCE.md`. |
| `CLIENT` | no | A `fieldseal.Fieldseal` client you built yourself, instead of the one the adapter builds from your models. It cannot be combined with `KEY_PROVIDER`, `READ_MODE`, `ALLOWED_SUITES`, `WRITE_SUITE`, `ARM_PROVISIONAL_SUITES`, `ON_WARNING` or `METRICS`, which configure the client the adapter builds and would change nothing: pass them to the client you build. `WARM_ON_READY` and `WARM_TENANTS` still apply. |

An unknown key raises at startup, so a typo cannot silently change nothing.

**Upgrading (#322).** With `CLIENT` set, the keys it cannot be combined with
used to be accepted and ignored. They are now refused, even when a value
equals the default (`"READ_MODE": "strict"`, `"ARM_PROVISIONAL_SUITES":
False`): `manage.py check` reports `fieldseal.E007`, and the first use of an
encrypted field raises. Remove them from `FIELDSEAL` and give the same values
to the `Fieldseal(...)` your `CLIENT` builds. A `CLIENT` callable that read
its key provider from `FIELDSEAL["KEY_PROVIDER"]` should take it from a
setting or module of its own.

## Keys

The core offers two key providers in Python:

- **`StaticKeyProvider`**: one data key and one index key held in memory. For
  tests and evaluation only.
- **`EnvelopeKeyProvider`**: data keys stored wrapped by your KMS. You supply
  a wrapper with an async `unwrap` method and a directory of wrapped keys. Keys
  are unwrapped only when the cache is **warmed**, never while serving a query,
  so a query never waits on the KMS.

With `EnvelopeKeyProvider`, a cold cache means every read fails with
`KEY_UNAVAILABLE`. Run `python manage.py fieldseal_warm` before serving
traffic, or set `WARM_ON_READY = True`. Warming at startup is off by default
because `ready()` also runs for `makemigrations`, `shell` and tests. If your
server loads the application before forking workers (gunicorn's `--preload`),
warm in each worker instead, so the warmed keys are not copied into all of them.

## Tenant binding

Set `FieldsealMeta(table_uuid=..., tenant_bound=True)`, and keep the tenant in
a plaintext column of your own, which lookups filter on:

```python
class Patient(models.Model):
    tenant_id = models.CharField(max_length=50, db_index=True)
    ...                                                   # as in the Quickstart
    fieldseal = FieldsealMeta(table_uuid="…", tenant_bound=True)
```

Then write and read inside a tenant scope:

```python
from fieldseal_django import tenant_scope

tenant = "tenant-a"
with tenant_scope(tenant):
    Patient.objects.create(tenant_id=tenant, name="Ada Lovelace", email="ada@example.com")
```

A write to a tenant-bound column with no tenant set is refused. A row written
for one tenant fails to decrypt under another: the binding is cryptographic,
not a filter.

### Filter every lookup by tenant

**When you look up a tenant-bound column, filter on your own tenant column in
the same query.** Here it is the `tenant_id` above:

```python
with tenant_scope(tenant):
    Patient.objects.get(email="ada@example.com", tenant_id=tenant)
```

Index values are short on purpose, so another tenant's row can have the same
one by chance. The database returns that row too, it cannot be decrypted under
the tenant in scope, and the whole query raises, even when the tenant's own row
is there. It happens more often as the other tenants' rows grow: with 20,000 of
them at `truncate_bits=15`, 132 of 300 lookups failed without the filter and
none with it. A lookup for a value nobody has fails as often.

A row loaded with the matched one, by `select_related` or `prefetch_related`,
fails the same way when it is another tenant's. If its table has a tenant-bound
column, filter that table too, as in `filter(patient__tenant_id=tenant)` or the
queryset of a `Prefetch`.

The error is `CommitmentInvalid`, or `KeyUnavailable` when the key provider has
not loaded the other tenant's keys. Its message says to check for the filter
first, and what else it can be when the filter is there: a damaged row, or a
key of your own tenant that is not available. Two cases raise the same error
without that hint:

- A row loaded by `prefetch_related`, except under `iterator()`.
- A lookup inside another query, as in
  `filter(pk__in=Patient.objects.filter(email=v).candidates())`. The filter
  belongs in the inner lookup.

The adapter cannot add the filter, because it does not know which column holds
your tenant. It does not skip the row either, because a damaged row can fail
the same way, and would then read as "not found".

**A read of `.candidates()` needs the filter even more.** It returns every row
whose index value matches, and without the filter that includes other tenants'
rows. Reading the encrypted column of such a row raises, but `count()`,
`exists()` and a query that does not read the column have nothing to decrypt, so
they include another tenant's rows with no error.

**`.candidates()` does not write**, since 0.5.0. `update()`, `delete()`,
`bulk_update()` and `update_or_create()` raise `FieldsealNotSupported` when a
filter on an encrypted column under `.candidates()` picks the rows, also when
that queryset is inside another one, as in
`Visit.objects.filter(patient__in=qs.candidates()).delete()`. Up to 0.4.1 they
ran, and changed or deleted rows that only share the index value, another
tenant's among them. Read the checked rows and write by primary key:

```python
with tenant_scope(tenant):
    found = Patient.objects.filter(email="ada@example.com", tenant_id=tenant)
    Patient.objects.filter(pk__in=[p.pk for p in found]).delete()
```

For requests, subclass `TenantMiddleware` to return each request's tenant, and
list it before any middleware that touches a tenant-bound column:

```python
# myapp/middleware.py
from fieldseal_django.middleware import TenantMiddleware

class RequestTenant(TenantMiddleware):
    def tenant_for(self, request):
        return str(request.tenant.pk)   # the same rendering everywhere

# settings.py
MIDDLEWARE = ["myapp.middleware.RequestTenant", ...]
```

Each request then runs inside `tenant_scope(...)`, and whatever it bound is
undone when it ends. On the async path `tenant_for` runs in a thread, so a
lookup that reads the database (`request.user`) works under ASGI too;
overriding `atenant_for` with an awaiting lookup (`await request.auser()`) is
optional and only saves that thread hop. A streaming response's body
is produced after the request's scope has ended, so read tenant-bound columns
in the view, not in the body's generator. Management commands, Celery tasks
and shell sessions run outside any request, so they need their own
`tenant_scope(...)`.

**`set_tenant` is deprecated; use `tenant_scope`.** `set_tenant` binds the
tenant until its token is reset. A server that runs requests one after another
on one thread (wsgiref, gunicorn `sync` and `gthread`, waitress) runs them in
that thread's context, so a tenant one request set and never reset is still
set in the next, and a request that sets none is served under it instead of
refused, its rows encrypted under the other tenant's key
([#475](https://github.com/fieldseal-dev/fieldseal-spec/issues/475)). It still
works, and warns with `DeprecationWarning`; it will be removed in a later
release. Replace each call with a `tenant_scope(...)` block around the work, or
for requests with a `TenantMiddleware` subclass as above. Until then, a
`set_tenant` inside a request under `TenantMiddleware` is undone when the
request ends; anywhere else, reset its token in a `finally`.

**Tenant identifiers are at most 4,096 bytes** (spec §6.1). The core refuses a
longer one with `CONTEXT_LENGTH_EXCEEDED` on every read and write, before any
key is fetched. UUIDs, integers, slugs and tenant paths are far below that. If
your natural tenant identifier can be longer, bind a stable, collision-resistant
surrogate instead, such as its SHA-256 digest (32 bytes), and use the same
surrogate everywhere the tenant is set, because a value written under one
identifier only decrypts under the same one.

### Shredding a tenant

Destroying a tenant's keys makes its envelopes unreadable, but its blind-index
values stay in the table, and an equality lookup can still find its rows.
`manage.py fieldseal_backfill clear` sets those index values to NULL. It
never touches an envelope. The job needs the tenant stored in a column of each
row, here a model field named `tenant_id`:

```sh
python manage.py fieldseal_backfill clear patients.Patient \
    --tenant tenant_id --scope tenant-a --acknowledge-lookups-end
python manage.py fieldseal_backfill clear patients.Patient \
    --tenant tenant_id --scope tenant-a --check
```

`--tenant` names that field. A tenant that is not in the row (a schema or a
database per tenant, or one known only to `tenant_scope()`) cannot be cleared
this way. `--scope-hex` gives a binary tenant, and `--all-rows` is for a table
with no tenant-bound column. `--check` writes nothing and exits non-zero while
the tenant's rows still hold an index value or a value that is not an
envelope. The shred is complete when the keys are destroyed and a check,
started after that and after the last `clear` run, reports its gate for every
model the tenant has rows in
([`tools/backfill/PROCEDURE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/tools/backfill/PROCEDURE.md)
§14). The job clears the index columns this adapter declares and nothing else:
backups, snapshots, replicas and exports keep the values they hold.

### Rotating to a new key

Once the key provider serves a new key version, values written before it stay
under the old one until something writes them again. `manage.py
fieldseal_backfill rotate` re-encrypts each one that is not under the
client's write suite and current key, and leaves the rest as they are:

```sh
python manage.py fieldseal_backfill rotate patients.Patient --tenant tenant_id
```

`--tenant` is needed when a column is tenant-bound, as for `clear`. The run
is resumable (`resume RUN_ID`), rate-limited, and changes no blind index. A
value that is not an envelope is counted and left alone. The run is not
proof that the old key is unused: an old key version may be destroyed only
when a census shows no envelope under it, in every table and column the key
covers. `verify` gives that census, one table per run, as `current` values by
`(suite_id, key_id)`:

```sh
python manage.py fieldseal_backfill verify patients.Patient --in-place email --tenant tenant_id
```

State each column's shape, `--in-place FIELD` or `--source FIELD=LEGACY_FIELD`:
with neither, `verify --gate strict` reports the strict switch as not
determinable for that column (`docs/12` §7).

## Querying encrypted columns

| Works | Refused |
|---|---|
| `filter(field=v)`, `filter(field__in=[...])` | `startswith`, `contains`, `gt`/`lt`, `range`, `regex`, `iexact` |
| `get()`, `first()`, `last()`, `count()`, `exists()`, `iterator()` | `order_by()`, `earliest()`, `latest()` on the column |
| `filter(field=None)`, `__isnull` | `exclude()`, `~Q` and `XOR` over the column |
| Reading the column after filtering on another one | Slicing and pagination of a query filtered on the column |
| `.candidates()`: the raw candidate rows, unchecked | `aggregate()`, `Min`, `Sum`, `distinct` and grouping on the column |
| | `update()` and `delete()` on a query filtered on the column, with `.candidates()` too |
| | Lookup expressions passed positionally, such as `filter(Exact(F("field"), v))`; use `filter(field=v)` |
| | Filtering, ordering or grouping through an `annotate()` or `alias()` name for the column |
| | `distinct("other_field")` on a query filtered on the column |
| | `Window(...)` on a query filtered on the column, in `annotate()`, `alias()` or `order_by()` |
| `qs & other`: both sides' filters are re-checked | `qs \| other` and `qs ^ other` when either side filters on the column |

The database cannot compare, order or group encrypted values, so a query that
asks it to raises, on every model that can reach the column and not only on its
own: with a foreign key to `Patient`,
`Referral.objects.annotate(e=Cast("patient__email", TextField())).exclude(e=v)`
raises too, for reads, `update()` and `delete()`. Fetch the rows, compare the
decrypted values in Python, and act on the primary keys. Returning the column
from another model (`values("patient__email")`, `select_related("patient")`)
works, and so does `distinct()` or a group that names the related row as well,
`values("patient", "patient__email").distinct()`. One shape is not seen: a
subquery built from `Model._base_manager`, or from a model with no encrypted
column, that returns the column to an outer expression.

Counts, `exists()` and `get()` answer for the verified rows, not the
candidates. Slicing is refused because the database would apply `LIMIT` before
the re-check; to paginate, fetch the verified rows and page through them in
Python. If you need the unchecked candidates, `.candidates()` returns them and
says so; it does not lift the refusals on negation, ordering, `update()` or
`delete()`. With no filter on an encrypted column it changes nothing, so a write
runs as usual. Rows and primary keys you read from `.candidates()` are not
checked either, and a write by them runs: `obj.save()`, `obj.delete()`, and a
related manager's `set(qs.candidates())` and `add(*qs.candidates())`. Read the
checked rows for those.

On a model that has no encrypted column, `update()`, `bulk_update()` and
`delete()` still ran in two places in 0.5.0, and are refused since. One is a
django-cte `CTE()` that holds `.candidates()` rows and is joined to such a
model, as in
`with_cte(cte, select=cte.join(Note, patient_id=cte.col.pk)).delete()`. The
other is a sliced or grouped subquery of such a model with an expression over
`.candidates()` in its `order_by()`, as in
`Note.objects.filter(pk__in=Note.objects.order_by(Exists(...))
.values("pk")[:1]).delete()`. Nothing is written, but these two are found only
while the statement is built, so inside an `atomic()` block the error can leave
the block unusable, as a database error does. Build the CTE from the verified
primary keys, and order by the verified rows.

`update_or_create()` on such a model, as in
`Referral.objects.filter(patient__in=qs.candidates()).update_or_create(...)`, and
on a plain Django `QuerySet` given the `query`, also ran in 0.5.0 and is refused
since. That one leaves the block usable.

`qs | other` is refused because a row may be there only for the other side, so
the re-check cannot decide it. For several values of one column use
`filter(field__in=[a, b])`; otherwise fetch the verified rows and combine their
primary keys, `other | Model.objects.filter(pk__in=[o.pk for o in qs])`.
Starting from `Model.objects.none()` is fine. `.candidates()` on one side of
`&` leaves the other side's re-check on.

`qs.query = other.query`, the way Django documents restoring a pickled query,
keeps the re-check when `qs` comes from the model's own manager. A plain Django
`QuerySet`, such as `Model._base_manager.all()`, cannot re-check and raises
instead. So does a condition on the column put straight on the `Query`
(`qs.query.add_q(...)`). A query, unlike a queryset, that was pickled by
version 0.4.0 or earlier with a filter on the column has to be built again.

A query filtered on the column cannot go inside a common table expression
(django-cte's `CTE(qs)`): the database would answer from the unchecked rows, so
it raises. Filter the queryset around the CTE instead, or build the CTE from the
verified primary keys, `CTE(Model.objects.filter(pk__in=[o.pk for o in qs]))`.

Clear caches that hold pickled querysets or queries when you upgrade from 0.4.0
or roll back to it. A queryset cached by 0.4.0 keeps the rows it was cached
with, so one built with `&`, `|` or `^` still returns unchecked or missing rows.
It raises if it runs again, unless one side was `.candidates()`: then it stays
unchecked, and only `update()` and `delete()` raise. And 0.4.0 cannot load a
query that a later version pickled: from 0.4.1 one that filters on the column,
from 0.5.0 any query of the model. It raises `AttributeError` naming
`_VerifiedQuery`. Rows cached without `prefetch_related()` are not affected.

Clear them again when you upgrade from 0.4.1 to 0.5.0, or roll back to it. A
plain Django `QuerySet` given a `.candidates()` query that 0.4.1 or earlier
pickled still updates and deletes the unchecked rows. After a rollback, 0.4.1
updates and deletes them again. It cannot load a plain `QuerySet`'s query that
0.5.0 pickled with a `.candidates()` queryset inside: it raises `AttributeError`
naming `_UncheckedQuery`.

On a model with an encrypted column, `exclude(pk__in=...)`, `difference()` and
`Exists()` refuse a queryset that holds `.candidates()` rows at any depth, not
only directly. `^` does too. That includes a queryset that only sorts a slice,
groups or joins (`FilteredRelation`) by them, and one that an expression
negates, as in `annotate(rest=Case(When(~Q(pk__in=...), ...)))` or
`aggregate(n=Count("pk", filter=~Q(pk__in=...)))`. On any other model, and on a
plain manager of the same one (`Model._base_manager`), nothing refuses them, and
the answer can miss rows. A condition in an annotation is
refused without a negation too, as in
`annotate(has=Case(When(pk__in=qs.candidates(), then=1), default=0))`:
`filter(has=0)` would miss rows. So is one that an expression in `filter()` or
`aggregate()` can turn round: a `Case`, a comparison with `False`, a function, or
one count minus another. Use the verified primary keys in all of these.

Two more things do not go through the adapter:

- **`loaddata` is refused.** A fixture holds ciphertext, and loading it
  through Django would encrypt it a second time without any error. To move
  encrypted data, copy the ciphertext columns directly.
- **Raw SQL is not intercepted.** `.extra()`, `RawSQL()` and
  `cursor.execute()` write their parameters as given, which means plaintext
  in an encrypted column. Use the ORM, or encrypt with the core yourself.

The full list of query paths, each with the test that proves its behaviour, is
in [`REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/adapters/django/REFERENCE.md).

## Limitations

The specification requires every implementation to state these.

- **No protection against a compromised application process.** The keys are
  in that process, so anything the application can read, an attacker inside
  it can read.
- **Logs and caches can hold sensitive data.** An equality lookup sends the
  blind-index value as a query parameter, so database query logs, slow-query
  logs and replication logs record it. Django's cache framework holds
  whatever model instances you put in it, decrypted.
- **Storage overhead.** Each encrypted value carries 111 bytes of overhead: a
  9-byte value becomes 120 bytes. `storage="base64"` (for text-only stores)
  adds another third on top. Across a 20-column, 100-million-row table the
  overhead alone is about 220 GB, before the index columns.
- **Argon2id costs 10–100 ms per query term.** It is paid on every write that
  derives an index value and on every value you search for: `__in` with ten
  values derives ten. The cost falls on the requesting thread, not the whole
  process. It is a security property, not a tuning option.
- **The KMS is a hard dependency in the read path.** With
  `EnvelopeKeyProvider`, a KMS outage means `KEY_UNAVAILABLE` for every key not
  already in the cache.
- **The key cache holds plaintext keys in memory**, exposed to memory dumps,
  core files and swap. Evicted keys are overwritten, but Python copies `bytes`
  freely and cannot lock memory, so this narrows the exposure rather than
  closing it. The cache's lifetime and use limits are security settings.
- **Equality is the normalizer's.** A lookup matches values that are equal
  after Unicode normalization and case folding, not only identical strings.
- **Every index derives under index-key version 1.** The core lets an index
  declaration name the version of the tenant index key it derives under
  (spec §5.6). `BlindIndex` has no option for it yet, so the index key
  cannot be rotated through this adapter.
- **No row binding.** A value is bound to its table, column and tenant, but
  not to its row, so someone with database write access can swap encrypted
  values between rows of the same column.
- **An indexed column and its index are written together.** `save()`,
  `create()`, `bulk_create()`, `update()` and `bulk_update()` write the index
  with the value. `save(update_fields=[...])` raises unless it names the index
  column beside the encrypted one. Through `Model._base_manager`, or any
  manager that is not `FieldsealManager`, an `update()`, `bulk_update()` or
  `bulk_create()` upsert that would leave the index stale raises instead of
  writing; use the model's `FieldsealManager` for those writes, or `save()`
  on each instance where there is none, as in a data migration. Inside
  `atomic()`, that refusal leaves the transaction unusable unless the call has
  its own savepoint.

## Learn more

- [`REFERENCE.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/adapters/django/REFERENCE.md):
  every query path and its test, the reasoning behind each refusal, known gaps
  and development setup.
- [Adapter design](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/12-adapter-django.md)
  and the [specification](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/02-spec-v0.1.md).
- [Reviewer brief](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/docs/16-reviewer-brief.md):
  if you can review the cryptographic design, this is where to start.
- Bugs and interoperability problems:
  [issues](https://github.com/fieldseal-dev/fieldseal-spec/issues).
  Suspected vulnerabilities:
  [`SECURITY.md`](https://github.com/fieldseal-dev/fieldseal-spec/blob/main/SECURITY.md),
  not a public issue.
