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

Every row cites the tests that prove it. `scripts/coverage_report.py` reads
this table and the results of a test run, and fails if a cited test is
missing or did not pass. `E` is an encrypted column, `I` its index column, `P`
a mapped class and `t` its table.

| Path | Behaviour | Test |
|---|---|---|
| flush insert and update, `merge`, cascades | ✅ encrypts; indexes derived | `test_value_path.test_orm_flush_insert_update_and_load`, `test_value_path.test_orm_update_of_another_column_keeps_the_value`, `test_value_path.test_orm_merge`, `test_matrix_rows.test_a_cascaded_insert_and_merge_are_sealed` |
| ORM bulk insert, bulk update by primary key | ✅ encrypts; indexes derived | `test_value_path.test_orm_bulk_insert_and_bulk_update_by_pk` |
| Core `connection.execute(insert/update(t), rows)` | ✅ encrypts; indexes derived | `test_value_path.test_core_insert_one_row_seals_and_indexes`, `test_value_path.test_core_executemany_seals_every_row`, `test_value_path.test_core_update_rederives_the_index` |
| the same through an alias (`t.alias()`, `aliased(P)`) | ✅ encrypts; indexes derived | `test_write_targets.test_parameters_on_an_alias_are_sealed_and_indexed`, `test_write_targets.test_orm_update_of_an_aliased_entity` |
| upsert `set_` copying `excluded` for the source and every index | ✅ | `test_refusals.test_upsert_copying_source_and_index_from_excluded_is_served`, `test_matrix_rows.test_an_upsert_must_copy_every_index_of_the_source` |
| `None` | ✅ `NULL` in the column and in every index of it | `test_value_path.test_null_is_stored_as_null_with_its_index`, `test_matrix_rows.test_a_building_index_is_derived_when_its_source_is_written` |
| a value of another Python type than the column's, or one spec §3.6 does not admit | 🛑 refused, nothing coerced | `test_refusals.test_wrong_python_type_is_refused_in_the_hook`, `test_codec_vectors.test_nothing_is_coerced`, `test_codec_vectors.test_codec_vector` |
| an index's declared suite (`suite_id`) | ✅ derived under it, not under the write suite; 🛑 unregistered, or not the prebuilt client's, refused at `install()` | `test_matrix_rows.test_an_index_is_derived_under_its_declared_suite`, `test_matrix_rows.test_the_suite_changes_the_index_bytes`, `test_startup_checks.test_s003_the_core_refuses_the_declaration`, `test_startup_checks.test_s004_a_prebuilt_client_must_match_exactly` |
| a building index (`building=True`) | ✅ derived when its source is written, not when another column of the row is | `test_matrix_rows.test_a_building_index_is_derived_when_its_source_is_written` |
| a `tenant_bound` column | ✅ sealed and read under the tenant in scope; 🛑 refused with none, or an empty one | `test_value_path.test_tenant_bound_column_reads_only_under_its_tenant`, `test_value_path.test_tenant_bound_column_fails_closed_without_a_tenant`, `test_value_path.test_an_empty_tenant_is_refused_when_bound`, `test_value_path.test_an_empty_tenant_in_the_context_variable_is_refused`, `test_lookups.test_one_cached_statement_serves_two_tenants` |
| inline `.values()`, or another upsert `set_`, naming an encrypted or index column by key or physical name, or by an expression over it (`type_coerce()`, a label) | 🛑 refused | `test_refusals.test_inline_insert_values_are_refused`, `test_refusals.test_inline_update_values_are_refused`, `test_matrix_rows.test_an_inline_value_for_an_index_column_is_refused`, `test_refusals.test_other_upsert_set_is_refused`, `test_write_targets.test_upsert_set_by_physical_name_is_checked`, `test_write_targets.test_a_values_key_wrapping_a_guarded_column_is_refused` |
| a non-string `.values()` key that names no column of the table exactly (a bare `bindparam()`, a quoted, case-variant or raw name, a `literal_column()`) | 🛑 refused | `test_write_targets.test_a_values_key_naming_no_column_exactly_is_refused`, `test_write_targets.test_orm_bindparam_values_key_is_refused` |
| a `.values()` key that is another table's column, bare and naming a guarded column by key or name, or wrapped in an expression | 🛑 refused | `test_write_targets.test_a_values_key_from_another_table_is_refused`, `test_write_targets.test_orm_values_key_from_another_table_is_refused` |
| an upsert `set_` key that names no column of the table exactly (a case or quoting variant, a `literal_column()`, another table's column) | 🛑 refused | `test_write_targets.test_upsert_set_keys_that_name_no_column_exactly_are_refused`, `test_write_targets.test_upsert_set_keyed_by_a_column_of_another_table_is_refused` |
| a write to a table named like an installed one that is not that `Table` or an alias of it (`sa.table()`, another `MetaData` or schema, a name differing only in case or quoting, a join), on any engine, the installed table's own or another | 🛑 refused: a table that shares its name with an installed one cannot be written through Core or the ORM on any other engine in the process, even in another database (owner's decision, 2026-12-16); reads are served, and same-named tables in different schemas of one Postgres database, each installed, are unaffected | `test_write_targets.test_other_spellings_of_an_installed_table_are_refused`, `test_write_targets.test_case_and_quoting_variants_of_an_installed_name_are_refused`, `test_refusals.test_an_untyped_stand_in_for_another_installations_table_is_refused`, `test_refusals.test_a_same_named_table_on_another_engine_cannot_be_written`, `test_matrix_rows.test_same_named_tables_in_two_installed_schemas_are_both_written` |
| a write to any table named by `quoted_name(..., quote=False)`, other than an installed `Table` declared so, on any engine | 🛑 refused | `test_write_targets.test_a_quote_false_write_target_is_refused`, `test_refusals.test_a_quote_false_stand_in_on_a_never_installed_engine_is_refused`, `test_write_targets.test_an_installed_table_named_with_quote_false_is_served` |
| an `INSERT` or `UPDATE` on an installed table inside another statement (a data-modifying CTE, `add_cte()`) or built with `lambda_stmt()`, even one that sets only plain columns | 🛑 refused | `test_write_targets.test_a_data_modifying_cte_on_an_installed_table_is_refused`, `test_reads.test_a_write_hidden_in_another_writes_from_is_refused`, `test_refusals.test_a_lambda_statement_writing_an_installed_table_is_refused`, `test_matrix_rows.test_a_nested_or_lambda_write_of_plain_columns_is_refused_too` |
| an encrypted column compared, ordered or computed on in a subquery or CTE that an `UPDATE` or `DELETE` reads its rows from, or in the `SELECT` of `into()`, `CreateTableAs` or `CreateView` | 🛑 refused, as in any `SELECT`; a selected one is served, and reads back through the new table | `test_reads.test_a_position_that_reads_the_bytes_is_refused`, `test_reads.test_a_write_by_a_subquery_that_reads_no_bytes_is_served`, `test_reads.test_a_table_made_from_a_select_holds_readable_envelopes` |
| `table.table_valued()`, a whole row as one value, of a table with an encrypted column | 🛑 refused | `test_reads.test_a_position_that_reads_the_bytes_is_refused` |
| a multi-table `UPDATE` setting a column of an installed table | 🛑 refused | `test_write_targets.test_a_multi_table_update_setting_an_installed_column_is_refused`, `test_matrix_rows.test_a_multi_table_update_of_a_plain_column_is_refused_too` |
| a pending change assigned under one tenant and flushed under another, including on a class mapped after `install()` | 🛑 refused, except through `merge()` | `test_unit_of_work.test_an_autoflush_under_another_tenant_is_refused`, `test_unit_of_work.test_a_change_flushed_under_another_tenant_is_refused`, `test_unit_of_work.test_a_class_mapped_after_install_is_watched`, `test_matrix_rows.test_a_merge_under_another_tenant_is_sealed_under_that_one` |
| `INSERT … SELECT` naming an encrypted or index column | 🛑 refused | `test_refusals.test_insert_from_select_naming_an_encrypted_column_is_refused`, `test_matrix_rows.test_insert_from_select_naming_only_an_index_column_is_refused`, `test_write_targets.test_insert_from_select_by_physical_name_is_refused` |
| an index column given a value, or set without its source | 🛑 refused | `test_refusals.test_index_column_given_a_value_is_refused`, `test_refusals.test_index_set_without_its_source_on_update_is_refused` |
| entity and relationship loads, projections, Core result rows | ✅ decrypts | `test_value_path.test_projection_and_core_rows_decrypt`, `test_value_path.test_every_logical_type_round_trips`, `test_reads.test_a_column_that_reaches_the_result_is_served`, `test_reads.test_the_orms_own_statements_are_served` |
| `AsyncSession`, `AsyncConnection` | ✅ | `test_async.test_async_session_round_trip`, `test_async.test_async_lookups` |
| `E == None`, `E.is_(None)`, `E.is_not(None)` | ✅ served exactly | `test_reads.test_null_tests_and_plain_counts_are_served`, `test_value_path.test_null_tests_are_served` |
| `where(E == v)`, `where(E.in_(vs))`, `where(I == v)` through a `Session` or an `AsyncSession`, also in an inner join's condition | ✅ verified: the rows that only collide are dropped | `test_lookups.test_equality_in_every_spelling`, `test_lookups.test_a_collision_is_dropped`, `test_lookups.test_the_row_is_checked_not_the_object`, `test_lookups.test_a_lookup_in_a_join_condition`, `test_async.test_async_lookups` |
| the same with `execution_options(fieldseal_candidates=True)` | ⚠️ the unverified bucket, by request | `test_lookups.test_a_collision_is_dropped`, `test_lookups.test_only_true_asks_for_the_bucket` |
| a lookup on a Core `connection.execute()` | 🛑 refused without `fieldseal_candidates` | `test_lookups.test_a_core_connection_never_returns_the_bucket` |
| a lookup on a `tenant_bound` column that another tenant's row collides with | 🛑 raises `CommitmentInvalid` or `KeyUnavailable`, naming the tenant filter to check for; ✅ the right rows with that filter | `test_lookups.test_a_tenant_bound_lookup_needs_the_tenant_filter`, `test_lookups.test_an_unloaded_tenants_key_names_the_filter_too` |
| a lookup under `OR`, in `EXISTS`, an `IN` subquery, a subquery or a CTE, a `UNION` or an `INTERSECT`; with `LIMIT` (the legacy `Query.first()` adds one), `OFFSET`, `DISTINCT`, `GROUP BY`, an aggregate or a window; streamed; or in a select that does not return the encrypted column | 🛑 refused without `fieldseal_candidates` | `test_lookups.test_a_shape_whose_rows_cannot_be_checked`, `test_lookups.test_streaming_is_refused`, `test_matrix_rows.test_a_streamed_lookup_is_served_by_request`, `test_lookups.test_the_legacy_query` |
| a lookup negated, in `EXCEPT`, an outer join's condition, anything a `FULL` join follows, `HAVING`, `CASE`, a scalar or a cut-off subquery, a loader option, a table or view made from a `SELECT`, or an `UPDATE` or `DELETE` | 🛑 refused whatever the options say | `test_lookups.test_a_shape_no_option_lifts`, `test_lookups.test_a_lookup_in_a_loader_option_is_refused`, `test_reads.test_a_lookup_that_picks_the_rows_of_a_write_is_refused` |
| a building index in any lookup, or a source with no serving index | 🛑 refused | `test_lookups.test_a_column_with_no_serving_index`, `test_lookups.test_the_hook_refuses_a_building_index_too` |
| a lookup for a value the index cannot take | 🛑 refused under `on_unindexable="refuse"`; ✅ verified by raw bytes under `"bucket"` | `test_lookups.test_an_unindexable_value_is_refused_in_its_own_words`, `test_lookups.test_values_the_normalizer_refuses_are_told_apart` |
| any other operator on `E` or `I` (`E > value`, `E.like(...)`, `E.desc()`, …), or a lookup whose operand is a SQL expression | 🛑 refused when built | `test_refusals.test_every_operator_but_equality_is_refused_when_built`, `test_lookups.test_an_operand_that_is_not_a_plain_value_is_refused` |
| `E == other_column` in SQL | 🛑 refused | `test_refusals.test_a_column_comparison_is_refused_when_compiled` |
| `E` read by the database: `order_by(E)`, `order_by("email")` or `order_by(column("email"))`, `group_by`, a function, a window, `literal(v) == E`, `plain == E`, `cast(E, …) == v`, `tuple_(…)`, `plain.in_(select(E))`, `union(select(E), …)`, and any other position than a column that reaches the result, `IS [NOT] NULL` or a plain `count(E)` | 🛑 refused | `test_reads.test_a_position_that_reads_the_bytes_is_refused`, `test_reads.test_the_same_through_an_alias_and_a_core_table`, `test_reads.test_a_parameter_typed_as_encrypted_is_refused`, `test_reads.test_an_upsert_copying_the_envelope_to_a_plain_column_is_refused` |
| `select(E).distinct()`, or `select(distinct(x), E)`, which is the same SQL | 🛑 refused, unless the table's primary key is selected with it (`select(P).distinct()` ✅) | `test_reads.test_a_position_that_reads_the_bytes_is_refused`, `test_reads.test_distinct_beside_the_primary_key_is_served`, `test_reads.test_distinct_of_the_primary_key_itself_is_served` |
| `literal_binds` with an encrypted, index or lookup value | 🛑 refused | `test_refusals.test_literal_binds_are_refused`, `test_lookups.test_literal_binds_never_render_a_lookup` |
| a refusal's message | ✅ no row values: raised in the hook, and `hide_parameters=True` is required | `test_startup_checks.test_s011_engine_without_hide_parameters`, `test_refusals.test_wrong_python_type_is_refused_in_the_hook`, `test_refusals.test_unindexable_value_is_refused_in_the_hook`, `test_codec_vectors.test_a_refused_write_never_carries_the_value`, `test_codec_vectors.test_a_refused_read_never_carries_the_value` |
| an engine whose logger is at DEBUG (`echo="debug"`), which logs result rows | 🛑 refused at `install()` and at every statement | `test_startup_checks.test_s011_engine_that_logs_result_rows`, `test_refusals.test_row_logging_turned_on_after_install_is_refused` |
| statement logging (`echo=True`) and a database error's message | ✅ no parameter, of any column: `hide_parameters=True` is required | `test_matrix_rows.test_echo_shows_no_value` |
| a statement on an engine `install()` never saw, or installed for another `MetaData`, that touches a table with encrypted or index columns bound elsewhere (`select(t.c.id)` and `count()` over it included) | 🛑 refused | `test_refusals.test_an_engine_that_was_not_installed_is_refused`, `test_refusals.test_an_engine_installed_for_another_metadata_is_refused`, `test_matrix_rows.test_a_statement_that_reads_only_plain_columns_is_refused_elsewhere` |
| a class mapped to an installed table after `install()`, with an FS-S007, FS-S008 or FS-S009 finding | 🛑 refused at every `configure_mappers()`, so it never serves a query | `test_unit_of_work.test_a_class_mapped_after_install_is_checked`, `test_matrix_rows.test_a_class_mapped_after_install_is_checked_for` |
| a statement on any engine that reaches an encrypted or index column no `install()` bound: a `Table` added to the installed `MetaData` after `install()`, a column added with `extend_existing=True`, or a table of a `MetaData` never installed, once anything is installed | 🛑 refused, every statement over such a table included; DDL is served | `test_refusals.test_a_table_no_install_bound_is_refused`, `test_refusals.test_a_column_added_to_an_installed_table_is_refused` |
| keys that come from a key service (`EnvelopeKeyProvider`) | ✅ served once the keys `contexts()` lists are warmed; 🛑 `KEY_UNAVAILABLE` until then | `test_warm.test_a_session_works_once_warmed_and_not_before`, `test_warm.test_an_async_session_works_once_warmed_and_not_before`, `test_warm.test_every_column_and_index_is_listed_a_building_one_included`, `test_warm.test_tenant_bound_columns_are_skipped_and_named` |
| rows another language can read | ✅ the cross job (`cross/v3`): the Python, TypeScript and Java cores decrypt what this adapter wrote and re-derive its indexes; cited here, the Python consumer over the same document | `test_cross_produce.test_the_python_consumer_reads_every_case`, `test_cross_produce.test_one_altered_value_fails_the_consumer`, `test_cross_produce.test_contexts_are_the_declared_ones` |
| a changed declaration, made together with a rename or not, an index declared again after it was removed, or an encrypted or index column the lockfile does not hold | 🛑 refused at `install()` and by the `lock` command | `test_lock.test_a_changed_attribute_is_refused`, `test_lock.test_a_declaration_removed_from_a_column_still_there`, `test_lock.test_an_unrecorded_column_is_refused_at_startup_and_added_by_the_command`, `test_lock.test_a_rename_does_not_hide_a_changed_index`, `test_lock.test_a_removed_index_declared_again_is_refused` |
| an index removed without running the `lock` command | 🛑 refused at `install()` | `test_lock.test_install_refuses_a_removal_the_lock_does_not_record` |
| a migration Alembic generates with the adapter's `render_item` | ✅ runs, and creates or adds each column under the type it is stored as | `test_alembic.test_a_generated_create_table_runs`, `test_alembic.test_a_generated_add_column_runs`, `test_alembic.test_a_migration_runs_beside_an_installed_application` |
| two mappings of one physical table | ⚠️ not caught by the lock: where their declarations differ, each misses the rows the other wrote | `test_matrix_rows.test_two_mappings_of_one_table_miss_each_others_rows` |
| `install()` on an `execution_options()` copy of an engine | 🛑 refused: install the engine itself, and every copy of it is served | `test_startup_checks.test_install_refuses_an_execution_options_copy`, `test_startup_checks.test_install_refuses_an_execution_options_copy_of_an_async_engine`, `test_refusals.test_an_execution_options_copy_of_an_installed_engine_is_served` |
| `exec_driver_sql()`, an untyped `text()`, `literal_column()` | 🛑 **cannot intercept**: stored as given, read as envelope bytes (Hazards) | `test_matrix_rows.test_raw_sql_is_not_intercepted` |
| the identity map, or a result cache the application adds | ⚠️ holds plaintext (spec §10.2); a cache keyed by the statement and its values keeps lookups apart | `test_matrix_rows.test_the_identity_map_holds_plaintext`, `test_lookups.test_a_result_cache_tells_lookups_apart`, `test_lookups.test_a_lookups_repr_is_never_reused` |
| row-id binding (L3-row) | ❌ not built (docs/31 §4) | — |
| a key fetched inside a query (L4) | ❌ by design (docs/31 §7) | — |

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

The `docs/14` §4 report, which scores "What is built" against a run, under the
same `FIELDSEAL_TEST_DB`:

```
python -m pytest tests -q --junitxml=junit.xml
python scripts/coverage_report.py junit.xml > conformance-sqlalchemy-adapter.json
```
