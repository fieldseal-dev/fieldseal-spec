"""`migrate` refuses a blind index that would serve, or be built over, rows
written without it (#579).

While an index is undeclared no write derives it. Restoring the declaration
used to pass, and every lookup then missed the rows written in between with
no error, which spec §10.2 says the adapter must refuse. A `reindex` run does
not repair it: it fills only an index value that is missing
(`tools/backfill/PROCEDURE.md` §13.2) and never the serving index's (§13.1).
These tests run real `migrate` commands through the `case` fixture, over rows
inserted by hand: the check asks only whether a column holds a value.
"""

from __future__ import annotations

import pytest
from django.core.management import call_command
from django.db import connection

from fieldseal_django import FieldsealNotSupported

from .migration_cases import create, guard_off, mig
from .test_alter_field_index_declaration import OLD, UUID_U, enc, index

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings("ignore::fieldseal.errors.FieldsealWarning"),
]

ISSUE = "issues/579"
SEALED = b"\x01\xff stand-in for an envelope"
STALE = b"\x01\x02"


def bidx(index_id: str | None = None, source: str = "v") -> str:
    stated = f", index_id={index_id!r}" if index_id else ""
    return (f'fieldseal_django.fields.EncryptedIndex(source="{source}"'
            f"{stated})")


def building(*idx: str, serving: str | None = None) -> str:
    """An `Encrypted` declaration with building indexes."""
    head = enc(serving)
    return head[:-1] + f", building=[{', '.join(idx)}])"


def field(op: str, name: str, source: str | None = None,
          model: str = "thing") -> str:
    tail = f", field={source}" if source else ""
    return f'migrations.{op}(model_name="{model}", name="{name}"{tail})'


def ops(*items: str) -> str:
    return "[" + ", ".join(items) + "]"


COLUMN = f'("v_bidx", {bidx()}),'
UNINDEX = field("AlterField", "v", enc())
INDEX = field("AlterField", "v", OLD)
DROP = field("RemoveField", "v_bidx")
ADD = field("AddField", "v_bidx", bidx())


def graph(*steps: str, first: str = OLD, extra: str = COLUMN):
    """`0001` creates the table; each of `steps` is a later migration."""
    def files(table: str) -> dict[str, str]:
        out = {"0001_a": create(table, first, extra=extra)}
        last = "0001_a"
        for n, step in enumerate(steps, 2):
            name = f"{n:04}_a"
            out[name] = mig([last], step)
            last = name
        return out
    return files


def insert(c, v: bytes | None = SEALED, v_bidx: bytes | None = None) -> None:
    columns, values = ["v"], [v]
    if v_bidx is not None:
        columns.append("v_bidx")
        values.append(v_bidx)
    with connection.cursor() as cur:
        cur.execute(
            f"INSERT INTO {c.table} ({', '.join(columns)}) "
            f"VALUES ({', '.join(['%s'] * len(values))})", values)


def refusal(c, target: str) -> str:
    before = c.applied()
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate(target)
    assert c.applied() == before
    assert ISSUE in str(e.value)
    return str(e.value)


@pytest.mark.parametrize("remove, restore", [
    (ops(UNINDEX), ops(INDEX)),
    (ops(UNINDEX, DROP), ops(ADD, INDEX)),
], ids=["column kept", "column dropped"])
def test_restoring_an_index_over_rows_is_refused(case, remove, restore):
    c = case(None, None, graph=graph(remove, restore))
    c.migrate("0002")
    insert(c)
    message = refusal(c, "0003")
    assert "makes the blind index 'exact' serve lookups on v" in message
    assert "reindex app252.Thing --target v=exact" in message
    assert "building=[...]" in message


def test_a_kept_column_says_its_values_may_be_old_ones(case):
    c = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    c.migrate("0002")
    insert(c, v_bidx=STALE)
    message = refusal(c, "0003")
    assert "or the one of its old value" in message
    assert "remove v_bidx in one migration" in message


def test_restoring_it_passes_over_no_rows(case):
    c = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    c.migrate("0002")
    insert(c, None)  # a row, with no value to miss
    c.migrate("0003")
    assert "0003_a" in c.applied()


def test_a_fresh_database_runs_the_whole_history(case):
    c = case(None, None, graph=graph(ops(UNINDEX, DROP), ops(ADD, INDEX)))
    c.migrate("0003")
    assert "0003_a" in c.applied()


@pytest.mark.parametrize("missing", ["table", "column"])
def test_a_history_recorded_with_fake_over_nothing(case, missing):
    """No table, or no column, holds no value."""
    c = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    c.migrate("0002")
    insert(c)
    with connection.cursor() as cur:
        cur.execute(f"DROP TABLE {c.table}" if missing == "table" else
                    f"ALTER TABLE {c.table} RENAME COLUMN v TO gone")
    call_command("migrate", "app252", "0003", fake=True, verbosity=0)
    assert "0003_a" in c.applied()
    # For the fixture, which unapplies everything.
    with connection.cursor() as cur:
        cur.execute(f"CREATE TABLE {c.table} (id integer)"
                    if missing == "table" else
                    f"ALTER TABLE {c.table} RENAME COLUMN gone TO v")


def test_fake_is_refused_too(case):
    c = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    c.migrate("0002")
    insert(c)
    with pytest.raises(FieldsealNotSupported, match=ISSUE):
        call_command("migrate", "app252", "0003", fake=True, verbosity=0)


def test_removed_and_restored_in_one_plan(case):
    """Nothing is written between two migrations of one plan, so a kept
    column is still right."""
    kept = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    kept.migrate("0001")
    insert(kept, v_bidx=STALE)
    kept.migrate("0003")
    assert "0003_a" in kept.applied()


def test_dropped_and_restored_in_one_plan(case):
    """The column lost every value it had."""
    dropped = case(None, None,
                   graph=graph(ops(UNINDEX, DROP), ops(ADD, INDEX)))
    dropped.migrate("0001")
    insert(dropped, v_bidx=STALE)
    refusal(dropped, "0003")


def test_only_the_index_column_dropped_and_added(case):
    """No `AlterField` in the plan at all."""
    c = case(None, None, graph=graph(ops(DROP), ops(ADD)))
    c.migrate("0002")
    insert(c)
    refusal(c, "0003")


@pytest.mark.parametrize("written_at", ["0001", "0002"])
def test_an_index_restored_under_another_declaration(case, written_at):
    """Each step passes #303's check, which compares one `AlterField` with
    the one before it, also when both are in one plan."""
    changed = field("AlterField", "v", enc(index(truncate_bits=14)))
    c = case(None, None, graph=graph(ops(UNINDEX), ops(changed)))
    c.migrate(written_at)
    insert(c, v_bidx=STALE)
    refusal(c, "0003")


def test_a_first_index_declared_serving_over_rows(case):
    c = case(None, None, graph=graph(ops(ADD, INDEX), first=enc(), extra=""))
    c.migrate("0001")
    insert(c)
    assert "add v_bidx as a new, empty column" in refusal(c, "0002")


@pytest.mark.parametrize(
    "remove", [ops(UNINDEX), ops(UNINDEX, DROP), ops(DROP)])
def test_unapplying_a_removal_restores_the_index(case, remove):
    c = case(None, None, graph=graph(remove))
    c.migrate("0002")
    insert(c)
    assert "unapplying this plan makes" in refusal(c, "0001")


def test_unapplying_a_removal_over_no_rows(case):
    c = case(None, None, graph=graph(ops(UNINDEX, DROP)))
    c.migrate("0002")
    c.migrate("0001")
    assert c.applied() == {"0001_a"}


@pytest.mark.parametrize("rename, model", [
    ('migrations.RenameField(model_name="thing", old_name="v", '
     'new_name="v2")', "thing"),
    ('migrations.RenameModel(old_name="Thing", new_name="Other")', "other"),
], ids=["field", "model"])
def test_the_rows_are_found_through_a_rename_in_the_plan(case, rename, model):
    name = "v2" if model == "thing" else "v"
    restore = ops(rename,
                  field("AlterField", name, OLD, model=model),
                  field("AlterField", "v_bidx", bidx(source=name),
                        model=model))
    c = case(None, None, graph=graph(ops(UNINDEX), restore))
    c.migrate("0002")
    insert(c)
    assert f"serve lookups on {name}" in refusal(c, "0003")


def test_a_renamed_column_keeps_its_index(case):
    rename = ('migrations.RenameField(model_name="thing", old_name="v", '
              'new_name="v2")')
    moved = field("AlterField", "v_bidx", bidx(source="v2"))
    rename_index = ('migrations.RenameField(model_name="thing", '
                    'old_name="v_bidx", new_name="v2_bidx")')
    c = case(None, None, graph=graph(ops(rename, moved, rename_index)))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    c.migrate("0002")
    c.migrate("0001")
    assert c.applied() == {"0001_a"}


NEW = index(index_id="exact2")
OLD_AND_NEW = building(NEW, serving=index())
SECOND = field("AddField", "v_bidx2", bidx("exact2"))
STATED = f'("v_bidx", {bidx("exact")}),'


def test_the_supported_route_passes_each_step(case):
    c = case(None, None, graph=graph(
        ops(field("AlterField", "v", OLD_AND_NEW), SECOND),
        ops(field("AlterField", "v", enc(NEW)), DROP),
        extra=STATED))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    c.migrate("0002")
    insert(c, v_bidx=STALE)
    c.migrate("0003")
    assert "0003_a" in c.applied()


def test_an_index_added_as_building_and_switched_in_one_plan(case):
    """The reindex cannot have run between the two."""
    c = case(None, None, graph=graph(
        ops(field("AlterField", "v", OLD_AND_NEW), SECOND),
        ops(field("AlterField", "v", enc(NEW)), DROP),
        extra=STATED))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    assert "'exact2' serve" in refusal(c, "0003")


def test_unapplying_the_switch_after_the_old_column_went(case):
    c = case(None, None, graph=graph(
        ops(field("AlterField", "v", OLD_AND_NEW), SECOND),
        ops(field("AlterField", "v", enc(NEW)), DROP),
        extra=STATED))
    c.migrate("0002")
    c.migrate("0003")
    insert(c)
    assert "'exact' serve" in refusal(c, "0002")


def test_a_removed_index_declared_building_needs_an_empty_column(case):
    back = field("AlterField", "v", building(index()))
    kept = case(None, None, graph=graph(
        ops(UNINDEX), ops(back), extra=STATED))
    kept.migrate("0002")
    insert(kept, v_bidx=STALE)
    message = refusal(kept, "0003")
    assert "builds the blind index 'exact' of v in v_bidx" in message
    assert "never rewrites one that is present" in message

    with connection.cursor() as cur:
        cur.execute(f"UPDATE {kept.table} SET v_bidx = NULL")
    kept.migrate("0003")
    assert "0003_a" in kept.applied()


def test_a_removed_index_declared_building_over_a_new_column(case):
    """The route the message gives."""
    back = field("AlterField", "v", building(index()))
    fresh = case(None, None, graph=graph(
        ops(UNINDEX), ops(DROP, field("AddField", "v_bidx", bidx("exact")),
                          back), extra=STATED))
    fresh.migrate("0002")
    insert(fresh, v_bidx=STALE)
    fresh.migrate("0003")
    assert "0003_a" in fresh.applied()


def test_a_column_the_plan_encrypts_is_the_backfills(case):
    """Its values are plaintext, and the `encrypt` run that converts them
    fills every declared index."""
    c = case(None, None, graph=graph(
        ops(field("AlterField", "v", enc())), ops(ADD, INDEX),
        first="models.BinaryField(null=True)", extra=""))
    c.migrate("0001")
    insert(c, b"plain")
    c.migrate("0003")
    assert "0003_a" in c.applied()


def test_a_new_encrypted_column_with_its_index(case):
    u = enc(index(), uuid=UUID_U)
    c = case(None, None, graph=graph(ops(
        field("AddField", "u", u),
        field("AddField", "u_bidx", bidx(source="u")))))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    c.migrate("0002")
    assert "0002_a" in c.applied()


def test_the_escape_hatch(case):
    hatch = ("[migrations.SeparateDatabaseAndState(state_operations="
             f"{ops(INDEX)})]")
    c = case(None, None, graph=graph(ops(UNINDEX), hatch))
    c.migrate("0002")
    insert(c)
    c.migrate("0003")
    assert "0003_a" in c.applied()


def test_a_plan_that_ends_with_the_source_gone_runs(case):
    """Review of #611: a field and its index column removed one migration
    each. Stopping between the two, forwards or back, was a `KeyError`."""
    c = case(None, None, graph=graph(ops(field("RemoveField", "v")),
                                     ops(DROP)))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    c.migrate("0002")
    c.migrate("0003")
    c.migrate("0002")
    assert c.applied() == {"0001_a", "0002_a"}


def test_a_column_that_states_an_index_its_source_dropped(case):
    """Review of #611: the column says `index_id="exact"` and the source no
    longer declares it. Nothing serves, so nothing is refused; it was a
    `KeyError`, on an empty table too."""
    c = case(None, None, graph=graph(
        ops(UNINDEX), extra=f'("v_bidx", {bidx("exact")}),'))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    c.migrate("0002")
    assert "0002_a" in c.applied()


def test_a_change_303_refuses_is_reported_once(case):
    changed = field("AlterField", "v", enc(index(index_id="exact2")))
    c = case(None, None, graph=graph(ops(changed)))
    c.migrate("0001")
    insert(c, v_bidx=STALE)
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002")
    assert "issues/303" in str(e.value)
    assert ISSUE not in str(e.value)


def test_without_the_guard_it_passes_silently(case):
    c = case(None, None, graph=graph(ops(UNINDEX), ops(INDEX)))
    c.migrate("0002")
    insert(c)
    with guard_off():
        c.migrate("0003")
    with connection.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) FROM {c.table} "
                    "WHERE v IS NOT NULL AND v_bidx IS NULL")
        assert cur.fetchone()[0] == 1
