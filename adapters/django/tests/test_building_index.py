"""Building indexes beside the serving one (#327; #315 step 2).

`Encrypted(index=..., building=[...])`: the serving index is the one equality
lookups use (spec §7.5, one equality per column); each building index is
derived and written on every write and never queried, which is spec §7.8's
rebuild window (`tools/backfill/PROCEDURE.md` §13). `EncryptedIndex(...,
index_id=...)` says which declaration a column stores; unstated, it is the
serving one.

Every write test compares the stored values with what the core derives under
each declaration, and checks that the two columns differ, so a column derived
under the wrong declaration cannot pass.
"""

from __future__ import annotations

import textwrap

import pytest
from django.db import connection, models, transaction
from django.db.migrations.autodetector import MigrationAutodetector
from django.db.migrations.state import ProjectState
from django.db.migrations.writer import MigrationWriter
from django.test.utils import CaptureQueriesContext, isolate_apps, override_settings

from fieldseal_django import (
    BlindIndex,
    Encrypted,
    FieldsealConfigurationError,
    FieldsealMeta,
    FieldsealNotSupported,
)
from fieldseal_django.apps import build_index_registry, get_client, reset_client
from fieldseal_django.fields import EncryptedIndex, index_siblings
from fieldseal_django.query import FieldsealManager

from .migration_cases import create, mig
from .models import (
    COL_BUILDING_FIRST_EMAIL,
    COL_BUILDING_ONLY_HANDLE,
    TABLE_PATIENT,
    BuildingFirst,
    BuildingOnly,
)

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")


def _reference(model, source: str, index_id: str, value: str) -> bytes:
    """What the core derives for `value` under the declaration `index_id`."""
    field = model._meta.get_field(source)
    ctx = field.fieldseal_context().for_index(index_id)
    return bytes(get_client().blind_index(field.index_operand(value), ctx))


def _columns(model, pk: int, *names: str) -> tuple[bytes | None, ...]:
    table = connection.ops.quote_name(model._meta.db_table)
    with connection.cursor() as cur:
        cur.execute(f"SELECT {', '.join(names)} FROM {table} WHERE id = %s",
                    [pk])
        row = cur.fetchone()
    return tuple(None if v is None else bytes(v) for v in row)


def _both(pk: int) -> tuple[bytes | None, ...]:
    return _columns(BuildingFirst, pk, "email_bidx", "email_next")


def _expected(value: str) -> tuple[bytes, bytes]:
    serving = _reference(BuildingFirst, "email", "exact", value)
    building = _reference(BuildingFirst, "email", "exact2", value)
    assert serving != building
    return serving, building


# -- the declaration ------------------------------------------------------------


class TestDeclaration:
    def test_deconstruct_carries_building_and_index_id(self):
        field = BuildingFirst._meta.get_field("email")
        _, _, _, kwargs = field.deconstruct()
        assert [d.index_id for d in kwargs["building"]] == ["exact2"]
        assert kwargs["index"].index_id == "exact"
        _, _, _, kwargs = BuildingFirst._meta.get_field(
            "email_next").deconstruct()
        assert kwargs["index_id"] == "exact2"
        # Unstated stays unstated, so a migration written before #327 and one
        # written after it for the same model are the same.
        _, _, _, kwargs = BuildingFirst._meta.get_field(
            "email_bidx").deconstruct()
        assert "index_id" not in kwargs
        _, _, _, kwargs = Encrypted(
            models.EmailField(), column_uuid=COL_BUILDING_FIRST_EMAIL
        ).deconstruct()
        assert "building" not in kwargs

    def test_both_survive_a_migration_file(self):
        for field in (BuildingFirst._meta.get_field("email"),
                      BuildingFirst._meta.get_field("email_next")):
            text, imports = MigrationWriter.serialize(field)
            ns: dict = {}
            exec("\n".join(imports) + "\nfield = " + text, ns)  # noqa: S102
            detector = MigrationAutodetector(ProjectState(), ProjectState())
            assert (detector.deep_deconstruct(ns["field"])
                    == detector.deep_deconstruct(field))

    def test_a_single_building_declaration_is_a_configuration_error(self):
        """Review finding 2: not a bare TypeError from `tuple()`."""
        with pytest.raises(FieldsealConfigurationError,
                           match=r"building=\[BlindIndex"):
            Encrypted(models.EmailField(), column_uuid=COL_BUILDING_FIRST_EMAIL,
                      building=_hmac("exact2", 14))

    def test_a_building_entry_must_be_a_blind_index(self):
        with pytest.raises(FieldsealConfigurationError, match="BlindIndex"):
            Encrypted(models.EmailField(), column_uuid=COL_BUILDING_FIRST_EMAIL,
                      building=[{"index_id": "exact2"}])

    def test_index_declaration_resolves_by_index_id(self):
        field = BuildingFirst._meta.get_field("email")
        assert field.index_declaration(None) is field.index
        assert field.index_declaration("exact") is field.index
        assert field.index_declaration("exact2") is field.building[0]
        assert field.index_declaration("nope") is None
        assert [d.index_id for d in field.indexes] == ["exact", "exact2"]

    def test_every_index_is_in_the_registry(self):
        keys = {(d.column_uuid, d.index_id) for d in build_index_registry()}
        email = BuildingFirst._meta.get_field("email").column_uuid
        handle = BuildingOnly._meta.get_field("handle").column_uuid
        assert (email, "exact") in keys
        assert (email, "exact2") in keys
        assert (handle, "exact2") in keys

    def test_siblings_include_the_building_columns(self):
        assert [f.name for f in index_siblings(BuildingFirst)["email"]] == [
            "email_next", "email_bidx"]
        assert [f.name for f in index_siblings(BuildingOnly)["handle"]] == [
            "handle_next"]

    def test_a_building_only_model_gets_the_verifying_manager(self):
        assert isinstance(BuildingOnly._default_manager, FieldsealManager)

    def test_warming_covers_the_building_index_key(self):
        from fieldseal_django.warm import warm_contexts

        contexts, _ = warm_contexts()
        handle = BuildingOnly._meta.get_field("handle").column_uuid
        assert {c.purpose for c in contexts if c.column_uuid == handle} == {
            "encrypt", "index:exact2"}


# -- writes derive every index under its own declaration --------------------


@pytest.mark.django_db
class TestWrites:
    def test_create(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        assert _both(b.pk) == _expected("a@example.com")

    def test_null_stays_null_in_every_index(self):
        """Spec §10.2: each index is NULL exactly when its source is."""
        b = BuildingFirst.objects.create(email=None)
        assert _both(b.pk) == (None, None)
        b = BuildingFirst.objects.create(email="a@example.com")
        BuildingFirst.objects.filter(pk=b.pk).update(email=None)
        assert _both(b.pk) == (None, None)
        b.email = None
        b.save()
        assert _both(b.pk) == (None, None)

    def test_save(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        b.email = "b@example.com"
        b.save()
        assert _both(b.pk) == _expected("b@example.com")

    def test_update(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        BuildingFirst.objects.filter(pk=b.pk).update(email="b@example.com")
        assert _both(b.pk) == _expected("b@example.com")

    def test_bulk_update(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        b.email = "b@example.com"
        BuildingFirst.objects.bulk_update([b], ["email"])
        assert _both(b.pk) == _expected("b@example.com")

    def test_bulk_create_and_its_upsert(self):
        (b,) = BuildingFirst.objects.bulk_create(
            [BuildingFirst(email="a@example.com")])
        b = BuildingFirst.objects.get(email="a@example.com")
        assert _both(b.pk) == _expected("a@example.com")
        BuildingFirst.objects.bulk_create(
            [BuildingFirst(pk=b.pk, email="b@example.com")],
            update_conflicts=True, update_fields=["email"],
            unique_fields=["id"])
        assert _both(b.pk) == _expected("b@example.com")

    def test_save_update_fields_must_name_the_building_column(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        b.email = "b@example.com"
        with pytest.raises(FieldsealNotSupported, match="'email_next'"):
            b.save(update_fields=["email", "email_bidx"])
        b.save(update_fields=["email", "email_bidx", "email_next"])
        assert _both(b.pk) == _expected("b@example.com")

    def test_a_plain_manager_cannot_leave_the_building_index_stale(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        with pytest.raises(FieldsealNotSupported, match="email_next"), \
                transaction.atomic():
            BuildingFirst._base_manager.filter(pk=b.pk).update(
                email="b@example.com", email_bidx=b"\x00")
        assert _both(b.pk) == _expected("a@example.com")

    def test_building_only_writes_its_index(self):
        h = BuildingOnly.objects.create(handle="Ada")
        ref = _reference(BuildingOnly, "handle", "exact2", "Ada")
        assert _columns(BuildingOnly, h.pk, "handle_next") == (ref,)
        BuildingOnly.objects.filter(pk=h.pk).update(handle="Grace")
        ref = _reference(BuildingOnly, "handle", "exact2", "Grace")
        assert _columns(BuildingOnly, h.pk, "handle_next") == (ref,)
        BuildingOnly.objects.filter(pk=h.pk).update(handle=None)
        assert _columns(BuildingOnly, h.pk, "handle_next") == (None,)

    def test_building_only_is_guarded_on_a_plain_manager_too(self):
        """The compile-time hook stays on a column with only building
        indexes: they go stale the same way."""
        h = BuildingOnly.objects.create(handle="Ada")
        with pytest.raises(FieldsealNotSupported, match="handle_next"), \
                transaction.atomic():
            BuildingOnly._base_manager.filter(pk=h.pk).update(handle="Grace")

    def test_a_value_a_building_index_refuses_is_a_form_error(self):
        """`validate()` checks every index, so a value only the building
        index refuses fails `full_clean()`, before the database. U+0378 is
        unassigned, which `nfc-casefold-v1` refuses (docs/09 §7.2)."""
        from django.core.exceptions import ValidationError

        h = BuildingOnly(handle="a͸b")
        with pytest.raises(ValidationError):
            h.full_clean()


# -- lookups use the serving index only -----------------------------------------


@pytest.mark.django_db
class TestLookups:
    def test_a_lookup_compiles_onto_the_serving_column(self):
        """The building column is declared first; spec §7.5 still gives the
        column one equality, the serving index's."""
        b = BuildingFirst.objects.create(email="a@example.com")
        for lookup in ({"email": "a@example.com"},
                       {"email__in": ["a@example.com", "x@example.com"]}):
            with CaptureQueriesContext(connection) as q:
                assert [o.pk for o in BuildingFirst.objects.filter(
                    **lookup)] == [b.pk]
            sql = " ".join(x["sql"] for x in q.captured_queries)
            assert "email_bidx" in sql
            assert "email_next" not in sql.split("WHERE", 1)[1]

    def test_the_building_column_is_never_consulted(self):
        b = BuildingFirst.objects.create(email="a@example.com")
        BuildingFirst.objects.filter(pk=b.pk).update(email_next=b"\x00\x01")
        assert BuildingFirst.objects.filter(email="a@example.com").count() == 1
        BuildingFirst.objects.filter(pk=b.pk).update(email_bidx=b"\x00\x01")
        assert BuildingFirst.objects.filter(email="a@example.com").count() == 0

    def test_a_building_only_column_refuses_equality(self):
        BuildingOnly.objects.create(handle="Ada")
        for lookup in ("handle", "handle__in"):
            value = ["Ada"] if lookup.endswith("in") else "Ada"
            with pytest.raises(FieldsealNotSupported, match="building"):
                list(BuildingOnly.objects.filter(**{lookup: value}))

    def test_a_building_column_refuses_a_lookup_of_its_own(self):
        with pytest.raises(FieldsealNotSupported):
            list(BuildingFirst.objects.filter(email_next=b"\x00"))


# -- system checks ---------------------------------------------------------------


def _ids(issues):
    return sorted(i.id for i in issues)


def _run(apps=None):
    from fieldseal_django.checks import check_fieldseal

    return check_fieldseal(apps=apps)


def _hmac(index_id: str = "exact", truncate_bits: int = 15) -> BlindIndex:
    return BlindIndex(suite_id=0xFF01, index_id=index_id, idf="hmac-sha512",
                      truncate_bits=truncate_bits,
                      projected_population=100_000)


def _errors(issues, check_id):
    return [i.msg for i in issues if i.id == check_id]


class TestChecks:
    def test_a_building_index_with_no_column_is_E001(self):
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  index=_hmac(), building=[_hmac("exact2", 14)])
                email_bidx = Encrypted.index_column("email")

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            msgs = _errors(_run(apps), "fieldseal.E001")
        assert any("building BlindIndex ('exact2')" in m for m in msgs)

    def test_each_missing_column_hint_names_its_own_attribute(self):
        """Review finding 3: two hints on one field never name the same
        attribute, and the serving hint states index_id when the field has
        building indexes."""
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  index=_hmac(), building=[_hmac("exact2", 14)])

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            hints = sorted(i.hint for i in _run(apps)
                           if i.id == "fieldseal.E001")
        assert hints == [
            'Add `email_bidx = Encrypted.index_column("email", '
            'index_id="exact")` below it.',
            'Add `email_bidx_exact2 = Encrypted.index_column("email", '
            'index_id="exact2")` below it.',
        ]

    def test_a_column_naming_an_undeclared_index_is_E001(self):
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  index=_hmac())
                email_bidx = Encrypted.index_column("email")
                email_next = Encrypted.index_column("email", index_id="nope")

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            msgs = _errors(_run(apps), "fieldseal.E001")
        assert any("index_id 'nope'" in m for m in msgs)

    def test_an_unstated_index_id_over_a_building_only_field_is_E001(self):
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  building=[_hmac("exact2", 14)])
                email_bidx = Encrypted.index_column("email")

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            msgs = _errors(_run(apps), "fieldseal.E001")
        assert any("states no index_id" in m for m in msgs)
        # And the building index itself has no column.
        assert any("no index column stores it" in m for m in msgs)

    def test_two_columns_for_one_declaration_is_E001(self):
        """The shape `docs/12` §6 listed as two index columns over one
        source until #327: both derived from one declaration."""
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  index=_hmac())
                email_bidx = Encrypted.index_column("email")
                email_bidx2 = Encrypted.index_column("email")

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            msgs = _errors(_run(apps), "fieldseal.E001")
        assert any("more than one index column: email_bidx, email_bidx2"
                   in m for m in msgs)

    def test_a_duplicate_index_id_is_E003_naming_the_field(self):
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                email = Encrypted(models.EmailField(),
                                  column_uuid=COL_BUILDING_FIRST_EMAIL,
                                  index=_hmac(), building=[_hmac("exact", 14)])
                email_bidx = Encrypted.index_column("email")

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            issues = _run(apps)
        msgs = _errors(issues, "fieldseal.E003")
        assert any("Bad.email declares index_id 'exact' more than once" in m
                   for m in msgs)
        # One fault, one report: E001 leaves the duplicate to E003.
        assert not _errors(issues, "fieldseal.E001")

    def test_a_building_only_model_with_a_plain_manager_is_E008(self):
        with isolate_apps("tests") as apps:
            class Bad(models.Model):
                handle = Encrypted(models.CharField(max_length=10),
                                   column_uuid=COL_BUILDING_ONLY_HANDLE,
                                   building=[_hmac("exact2", 14)])
                handle_next = Encrypted.index_column(
                    "handle", index_id="exact2")
                objects = models.Manager()

                fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

            assert "fieldseal.E008" in _ids(_run(apps))

    def test_a_client_without_the_building_index_is_E006(self):
        """A building index is in the registry, so a supplied client must
        declare it too (E006 compares exactly)."""
        from fieldseal import Fieldseal
        from fieldseal.keyprovider import StaticKeyProvider

        from .settings import DEK, INDEX_KEY, KEY_ID

        email = BuildingFirst._meta.get_field("email").column_uuid
        decls = [d for d in build_index_registry()
                 if not (d.column_uuid == email and d.index_id == "exact2")]
        client = Fieldseal(
            key_provider=StaticKeyProvider(
                key_id=KEY_ID, tenant_dek=DEK, tenant_index_key=INDEX_KEY),
            allowed_suites={0xFF01}, write_suite=0xFF01, indexes=decls,
            arm_provisional_suites=True)
        reset_client()
        try:
            with override_settings(FIELDSEAL={"CLIENT": client}):
                msgs = _errors(_run(), "fieldseal.E006")
        finally:
            reset_client()
        assert msgs and "absent from the client" in msgs[0]


# -- the migrate walk (#303 with #327) -------------------------------------------

UUID_V = "018f3c2e-0000-7000-8000-000000327101"
SERVING = ('fieldseal_django.BlindIndex(suite_id=65281, index_id="exact", '
           'idf="hmac-sha512", truncate_bits=15, projected_population=100000)')
NEXT = ('fieldseal_django.BlindIndex(suite_id=65281, index_id="exact2", '
        'idf="hmac-sha512", truncate_bits=14, projected_population=100000)')
NEXT_CHANGED = NEXT.replace("truncate_bits=14", "truncate_bits=13")


def _v(index: str | None = None, building: list[str] | None = None) -> str:
    extra = f", index={index}" if index else ""
    if building:
        extra += f", building=[{', '.join(building)}]"
    return (f"fieldseal_django.fields.Encrypted(models.CharField("
            f"max_length=100), column_uuid={UUID_V!r}, null=True{extra})")


def _bidx(name: str, index_id: str | None = None) -> str:
    stated = f", index_id={index_id!r}" if index_id else ""
    return (f'("{name}", fieldseal_django.fields.EncryptedIndex('
            f'source="v"{stated})),')


def _alter_v(field: str) -> str:
    return (f'migrations.AlterField(model_name="thing", name="v", '
            f'field={field})')


def _alter_bidx(name: str, index_id: str | None) -> str:
    stated = f", index_id={index_id!r}" if index_id else ""
    return (f'migrations.AlterField(model_name="thing", name="{name}", '
            f'field=fieldseal_django.fields.EncryptedIndex(source="v"'
            f'{stated}))')


def _graph(v: str, columns: str, *changes: str):
    """`0001` creates `v` and `columns`; `0002`, `0003`... run `changes`,
    each a list of operations as source."""
    def graph(table: str) -> dict[str, str]:
        files = {"0001_initial": create(table, v, extra=columns)}
        prev = "0001_initial"
        for n, ops in enumerate(changes, start=2):
            name = f"{n:04d}_change"
            files[name] = mig([prev], ops)
            prev = name
        return files
    return graph


#: Before the switch: `exact` serves, `exact2` is building.
BUILDING = _v(SERVING, [NEXT])
COLUMNS = _bidx("v_bidx") + _bidx("v_next", "exact2")
COLUMNS_STATED = _bidx("v_bidx", "exact") + _bidx("v_next", "exact2")
#: After the switch: `exact2` serves, `exact` kept building.
SWITCHED = _v(NEXT, [SERVING])


@pytest.mark.django_db(transaction=True)
class TestMigrateWalk:
    def test_adding_a_building_index_and_its_column_passes(self, case):
        c = case(graph=_graph(_v(SERVING), _bidx("v_bidx"), textwrap.dedent(f"""\
            [{_alter_v(BUILDING)},
             migrations.AddField(model_name="thing", name="v_next",
                 field=fieldseal_django.fields.EncryptedIndex(
                     source="v", index_id="exact2"))]""")))
        c.migrate("0002")
        assert "0002_change" in c.applied()
        c.migrate("0001")

    def test_the_switch_with_stated_ids_passes_both_ways(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS_STATED,
                              f"[{_alter_v(SWITCHED)}]"))
        c.migrate("0002")
        assert "0002_change" in c.applied()
        c.migrate("0001")
        assert "0002_change" not in c.applied()

    def test_the_switch_that_states_the_id_in_the_same_migration_passes(
            self, case):
        """`makemigrations` writes the source's `AlterField` first; the
        walk compares the stored index per migration, not per operation."""
        c = case(graph=_graph(BUILDING, COLUMNS, (
            f"[{_alter_v(SWITCHED)}, {_alter_bidx('v_bidx', 'exact')}]")))
        c.migrate("0002")
        assert "0002_change" in c.applied()

    def test_the_switch_under_an_unstated_index_id_is_refused(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS, f"[{_alter_v(SWITCHED)}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        msg = str(e.value)
        assert ("moves v_bidx on thing from the blind index 'exact' of v to "
                "'exact2'") in msg
        assert "state index_id='exact' on it" in msg
        assert "0002_change" not in c.applied()

    def test_unapplying_it_is_refused_too(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS, f"[{_alter_v(SWITCHED)}]"))
        from .migration_cases import guard_off

        with guard_off():
            c.migrate("0002")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0001")
        assert "unapplying it moves v_bidx" in str(e.value)

    def test_the_escape_hatch_carries_the_repoint(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS, textwrap.dedent(f"""\
            [migrations.SeparateDatabaseAndState(
                state_operations=[{_alter_v(SWITCHED)}])]""")))
        c.migrate("0002")
        assert "0002_change" in c.applied()

    def test_a_changed_building_declaration_is_refused(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS_STATED,
                              f"[{_alter_v(_v(SERVING, [NEXT_CHANGED]))}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert "index 'exact2''s truncate_bits from 14 to 13" in str(e.value)

    def test_a_declaration_changed_while_it_moves_is_refused(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS_STATED,
                              f"[{_alter_v(_v(NEXT_CHANGED, [SERVING]))}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert "index 'exact2''s truncate_bits from 14 to 13" in str(e.value)

    def test_a_column_repointed_by_its_stated_id_is_refused(self, case):
        third = NEXT.replace('"exact2"', '"exact3"')
        c = case(graph=_graph(_v(SERVING, [NEXT, third]), COLUMNS_STATED,
                              f"[{_alter_bidx('v_next', 'exact3')}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert "moves v_next on thing from the blind index 'exact2' of v " \
               "to 'exact3'" in str(e.value)

    def test_removing_a_building_index_passes(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS_STATED, textwrap.dedent(f"""\
            [migrations.RemoveField(model_name="thing", name="v_next"),
             {_alter_v(_v(SERVING))}]""")))
        c.migrate("0002")
        assert "0002_change" in c.applied()

    def test_replacing_the_serving_index_with_an_undeclared_one_is_refused(
            self, case):
        """Today's #303 refusal, kept: the new serving index was never
        building, so no reindex can have filled its column. One message,
        not one per column of the source."""
        c = case(graph=_graph(_v(SERVING), _bidx("v_bidx"),
                              f"[{_alter_v(_v(NEXT))}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        msg = str(e.value)
        assert "index_id from exact to exact2" in msg
        assert "moves v_bidx" not in msg


    # -- PR #334 review ---------------------------------------------------

    def test_a_column_renamed_beside_the_switch_is_still_refused(self, case):
        """Review finding 1: the comparison follows the column through the
        migration's `RenameField`, so a rename does not hide the repoint."""
        c = case(graph=_graph(BUILDING, COLUMNS, textwrap.dedent(f"""\
            [{_alter_v(SWITCHED)},
             migrations.RenameField(model_name="thing", old_name="v_bidx",
                                    new_name="v_bidx_old")]""")))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert ("moves v_bidx_old on thing from the blind index 'exact' of "
                "v to 'exact2'") in str(e.value)

    def test_a_model_renamed_beside_the_switch_is_still_refused(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS, textwrap.dedent(f"""\
            [{_alter_v(SWITCHED)},
             migrations.RenameModel(old_name="Thing", new_name="Item")]""")))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert ("moves v_bidx on item from the blind index 'exact' of v to "
                "'exact2'") in str(e.value)

    def test_a_renamed_column_that_states_its_id_passes(self, case):
        c = case(graph=_graph(BUILDING, COLUMNS_STATED, textwrap.dedent(f"""\
            [{_alter_v(SWITCHED)},
             migrations.RenameField(model_name="thing", old_name="v_bidx",
                                    new_name="v_bidx_old")]""")))
        c.migrate("0002")
        assert "0002_change" in c.applied()

    def test_a_column_dropped_and_added_again_is_not_a_repoint(self, case):
        """Review finding 5: the re-added column is new and empty."""
        c = case(graph=_graph(BUILDING, COLUMNS, textwrap.dedent(f"""\
            [{_alter_v(SWITCHED)},
             migrations.RemoveField(model_name="thing", name="v_bidx"),
             migrations.AddField(model_name="thing", name="v_bidx",
                 field=fieldseal_django.fields.EncryptedIndex(
                     source="v", index_id="exact2"))]""")))
        c.migrate("0002")
        assert "0002_change" in c.applied()

    def test_an_identity_change_names_a_building_index_too(self, case):
        """Review finding 4: building indexes are derived under the same
        column_uuid, so a field with only building indexes gets the index
        note in the identity refusal."""
        other = _v(None, [NEXT]).replace(UUID_V, UUID_V[:-1] + "2")
        c = case(graph=_graph(_v(None, [NEXT]), _bidx("v_next", "exact2"),
                              f"[{_alter_v(other)}]"))
        c.migrate("0001")
        with pytest.raises(FieldsealNotSupported) as e:
            c.migrate("0002")
        assert "blind index is derived under the same column_uuid" in str(
            e.value)


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(("old", "new"), [
    ("plain", "building"),
    ("building", "switched"),
    ("building", "plain"),
], ids=["add-building", "switch", "remove-building"])
def test_the_alter_field_runs_no_sql(old, new):
    """Adding a building index, the switch and removing one change no
    column (`building` is in `non_db_attrs`), on every backend (#283)."""
    fields = {
        "plain": lambda: Encrypted(models.EmailField(),
                                   column_uuid=COL_BUILDING_FIRST_EMAIL,
                                   index=_hmac()),
        "building": lambda: Encrypted(models.EmailField(),
                                      column_uuid=COL_BUILDING_FIRST_EMAIL,
                                      index=_hmac(),
                                      building=[_hmac("exact2", 14)]),
        "switched": lambda: Encrypted(models.EmailField(),
                                      column_uuid=COL_BUILDING_FIRST_EMAIL,
                                      index=_hmac("exact2", 14),
                                      building=[_hmac()]),
    }
    a, b = fields[old](), fields[new]()
    for f in (a, b):
        f.set_attributes_from_name("v")
    with connection.schema_editor() as editor:
        assert not editor._field_should_be_altered(a, b)
    x = EncryptedIndex(source="v")
    y = EncryptedIndex(source="v", index_id="exact")
    for f in (x, y):
        f.set_attributes_from_name("v_bidx")
    with connection.schema_editor() as editor:
        assert not editor._field_should_be_altered(x, y)


def test_makemigrations_writes_alter_fields_for_the_switch():
    """What `makemigrations` emits for the switch: `AlterField`s only."""
    from django.db.migrations.state import ModelState

    def state(v, bidx_id):
        return ProjectState(models={("app252", "thing"): ModelState(
            "app252", "Thing", [
                ("id", models.BigAutoField(primary_key=True)),
                ("v", v),
                ("v_bidx", EncryptedIndex(source="v", index_id=bidx_id)),
                ("v_next", EncryptedIndex(source="v", index_id="exact2")),
            ])})

    before = state(Encrypted(models.EmailField(), column_uuid=UUID_V,
                             index=_hmac(), building=[_hmac("exact2", 14)]),
                   None)
    after = state(Encrypted(models.EmailField(), column_uuid=UUID_V,
                            index=_hmac("exact2", 14), building=[_hmac()]),
                  "exact")
    changes = MigrationAutodetector(before, after)._detect_changes()
    ops = [type(op).__name__ + ":" + op.name
           for m in changes["app252"] for op in m.operations]
    assert ops == ["AlterField:v", "AlterField:v_bidx"]
