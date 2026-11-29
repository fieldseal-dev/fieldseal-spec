"""`migrate` refuses a migration that takes a column out of `Encrypted`
(#319).

An `AlterField` from `Encrypted(...)` to a plain field leaves the stored
envelopes where they are, and the field stops decrypting them: reads return
the envelope bytes (or, under `storage="base64"`, its text) as the value,
and writes store plaintext beside them. Refused on every backend, in the
direction the plan runs: forwards from `Encrypted` to a plain field, and
unapplying a change from a plain field into `Encrypted`, `ConvertToEncrypted`
included. Going into `Encrypted` passes, and so does unapplying a change out
of it. These tests run real `migrate` commands over the model-less
`tests.app252` through the `case` fixture of `conftest.py`, as the #288 and
#252 tests do.
"""

from __future__ import annotations

import textwrap

import pytest
from django.core.management import call_command
from django.db import connection, models
from django.test.utils import isolate_apps, override_settings

from fieldseal_django import Encrypted, FieldsealMeta, FieldsealNotSupported

from .migration_cases import alter, create, guard_off, mig, serial

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.filterwarnings("ignore::fieldseal.errors.FieldsealWarning"),
]

UUID = "018f3c2e-0000-7000-8000-000000319001"
ENVELOPE = b"\x01\xff stand-in for an envelope"


def enc(inner: str = "models.CharField(max_length=100)", **kw: str) -> str:
    extra = "".join(f", {k}={v}" for k, v in kw.items())
    return (f"fieldseal_django.fields.Encrypted({inner}, "
            f"column_uuid={UUID!r}, null=True{extra})")


def convert(field: str) -> str:
    return (f'[fieldseal_django.operations.ConvertToEncrypted('
            f'model_name="thing", name="v", field={field})]')


BINARY = "models.BinaryField(null=True)"
CHAR = "models.CharField(max_length=100, null=True)"
TEXT = "models.TextField(null=True)"

#: (id, the Encrypted declaration, the plain field the migration alters to).
#: The first two passed on PostgreSQL before #319 too (no type change, so no
#: cast); every one passed on SQLite.
EXITS = [
    ("binary-field", enc("models.BinaryField()"), BINARY),
    ("base64-to-text", enc(storage='"base64"'), TEXT),
    ("char-field", enc(), CHAR),
]
_ARGS = [e[1:] for e in EXITS]
_IDS = [e[0] for e in EXITS]


# -- what the refusal guards against -----------------------------------------


def _model(table: str, field: models.Field) -> type[models.Model]:
    n = next(serial)
    return type(f"Exit319_{n}", (models.Model,), {
        "__module__": "tests",
        "v": field,
        "fieldseal": FieldsealMeta(
            table_uuid="018f3c2e-0000-7000-8000-000000319000"),
        "Meta": type("Meta", (), {"db_table": table, "managed": False}),
    })


@isolate_apps("tests")
def test_what_leaving_encrypted_does_when_it_is_applied(case):
    """Measured with the guard off: a value written through the `Encrypted`
    field reads back through the plain one as its envelope, with no error,
    and a write through the plain field stores the plaintext."""
    c = case(enc("models.BinaryField()"), alter(BINARY))
    c.migrate("0001")
    Sealed = _model(c.table, Encrypted(models.BinaryField(), column_uuid=UUID,
                                       null=True))
    Sealed.objects.create(v=b"secret")
    with guard_off():
        c.migrate("0002")
    Plain = _model(c.table, models.BinaryField(null=True))
    [read] = [bytes(r.v) for r in Plain.objects.all()]
    assert read != b"secret"
    assert Sealed.objects.get().v == b"secret"  # it was an envelope
    Plain.objects.create(v=b"new secret")
    assert c.values()[-1] == b"new secret"


# -- refused: forwards --------------------------------------------------------


@pytest.mark.parametrize(("old", "new"), _ARGS, ids=_IDS)
def test_migrate_refuses_leaving_encrypted_before_any_ddl(case, old, new):
    c = case(old, alter(new))
    c.migrate("0001")
    stored = ENVELOPE.hex() if "base64" in old else ENVELOPE
    c.insert(stored)
    with pytest.raises(FieldsealNotSupported, match="out of Encrypted"):
        c.migrate("0002")
    assert "0002_change" not in c.applied()
    assert c.values() == [stored]


@pytest.mark.parametrize(("old", "new"), _ARGS, ids=_IDS)
def test_migrate_fake_is_refused_too(case, old, new):
    c = case(old, alter(new))
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported, match="out of Encrypted"):
        call_command("migrate", "app252", "0002", fake=True, verbosity=0)
    assert "0002_change" not in c.applied()


def test_convert_to_encrypted_out_of_encrypted_is_refused(case):
    """`ConvertToEncrypted` converts both ways, and out of `Encrypted` it
    is the same exit: on SQLite a plain `AlterField`, on PostgreSQL a
    `convert_from` that is not a decryption."""
    c = case(enc(), convert(CHAR))
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002")
    assert "ConvertToEncrypted v on thing takes the column out of " \
        "Encrypted" in str(e.value)
    assert "0002_change" not in c.applied()


def test_the_database_operations_of_separate_database_and_state_are_checked(
        case):
    change = textwrap.dedent(f"""[
        migrations.SeparateDatabaseAndState(
            database_operations={alter(BINARY)},
            state_operations={alter(BINARY)},
        ),
    ]""")
    c = case(enc("models.BinaryField()"), change)
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported, match="out of Encrypted"):
        c.migrate("0002")
    assert "0002_change" not in c.applied()


def test_the_escape_hatch_carries_the_change(case):
    """`state_operations` alone: the operator's statement that the values
    were decrypted by other means."""
    change = textwrap.dedent(f"""[
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations={alter(BINARY)},
        ),
    ]""")
    c = case(enc("models.BinaryField()"), change)
    c.migrate("0001")
    c.migrate("0002")
    assert "0002_change" in c.applied()
    c.migrate("0001")
    assert "0002_change" not in c.applied()


# -- refused: unapplying a change into Encrypted ------------------------------


def test_unapplying_a_change_into_encrypted_is_refused(case):
    """`BinaryField` into `Encrypted(BinaryField())` needs no conversion on
    any backend, and once a value is written through the field its
    rollback is the same exit."""
    c = case(BINARY, alter(enc("models.BinaryField()")))
    c.migrate("0002")
    c.insert(ENVELOPE)
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0001")
    msg = str(e.value)
    assert "unapplying AlterField v on thing takes the column out of " \
        "Encrypted, from Encrypted(BinaryField) to BinaryField" in msg
    assert "0002_change" in c.applied()
    assert c.values() == [ENVELOPE]


def test_unapplying_a_conversion_is_refused(case):
    c = case(CHAR, convert(enc()))
    c.migrate("0002")
    with pytest.raises(FieldsealNotSupported,
                       match="unapplying ConvertToEncrypted v on thing"):
        c.migrate("0001")
    assert "0002_change" in c.applied()


def test_unapplying_with_fake_is_refused_too(case):
    c = case(BINARY, alter(enc("models.BinaryField()")))
    c.migrate("0002")
    with pytest.raises(FieldsealNotSupported, match="out of Encrypted"):
        call_command("migrate", "app252", "0001", fake=True, verbosity=0)
    assert "0002_change" in c.applied()


def test_unapplying_a_conversion_with_fake_is_refused_too(case):
    c = case(CHAR, convert(enc()))
    c.migrate("0002")
    with pytest.raises(FieldsealNotSupported, match="mark it unapplied"):
        call_command("migrate", "app252", "0001", fake=True, verbosity=0)
    assert "0002_change" in c.applied()


def test_unapplying_through_database_operations_is_refused(case):
    change = textwrap.dedent(f"""[
        migrations.SeparateDatabaseAndState(
            database_operations={alter(enc("models.BinaryField()"))},
            state_operations={alter(enc("models.BinaryField()"))},
        ),
    ]""")
    c = case(BINARY, change)
    c.migrate("0002")
    with pytest.raises(FieldsealNotSupported,
                       match="unapplying AlterField v on thing"):
        c.migrate("0001")
    assert "0002_change" in c.applied()


@pytest.mark.parametrize(("old", "field"), [
    (enc(storage='"base64"'), CHAR),
    (enc("models.IntegerField()"), "models.IntegerField(null=True)"),
], ids=["from-base64", "from-integer"])
def test_a_conversion_out_of_encrypted_gets_the_exit_message_first(
        case, old, field):
    """The operation's own refusals would send the operator to a plain
    `AlterField` or the two-column shape into Encrypted, which would only
    meet this refusal on the next run."""
    c = case(old, convert(field))
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002")
    assert "takes the column out of Encrypted" in str(e.value)
    assert "does not decrypt either" in str(e.value)


def test_every_exit_in_the_plan_is_in_one_refusal(case):
    other = "018f3c2e-0000-7000-8000-000000319002"
    x = (f"fieldseal_django.fields.Encrypted(models.BinaryField(), "
         f"column_uuid={other!r}, null=True)")
    c = case(graph=lambda t: {
        "0001_initial": create(t, enc("models.BinaryField()"),
                               extra=f'("x", {x}),'),
        "0002_change": mig(["0001_initial"], textwrap.dedent(f"""[
            {alter(BINARY)[1:-1]},
            migrations.AlterField(model_name="thing", name="x",
                                  field={BINARY}),
        ]""")),
    })
    c.migrate("0001_initial")
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002_change")
    msg = str(e.value)
    assert "AlterField v on thing takes the column out" in msg
    assert "AlterField x on thing takes the column out" in msg


def test_a_later_error_does_not_lose_a_refusal_already_found(
        case, monkeypatch):
    """The walk goes on past a refusal now, so an error further on must
    not replace it; the error is kept as the refusal's cause."""
    from fieldseal_django import operations as ops

    def walk(plan, connection):
        yield "app252.0002_change: the refusal already found"
        raise LookupError("a later operation's state")

    monkeypatch.setattr(ops, "_unsafe_alter_fields", walk)
    c = case(enc("models.BinaryField()"), alter(BINARY))
    with pytest.raises(FieldsealNotSupported,
                       match="the refusal already found") as e:
        c.migrate("0002")
    assert isinstance(e.value.__cause__, LookupError)


class _RoutedAway:
    def allow_migrate(self, db, app_label, model_name=None, **hints):
        model = hints.get("model")
        if model is not None and model._meta.app_label == "app252":
            return False
        return None


def test_a_model_routed_away_is_not_refused(case):
    """No DDL runs for it on this database, as for #252 and #288."""
    c = case(enc("models.BinaryField()"), alter(BINARY))
    with override_settings(DATABASE_ROUTERS=[_RoutedAway()]):
        c.migrate("0002")
        assert "0002_change" in c.applied()
        c.migrate("zero")


def test_an_exit_rewritten_as_a_conversion_goes_back_into_encrypted(case):
    """The route the docs give a string column that left binary storage
    past the refusals: its `AlterField` rewritten as `ConvertToEncrypted`,
    whose unapply goes into Encrypted and converts the text (on PostgreSQL
    with `convert_to`, where the plain `AlterField` would cast)."""
    c = case(enc(), convert(CHAR))
    with guard_off():
        c.migrate("0002")
    c.insert("ada@example.com")
    c.migrate("0001")
    assert "0002_change" not in c.applied()
    assert c.values() == [b"ada@example.com"
                          if connection.vendor == "postgresql"
                          else "ada@example.com"]


def test_the_escape_hatch_rolls_back_a_conversion(case):
    """What the message says to do for a conversion nothing was written
    through: the migration edited into a `SeparateDatabaseAndState`, the
    column change as `RunSQL` with its reverse."""
    def change(table):
        if connection.vendor == "postgresql":
            sql = (f"ALTER TABLE {table} ALTER COLUMN v TYPE bytea "
                   "USING convert_to(v, 'UTF8')")
            back = (f"ALTER TABLE {table} ALTER COLUMN v TYPE "
                    "varchar(100) USING convert_from(v, 'UTF8')")
        else:
            sql = back = "SELECT 1"
        return textwrap.dedent(f"""[
            migrations.SeparateDatabaseAndState(
                database_operations=[migrations.RunSQL({sql!r}, {back!r})],
                state_operations={alter(enc())},
            ),
        ]""")
    c = case(CHAR, change)
    c.migrate("0001")
    c.insert("ada@example.com")
    c.migrate("0002")
    c.migrate("0001")
    assert "0002_change" not in c.applied()
    assert c.values() == ["ada@example.com"]


# -- allowed ------------------------------------------------------------------


def test_into_encrypted_passes(case):
    c = case(BINARY, alter(enc("models.BinaryField()")))
    c.migrate("0002")
    assert "0002_change" in c.applied()


@pytest.mark.parametrize(("old", "new"), [
    *_ARGS[:2],
    pytest.param(*_ARGS[2], marks=pytest.mark.skipif(
        connection.vendor == "postgresql",
        reason="varchar back into bytea is #252's cast refusal")),
], ids=_IDS)
def test_unapplying_a_change_out_of_encrypted_passes(case, old, new):
    """The column goes back into `Encrypted`: a value written as plaintext
    meanwhile is refused in `strict` (NOT_CIPHERTEXT), and read as legacy
    plaintext only in `permissive`. It is also how a project that applied
    such a migration before #319 gets back."""
    c = case(old, alter(new))
    with guard_off():
        c.migrate("0002")
    c.migrate("0001")
    assert "0002_change" not in c.applied()


def test_a_plain_alter_field_between_plain_fields_passes(case):
    c = case(CHAR, alter("models.CharField(max_length=200, null=True)"))
    c.migrate("0002")
    assert "0002_change" in c.applied()


# -- the message --------------------------------------------------------------


def test_the_message(case):
    c = case(enc("models.BinaryField()"), alter(BINARY))
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002")
    msg = str(e.value)
    assert "app252.0002_change: AlterField v on thing takes the column out " \
        "of Encrypted, from Encrypted(BinaryField) to BinaryField" in msg
    assert "reads return the envelope bytes" in msg
    assert "writes store plaintext" in msg
    assert "spec §10.2" in msg
    assert "migrate --fake" in msg
    assert "SeparateDatabaseAndState" in msg and "state_operations" in msg
    assert "Nothing has run: migrate refused the plan before any DDL" in msg
    assert "two-column shape in reverse (docs/12 §7)" in msg
    assert "edit 0002_change so that a SeparateDatabaseAndState" in msg
    assert "migrate --fake would record the change" in msg
    assert "issues/319" in msg


def test_the_message_for_base64_storage(case):
    c = case(enc(storage='"base64"'), alter(TEXT))
    c.migrate("0001")
    with pytest.raises(FieldsealNotSupported) as e:
        c.migrate("0002")
    assert "the envelope's base64 text as the value" in str(e.value)
