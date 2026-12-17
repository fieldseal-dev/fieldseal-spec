"""`db_default` on an encrypted column or its index column is refused (#469).

Django renders a `db_default` into the table definition once. On an
encrypted column that is one envelope, under one key, which the database
copies into every row that leaves the column out; on an indexed one, the
index sibling was derived from Django's `DatabaseDefault` placeholder, so
`filter(tag="red")` missed every such row. `docs/12` §1.4.
"""

from __future__ import annotations

import pytest
from django.db import connection, models
from django.db.models import Value
from django.test.utils import isolate_apps, override_settings

from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta
from fieldseal_django.apps import build_client, get_client, reset_client
from fieldseal_django.errors import FieldsealConfigurationError
from fieldseal_django.fields import EncryptedIndex

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

COL = "0190a0a0-0000-7000-8000-000000469001"
TABLE = "0190a0a0-0000-7000-8000-000000469000"


def _index() -> BlindIndex:
    return BlindIndex(suite_id=0xFF01, index_id="exact", idf="hmac-sha512",
                      normalize="nfc-casefold-v1", truncate_bits=15,
                      projected_population=100_000)


def _tag(**kw):
    return Encrypted(models.CharField(max_length=20), column_uuid=COL, **kw)


# -- the refusal -------------------------------------------------------------

@pytest.mark.parametrize("db_default", ["red", None, Value("red")],
                         ids=["value", "none", "expression"])
def test_db_default_on_an_encrypted_column_is_refused(db_default):
    """`None` too: the encrypted column gains nothing from it, and its index
    sibling was derived from the placeholder, so a NULL value got a non-NULL
    index (spec §10.2)."""
    with pytest.raises(FieldsealConfigurationError,
                       match=r"(?s)db_default.*#469.*default="):
        _tag(index=_index(), null=True, db_default=db_default)


def test_db_default_on_the_inner_field_is_refused():
    """The inner field has no column, so its db_default was ignored and the
    column silently had none."""
    with pytest.raises(FieldsealConfigurationError, match="inner field"):
        Encrypted(models.CharField(max_length=20, db_default="red"),
                  column_uuid=COL)


@pytest.mark.parametrize("make", [
    lambda: Encrypted.index_column("tag", db_default=b"x"),
    lambda: EncryptedIndex(source="tag", db_default=b"x"),
    lambda: EncryptedIndex(source="tag", db_default=None),
], ids=["index_column", "EncryptedIndex", "EncryptedIndex-none"])
def test_db_default_on_the_index_column_is_refused(make):
    """Both spellings the issue's comment found accepted."""
    with pytest.raises(FieldsealConfigurationError, match="#469"):
        make()


def test_a_migration_stating_one_is_refused_when_it_loads():
    """The field is constructed when the migration file is imported, so the
    message arrives there. No such migration could have applied before
    either: the historical model carries no `FieldsealMeta`, and encrypting
    the default for the DDL raised (`docs/12` §1.4)."""
    source = ("from django.db import models\n"
              "import fieldseal_django.fields\n"
              "field = fieldseal_django.fields.Encrypted("
              f"models.CharField(max_length=20), column_uuid={COL!r}, "
              "db_default='red')\n")
    with pytest.raises(FieldsealConfigurationError, match="#469"):
        exec(source, {})  # noqa: S102 - a migration file's statement


def test_without_db_default_construction_is_unchanged():
    field = _tag(index=_index(), default="red")
    assert "db_default" not in field.deconstruct()[3]
    assert not EncryptedIndex(source="tag").has_db_default()


# -- default=, and the repair for a table that has the DEFAULT --------------

@pytest.fixture
def tagged():
    """An indexed model with `default=`, its table, and a client whose index
    registry includes it (an `isolate_apps` model is not in the project's)."""
    with isolate_apps("tests") as apps:
        class Tagged(models.Model):
            tag = _tag(index=_index(), default="red")
            tag_bidx = Encrypted.index_column("tag")
            fieldseal = FieldsealMeta(table_uuid=TABLE)

            class Meta:
                app_label = "tests"
                db_table = "tests_tagged469"

        reset_client()
        client = build_client(apps)
        reset_client()
        with override_settings(FIELDSEAL={"CLIENT": client}):
            with connection.schema_editor() as ed:
                ed.create_model(Tagged)
            try:
                yield Tagged
            finally:
                with connection.schema_editor() as ed:
                    ed.delete_model(Tagged)
                reset_client()


def _envelopes() -> list[bytes]:
    with connection.cursor() as cur:
        cur.execute("SELECT tag FROM tests_tagged469 ORDER BY id")
        return [bytes(r[0]) for r in cur.fetchall()]


@pytest.mark.django_db(transaction=True)
def test_default_is_encrypted_per_write_and_found(tagged):
    """The remedy the message names: each row gets its own envelope and an
    index derived from the value."""
    tagged.objects.create()
    tagged.objects.create()
    assert [t.tag for t in tagged.objects.filter(tag="red")] == ["red"] * 2
    assert len(set(_envelopes())) == 2


@pytest.mark.django_db(transaction=True)
def test_resaving_rows_written_through_a_baked_default_repairs_them(tagged):
    """`docs/12` §1.4's repair for a table built from the models before the
    refusal: rows the database filled from the DEFAULT share one envelope
    and carry no index derived from their value. Planted here as #469
    measured them: one envelope copied into each row. Re-saving re-encrypts
    each under a fresh nonce and derives its index, and the lookup finds
    them."""
    blob = get_client().encrypt(b"red",
                                tagged._meta.get_field("tag")
                                .fieldseal_context())
    with connection.cursor() as cur:
        for _ in range(2):
            cur.execute("INSERT INTO tests_tagged469 (tag, tag_bidx) "
                        "VALUES (%s, NULL)", [blob])
    assert list(tagged.objects.filter(tag="red")) == []
    assert len(set(_envelopes())) == 1
    for row in tagged.objects.all():
        row.save()
    assert [t.tag for t in tagged.objects.filter(tag="red")] == ["red"] * 2
    assert len(set(_envelopes())) == 2
