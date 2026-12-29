"""Models for the adapter suite -- the `docs/12` §1 declaration shape."""

from __future__ import annotations

from django.db import models
from django.db.models import Q

from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta, Override
from fieldseal_django.query import FieldsealManager

TABLE_PATIENT = "018f3c2e-0000-7000-8000-000000000001"
COL_EMAIL = "018f3c2e-0000-7000-8000-000000000002"
COL_NOTE = "018f3c2e-0000-7000-8000-000000000003"
COL_AGE = "018f3c2e-0000-7000-8000-000000000004"
COL_NICKNAME = "018f3c2e-0000-7000-8000-000000000005"


class Patient(models.Model):
    """The worked example from `docs/12` §1."""

    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_EMAIL,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    email_bidx = Encrypted.index_column("email")

    # No index: the common case, and the one that must refuse `exact` rather
    # than scanning or returning nothing.
    note = Encrypted(models.TextField(blank=True), column_uuid=COL_NOTE,
                     null=True)

    # A non-text inner type, to exercise the codec's `value_to_string` route.
    age = Encrypted(models.IntegerField(), column_uuid=COL_AGE, null=True)

    # Nullable *and* indexed: the combination the NULL query semantics need.
    # NULL plaintext stores NULL in both columns, so `filter(nickname=None)`
    # and `__isnull` are answered exactly by the envelope column with no
    # blind index involved.
    nickname = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_NICKNAME,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    nickname_bidx = Encrypted.index_column("nickname")

    created = models.DateTimeField(auto_now_add=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_PATIENT)

    class Meta:
        # A *plaintext* get_latest_by: the earliest()/latest() no-argument
        # fallback must keep working when the declaration is fine (the
        # encrypted-declaration case is E009, tested in isolation).
        get_latest_by = "created"


TABLE_DOC = "018f3c2e-0000-7000-8000-000000000010"
COL_BODY = "018f3c2e-0000-7000-8000-000000000011"
COL_HANDLE = "018f3c2e-0000-7000-8000-000000000012"


class TenantDoc(models.Model):
    """A tenant-bound column: the L3 side channel of `docs/12` §4.

    Django field types cannot see the record, so the tenant arrives through a
    contextvar. The property that matters is that an unset tenant *fails*
    rather than quietly encrypting under a tenantless context.
    """

    body = Encrypted(models.TextField(), column_uuid=COL_BODY)

    # Indexed *and* tenant-bound: the index path's half of the binding. The
    # tenant enters the index context exactly as it enters the envelope's, so
    # one value in two tenants is two index values (spec §5.2, §7.2). Another
    # tenant's row can still share one by chance (#556). Nullable so the rows
    # the other tenant tests write need not carry one.
    handle = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_HANDLE,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    handle_bidx = Encrypted.index_column("handle")

    fieldseal = FieldsealMeta(table_uuid=TABLE_DOC, tenant_bound=True)


TABLE_PERSON = "018f3c2e-0000-7000-8000-000000000020"
COL_LEGAL_NAME = "018f3c2e-0000-7000-8000-000000000021"


class Person(models.Model):
    """A `docs/12` §10.3 `bucket` column, and the case it exists for.

    A legal name is exactly where a character outside the pinned Unicode
    version legitimately appears, and refusing a person's name is a hard
    failure for that person. So this column takes the other side of §10.3's
    pair from `Patient.email`, which is machine-shaped and stays `refuse`.

    The override carries the same `{reason, approved_by, date}` ceremony spec
    §7.6 requires to relax the cardinality gate, and for the same reason: it
    is a per-column relaxation of a default-deny rule, so it should be a
    recorded act rather than a setting somebody copies.
    """

    legal_name = Encrypted(
        models.CharField(max_length=200),
        column_uuid=COL_LEGAL_NAME,
        unindexable_noun="name",
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
            on_unindexable="bucket",
            unindexable_override=Override(
                reason="legal names legitimately contain post-pin characters; "
                       "refusing them is a hard failure for the person",
                approved_by="tests",
                date="2026-08-26",
            ),
        ),
    )
    legal_name_bidx = Encrypted.index_column("legal_name")

    fieldseal = FieldsealMeta(table_uuid=TABLE_PERSON)


TABLE_VISIT = "018f3c2e-0000-7000-8000-000000000030"
COL_REASON = "018f3c2e-0000-7000-8000-000000000031"


class Visit(models.Model):
    """A relation onto `Patient`, for the traversal refusals (docs/12 §3.2).

    It carries an indexed encrypted column of its own so its manager is the
    verifying one: the traversal refusal has two layers -- filter() time on a
    `FieldsealQuerySet`, compile time for every other queryset -- and this
    model exercises both (the second through a hand-built plain queryset).
    """

    patient = models.ForeignKey(Patient, on_delete=models.CASCADE)
    reason = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_REASON,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    reason_bidx = Encrypted.index_column("reason")

    fieldseal = FieldsealMeta(table_uuid=TABLE_VISIT)


class Referral(models.Model):
    """An FK whose `limit_choices_to` names an encrypted column ([#118]).

    Not a declaration anyone should write, and that is exactly why it is
    here: Django applies `limit_choices_to` through `complex_filter(Q)` at
    four sites, and two of them are not the caller's choice of manager.
    `ForeignKey.validate` uses `Patient._base_manager` -- a plain `Manager`
    -- so an ordinary `full_clean()` on this model reached the blind index
    with no queryset layer above it at all; `Field.get_choices` uses
    `_default_manager`, so a form choice list reached it through the
    verifying queryset but round the side of `_filter_or_exclude`, recording
    no §7.5 obligation. One declaration, both doors.
    """

    patient = models.ForeignKey(
        Patient,
        on_delete=models.CASCADE,
        limit_choices_to=Q(email="ada@example.com"),
    )


TABLE_TWO_INDEXES = "018f3c2e-0000-7000-8000-000000000040"
COL_TWO_EMAIL = "018f3c2e-0000-7000-8000-000000000041"


class TwoIndexColumns(models.Model):
    """Two index columns over one source (#242 review), each storing its own
    declaration since #327: the serving index and a building one.

    `pre_save` derives each column under its own declaration, so every path
    that writes the index outside `pre_save` has to write both as well.
    """

    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_TWO_EMAIL,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
        building=[BlindIndex(
            suite_id=0xFF01,
            index_id="exact2",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=14,
            projected_population=100_000,
        )],
    )
    email_bidx = Encrypted.index_column("email", index_id="exact")
    email_bidx2 = Encrypted.index_column("email", index_id="exact2")

    fieldseal = FieldsealMeta(table_uuid=TABLE_TWO_INDEXES)


# -- backfill fixtures (tools/backfill/PROCEDURE.md §6.1) ----------------------

TABLE_LEGACY_IN_PLACE = "018f3c2e-0000-7000-8000-000000000050"
COL_LEGACY_SECRET = "018f3c2e-0000-7000-8000-000000000051"
COL_LEGACY_MEMO = "018f3c2e-0000-7000-8000-000000000052"


class LegacyInPlace(models.Model):
    """The in-place shape: the encrypted column itself holds legacy bytes.

    These columns are `binary`, so the legacy bytes must already be spec
    §3.6's rendering of the value. (A `base64` column holds legacy text
    instead, read back as stored since #245; its in-place test declares its
    own model, since one here would raise `fieldseal.W003`.) The tests put
    the legacy values there with raw SQL, since every ORM write encrypts.
    """

    secret = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_LEGACY_SECRET,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    secret_bidx = Encrypted.index_column("secret")
    memo = Encrypted(models.TextField(), column_uuid=COL_LEGACY_MEMO,
                     null=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_LEGACY_IN_PLACE)


TABLE_LEGACY_TWO_COLUMN = "018f3c2e-0000-7000-8000-000000000060"
COL_LEGACY_EMAIL = "018f3c2e-0000-7000-8000-000000000061"
COL_LEGACY_AGE = "018f3c2e-0000-7000-8000-000000000062"


class LegacyTwoColumn(models.Model):
    """The two-column shape (`docs/04` §11): a legacy plaintext column
    beside each encrypted one.

    `age_legacy` is text on purpose: a legacy value that is not an integer
    is refused by the codec while the write is compiled, which is the
    failure that has to stay one value's failure.
    """

    email_legacy = models.CharField(max_length=200, null=True)
    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_LEGACY_EMAIL,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    email_bidx = Encrypted.index_column("email")
    age_legacy = models.CharField(max_length=20, null=True)
    age = Encrypted(models.IntegerField(), column_uuid=COL_LEGACY_AGE,
                    null=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_LEGACY_TWO_COLUMN)


TABLE_LEGACY_UUID_KEY = "018f3c2e-0000-7000-8000-000000000070"
COL_LEGACY_UUID_NAME = "018f3c2e-0000-7000-8000-000000000071"


class LegacyUuidKey(models.Model):
    """A UUID primary key, for the cursor's second key type."""

    id = models.UUIDField(primary_key=True)
    name_legacy = models.CharField(max_length=100, null=True)
    name = Encrypted(models.CharField(max_length=100),
                     column_uuid=COL_LEGACY_UUID_NAME, null=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_LEGACY_UUID_KEY)


TABLE_SUITE_TWO = "018f3c2e-0000-7000-8000-0000000000e0"
COL_SUITE_TWO_HANDLE = "018f3c2e-0000-7000-8000-0000000000e1"


class SuiteTwoDoc(models.Model):
    """An index declared under `0xFF02` while the write suite is `0xFF01`.

    Spec §7.2 (#213): the index context's `suite_id` is the suite the index
    is *declared* under, never the client's write suite, so this column's
    index is derived under `0xFF02` although every envelope is written under
    `0xFF01`. Every parameter other than the suite is `Patient.email`'s.
    """

    handle = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_SUITE_TWO_HANDLE,
        index=BlindIndex(
            suite_id=0xFF02,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    handle_bidx = Encrypted.index_column("handle")

    fieldseal = FieldsealMeta(table_uuid=TABLE_SUITE_TWO)


TABLE_TENANT_IN_PLACE = "018f3c2e-0000-7000-8000-0000000000f0"
COL_TENANT_IN_PLACE_SECRET = "018f3c2e-0000-7000-8000-0000000000f1"


class TenantInPlace(models.Model):
    """A tenant-bound, in-place, `binary`, HMAC-indexed column, with the
    tenant in a plain nullable integer column of the same row (PROCEDURE
    §5.5). The backfill's tenant-binding scenarios (BF-23 to BF-27) run
    over it; the legacy bytes are planted with raw SQL, as in
    `LegacyInPlace`.
    """

    tenant = models.IntegerField(null=True)
    #: A second integer column, so that a new run can name another tenant
    #: column (BF-25), and one that is not a supported type (BF-26).
    region = models.IntegerField(null=True)
    stamp = models.DateTimeField(null=True)
    secret = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_TENANT_IN_PLACE_SECRET,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    secret_bidx = Encrypted.index_column("secret")

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_IN_PLACE,
                              tenant_bound=True)


TABLE_TENANT_UUID = "018f3c2e-0000-7000-8000-0000000000f2"
COL_TENANT_UUID_SECRET = "018f3c2e-0000-7000-8000-0000000000f3"


class TenantUuidInPlace(models.Model):
    """`TenantInPlace` with a UUID tenant column, for the one type whose
    stored form differs between the two databases (32 hex digits on SQLite,
    `uuid.UUID` on PostgreSQL)."""

    tenant = models.UUIDField(null=True)
    secret = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_TENANT_UUID_SECRET,
        null=True,
    )

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_UUID,
                              tenant_bound=True)


TABLE_TENANT_TWO_COLUMN = "018f3c2e-0000-7000-8000-0000000000f4"
COL_TENANT_TWO_COLUMN_SECRET = "018f3c2e-0000-7000-8000-0000000000f5"


class TenantTwoColumn(models.Model):
    """The two-column shape over a tenant-bound column: the legacy
    plaintext sits beside the encrypted column, and the tenant is the
    row's `tenant`."""

    tenant = models.IntegerField(null=True)
    secret_legacy = models.CharField(max_length=100, null=True)
    secret = Encrypted(models.CharField(max_length=100),
                       column_uuid=COL_TENANT_TWO_COLUMN_SECRET, null=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_TWO_COLUMN,
                              tenant_bound=True)


TABLE_TENANT_TEXT = "018f3c2e-0000-7000-8000-0000000000f6"
COL_TENANT_TEXT_SECRET = "018f3c2e-0000-7000-8000-0000000000f7"
TABLE_TENANT_BINARY = "018f3c2e-0000-7000-8000-0000000000fa"
COL_TENANT_BINARY_SECRET = "018f3c2e-0000-7000-8000-0000000000fb"


def _tenant_secret(column_uuid: str) -> "Encrypted":
    return Encrypted(
        models.CharField(max_length=100),
        column_uuid=column_uuid,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )


class TenantTextInPlace(models.Model):
    """`TenantInPlace` with a text tenant column (UTF-8 bytes, §5.5)."""

    tenant = models.CharField(max_length=50, null=True)
    secret = _tenant_secret(COL_TENANT_TEXT_SECRET)
    secret_bidx = Encrypted.index_column("secret")

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_TEXT,
                              tenant_bound=True)


class TenantBinaryInPlace(models.Model):
    """`TenantInPlace` with a binary tenant column (bytes as stored)."""

    tenant = models.BinaryField(null=True)
    secret = _tenant_secret(COL_TENANT_BINARY_SECRET)
    secret_bidx = Encrypted.index_column("secret")

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_BINARY,
                              tenant_bound=True)


TABLE_TENANT_MIXED = "018f3c2e-0000-7000-8000-0000000000fc"
COL_TENANT_MIXED_A = "018f3c2e-0000-7000-8000-0000000000fd"
COL_TENANT_MIXED_B = "018f3c2e-0000-7000-8000-0000000000fe"


def _mixed_column(column_uuid: str, *, tenant_bound: bool) -> "Encrypted":
    return Encrypted(
        models.CharField(max_length=100),
        column_uuid=column_uuid,
        null=True,
        tenant_bound=tenant_bound,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )


class TenantMixed(models.Model):
    """Two in-place columns in one run, one tenant-bound (`b`) and one not
    (`a`), with two integer tenant candidates, as in #291: a run over both
    whose `tenant` is NULL on every row writes `a` and none of `b`. BF-28 to
    BF-31 run over it."""

    tenant = models.IntegerField(null=True)
    region = models.IntegerField(null=True)
    a = _mixed_column(COL_TENANT_MIXED_A, tenant_bound=False)
    a_bidx = Encrypted.index_column("a")
    b = _mixed_column(COL_TENANT_MIXED_B, tenant_bound=True)
    b_bidx = Encrypted.index_column("b")

    fieldseal = FieldsealMeta(table_uuid=TABLE_TENANT_MIXED)


# -- building indexes (#327; spec §7.8's rebuild, PROCEDURE §13) --------------

TABLE_BUILDING_FIRST = "018f3c2e-0000-7000-8000-000000327001"
COL_BUILDING_FIRST_EMAIL = "018f3c2e-0000-7000-8000-000000327002"
TABLE_BUILDING_ONLY = "018f3c2e-0000-7000-8000-000000327003"
COL_BUILDING_ONLY_HANDLE = "018f3c2e-0000-7000-8000-000000327004"


def _hmac_index(index_id: str, truncate_bits: int) -> BlindIndex:
    return BlindIndex(
        suite_id=0xFF01,
        index_id=index_id,
        idf="hmac-sha512",
        normalize="nfc-casefold-v1",
        truncate_bits=truncate_bits,
        projected_population=100_000,
    )


class BuildingFirst(models.Model):
    """A serving index and a building one, with the building index's column
    declared first: a lookup must still compile onto the serving column
    (spec §7.5, one equality per column). The serving column states no
    `index_id`, the form every model written before #327 has."""

    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_BUILDING_FIRST_EMAIL,
        null=True,
        index=_hmac_index("exact", 15),
        building=[_hmac_index("exact2", 14)],
    )
    email_next = Encrypted.index_column("email", index_id="exact2")
    email_bidx = Encrypted.index_column("email")

    fieldseal = FieldsealMeta(table_uuid=TABLE_BUILDING_FIRST)


class BuildingOnly(models.Model):
    """A first index on a column that already holds envelopes: building only,
    so it is written and never queried until the switch."""

    handle = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_BUILDING_ONLY_HANDLE,
        null=True,
        building=[_hmac_index("exact2", 14)],
    )
    handle_next = Encrypted.index_column("handle", index_id="exact2")

    fieldseal = FieldsealMeta(table_uuid=TABLE_BUILDING_ONLY)


# -- the `reindex` job (#328; PROCEDURE §13) ---------------------------------

TABLE_REINDEX_DOC = "018f3c2e-0000-7000-8000-000000328001"
COL_REINDEX_EMAIL = "018f3c2e-0000-7000-8000-000000328002"
COL_REINDEX_HANDLE = "018f3c2e-0000-7000-8000-000000328003"
TABLE_REINDEX_TENANT = "018f3c2e-0000-7000-8000-000000328004"
COL_REINDEX_TENANT_SECRET = "018f3c2e-0000-7000-8000-000000328005"
TABLE_REINDEX_REFUSE = "018f3c2e-0000-7000-8000-000000328006"
COL_REINDEX_REFUSE_NAME = "018f3c2e-0000-7000-8000-000000328007"


def _reindexed(column_uuid: str) -> "Encrypted":
    """A column with its serving index A (`exact`) and a building one B
    (`exact2`), the shape a `reindex` run fills (PROCEDURE §13)."""
    return Encrypted(
        models.CharField(max_length=100),
        column_uuid=column_uuid,
        null=True,
        index=_hmac_index("exact", 15),
        building=[_hmac_index("exact2", 14)],
    )


class ReindexDoc(models.Model):
    """Two columns, each with A serving and B building. Every index column
    states its `index_id`, so a test can make the switch by moving the
    declarations alone (`docs/12` §7): `email_next` keeps storing B when B
    starts to serve."""

    email = _reindexed(COL_REINDEX_EMAIL)
    email_bidx = Encrypted.index_column("email", index_id="exact")
    email_next = Encrypted.index_column("email", index_id="exact2")
    handle = _reindexed(COL_REINDEX_HANDLE)
    handle_bidx = Encrypted.index_column("handle", index_id="exact")
    handle_next = Encrypted.index_column("handle", index_id="exact2")

    fieldseal = FieldsealMeta(table_uuid=TABLE_REINDEX_DOC)


class ReindexTenant(models.Model):
    """`ReindexDoc`'s shape over a tenant-bound column, the tenant in a plain
    nullable integer column of the row (PROCEDURE §5.5), and a second one
    for a run that names another tenant column (BF-43)."""

    tenant = models.IntegerField(null=True)
    region = models.IntegerField(null=True)
    secret = _reindexed(COL_REINDEX_TENANT_SECRET)
    secret_bidx = Encrypted.index_column("secret", index_id="exact")
    secret_next = Encrypted.index_column("secret", index_id="exact2")

    fieldseal = FieldsealMeta(table_uuid=TABLE_REINDEX_TENANT,
                              tenant_bound=True)


class ReindexRefuse(models.Model):
    """A serving index that buckets an unindexable value, under an approved
    override, beside a building one that refuses it (BF-41)."""

    name = Encrypted(
        models.CharField(max_length=100),
        column_uuid=COL_REINDEX_REFUSE_NAME,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
            on_unindexable="bucket",
            unindexable_override=Override(
                reason="the serving index must keep every row findable; the "
                       "building one is declared with refuse on purpose",
                approved_by="tests",
                date="2026-11-29",
            ),
        ),
        building=[_hmac_index("exact2", 14)],
    )
    name_bidx = Encrypted.index_column("name", index_id="exact")
    name_next = Encrypted.index_column("name", index_id="exact2")

    fieldseal = FieldsealMeta(table_uuid=TABLE_REINDEX_REFUSE)


TABLE_PACED_ARGON = "018f3c2e-0000-7000-8000-000000370001"
COL_PACED_ARGON_EMAIL = "018f3c2e-0000-7000-8000-000000370002"


class PacedArgon(models.Model):
    """`bench/backfill-rate`'s `ArgonDoc`, for BF-58 (#370): the two-column
    shape over an Argon2id-indexed column, so a batch's hold is set by the
    derivations, and a plaintext `touched` column the probe writes, which
    the run neither reads nor writes. The index declares no cost, so it runs
    at the spec §7.3 minimum."""

    email_legacy = models.CharField(max_length=200, null=True)
    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_PACED_ARGON_EMAIL,
        null=True,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="argon2id",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    email_bidx = Encrypted.index_column("email")
    touched = models.IntegerField(default=0)

    fieldseal = FieldsealMeta(table_uuid=TABLE_PACED_ARGON)


TABLE_LEGACY_TYPED = "018f3c2e-0000-7000-8000-000000436001"
COL_LEGACY_TYPED_AMOUNT = "018f3c2e-0000-7000-8000-000000436002"
COL_LEGACY_TYPED_STAMP = "018f3c2e-0000-7000-8000-000000436003"
COL_LEGACY_TYPED_NOTE = "018f3c2e-0000-7000-8000-000000436004"
COL_LEGACY_TYPED_COUNT = "018f3c2e-0000-7000-8000-000000445001"
COL_LEGACY_TYPED_FLAG = "018f3c2e-0000-7000-8000-000000445002"


class LegacyTyped(models.Model):
    """The two-column shape over legacy columns the client converts on the
    read (#436): a `DecimalField` and a `DateTimeField`, which on SQLite can
    hold text the ORM's ordinary read raises on, and a `CharField` that
    always reads; and an `IntegerField` and a `BooleanField`, whose read
    can change a value without raising (#445). Postgres enforces these
    columns' types, each the field's own, so only SQLite can hold those;
    Postgres can hold a `timestamptz` the client cannot load (`infinity`, a
    year past 9999; review of #446)."""

    amount_legacy = models.DecimalField(max_digits=12, decimal_places=2,
                                        null=True)
    amount = Encrypted(models.DecimalField(max_digits=12, decimal_places=2),
                       column_uuid=COL_LEGACY_TYPED_AMOUNT, null=True)
    stamp_legacy = models.DateTimeField(null=True)
    stamp = Encrypted(models.DateTimeField(),
                      column_uuid=COL_LEGACY_TYPED_STAMP, null=True)
    note_legacy = models.CharField(max_length=100, null=True)
    note = Encrypted(models.CharField(max_length=100),
                     column_uuid=COL_LEGACY_TYPED_NOTE, null=True)
    # #445: legacy columns whose read can change a value without raising.
    count_legacy = models.IntegerField(null=True)
    count = Encrypted(models.IntegerField(),
                      column_uuid=COL_LEGACY_TYPED_COUNT, null=True)
    # BF-68's named case: SQLite's converter reads a stored 7 here as False.
    flag_legacy = models.BooleanField(null=True)
    flag = Encrypted(models.BooleanField(),
                     column_uuid=COL_LEGACY_TYPED_FLAG, null=True)
    # Fourth review of #452: whole numbers past 2**53, which the F() drift
    # remedy in `docs/12` §7 must leave as they are.
    whole_legacy = models.DecimalField(max_digits=18, decimal_places=0,
                                       null=True)

    fieldseal = FieldsealMeta(table_uuid=TABLE_LEGACY_TYPED)


TABLE_LOYALTY = "018f3c2e-0000-7000-8000-0000000001f0"
COL_LOYALTY_EMAIL = "018f3c2e-0000-7000-8000-0000000001f1"


class Account(models.Model):
    """A plain multi-table parent."""

    points = models.IntegerField(default=0)


class LoyaltyAccount(Account):
    """The encrypted column on the child: an `update()` of `points` selects
    the rows in a statement of its own first."""

    email = Encrypted(
        models.EmailField(),
        column_uuid=COL_LOYALTY_EMAIL,
        index=BlindIndex(
            suite_id=0xFF01,
            index_id="exact",
            idf="hmac-sha512",
            normalize="nfc-casefold-v1",
            truncate_bits=15,
            projected_population=100_000,
        ),
    )
    email_bidx = Encrypted.index_column("email")

    objects = FieldsealManager()
    fieldseal = FieldsealMeta(table_uuid=TABLE_LOYALTY)
