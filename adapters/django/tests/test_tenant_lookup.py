"""A lookup on a tenant-bound column needs the application's tenant filter
(#556, `docs/12` §3.2).

Another tenant's row can share the looked-up value's index value, and cannot
be decrypted under the tenant in scope. The collision here is a real one:
values of A are tried until one shares its index value with a row of B, under
fixed keys, so the same one does on every run.
"""

from __future__ import annotations

import asyncio
import gc
from datetime import timedelta

import pytest
from asgiref.sync import sync_to_async
from django.db import connection
from django.db.models import Q
from django.db.models.signals import post_delete
from django.test import override_settings
from fieldseal.cache import CachePolicy
from fieldseal.errors import CommitmentInvalid, KeyUnavailable
from fieldseal.keyprovider import (
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    StaticKeyProvider,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)

from fieldseal_django import tenant_scope
from fieldseal_django.apps import get_client, reset_client
from fieldseal_django.tenantlookup import (
    naming_the_tenant_filter,
    note_tenant_bound_read,
)

from .models import TenantMixed
from .models import TenantTextInPlace as Doc

pytestmark = pytest.mark.django_db

EACH = 400
CAUSE = "another tenant's row"
FILTER = "filter on your own plaintext tenant column"
OWN_KEY = "a key of the tenant in scope is not available"


def _index(tenant: str, value: str) -> bytes:
    with tenant_scope(tenant):
        ctx = Doc._meta.get_field("secret").fieldseal_context()
        return get_client().blind_index(value, ctx.for_index("exact"))


def _colliding(prefix: str) -> str:
    """A value `{prefix}-N` whose index value under A is one of B's rows'."""
    of_b = {_index("b", f"b-{i}@example.com") for i in range(EACH)}
    return next(v for v in (f"{prefix}-{i}@example.com" for i in range(9999))
                if _index("a", v) in of_b)


def _store() -> str:
    """Both tenants' rows, and a value of A's that shares its index value
    with one of B's."""
    value = _colliding("a")
    for tenant, values in (
            ("a", [value, "other@example.com"]),
            ("b", [f"b-{i}@example.com" for i in range(EACH)])):
        with tenant_scope(tenant):
            Doc.objects.bulk_create(
                Doc(tenant=tenant, secret=v) for v in values)
    return value


@pytest.fixture
def value():
    found = _store()
    with tenant_scope("a"):
        yield found


def _named(excinfo) -> None:
    message = str(excinfo.value)
    assert CAUSE in message and FILTER in message
    assert message.count(FILTER) == 1
    assert "@example.com" not in message
    # Another tenant's row is blamed on a condition the reader can check, since
    # the query may already have the filter; a missing key of the tenant's own
    # comes before it.
    assert message.index(FILTER) < message.index(CAUSE)
    if excinfo.value.code == "KEY_UNAVAILABLE":
        assert message.index(OWN_KEY) < message.index(FILTER)
    else:
        assert OWN_KEY not in message


READS = {
    "list": lambda qs: list(qs),
    "get": lambda qs: qs.get(),
    "count": lambda qs: qs.count(),
    # B's rows were stored last, so this order meets B's first.
    "first": lambda qs: qs.order_by("-pk").first(),
    "last": lambda qs: qs.last(),
    "exists": lambda qs: qs.order_by("-pk").exists(),
    "iterator": lambda qs: list(qs.iterator()),
    "in_bulk": lambda qs: qs.in_bulk(),
}


@pytest.mark.parametrize("read", READS.values(), ids=READS)
def test_the_error_names_the_tenant_filter(value, read):
    with pytest.raises(CommitmentInvalid) as e:
        read(Doc.objects.filter(secret=value))
    assert type(e.value) is CommitmentInvalid
    assert e.value.code == "COMMITMENT_INVALID"
    _named(e)


@pytest.mark.parametrize("read", READS.values(), ids=READS)
def test_the_filter_returns_the_right_row(value, read):
    got = read(Doc.objects.filter(secret=value, tenant="a"))
    if isinstance(got, dict):
        got = list(got.values())
    if isinstance(got, list):
        assert len(got) == 1
        got = got[0]
    assert got == 1 if isinstance(got, int) else got.secret == value


def test_membership_and_q(value):
    for qs in (Doc.objects.filter(secret__in=[value]),
               Doc.objects.filter(Q(secret=value))):
        with pytest.raises(CommitmentInvalid) as e:
            list(qs)
        _named(e)
        assert [d.secret for d in qs.filter(tenant="a")] == [value]


def test_a_value_nobody_has_fails_the_same_way():
    """The lookup finds nothing with the filter, and raises without it."""
    _store()
    absent = _colliding("nobody")
    with tenant_scope("a"):
        with pytest.raises(CommitmentInvalid) as e:
            list(Doc.objects.filter(secret=absent))
        _named(e)
        assert not Doc.objects.filter(secret=absent, tenant="a").exists()


def test_reading_unverified_candidates_names_it_too(value):
    for read in (list, lambda qs: list(qs.iterator()),
                 lambda qs: list(qs.values_list("secret"))):
        with pytest.raises(CommitmentInvalid) as e:
            read(Doc.objects.filter(secret=value).candidates())
        _named(e)


@pytest.mark.django_db(transaction=True)
def test_the_async_iterator_names_it(value):
    async def read() -> str:
        try:
            async for _ in Doc.objects.filter(secret=value).aiterator():
                pass
        except CommitmentInvalid as e:
            return str(e)
        return ""

    async def close() -> None:
        await sync_to_async(lambda: connection.close())()

    said = asyncio.run(read())
    # The iterator ran on another thread, whose connection would otherwise
    # stay open and keep the test database from being removed. The error's
    # frames, which hold the unfinished cursor, go first.
    gc.collect()
    asyncio.run(close())
    assert CAUSE in said and said.count(FILTER) == 1


def test_a_read_that_is_not_such_a_lookup_says_nothing(value):
    """The hint is the lookup's: a plain read across tenants, and a lookup on
    a column that is not tenant-bound, keep the core's message."""
    for read in (list, lambda qs: list(qs.iterator())):
        with pytest.raises(CommitmentInvalid) as e:
            read(Doc.objects.all())
        assert FILTER not in str(e.value)

    with tenant_scope("b"):
        TenantMixed.objects.create(tenant=2, a="shared", b="secret")
    with pytest.raises(CommitmentInvalid) as e:
        list(TenantMixed.objects.filter(a="shared"))
    assert FILTER not in str(e.value)


def test_a_damaged_column_that_is_not_tenant_bound_says_nothing():
    """The same lookup, and its own row: `a` is not tenant-bound, so no
    tenant can be why it does not decrypt."""
    with tenant_scope("a"):
        row = TenantMixed.objects.create(tenant=1, a="shared", b="secret")
        table = connection.ops.quote_name(TenantMixed._meta.db_table)
        with connection.cursor() as c:
            c.execute(f"SELECT a FROM {table} WHERE id = %s", [row.pk])
            sealed = bytearray(bytes(c.fetchone()[0]))
            sealed[-1] ^= 1
            c.execute(f"UPDATE {table} SET a = %s WHERE id = %s",
                      [bytes(sealed), row.pk])
        with pytest.raises(CommitmentInvalid) as e:
            list(TenantMixed.objects.filter(b="secret", tenant=1))
    assert FILTER not in str(e.value)


def test_a_lookup_inside_a_lookup_says_it_once():
    """A prefetched lookup runs while the outer queryset is being read."""
    error = CommitmentInvalid("message")
    with pytest.raises(CommitmentInvalid) as e, naming_the_tenant_filter(True):
        with naming_the_tenant_filter(True):
            note_tenant_bound_read(error)
            raise error
    _named(e)


def test_a_queryset_pickled_before_the_flag_existed_still_works(value):
    old = Doc.objects.filter(tenant="a")
    vars(old).pop("_fieldseal_tenant_lookup", None)
    assert old.order_by("pk").count() == 2
    assert [d.secret for d in old.filter(secret=value)] == [value]


# -- what `.candidates()` does without reading the row -----------------------


UNREAD = {
    "delete": lambda qs: qs.delete(),
    "update": lambda qs: qs.update(tenant="changed"),
}


@pytest.mark.parametrize("act", UNREAD.values(), ids=UNREAD)
@pytest.mark.parametrize("mine, reached", [({"tenant": "a"}, 0), ({}, 1)],
                         ids=["with the filter", "without it"])
def test_an_unchecked_write_stays_in_the_tenant_only_with_the_filter(
        value, act, mine, reached):
    """Nothing is decrypted, so nothing raises: the filter is all that keeps
    B's colliding row out, as the README says."""
    bucket = Doc.objects.filter(secret=value, **mine).candidates()
    assert bucket.count() == 1 + reached
    act(bucket)
    assert Doc.objects.filter(tenant="a").count() == 1
    assert Doc.objects.filter(tenant="b").count() == EACH - reached


def test_a_delete_that_loads_the_rows_raises(value):
    """With a signal connected Django reads them first, so B's row fails to
    decrypt and nothing is deleted (review of #568)."""
    def receiver(**kwargs):
        pass

    post_delete.connect(receiver, sender=Doc)
    try:
        with pytest.raises(CommitmentInvalid):
            Doc.objects.filter(secret=value).candidates().delete()
    finally:
        post_delete.disconnect(receiver, sender=Doc)
    assert Doc.objects.count() == 2 + EACH


def test_deleting_by_verified_primary_keys_stays_in_the_tenant(value):
    """The README's recommended form."""
    found = Doc.objects.filter(secret=value, tenant="a")
    Doc.objects.filter(pk__in=[d.pk for d in found]).delete()
    assert Doc.objects.filter(tenant="a").count() == 1
    assert Doc.objects.filter(tenant="b").count() == EACH


# -- KEY_UNAVAILABLE ---------------------------------------------------------


class _Wrapper:
    async def unwrap(self, wrapped, scope):
        return bytes(b ^ 0x55 for b in wrapped)


def _keys(scope: bytes, n: int) -> WrappedKeySet:
    return WrappedKeySet(
        scope=scope,
        versions=(WrappedKeyVersion(1, bytes([n]) * 16, bytes([n + 1]) * 32),),
        active_version=1,
        index_keys=(WrappedIndexKey(1, bytes([n + 2]) * 32),))


def _provider(max_uses: int = 1_000_000) -> EnvelopeKeyProvider:
    return EnvelopeKeyProvider(
        wrapper=_Wrapper(),
        directory=InMemoryKeyDirectory([_keys(b"a", 1), _keys(b"b", 11)]),
        cache=CachePolicy(max_age=timedelta(minutes=5), max_uses=max_uses,
                          capacity=16))


def _warm(*tenants: str) -> None:
    contexts = []
    for tenant in tenants:
        with tenant_scope(tenant):
            ctx = Doc._meta.get_field("secret").fieldseal_context()
        contexts += [ctx, ctx.for_index("exact")]
    asyncio.run(get_client().warm(contexts))


@pytest.fixture
def only_a_loaded(settings):
    """Rows of both tenants, then a process that has loaded only A's keys."""
    with override_settings(FIELDSEAL={**settings.FIELDSEAL,
                                      "KEY_PROVIDER": _provider}):
        try:
            reset_client()
            _warm("a", "b")
            found = _store()
            reset_client()
            _warm("a")
            with tenant_scope("a"):
                yield found
        finally:
            reset_client()


def test_an_unloaded_tenants_key_is_named_too(only_a_loaded):
    with pytest.raises(KeyUnavailable) as e:
        list(Doc.objects.filter(secret=only_a_loaded))
    assert e.value.code == "KEY_UNAVAILABLE"
    _named(e)
    row = Doc.objects.get(secret=only_a_loaded, tenant="a")
    assert row.secret == only_a_loaded


def test_a_key_missing_for_the_lookup_itself_says_nothing(only_a_loaded):
    """Tenant B's own lookup fails while its index value is derived: no row
    was read, so no row is to blame."""
    with tenant_scope("b"), pytest.raises(KeyUnavailable) as e:
        list(Doc.objects.filter(secret="b-1@example.com"))
    assert FILTER not in str(e.value)


def test_the_tenants_own_missing_key_is_named_first(settings):
    """Only A's rows and the right filter: A's data key is used up while its
    index key stays, so there is no other tenant's row to blame."""
    with override_settings(FIELDSEAL={
            **settings.FIELDSEAL, "KEY_PROVIDER": lambda: _provider(3)}):
        try:
            reset_client()
            _warm("a")
            with tenant_scope("a"):
                for _ in range(3):
                    Doc.objects.create(tenant="a", secret="ada@example.com")
                with pytest.raises(KeyUnavailable) as e:
                    list(Doc.objects.filter(
                        secret="ada@example.com", tenant="a"))
            _named(e)
        finally:
            reset_client()


class _Down(StaticKeyProvider):
    """Raises one stored error each time, as a circuit breaker can."""

    error: KeyUnavailable | None = None

    def decryption_keys(self, *args, **kwargs):
        if self.error is not None:
            raise self.error
        return super().decryption_keys(*args, **kwargs)


def test_an_error_the_provider_raises_again_is_not_changed(settings):
    provider = _Down(key_id=b"\1" * 16, tenant_dek=b"\2" * 32,
                     tenant_index_key=b"\3" * 32)
    with override_settings(FIELDSEAL={
            **settings.FIELDSEAL, "KEY_PROVIDER": lambda: provider}):
        try:
            reset_client()
            with tenant_scope("a"):
                Doc.objects.create(tenant="a", secret="ada@example.com")
                stored = KeyUnavailable("the key service is down")
                stored.__cause__ = cause = TimeoutError()
                provider.error = stored
                with pytest.raises(KeyUnavailable) as e:
                    list(Doc.objects.filter(
                        secret="ada@example.com", tenant="a"))
                _named(e)
                assert e.value.__cause__ is cause
                assert e.traceback[-1].name == "decryption_keys"
                with pytest.raises(KeyUnavailable) as e:
                    list(Doc.objects.all())
                assert e.value is stored
                assert FILTER not in str(stored)
        finally:
            reset_client()


def test_an_error_noted_by_an_earlier_read_is_not_named_later(settings):
    """The provider's one stored error fails a tenant-bound column first, and
    then a lookup on a column that is not, which no tenant filter would help."""
    provider = _Down(key_id=b"\1" * 16, tenant_dek=b"\2" * 32,
                     tenant_index_key=b"\3" * 32)
    with override_settings(FIELDSEAL={
            **settings.FIELDSEAL, "KEY_PROVIDER": lambda: provider}):
        try:
            reset_client()
            with tenant_scope("a"):
                Doc.objects.create(tenant="a", secret="ada@example.com")
                TenantMixed.objects.create(tenant=1, a="shared", b="secret")
                provider.error = stored = KeyUnavailable("down")
                with pytest.raises(KeyUnavailable):
                    list(Doc.objects.all())
                with pytest.raises(KeyUnavailable) as e:
                    # `a` is read first, and is not tenant-bound.
                    list(TenantMixed.objects.filter(b="secret", tenant=1))
                assert e.value is stored
                assert FILTER not in str(stored)
        finally:
            reset_client()
