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
from django.test import override_settings
from fieldseal.cache import CachePolicy
from fieldseal.errors import CommitmentInvalid, KeyUnavailable
from fieldseal.keyprovider import (
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)

from fieldseal_django import tenant_scope
from fieldseal_django.apps import get_client, reset_client

from .models import TenantMixed
from .models import TenantTextInPlace as Doc

pytestmark = pytest.mark.django_db

EACH = 400
CAUSE = "another tenant's row"
FILTER = "Filter on your own plaintext tenant column"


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
    with pytest.raises(CommitmentInvalid) as e:
        list(Doc.objects.all())
    assert FILTER not in str(e.value)

    with tenant_scope("b"):
        TenantMixed.objects.create(tenant=2, a="shared", b="secret")
    with pytest.raises(CommitmentInvalid) as e:
        list(TenantMixed.objects.filter(a="shared"))
    assert FILTER not in str(e.value)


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


def _provider() -> EnvelopeKeyProvider:
    return EnvelopeKeyProvider(
        wrapper=_Wrapper(),
        directory=InMemoryKeyDirectory([_keys(b"a", 1), _keys(b"b", 11)]),
        cache=CachePolicy(max_age=timedelta(minutes=5), max_uses=1_000_000,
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
