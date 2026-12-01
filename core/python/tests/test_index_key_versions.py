"""Tenant index-key versions (spec §5.6, §7.2, §7.8, §8; #332).

The tenant index key has versions of its own, independent of the DEK's. An
index declaration names the version it derives under (`index_key_version`,
default 1, a fixed number rather than a pointer); the provider's
`index_key(ctx, version)` returns exactly that version, never the DEK, never
another version, and never one chosen as active for DEK writes. The version
selects the key and is not part of `canonical_context`, so version 1 derives
exactly the bytes every pinned vector already holds.
"""

from __future__ import annotations

import asyncio
import sys
import warnings
from datetime import timedelta
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from fieldseal import (  # noqa: E402
    FieldContext,
    Fieldseal,
    IndexDeclaration,
    index_registry_key,
    validate_index_declaration,
)
from fieldseal.blindindex import (  # noqa: E402
    UNINDEXABLE_PREIMAGE,
    idf,
    normalize,
    truncate,
)
from fieldseal.cache import CachePolicy  # noqa: E402
from fieldseal.errors import (  # noqa: E402
    ConfigurationError,
    FieldsealWarning,
    KeyUnavailable,
)
from fieldseal.kdf import index_key as derive_index_key  # noqa: E402
from fieldseal.keyprovider import (  # noqa: E402
    MAX_INDEX_KEY_VERSION,
    EnvelopeKeyProvider,
    InMemoryKeyDirectory,
    StaticKeyProvider,
    WrappedIndexKey,
    WrappedKeySet,
    WrappedKeyVersion,
)

KEY_ID = bytes(range(16))
KEY_ID_2 = bytes(range(16, 32))
DEK = bytes(range(32))
DEK_2 = bytes(range(128, 160))
IK_1 = bytes(range(32, 64))
IK_2 = bytes(range(64, 96))
SCOPE = b"tenant-0001"
CTX = FieldContext(table_uuid=bytes(16), column_uuid=bytes(range(16)),
                   purpose="encrypt", tenant_id=SCOPE)
IDX_CTX = CTX.for_index("email-eq")
VALUE = "alice@example.com"


def _decl(**kw: object) -> IndexDeclaration:
    d: dict[str, object] = dict(
        table_uuid=CTX.table_uuid, column_uuid=CTX.column_uuid,
        suite_id=0xFF01, index_id="email-eq", idf="hmac-sha512",
        normalize="nfc-casefold-v1", truncate_bits=64,
        projected_population=2 ** 65)
    d.update(kw)
    return IndexDeclaration(**d)  # type: ignore[arg-type]


def _client(provider: object, *decls: IndexDeclaration) -> Fieldseal:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FieldsealWarning)
        return Fieldseal(key_provider=provider,  # type: ignore[arg-type]
                         allowed_suites={0xFF01}, write_suite=0xFF01,
                         indexes=decls, arm_provisional_suites=True)


def _expected(tenant_index_key: bytes, preimage: bytes) -> bytes:
    """The §7.2 derivation done by hand from one tenant index key, with the
    declaration `_decl()` makes: what a declaration naming the version that
    key is must produce."""
    bound = IDX_CTX.with_suite(0xFF01)
    ik = derive_index_key(tenant_index_key, bound, "email-eq")
    return truncate(idf("hmac-sha512", ik, preimage, None), 64)


def _key_of(v: str) -> bytes:
    return normalize("nfc-casefold-v1", v)


# -- the declaration (spec §5.6, §7.2) ----------------------------------------

class TestDeclaration:
    def test_absent_means_version_1_and_is_reflected(self):
        assert _decl().index_key_version == 1
        assert validate_index_declaration(_decl()).index_key_version == 1
        fs = _client(StaticKeyProvider(KEY_ID, DEK, IK_1), _decl())
        v = fs.indexes[index_registry_key(
            CTX.table_uuid, CTX.column_uuid, "email-eq")]
        assert v.index_key_version == 1

    @pytest.mark.parametrize("version", [2, MAX_INDEX_KEY_VERSION])
    def test_an_explicit_version_is_accepted_and_reflected(self, version):
        assert MAX_INDEX_KEY_VERSION == 2 ** 31 - 1
        v = validate_index_declaration(_decl(index_key_version=version))
        assert v.index_key_version == version
        fs = _client(StaticKeyProvider(KEY_ID, DEK, IK_1),
                     _decl(index_key_version=version))
        assert next(iter(fs.indexes.values())).index_key_version == version

    def test_the_version_participates_in_validated_equality(self):
        a = validate_index_declaration(_decl())
        assert a == validate_index_declaration(_decl(index_key_version=1))
        assert a != validate_index_declaration(_decl(index_key_version=2))

    @pytest.mark.parametrize("bad", [0, -1, 2 ** 31, True, False, 1.0, "1",
                                     None])
    def test_a_malformed_version_is_refused_at_construction(self, bad):
        with pytest.raises(ConfigurationError, match="index_key_version"):
            validate_index_declaration(_decl(index_key_version=bad))
        with pytest.raises(ConfigurationError, match="index_key_version"):
            _client(StaticKeyProvider(KEY_ID, DEK, IK_1),
                    _decl(index_key_version=bad))


# -- the derivation (spec §7.2) -------------------------------------------------

class TestDerivation:
    PROVIDER = staticmethod(
        lambda: StaticKeyProvider(KEY_ID, DEK, {1: IK_1, 2: IK_2}))

    def test_version_1_explicit_equals_absent(self):
        p = self.PROVIDER()
        absent = _client(p, _decl()).blind_index(VALUE, IDX_CTX)
        explicit = _client(p, _decl(index_key_version=1)).blind_index(
            VALUE, IDX_CTX)
        assert absent == explicit == _expected(IK_1, _key_of(VALUE))
        # And a single-key provider is version 1: today's bytes.
        single = _client(StaticKeyProvider(KEY_ID, DEK, IK_1), _decl())
        assert single.blind_index(VALUE, IDX_CTX) == absent

    def test_version_2_derives_from_the_version_2_key(self):
        p = self.PROVIDER()
        v1 = _client(p, _decl()).blind_index(VALUE, IDX_CTX)
        fs2 = _client(p, _decl(index_key_version=2))
        v2 = fs2.blind_index(VALUE, IDX_CTX)
        assert v2 == _expected(IK_2, _key_of(VALUE))
        assert v2 != v1
        # The unindexable marker is an index derivation too.
        assert (fs2.unindexable_marker(IDX_CTX)
                == _expected(IK_2, UNINDEXABLE_PREIMAGE))

    def test_the_client_asks_for_exactly_the_declared_version(self):
        asked: list[int] = []

        class Spy(StaticKeyProvider):
            def index_key(self, ctx, version):
                asked.append(version)
                return super().index_key(ctx, version)

        fs = _client(Spy(KEY_ID, DEK, {1: IK_1, 2: IK_2}),
                     _decl(index_key_version=2))
        fs.blind_index(VALUE, IDX_CTX)
        fs.unindexable_marker(IDX_CTX)
        assert asked == [2, 2]

    def test_a_version_the_provider_lacks_is_key_unavailable(self):
        fs = _client(StaticKeyProvider(KEY_ID, DEK, IK_1),
                     _decl(index_key_version=2))
        with pytest.raises(KeyUnavailable, match="version 2"):
            fs.blind_index(VALUE, IDX_CTX)


# -- the client refuses a provider without index_key (spec §8) ---------------

class _OldInterface:
    """A provider written to the interface before #332."""

    def encryption_key(self, ctx):
        return DEK, KEY_ID

    def decryption_keys(self, header):
        return [DEK]


def test_a_provider_without_index_key_is_refused_when_indexes_are_declared():
    with pytest.raises(ConfigurationError, match="index_key"):
        _client(_OldInterface(), _decl())


def test_a_provider_without_index_key_still_serves_a_client_with_no_index():
    fs = _client(_OldInterface())
    assert fs.decrypt(fs.encrypt(b"x", CTX), CTX) == b"x"


# -- StaticKeyProvider ---------------------------------------------------------

class TestStaticKeyProvider:
    def test_several_versions_are_served_by_number(self):
        p = StaticKeyProvider(KEY_ID, DEK, {1: IK_1, 2: IK_2, 7: bytes(32)})
        assert p.index_key(IDX_CTX, 1) == IK_1
        assert p.index_key(IDX_CTX, 2) == IK_2
        assert p.index_key(IDX_CTX, 7) == bytes(32)

    def test_one_key_is_version_1(self):
        p = StaticKeyProvider(KEY_ID, DEK, IK_1)
        assert p.index_key(IDX_CTX, 1) == IK_1
        with pytest.raises(KeyUnavailable, match="version 2"):
            p.index_key(IDX_CTX, 2)

    @pytest.mark.parametrize("version", [3, 0, -1, True, "1"])
    def test_a_missing_version_is_key_unavailable_and_never_substituted(
            self, version):
        p = StaticKeyProvider(KEY_ID, DEK, {1: IK_1, 2: IK_2})
        with pytest.raises(KeyUnavailable):
            p.index_key(IDX_CTX, version)

    def test_two_equal_versions_are_refused(self):
        with pytest.raises(ConfigurationError, match="repeats"):
            StaticKeyProvider(KEY_ID, DEK, {1: IK_1, 2: IK_1})

    def test_a_version_equal_to_the_dek_is_refused(self):
        with pytest.raises(ConfigurationError, match="DEK"):
            StaticKeyProvider(KEY_ID, DEK, {1: IK_1, 2: DEK})

    @pytest.mark.parametrize("bad", [0, -1, 2 ** 31, True, "2", 2.0])
    def test_a_malformed_version_number_is_refused(self, bad):
        with pytest.raises(ConfigurationError, match="version"):
            StaticKeyProvider(KEY_ID, DEK, {bad: IK_2})

    def test_an_empty_mapping_and_a_non_bytes_key_are_refused(self):
        with pytest.raises(ConfigurationError):
            StaticKeyProvider(KEY_ID, DEK, {})
        with pytest.raises(ConfigurationError, match="bytes"):
            StaticKeyProvider(KEY_ID, DEK, {1: "not bytes"})  # type: ignore[dict-item]

    def test_encryption_key_refuses_an_index_purpose(self):
        p = StaticKeyProvider(KEY_ID, DEK, IK_1)
        with pytest.raises(KeyUnavailable, match="index_key"):
            p.encryption_key(IDX_CTX)


# -- EnvelopeKeyProvider ---------------------------------------------------------

def wrap(k: bytes) -> bytes:
    return bytes(b ^ 0x55 for b in k)


class CountingXorWrapper:
    def __init__(self) -> None:
        self.calls = 0

    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        self.calls += 1
        return bytes(b ^ 0x55 for b in wrapped)


def _key_set(active_version: int = 1,
             index_keys: tuple[WrappedIndexKey, ...] = (
                 WrappedIndexKey(1, wrap(IK_1)),
                 WrappedIndexKey(2, wrap(IK_2)))) -> WrappedKeySet:
    """Two DEK versions and, independently, two index-key versions."""
    return WrappedKeySet(
        scope=SCOPE, active_version=active_version,
        versions=(WrappedKeyVersion(1, KEY_ID, wrap(DEK)),
                  WrappedKeyVersion(2, KEY_ID_2, wrap(DEK_2))),
        index_keys=index_keys)


class _PromotableDirectory:
    """A KeyDirectory whose key set can be replaced in place, the way a
    deployment promotes a DEK version under a running provider."""

    def __init__(self, s: WrappedKeySet) -> None:
        self.inner = InMemoryKeyDirectory([s])

    def promote(self, s: WrappedKeySet) -> None:
        self.inner = InMemoryKeyDirectory([s])

    def by_scope(self, scope: bytes) -> WrappedKeySet | None:
        return self.inner.by_scope(scope)

    def by_key_id(self, key_id: bytes) -> tuple[bytes, int] | None:
        return self.inner.by_key_id(key_id)


def _envelope(directory: object, max_uses: int = 1000
              ) -> tuple[EnvelopeKeyProvider, CountingXorWrapper]:
    w = CountingXorWrapper()
    p = EnvelopeKeyProvider(
        wrapper=w, directory=directory,  # type: ignore[arg-type]
        cache=CachePolicy(max_age=timedelta(seconds=60), max_uses=max_uses,
                          capacity=16))
    return p, w


class TestEnvelopeKeyProvider:
    def test_promoting_a_dek_version_leaves_every_blind_index_unchanged(self):
        """THE #332 REGRESSION. Before #332 the index key sat beside each DEK
        version and the active version's was served, so promoting a DEK
        version silently changed every blind index of the scope."""
        d = _PromotableDirectory(_key_set(active_version=1))
        p, _ = _envelope(d)
        fs = _client(p, _decl(), _decl(index_id="email-v2",
                                       index_key_version=2))
        asyncio.run(fs.warm([CTX]))
        v2_ctx = CTX.for_index("email-v2")
        before = (fs.blind_index(VALUE, IDX_CTX),
                  fs.blind_index(VALUE, v2_ctx),
                  p.index_key(IDX_CTX, 1), p.index_key(IDX_CTX, 2))
        assert fs.encrypt(b"x", CTX)[3:19] == KEY_ID

        d.promote(_key_set(active_version=2))
        asyncio.run(fs.warm([CTX]))
        # The promotion took effect for writes ...
        assert fs.encrypt(b"x", CTX)[3:19] == KEY_ID_2
        # ... and changed no index key and no index value.
        after = (fs.blind_index(VALUE, IDX_CTX),
                 fs.blind_index(VALUE, v2_ctx),
                 p.index_key(IDX_CTX, 1), p.index_key(IDX_CTX, 2))
        assert after == before
        assert before[0] == _expected(IK_1, _key_of(VALUE))
        assert before[2:] == (IK_1, IK_2)

    def test_two_index_key_versions_are_served_by_number(self):
        p, w = _envelope(InMemoryKeyDirectory([_key_set()]))
        asyncio.run(p.warm([CTX]))
        assert w.calls == 4  # two DEK versions, two index-key versions
        assert p.index_key(IDX_CTX, 1) == IK_1
        assert p.index_key(IDX_CTX, 2) == IK_2
        assert p.index_key(IDX_CTX, 2) != p.encryption_key(CTX)[0]

    def test_two_tenants_sharing_a_version_number_each_get_their_own_key(
            self):
        """Index-key versions are per scope: two tenants that both list
        version 1, under different keys, are each served their own. A cache
        keyed by version alone would hand one tenant the other's key."""
        other = b"tenant-0002"
        s1 = WrappedKeySet(scope=SCOPE, active_version=1,
                           versions=(WrappedKeyVersion(1, KEY_ID, wrap(DEK)),),
                           index_keys=(WrappedIndexKey(1, wrap(IK_1)),))
        s2 = WrappedKeySet(scope=other, active_version=1,
                           versions=(WrappedKeyVersion(1, KEY_ID_2,
                                                       wrap(DEK_2)),),
                           index_keys=(WrappedIndexKey(1, wrap(IK_2)),))
        p, _ = _envelope(InMemoryKeyDirectory([s1, s2]))
        ctx2 = FieldContext(table_uuid=CTX.table_uuid,
                            column_uuid=CTX.column_uuid,
                            purpose="encrypt", tenant_id=other)
        asyncio.run(p.warm([CTX, ctx2]))
        assert p.index_key(IDX_CTX, 1) == IK_1
        assert p.index_key(ctx2.for_index("email-eq"), 1) == IK_2

    def test_index_key_versions_need_no_matching_dek_version(self):
        """Independent of DEK versions: one DEK version, index-key version 9
        only."""
        s = WrappedKeySet(scope=SCOPE, active_version=1,
                          versions=(WrappedKeyVersion(1, KEY_ID, wrap(DEK)),),
                          index_keys=(WrappedIndexKey(9, wrap(IK_2)),))
        p, _ = _envelope(InMemoryKeyDirectory([s]))
        asyncio.run(p.warm([CTX]))
        assert p.index_key(IDX_CTX, 9) == IK_2
        with pytest.raises(KeyUnavailable, match="no index key version 1 "):
            p.index_key(IDX_CTX, 1)

    @pytest.mark.parametrize("version", [3, 0, True])
    def test_a_version_the_scope_does_not_list_is_key_unavailable(
            self, version):
        p, _ = _envelope(InMemoryKeyDirectory([_key_set()]))
        asyncio.run(p.warm([CTX]))
        with pytest.raises(KeyUnavailable, match="is registered") as ei:
            p.index_key(IDX_CTX, version)
        assert "warm() first" not in str(ei.value)

    def test_a_listed_version_not_yet_warmed_is_key_unavailable(self):
        p, w = _envelope(InMemoryKeyDirectory([_key_set()]))
        with pytest.raises(KeyUnavailable, match="call warm"):
            p.index_key(IDX_CTX, 2)
        assert w.calls == 0  # the value path never unwraps

    def test_an_unknown_scope_is_key_unavailable(self):
        p, _ = _envelope(InMemoryKeyDirectory([_key_set()]))
        other = FieldContext(table_uuid=bytes(16), column_uuid=bytes(16),
                             purpose="index:x", tenant_id=b"nobody")
        with pytest.raises(KeyUnavailable, match="scope"):
            p.index_key(other, 1)

    def test_index_key_versions_have_no_use_budget(self):
        """docs/09 §8.3: warm puts every index-key version uncounted."""
        p, _ = _envelope(InMemoryKeyDirectory([_key_set()]), max_uses=1)
        asyncio.run(p.warm([CTX]))
        for _ in range(5):
            assert p.index_key(IDX_CTX, 1) == IK_1
            assert p.index_key(IDX_CTX, 2) == IK_2
        assert p.cache.metrics.evictions["max-uses"] == 0

    def test_encryption_key_refuses_an_index_purpose(self):
        p, _ = _envelope(InMemoryKeyDirectory([_key_set()]))
        asyncio.run(p.warm([CTX]))
        with pytest.raises(KeyUnavailable, match="index_key"):
            p.encryption_key(IDX_CTX)
        assert p.encryption_key(CTX) == (DEK, KEY_ID)

    def test_wrapped_key_version_no_longer_carries_an_index_key(self):
        with pytest.raises(TypeError):
            WrappedKeyVersion(1, KEY_ID, wrap(DEK),  # type: ignore[call-arg]
                              wrapped_index_key=wrap(IK_1))

    @pytest.mark.parametrize("index_keys, problem", [
        ((WrappedIndexKey(1, b"a"), WrappedIndexKey(1, b"b")), "twice"),
        ((WrappedIndexKey(0, b"a"),), "version 0"),
        ((WrappedIndexKey(2 ** 31, b"a"),), "version"),
        ((WrappedIndexKey(True, b"a"),), "version True"),  # type: ignore[arg-type]
        ((WrappedIndexKey(1, None),), "wrapped"),  # type: ignore[arg-type]
        (((1, b"a"),), "WrappedIndexKey"),
    ])
    def test_the_in_memory_directory_validates_index_keys(self, index_keys,
                                                          problem):
        with pytest.raises(ConfigurationError, match=problem):
            InMemoryKeyDirectory([_key_set(index_keys=index_keys)])

    def test_warm_refuses_a_malformed_set_from_another_directory(self):
        s = _key_set(index_keys=(WrappedIndexKey(1, wrap(IK_1)),
                                 WrappedIndexKey(1, wrap(IK_2))))

        class Unvalidated:
            def by_scope(self, scope):
                return s if scope == SCOPE else None

            def by_key_id(self, key_id):
                return None

        p, w = _envelope(Unvalidated())
        with pytest.raises(KeyUnavailable, match="twice"):
            asyncio.run(p.warm([CTX]))
        assert w.calls == 0 and p.cache.size == 0
