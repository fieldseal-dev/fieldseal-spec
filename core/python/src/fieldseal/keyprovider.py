"""Key providers: spec §8, docs/09 §8.

Two shipped providers:

  StaticKeyProvider    one key in memory; test/development only
  EnvelopeKeyProvider  KMS-wrapped DEKs; unwrap happens ONLY in warm();
                       the value path is cache-only

(docs/10 §3 lists a third, DerivedKeyProvider; it is not yet ported.)

The interface is spec §8's, by name: `encryption_key(ctx)` for a write,
`decryption_keys(header)` for a read, and `index_key(ctx, version)` for a
blind-index derivation. The tenant index key is a sibling of the DEK under the
KEK, not derived from it (spec §5.2), and has versions of its own, independent
of the DEK's (spec §5.6, #332): `index_key` returns exactly the version the
index declaration names, never the DEK, never another version and never one
chosen as active for DEK writes. `encryption_key` serves purpose "encrypt"
only; the shipped providers refuse an index purpose there with
`KEY_UNAVAILABLE`, and the core never asks it for one (spec §8).

`decryption_keys` returns *every* currently-valid version the header could
have been written under, in preference order (spec §8, §5.6). The core tries
each candidate's commitment in turn (docs/09 §3.2 step 6); an empty list is
`KEY_UNAVAILABLE`. A provider that can read the version out of `key_id` should
put that version first -- the core does not reorder.

The value-path methods are synchronous and MUST NOT perform network I/O
(spec §11.1). Only `warm` may.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from .cache import CachePolicy, DekCache
from .context import FieldContext
from .envelope import EnvelopeHeader
from .errors import ConfigurationError, KeyUnavailable

KEY_ID_LEN = 16  # spec §3.1

#: The largest index-key version (spec §5.6): every shipped language holds the
#: number in a signed 32-bit integer.
MAX_INDEX_KEY_VERSION = 2**31 - 1


def _scope_of(ctx: FieldContext) -> bytes:
    """The DEK scope (spec §5.2): the tenant id, or the empty scope for
    deployments without tenancy."""
    return ctx.tenant_id if ctx.tenant_id is not None else b""


def _is_index_key_version(v: object) -> bool:
    """An integer from 1 to 2^31 - 1 (spec §5.6). `bool` is an `int` in
    Python, and `True` would otherwise find version 1 in a dict."""
    return (isinstance(v, int) and not isinstance(v, bool)
            and 1 <= v <= MAX_INDEX_KEY_VERSION)


def _refuse_index_purpose(provider: str) -> KeyUnavailable:
    return KeyUnavailable(
        f"{provider}.encryption_key serves purpose 'encrypt' only; a "
        "blind-index derivation obtains the tenant index key through "
        "index_key(ctx, version) (spec §8, #332)")


class KeyProvider(Protocol):
    def encryption_key(self, ctx: FieldContext) -> tuple[bytes, bytes]:
        """Returns (key_material, key_id) for a write: the tenant DEK, for
        purpose "encrypt". The core never asks it for an index purpose, and a
        provider MAY refuse one (spec §8, #332)."""

    def decryption_keys(self, header: EnvelopeHeader) -> Sequence[bytes]:
        """Candidate DEKs for the envelope `header` names, preference-ordered,
        covering every currently-valid version. Empty if `key_id` is not
        resolvable (spec §9 `KEY_UNAVAILABLE`). MUST NOT perform network I/O
        (spec §11.1): this runs in the value path."""

    def index_key(self, ctx: FieldContext, version: int) -> bytes:
        """The tenant INDEX key of `ctx`'s scope in exactly `version`, the
        index declaration's `index_key_version` (spec §5.6, §8). Never the
        DEK, never another version, never a version chosen as active for DEK
        writes. A scope without that version is `KEY_UNAVAILABLE`. MUST NOT
        perform network I/O (spec §11.1). The returned material is the
        provider's, under the same ownership rule as `encryption_key`'s
        (docs/09 §8.1)."""


_BYTES_LIKE = (bytes, bytearray, memoryview)


class StaticKeyProvider:
    """Test-only provider holding one DEK and its index keys in memory.

    Not for production: it performs no KMS call, no caching, no rotation, and
    holds key material for the process lifetime. Its one "currently-valid
    version" is the key it was built with, so `decryption_keys` returns that
    key for its own `key_id` and nothing for any other.

    `tenant_index_key` is either one key, which is index-key version 1, or a
    mapping from index-key version to key (spec §5.6, #332). Every scope is
    served the same keys. Each version must differ from the DEK (spec §5.2)
    and from every other version.
    """

    def __init__(self, key_id: bytes, tenant_dek: bytes,
                 tenant_index_key: bytes | Mapping[int, bytes]) -> None:
        if len(key_id) != KEY_ID_LEN:
            raise ConfigurationError(
                f"key_id is {KEY_ID_LEN} bytes (spec §3.1)")
        dek = bytes(tenant_dek)
        if isinstance(tenant_index_key, Mapping):
            given = dict(tenant_index_key)
            if not given:
                raise ConfigurationError(
                    "tenant_index_key names no index-key version (spec §5.6)")
        else:
            given = {1: tenant_index_key}
        index_keys: dict[int, bytes] = {}
        for version, material in given.items():
            if not _is_index_key_version(version):
                raise ConfigurationError(
                    f"index-key version {version!r} is not an integer from 1 "
                    f"to {MAX_INDEX_KEY_VERSION} (spec §5.6)")
            if not isinstance(material, _BYTES_LIKE):
                raise ConfigurationError(
                    f"index-key version {version} must be bytes, not "
                    f"{type(material).__name__}")
            k = bytes(material)
            if k == dek:
                raise ConfigurationError(
                    "the tenant index key must not equal the DEK (spec §5.2)")
            if k in index_keys.values():
                raise ConfigurationError(
                    f"index-key version {version} repeats another version's "
                    "key; each version is generated fresh (spec §5.6)")
            index_keys[version] = k
        self._key_id = bytes(key_id)
        self._dek = dek
        self._index_keys = index_keys

    def encryption_key(self, ctx: FieldContext) -> tuple[bytes, bytes]:
        if ctx.purpose == "encrypt":
            return self._dek, self._key_id
        raise _refuse_index_purpose("StaticKeyProvider")

    def decryption_keys(self, header: EnvelopeHeader) -> Sequence[bytes]:
        return [self._dek] if header.key_id == self._key_id else []

    def index_key(self, ctx: FieldContext, version: int) -> bytes:
        key = (self._index_keys.get(version)
               if _is_index_key_version(version) else None)
        if key is None:
            raise KeyUnavailable(
                f"no index key version {version!r} is registered for this "
                "scope (spec §5.6)")
        return key


# ---------------------------------------------------------------------------
# EnvelopeKeyProvider

class Wrapper(Protocol):
    """The KMS integration seam (docs/09 §8.2): per-language, pluggable,
    optional dependency. docs/09 names the seam `wrap(dek) / unwrap(blob)`;
    `wrap` is deferred -- nothing in the Phase 1 core calls it (backfill
    tooling will). `unwrap` runs only inside `warm` -- never on the value
    path."""

    async def unwrap(self, wrapped: bytes, scope: bytes) -> bytes:
        """Unwraps a wrapped DEK or index key. MUST be async so that warm can
        await it without blocking an event loop."""


@dataclass(frozen=True)
class WrappedKeyVersion:
    """One wrapped DEK (scope, version): the directory's record of what the
    KMS holds. The tenant index key is not here: its versions are independent
    of the DEK's (spec §5.6, #332) and are listed in `WrappedKeySet.index_keys`.
    """

    version: int
    key_id: bytes
    wrapped_dek: bytes


@dataclass(frozen=True)
class WrappedIndexKey:
    """One wrapped tenant index key in index-key version `version` (spec
    §5.6): an integer from 1 to 2^31 - 1, named by index declarations."""

    version: int
    wrapped: bytes


@dataclass(frozen=True)
class WrappedKeySet:
    """A scope's wrapped keys. `versions` and `active_version` are the DEK's;
    `index_keys` are the tenant index key's versions, which have no active
    version -- each declaration names the one it derives under (spec §5.6).
    Empty where the scope has no blind index."""

    scope: bytes
    versions: tuple[WrappedKeyVersion, ...]
    active_version: int
    index_keys: Sequence[WrappedIndexKey] = ()


def _index_key_problem(s: WrappedKeySet) -> str | None:
    """What is wrong with `s.index_keys`, or None (spec §5.6): every entry a
    WrappedIndexKey with a version in range and wrapped bytes, no version
    listed twice."""
    seen: set[int] = set()
    for ik in s.index_keys:
        if not isinstance(ik, WrappedIndexKey):
            return (f"index_keys entries must be WrappedIndexKey, not "
                    f"{type(ik).__name__}")
        if not _is_index_key_version(ik.version):
            return (f"index-key version {ik.version!r} is not an integer from "
                    f"1 to {MAX_INDEX_KEY_VERSION} (spec §5.6)")
        if not isinstance(ik.wrapped, _BYTES_LIKE):
            return f"index-key version {ik.version} has no wrapped bytes"
        if ik.version in seen:
            return (f"index-key version {ik.version} is listed twice for one "
                    "scope (spec §5.6)")
        seen.add(ik.version)
    return None


class KeyDirectory(Protocol):
    """Where the deployment keeps its wrapped-key metadata. Lookups are
    synchronous and local -- this never talks to the KMS itself."""

    def by_scope(self, scope: bytes) -> WrappedKeySet | None: ...

    def by_key_id(self, key_id: bytes) -> tuple[bytes, int] | None:
        """(scope, version) named by an envelope header's key_id."""


class InMemoryKeyDirectory:
    """A KeyDirectory over in-process records; sufficient for tests and small
    deployments. Construction validates what docs/09 §8 requires and refuses
    anything else at startup rather than mid-request."""

    def __init__(self, sets: Iterable[WrappedKeySet]) -> None:
        self._by_scope: dict[bytes, WrappedKeySet] = {}
        self._by_key_id: dict[bytes, tuple[bytes, int]] = {}
        for s in sets:
            if not any(v.version == s.active_version
                       for v in s.versions):
                raise ConfigurationError(
                    "InMemoryKeyDirectory: active_version must be one of "
                    "the key set's versions (spec §5.6)")
            problem = _index_key_problem(s)
            if problem is not None:
                raise ConfigurationError(f"InMemoryKeyDirectory: {problem}")
            self._by_scope[s.scope] = s
            for v in s.versions:
                if len(v.key_id) != KEY_ID_LEN:
                    raise ConfigurationError(
                        "InMemoryKeyDirectory: key_id must be "
                        f"{KEY_ID_LEN} bytes")
                if v.key_id in self._by_key_id:
                    raise ConfigurationError(
                        "InMemoryKeyDirectory: duplicate key_id "
                        f"{v.key_id.hex()}")
                self._by_key_id[v.key_id] = (s.scope, v.version)

    def by_scope(self, scope: bytes) -> WrappedKeySet | None:
        return self._by_scope.get(scope)

    def by_key_id(self, key_id: bytes) -> tuple[bytes, int] | None:
        return self._by_key_id.get(key_id)


_DEGRADATION_MODES = ("fail-closed", "serve-cached")


def _same_key_set(a: WrappedKeySet | None, b: WrappedKeySet | None) -> bool:
    """Whether two reads of a scope's key set describe the same keys (#498).
    A directory may build a new `WrappedKeySet` on every call, so identity is
    not enough; the dataclasses compare by value. Anything that cannot be
    compared counts as different: the cost is one more unwrap, not a missed
    key."""
    if a is b:
        return True
    try:
        return bool(a == b)
    except Exception:  # noqa: BLE001 -- a foreign set type; see docstring
        return False


def _cache_key(scope: bytes, version: int, role: str) -> str:
    return f"{scope.hex()}/{version}/{role}"


class EnvelopeKeyProvider:
    """The production path: KMS-wrapped DEKs, unwrapped only in `warm()`,
    served from the §5.5 cache on the value path.

    On a cache miss the behavior is the deployment's §8.1 degradation mode --
    but on this path both modes behave identically (docs/09 §8.2):
    `serve-cached` means *only* "what the cache can decrypt", so either way a
    miss is `KEY_UNAVAILABLE`. The value path NEVER blocks on the network.
    """

    def __init__(
        self,
        *,
        wrapper: Wrapper,
        directory: KeyDirectory,
        cache: CachePolicy,
        degradation: str = "fail-closed",
    ) -> None:
        if not callable(getattr(wrapper, "unwrap", None)):
            raise ConfigurationError(
                "EnvelopeKeyProvider: wrapper.unwrap is required")
        # Both lookups, at construction (#484): `by_key_id` is first called
        # by `decryption_keys`, so a directory without it built a provider
        # whose first decrypt failed with a raw AttributeError.
        for method in ("by_scope", "by_key_id"):
            if not callable(getattr(directory, method, None)):
                raise ConfigurationError(
                    f"EnvelopeKeyProvider: directory.{method} is required")
        if degradation not in _DEGRADATION_MODES:
            raise ConfigurationError(
                f"degradation must be one of {_DEGRADATION_MODES} (spec §8.1)")
        self._cache = DekCache(cache)
        self._degradation = degradation
        self._wrapper = wrapper
        self._directory = directory
        # Single-flight per scope, per event loop: concurrent warms on one
        # loop share one task instead of stampeding the KMS (docs/09 §8.3).
        # The loop is part of the key because a task belongs to the loop
        # that created it: `warm_blocking` runs `asyncio.run` in each calling
        # thread, and a second thread awaiting the first thread's task raises
        # RuntimeError (#472). Sharing one future across loops is not the fix
        # either: when the owning thread's `asyncio.run` returns it cancels
        # its tasks, and the other threads would see CancelledError. So N
        # threads warming one scope make up to N unwraps of each key. Each
        # entry keeps the key set its task read, so a warm joins only a task
        # that read what the directory returns now (#498). The value path
        # never touches this.
        self._inflight: dict[
            tuple[asyncio.AbstractEventLoop, str],
            tuple[asyncio.Task[None], WrappedKeySet | None]] = {}

    # Read-only: rebinding either mid-flight would quietly fork the security
    # policy the provider was constructed under (PR #57 review, item 6).

    @property
    def cache(self) -> DekCache:
        return self._cache

    @property
    def degradation(self) -> str:
        return self._degradation

    # -- spec §8 interface ---------------------------------------------------

    def encryption_key(self, ctx: FieldContext) -> tuple[bytes, bytes]:
        if ctx.purpose != "encrypt":
            raise _refuse_index_purpose("EnvelopeKeyProvider")
        scope = _scope_of(ctx)
        s = self._directory.by_scope(scope)
        if s is None:
            raise KeyUnavailable(
                "no key set is registered for this tenant scope")
        active = next((v for v in s.versions if v.version == s.active_version),
                      None)
        if active is None:
            # A directory that hands back a set without its declared active
            # version is malformed; the typed-errors contract (docs/09 §9)
            # forbids letting an AttributeError escape.
            raise KeyUnavailable(
                "the key set registered for this scope declares no active "
                "version")
        # The role is in the cache key and the budget was decided at `put`
        # (docs/09 §8.3: `max_uses` counts DEK-role returns), so there is
        # nothing to pass here and nothing to forget.
        key = self.cache.get(_cache_key(scope, active.version, "dek"))
        if key is None:
            # docs/09 §9: messages carry the key_id (public envelope
            # content).
            raise KeyUnavailable(
                f"dek key for version {active.version} (key_id "
                f"{active.key_id.hex()}) is not in the cache (call warm() "
                "first; the value path never unwraps)")
        return key, active.key_id

    def index_key(self, ctx: FieldContext, version: int) -> bytes:
        """Exactly index-key `version` of the scope (spec §5.6, §8). The DEK's
        `active_version` is not read on this path: promoting a DEK version
        changes no index key (#332)."""
        scope = _scope_of(ctx)
        s = self._directory.by_scope(scope)
        if s is None:
            raise KeyUnavailable(
                "no key set is registered for this tenant scope")
        if not (_is_index_key_version(version)
                and any(ik.version == version for ik in s.index_keys)):
            # Not a cache miss: warm() unwraps only listed versions, so
            # prescribing "call warm() first" would be a remedy that cannot
            # work (PR #57 review).
            raise KeyUnavailable(
                f"no index key version {version!r} is registered for this "
                "scope (spec §5.6); warm() cannot provide one")
        # docs/09 §8.3: the index role was put with no use budget at warm, so
        # this `get` spends nothing.
        key = self.cache.get(_cache_key(scope, version, "index"))
        if key is None:
            raise KeyUnavailable(
                f"index key version {version} is not in the cache (call "
                "warm() first; the value path never unwraps)")
        return key

    def decryption_keys(self, header: EnvelopeHeader) -> Sequence[bytes]:
        hit = self._directory.by_key_id(header.key_id)
        if hit is None:
            return []
        scope, named = hit
        s = self._directory.by_scope(scope)
        if s is None:
            return []
        # The version the header names first, then active, then the rest --
        # all from cache; what is not cached is simply not a candidate.
        #
        # `peek`, not `get`: docs/09 §8.3 counts a §5.5 use per **DEK-role**
        # `encryption_key` return. Charging every offered candidate would
        # advance every version's counter with the scope's total decrypt
        # traffic -- a per-provider count wearing a per-key-version name --
        # and evict old-but-valid versions at a rate unrelated to their
        # actual use. This is the bug PR #55 fixed; docs/10 §6 pins the test.
        order = [named, s.active_version]
        order += [v.version for v in s.versions]
        seen: dict[int, None] = {}
        for v in order:
            seen.setdefault(v, None)
        out: list[bytes] = []
        for v in seen:
            k = self.cache.peek(_cache_key(scope, v, "dek"))
            if k is not None:
                out.append(k)
        return out

    # -- warm (docs/09 §3.6) --------------------------------------------------

    async def warm(self, contexts: Iterable[FieldContext]) -> None:
        """Unwraps every version for every scope in `contexts` and loads the
        cache. Failures are reported (the first raised after all scopes
        settle), never cached."""
        scopes: dict[bytes, None] = {}
        for ctx in contexts:
            scopes.setdefault(_scope_of(ctx), None)
        results = await asyncio.gather(
            *(self._warm_scope(s) for s in scopes),
            return_exceptions=True)
        for r in results:
            if isinstance(r, BaseException):
                raise r

    async def _warm_scope(self, scope: bytes) -> None:
        # Cancellation safety (PR #57 review, defect 1): awaiting a task
        # directly hands the awaiter's cancellation TO the task --
        # Task.cancel cancels the future the task is blocked on -- so an
        # unshielded await here would kill the shared unwrap out from under
        # every other awaiter, and the next warm() would hit the KMS with a
        # fresh unwrap (docs/09 §8.3). Both joins therefore go through
        # asyncio.shield, and cleanup is attached to the task rather than to
        # any awaiter's try/finally, since with shields in place no
        # awaiter's stack frame is guaranteed to survive to run it. The TS
        # core has neither hazard: promises are not cancellable.
        #
        # A warm joins an in-flight one only if that one read the key set the
        # directory returns now (#498). A warm called after a rotation, while
        # a warm that read the old set is still unwrapping, would otherwise
        # return without the new version, and writes would be KEY_UNAVAILABLE
        # until the next warm. It starts its own task instead and takes the
        # slot. The older task still finishes, but it puts only versions the
        # directory still lists (`_still_listed`): a revoked version put late
        # would take a cache slot and, in a full cache, push the new one out.
        key = (asyncio.get_running_loop(), scope.hex())
        current = self._directory.by_scope(scope)
        existing = self._inflight.get(key)
        if existing is not None and _same_key_set(existing[1], current):
            await asyncio.shield(existing[0])
            return
        task = asyncio.ensure_future(self._unwrap_scope(scope, current))
        self._inflight[key] = (task, current)

        def _cleanup(t: asyncio.Future[None],
                     k: tuple[asyncio.AbstractEventLoop, str] = key) -> None:
            # The identity guard covers the callback firing after a newer
            # task has taken the slot.
            entry = self._inflight.get(k)
            if entry is not None and entry[0] is t:
                del self._inflight[k]
            if not t.cancelled():
                # An abandoned failure must not surface as "exception was
                # never retrieved" noise; any surviving awaiter re-raises
                # via its own `await`.
                t.exception()

        task.add_done_callback(_cleanup)
        await asyncio.shield(task)

    def _still_listed(self, scope: bytes,
                      entry: WrappedKeyVersion | WrappedIndexKey) -> bool:
        """Whether the directory, read now, still lists `entry` for `scope`.
        A warm that read the key set before a rotation finishes after it; a
        version the rotation removed must not go into the cache, where it
        would hold a slot and, in a full cache, evict a current version
        (#498 review). Read just before the put, with no await between."""
        now = self._directory.by_scope(scope)
        if now is None:
            return False
        listed = (now.versions if isinstance(entry, WrappedKeyVersion)
                  else now.index_keys)
        try:
            return any(entry == e for e in listed)
        except Exception:  # noqa: BLE001 -- a foreign set type
            return False

    async def _unwrap_scope(self, scope: bytes,
                            s: WrappedKeySet | None) -> None:
        # `s` is the set `_warm_scope` read when it started this task: the
        # one the single-flight compares later warms against (#498).
        if s is None:
            raise KeyUnavailable(
                "no key set is registered for this tenant scope")
        # A directory other than InMemoryKeyDirectory has not been validated;
        # a version listed twice would leave the slot to whichever unwrap ran
        # last, so it is refused before anything is unwrapped.
        problem = _index_key_problem(s)
        if problem is not None:
            raise KeyUnavailable(
                f"the key set registered for this scope is malformed: "
                f"{problem}")
        for v in s.versions:
            dek = await self._wrapper.unwrap(v.wrapped_dek, scope)
            if self._still_listed(scope, v):
                self.cache.put(_cache_key(scope, v.version, "dek"), dek)
        # Every index-key version the scope lists, independent of the DEK's
        # versions (spec §5.6, #332), keyed by (scope, index-key version,
        # "index").
        for iv in s.index_keys:
            ik = await self._wrapper.unwrap(iv.wrapped, scope)
            # docs/09 §8.3: the index role is cached with no §5.5 use
            # budget. Decided here, where the role is known, so the value
            # path cannot reintroduce #212 by leaving a flag off.
            if self._still_listed(scope, iv):
                self.cache.put(_cache_key(scope, iv.version, "index"), ik,
                               counted=False)
        # Zeroization honesty: `dek`/`ik` are typically immutable `bytes`
        # returned by the wrapper; CPython gives us nothing to overwrite.
        # A wrapper returning `bytearray` precisely to permit erasure is
        # deliberately not erased here either (the TS warm path zeroizes
        # its buffers); recording or closing that asymmetry is a
        # cross-core follow-up on PR #57. The long-lived copy is the
        # cache's bytearray, zeroized on eviction (cache.py).

