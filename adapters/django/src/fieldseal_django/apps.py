"""AppConfig, the settings surface, and client construction (docs/12 §7).

**The adapter constructs the client, and that is a normative choice.** The
core's construction-time validation -- the spec §7.4 truncation band and the
§7.6 cardinality gate -- runs over the `IndexDeclaration`s handed to
`Fieldseal(...)`. If a deployment built its own client, those gates would run
against whatever list it passed, which is not necessarily the set of indexes
declared on models. Assembling the registry here, in `ready()`, after model
loading, is the only arrangement in which the gates see the columns that
actually exist.

The escape hatch for deployments that must own provider wiring is
`FIELDSEAL["CLIENT"]`, and it is gated by system check E006: its index
registry must match the model declarations exactly, or startup fails.
"""

from __future__ import annotations

import threading
from typing import Any

from django.apps import AppConfig
from django.conf import settings
from django.core.signals import setting_changed
from django.db.models.signals import class_prepared, pre_save
from django.dispatch import receiver
from fieldseal import (
    Argon2Params,
    CardinalityOverride,
    Fieldseal,
    IndexDeclaration,
)

from .errors import FieldsealConfigurationError

_client: Fieldseal | None = None
# Two threads racing the first value-path call would otherwise each
# build a client. Harmless -- the client is immutable after
# construction (docs/09 §2) and one wins the assignment -- but it also
# means running every construction-time gate twice and, with a real
# provider, whatever work the provider does on init.
_client_lock = threading.Lock()

#: Only these keys are read. An unknown key is a typo that would otherwise
#: change nothing and be discovered in production.
_SETTING_KEYS = {
    "KEY_PROVIDER", "CLIENT", "READ_MODE", "ALLOWED_SUITES", "WRITE_SUITE",
    "ARM_PROVISIONAL_SUITES", "WARM_ON_READY", "WARM_TENANTS",
    "ON_WARNING", "METRICS",
}

#: Keys that configure the client the adapter builds, so they cannot be
#: combined with a client the deployment built: `build_client` returns a
#: supplied client without reading them, and they would change nothing,
#: silently (#306 for the two hooks, #322 for the rest). The warm-up keys are
#: not here: the adapter reads them itself, whoever built the client.
_CLIENT_CONFIG_KEYS = (
    "KEY_PROVIDER", "READ_MODE", "ALLOWED_SUITES", "WRITE_SUITE",
    "ARM_PROVISIONAL_SUITES", "ON_WARNING", "METRICS",
)


def get_settings() -> dict[str, Any]:
    cfg = dict(getattr(settings, "FIELDSEAL", {}) or {})
    unknown = set(cfg) - _SETTING_KEYS
    if unknown:
        raise FieldsealConfigurationError(
            f"unknown FIELDSEAL settings: {sorted(unknown)}. Known keys are "
            f"{sorted(_SETTING_KEYS)}."
        )
    if "CLIENT" in cfg:
        ignored = [k for k in _CLIENT_CONFIG_KEYS if cfg.get(k) is not None]
        if ignored:
            raise FieldsealConfigurationError(
                f"FIELDSEAL {ignored} cannot be combined with "
                "FIELDSEAL['CLIENT']: the adapter does not build that client, "
                "so these settings would change nothing. Remove them and "
                "pass the same configuration (key_provider=, read_mode=, "
                "allowed_suites=, write_suite=, arm_provisional_suites=, "
                "on_warning=, metrics=) to the Fieldseal(...) your CLIENT "
                "builds."
            )
    return cfg


def iter_encrypted_fields(registry: Any = None) -> list[tuple[Any, Any]]:
    """Every `(model, Encrypted field)` pair across installed apps.

    `registry` exists so the system checks can be run against an isolated
    app registry in tests. A check that can only be exercised against the
    real registry can only be tested by breaking the project's own models,
    which is how check suites end up asserting nothing.
    """
    from django.apps import apps as django_apps

    from .fields import Encrypted

    out = []
    for model in (registry or django_apps).get_models():
        for field in model._meta.get_fields():
            if isinstance(field, Encrypted):
                out.append((model, field))
    return out


def build_index_registry(registry: Any = None) -> list[IndexDeclaration]:
    """The core's index registry, assembled from model declarations.

    Translation only -- every constraint on these values is the core's to
    enforce, and it does, at construction. `docs/12` §5's E003 exists to turn
    that refusal into a startup check rather than to duplicate the rule.
    """
    return [decl for _, _, decl in index_declarations(registry)]


def index_declarations(
        registry: Any = None) -> list[tuple[Any, Any, IndexDeclaration]]:
    """`build_index_registry`, with the model and field each declaration came
    from. The system checks use the pairing to name the model field when the
    core refuses a declaration; the core's own message names the index id.

    Every index on a field is registered, the serving one (`index=`) and
    each building one (`building=[...]`, #327): a building index is derived
    on every write, so the core must hold its declaration as it holds the
    serving one's, and a `FIELDSEAL["CLIENT"]` must declare it too (E006).
    Two indexes of one field under one `index_id` are refused here, naming
    the field: spec §7.2 puts the `index_id` in the key-derivation context,
    so they would share a key, and the core refuses the duplicate registry
    key anyway, with a message that cannot say where it came from.
    """
    decls: list[tuple[Any, Any, IndexDeclaration]] = []
    for model, field in iter_encrypted_fields(registry):
        seen: set[str] = set()
        for idx in field.indexes:
            if idx.index_id in seen:
                raise FieldsealConfigurationError(
                    f"{model.__name__}.{field.name} declares index_id "
                    f"{idx.index_id!r} more than once across index= and "
                    "building=. Every index on a column needs its own "
                    "index_id: spec §7.2 derives each index's key under a "
                    "context that holds it, so two indexes sharing one would "
                    "share a key (system check fieldseal.E003)."
                )
            seen.add(idx.index_id)
            decls.append((model, field, _index_declaration(model, field, idx)))
    return decls


def _index_declaration(model: Any, field: Any, idx: Any) -> IndexDeclaration:
    """The core's `IndexDeclaration` for one `BlindIndex` of `field`."""
    from .declarations import Override

    if idx.projected_population is None:
        raise FieldsealConfigurationError(
            f"{model.__name__}.{field.name} declares a BlindIndex with no "
            "projected_population. Spec §7.4 sizes the truncation band "
            "from the number of DISTINCT values the column will hold, so "
            "there is no defensible default (system check fieldseal.E003)."
        )

    if idx.suite_id is None:
        # `None` is "not stated" (the dataclass default, kept so that old
        # migration files import). The core refuses it too, but its
        # message cannot name the model field.
        raise FieldsealConfigurationError(
            f"{model.__name__}.{field.name} declares a BlindIndex with no "
            "suite_id. State the suite explicitly, e.g. "
            "BlindIndex(suite_id=0xFF01, ...): spec §7.2 derives the "
            "index under the suite its declaration names, which is fixed "
            "for the life of the index (§7.8) and is never taken from "
            "FIELDSEAL['WRITE_SUITE'] (system check fieldseal.E003)."
        )

    def _override(o: Override | None) -> CardinalityOverride | None:
        if o is None:
            return None
        return CardinalityOverride(
            reason=o.reason, approved_by=o.approved_by, date=o.date)

    argon2 = None
    if idx.time_cost is not None or idx.memory_kib is not None:
        if idx.time_cost is None or idx.memory_kib is None:
            raise FieldsealConfigurationError(
                f"{model.__name__}.{field.name}: time_cost and memory_kib "
                "must be given together when raising the §7.3 Argon2id "
                "cost above the minimum"
            )
        argon2 = Argon2Params(
            time_cost=idx.time_cost, memory_kib=idx.memory_kib)

    meta = getattr(model, "fieldseal", None)
    if meta is None:
        raise FieldsealConfigurationError(
            f"{model.__name__} carries an Encrypted field but no "
            "`fieldseal = FieldsealMeta(table_uuid=...)` "
            "(system check fieldseal.E004)"
        )
    decl = IndexDeclaration(
        table_uuid=meta.table_uuid_bytes,
        column_uuid=field.column_uuid,
        suite_id=idx.suite_id,
        index_id=idx.index_id,
        idf=idx.idf,
        normalize=idx.normalize,
        truncate_bits=idx.truncate_bits,
        projected_population=idx.projected_population,
        argon2=argon2,
        cardinality_override=_override(idx.cardinality_override),
        skewed=idx.skewed,
        on_unindexable=idx.on_unindexable,
        unindexable_override=_override(idx.unindexable_override),
    )
    return decl


def build_client(registry: Any = None) -> Fieldseal:
    cfg = get_settings()
    if "CLIENT" in cfg:
        client = cfg["CLIENT"]() if callable(cfg["CLIENT"]) else cfg["CLIENT"]
        if not isinstance(client, Fieldseal):
            raise FieldsealConfigurationError(
                "FIELDSEAL['CLIENT'] must be a Fieldseal instance or a "
                f"callable returning one; got {type(client).__name__}"
            )
        return client

    provider = cfg.get("KEY_PROVIDER")
    if provider is None:
        raise FieldsealConfigurationError(
            "FIELDSEAL['KEY_PROVIDER'] is required: it is a callable "
            "returning a fieldseal KeyProvider. There is no default, because "
            "a default would mean shipping a key."
        )
    if callable(provider):
        provider = provider()

    allowed = cfg.get("ALLOWED_SUITES")
    write = cfg.get("WRITE_SUITE")
    if allowed is None or write is None:
        raise FieldsealConfigurationError(
            "FIELDSEAL['ALLOWED_SUITES'] and FIELDSEAL['WRITE_SUITE'] are "
            "required. Spec §4.3 gives allowed_suites no default on purpose: "
            "writing the list out is the suite-retirement mechanism working."
        )
    return Fieldseal(
        key_provider=provider,
        allowed_suites=set(allowed),
        write_suite=write,
        read_mode=cfg.get("READ_MODE", "strict"),
        indexes=build_index_registry(registry),
        arm_provisional_suites=bool(cfg.get("ARM_PROVISIONAL_SUITES", False)),
        on_warning=cfg.get("ON_WARNING"),
        metrics=cfg.get("METRICS"),
    )


def get_client() -> Fieldseal:
    """The process-wide client.

    Built lazily on first use rather than only in `ready()`, so that a field
    reached before app population -- in a data migration, say -- gets a
    working client instead of a confusing `None`.
    """
    global _client
    if _client is None:
        with _client_lock:
            if _client is None:
                _client = build_client()
    return _client


def reset_client() -> None:
    """Drop the cached client. For tests and `setting_changed`.

    The per-field plaintext-read counts are kept per client object
    (`signals`, #246), so they go with the client exactly as its core
    `plaintext_reads` does, and a `FIELDSEAL["CLIENT"]` instance, which the
    next `get_client` hands back, keeps both. So are the plaintext-read
    receiver failures and which receivers have had a failure logged (#295):
    a rebuilt client logs a failing receiver again.
    """
    global _client
    _client = None


def current_client() -> Fieldseal | None:
    """The process-wide client if one is built, without building one."""
    return _client


@receiver(class_prepared)
def _install_manager(sender: Any, **kwargs: Any) -> None:
    """Give a model with an indexed encrypted column the verifying manager.

    **Only when the model declared no manager of its own.** Django adds
    `objects = Manager()` itself when none is declared and marks it
    `auto_created` (`ModelBase._prepare`, before this signal fires), so that
    flag is an exact test for "the user did not choose a manager". Replacing
    one somebody wrote on purpose would be the adapter silently changing
    behaviour the model author specified; system check **E008** reports that
    case instead.

    Why auto-install at all: decision C (`docs/12` §3.2) puts §7.5
    re-verification on the *default* path precisely so that nothing has to be
    remembered. A `FieldsealManager` the user must add by hand would reinstate
    the failure mode that decision rejected -- one forgotten line and
    `filter()` returns collision rows.
    """
    from .fields import Encrypted
    from .query import FieldsealManager

    # A building index counts (#327): the manager's `update()` and
    # `bulk_update()` derive it, and a plain manager's are refused.
    if not any(isinstance(f, Encrypted) and f.indexes
               for f in sender._meta.fields):
        return
    managers = sender._meta.local_managers
    if len(managers) != 1 or not getattr(managers[0], "auto_created", False):
        return  # E008's business, not ours.
    sender._meta.local_managers = []
    manager = FieldsealManager()
    manager.auto_created = True
    sender.add_to_class("objects", manager)
    sender._meta._expire_cache()


@receiver(pre_save)
def _refuse_unindexed_update_fields(sender: Any, instance: Any = None,
                                    update_fields: Any = None,
                                    raw: bool = False, **kwargs: Any) -> None:
    """A save restricted to some fields, naming an indexed column without its
    index column, is refused before the UPDATE is built (#240).

    Connected without a sender, so it runs for every model in the project;
    `index_siblings` is cached per model and empty for one with no index.
    """
    if not update_fields or raw:
        return
    from .fields import index_siblings, refuse_unindexed_update_fields

    if not index_siblings(sender):
        return
    deferred = bool(instance is not None and instance.get_deferred_fields())
    refuse_unindexed_update_fields(sender, update_fields, deferred)


@receiver(setting_changed)
def _on_setting_changed(sender: Any, setting: str, **kwargs: Any) -> None:
    if setting == "FIELDSEAL":
        reset_client()


class FieldsealConfig(AppConfig):
    name = "fieldseal_django"
    label = "fieldseal"
    verbose_name = "fieldseal"

    def ready(self) -> None:
        from django.db.models.signals import pre_migrate

        from . import checks  # noqa: F401  (registers the system checks)
        from .operations import refuse_unsafe_alter_fields

        # No `sender`: Django sends `pre_migrate` only for apps with a models
        # module, and this one has none. The receiver walks each plan once.
        pre_migrate.connect(refuse_unsafe_alter_fields,
                            dispatch_uid="fieldseal_django.operations.252")
        self._warm_on_ready()

    def _warm_on_ready(self) -> None:
        """Prime the DEK cache at startup, when the deployment asks for it.

        **Off by default, and that is the interesting part.** `docs/12` §7
        calls for a `ready()` hook, and warming unconditionally would be
        wrong: `ready()` runs for `makemigrations`, `shell`, `collectstatic`
        and every test process, so an `EnvelopeKeyProvider` deployment would
        pay a KMS round trip -- and a hard failure when the KMS is
        unreachable -- to run a command that touches no encrypted row. A
        migration that cannot run because the key service is down is a worse
        failure than a cold cache.

        So it is opt-in per deployment, and the honest consequence is
        documented rather than defaulted around: under an
        `EnvelopeKeyProvider`, **something** must warm the cache before the
        first read, because §8.2 confines unwrapping to `warm` and forbids the
        value path from blocking on network. That something is this setting or
        the `fieldseal_warm` command; there is no third option and no silent
        fallback that would make a cold read work.

        A failure here **warns and continues**. The alternative is refusing to
        start a process whose cache could not be primed, and a web worker that
        exits on a transient KMS blip takes the deployment down for a
        condition the next request might not even have.

        **Except a warning the deployment escalated** (an `ON_WARNING` that
        raises, #306). That is not a transient condition but the deployment
        asking for a hard failure, and the next request would build the client
        and raise it again. Caught here, it read as a KMS failure. It is
        re-raised, so the process stops in `ready()` (`docs/12` §7). Under
        `-W error` the process already stopped, on this method's own warning.

        **And a refused `FIELDSEAL` setting** (an unknown key, or a key
        combined with `CLIENT`, #322), for the same reason: it is no transient
        condition, the next request would raise it again, and caught here it
        read as a KMS failure. `get_settings()` runs before the `try`, so the
        process stops in `ready()` with the settings error.

        **And a refused `WARM_TENANTS` entry**, such as `""` (#484), which
        `tenant_scope` refuses: `warm_contexts()` only builds contexts and
        calls no key service, so it also runs before the `try`. Caught, one
        empty entry (`"".split(",")` of an unset variable) warmed nothing, for
        every column, behind a warning that blamed the key service.
        """
        import warnings

        from fieldseal.errors import FieldsealWarning

        cfg = settings.FIELDSEAL if hasattr(settings, "FIELDSEAL") else {}
        if not cfg.get("WARM_ON_READY"):
            return
        get_settings()
        from .warm import warm_contexts

        # Outside the `try`: building the contexts makes no network call, so
        # anything it raises is a refused setting, such as an empty entry in
        # WARM_TENANTS (#484), and not a key service that is down.
        contexts, skipped = warm_contexts(
            tenants=list(cfg.get("WARM_TENANTS", [])))
        try:
            if contexts:
                get_client().warm_blocking(contexts)
        except FieldsealWarning:
            raise
        except Exception as e:  # noqa: BLE001 - startup must not die on this
            warnings.warn(
                f"FIELDSEAL['WARM_ON_READY'] is set but warming failed: {e}. "
                "Under an EnvelopeKeyProvider every read will raise "
                "KEY_UNAVAILABLE until the cache is primed (docs/09 §8.2); "
                "run `manage.py fieldseal_warm` once the key service is "
                "reachable.", RuntimeWarning, stacklevel=2)
            return
        if skipped:
            warnings.warn(
                "FIELDSEAL['WARM_ON_READY'] skipped tenant-bound columns "
                f"({', '.join(skipped)}): no FIELDSEAL['WARM_TENANTS'] is "
                "set, and the adapter cannot enumerate a deployment's "
                "tenants. Reads on those columns will raise KEY_UNAVAILABLE "
                "under an EnvelopeKeyProvider.", RuntimeWarning, stacklevel=2)
