"""The tenant across the ORM's unit of work (`docs/31` §4).

The hook seals a flush's values when the flush runs, under the tenant bound
then. A `Session` holds pending changes between the assignment and the flush,
so a value assigned under one tenant and flushed, by an autoflush or a commit,
under another would be sealed under the second: the first tenant's reader
then gets `CommitmentInvalid`, and the second reads the first's value. Django
saves at once and has no such gap.

So each assignment to a `tenant_bound` attribute records the tenant bound at
that moment, and a `before_flush` listener refuses the flush when a pending
change was assigned under a tenant other than the flush's. An assignment with
no tenant bound records nothing, so an object built outside any scope and
flushed inside one is sealed under that one, as it always was. The ORM's bulk
methods that take objects without a flush (`bulk_save_objects`) seal at once
and are not checked.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .context import get_tenant
from .errors import FieldsealNotSupported

_INFO_KEY = "fieldseal_assigned_tenant"

_listening = False
#: the attributes already watched, so a mapper seen by `install()` and again
#: by the late-mapper listener is not watched twice
_watched: set[tuple[Any, str]] = set()


def watch(class_attribute: Any, label: str) -> None:
    """Record the tenant at each assignment to one `tenant_bound` attribute,
    and make sure the flush check is listening."""
    global _listening
    ident = (class_attribute.class_, class_attribute.key)
    if ident in _watched:
        return
    _watched.add(ident)

    def remember(target: Any, value: Any, oldvalue: Any,
                 initiator: Any) -> None:
        tenant = get_tenant()
        assigned = inspect(target).info.setdefault(_INFO_KEY, {})
        if tenant is None:
            assigned.pop(class_attribute.key, None)
        else:
            assigned[class_attribute.key] = (tenant, label)

    event.listen(class_attribute, "set", remember)
    if not _listening:
        event.listen(Session, "before_flush", _check_flush)
        _listening = True


def _check_flush(session: Session, flush_context: Any,
                 instances: Any) -> None:
    tenant = get_tenant()
    for obj in list(session.new) + list(session.dirty):
        state = inspect(obj)
        assigned = state.info.get(_INFO_KEY)
        if not assigned:
            continue
        for key, (at, label) in assigned.items():
            if at == tenant or not state.attrs[key].history.has_changes():
                continue
            raise FieldsealNotSupported(
                f"{label} was assigned under one tenant and is being flushed "
                f"under {'another' if tenant is not None else 'no tenant'}. "
                "The adapter seals at flush, so the value would be stored "
                "under the flush's tenant: its own tenant could not read it "
                "and the other would. Flush (or commit) before leaving the "
                "tenant scope the value was assigned in, or use one Session "
                "per tenant (docs/31 §4). Nothing was written.")
