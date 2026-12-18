"""URLs for `test_tenant_middleware.py` (#475): views that report the
tenant a request runs under, as the fail-closed check sees it."""

from __future__ import annotations

from django.http import HttpRequest, HttpResponse
from django.urls import path

from fieldseal_django import set_tenant
from fieldseal_django.context import require_tenant
from fieldseal_django.errors import FieldsealConfigurationError


def _seen() -> str:
    """What a tenant-bound column would be bound to here: the tenant, or
    `refused` where `require_tenant` refuses the operation."""
    try:
        return require_tenant("TenantDoc", "body").decode()
    except FieldsealConfigurationError:
        return "refused"


def set_bare(request: HttpRequest) -> HttpResponse:
    """Application code that binds a tenant with a bare `set_tenant` and
    never resets it: #475's request 1."""
    set_tenant(request.GET["t"])
    return HttpResponse(_seen())


def seen(request: HttpRequest) -> HttpResponse:
    """A request that binds nothing: #475's request 2."""
    return HttpResponse(_seen())


urlpatterns = [
    path("set", set_bare),
    path("seen", seen),
]
