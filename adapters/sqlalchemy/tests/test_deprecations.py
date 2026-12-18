"""`set_tenant` is deprecated in favour of `tenant_scope` (#475).

A tenant `set_tenant` binds stays bound until its token is reset, so on a
WSGI server that reuses a thread it carries into the next request.
"""

from __future__ import annotations

import warnings

import pytest

from fieldseal_sqlalchemy import get_tenant, set_tenant, tenant_scope


def test_set_tenant_is_deprecated_and_points_at_the_scope() -> None:
    """It still binds, and warns; the warning names the caller's line, not
    the adapter's, and the replacement."""
    with tenant_scope(None):
        with pytest.warns(DeprecationWarning) as caught:
            set_tenant("acme")
        assert get_tenant() == b"acme"
    assert get_tenant() is None
    (w,) = caught
    assert w.filename == __file__
    msg = str(w.message)
    assert "deprecated" in msg and "#475" in msg
    assert "tenant_scope" in msg


def test_tenant_scope_does_not_warn() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with tenant_scope("acme"):
            assert get_tenant() == b"acme"
