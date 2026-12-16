"""Field-level encryption for SQLAlchemy 2.1 (`docs/31`).

EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA. This
version is the value path only: encrypted columns are sealed on write,
decrypted on read, and their blind indexes derived, but they cannot yet be
queried by equality (`docs/31` §3), and the lockfile (§2.4) is not built.

AD-1 (spec §11.3): this package contains no cryptography. Every value-path
operation is a call into `fieldseal`, made in `binding.py`.
"""

from .context import get_tenant, require_tenant, set_tenant, tenant_scope
from .errors import (
    FieldsealAdapterError,
    FieldsealConfigurationError,
    FieldsealNotSupported,
    FieldsealUnindexable,
)
from .install import install
from .types import BlindIndex, Encrypted, IndexColumn, Override, fieldseal_table

__all__ = [
    "BlindIndex",
    "Encrypted",
    "FieldsealAdapterError",
    "FieldsealConfigurationError",
    "FieldsealNotSupported",
    "FieldsealUnindexable",
    "IndexColumn",
    "Override",
    "fieldseal_table",
    "get_tenant",
    "install",
    "require_tenant",
    "set_tenant",
    "tenant_scope",
]

__version__ = "0.1.0"
