"""Field-level encryption for SQLAlchemy 2.1 (`docs/31`).

EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA. This
version seals encrypted columns on write, decrypts them on read, derives their
blind indexes and serves equality lookups through them, re-verified (`docs/31`
§3), and refuses at startup a declaration that differs from the committed
lockfile (§2.4), which the `fieldseal-sqlalchemy lock` command writes.
`contexts()` lists what to warm where the keys come from a key service (§7).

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
from .warm import contexts

__all__ = [
    "BlindIndex",
    "Encrypted",
    "FieldsealAdapterError",
    "FieldsealConfigurationError",
    "FieldsealNotSupported",
    "FieldsealUnindexable",
    "IndexColumn",
    "Override",
    "contexts",
    "fieldseal_table",
    "get_tenant",
    "install",
    "require_tenant",
    "set_tenant",
    "tenant_scope",
]

__version__ = "0.4.1"
