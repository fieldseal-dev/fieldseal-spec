"""The two tables the measurement runs over.

Both are the two-column shape (`docs/04` §11, PROCEDURE §6.1): a legacy
plaintext column beside the encrypted one, which `encrypt --source` reads.
They differ only in the index derivation function, so the HMAC table is the
control for the Argon2id one. `touched` is a plaintext column that the lock
probe writes, so the probe never touches a column the run reads or writes.

The Argon2id index declares no cost, so it runs at the spec §7.3 minimum
(t=3, m=32768 KiB, p=1), which is what a deployment gets by default.
"""

from __future__ import annotations

from django.db import models
from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta


def _index(idf: str) -> BlindIndex:
    return BlindIndex(
        suite_id=0xFF01,
        index_id="exact",
        idf=idf,
        normalize="nfc-casefold-v1",
        truncate_bits=15,
        projected_population=100_000,
    )


class ArgonDoc(models.Model):
    email_legacy = models.CharField(max_length=200, null=True)
    email = Encrypted(
        models.EmailField(),
        column_uuid="018f3c2e-0000-7000-8000-0000000b0002",
        null=True,
        index=_index("argon2id"),
    )
    email_bidx = Encrypted.index_column("email")
    touched = models.IntegerField(default=0)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000b0001")


class HmacDoc(models.Model):
    email_legacy = models.CharField(max_length=200, null=True)
    email = Encrypted(
        models.EmailField(),
        column_uuid="018f3c2e-0000-7000-8000-0000000b0012",
        null=True,
        index=_index("hmac-sha512"),
    )
    email_bidx = Encrypted.index_column("email")
    touched = models.IntegerField(default=0)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000b0011")
