"""The tables W4 runs over (docs/30 §3.2).

Five tables, identical but for encryption: a plaintext baseline with a
B-tree on the value, and the same value encrypted with an HMAC-SHA-512 or an
Argon2id blind index at each end of spec §7.4's band for the declared
population, b = 9 and b = 15. `seq` is the row's position in the seeded data
set (`bench/tools/corpus.py`), plaintext, so a lookup's answer can be checked
without trusting the path being timed.

Every index declares P = 10^5, the size of the loaded set, whatever the
number of rows a smoke run loads: the declaration is the model's, and spec
§7.4's band, 9 to 15 bits at that P, is what W4 runs at both ends of.
The Argon2id indexes declare no cost, so they run at the spec §7.3 minima
(t = 3, m = 32 MiB, p = 1), which docs/30 D-5 names.

The index columns carry `db_index=True`, so each lookup is a B-tree probe
followed by the candidates' decryption and re-verification (spec §7.5), as
the baseline's is a B-tree probe: without it both would be scans, and the
difference would be the scan's.
"""

from __future__ import annotations

from django.db import models
from fieldseal_django import BlindIndex, Encrypted, FieldsealMeta

#: docs/30 §3.2: P = 10^5, and b at both ends of spec §7.4's band for it.
POPULATION = 100_000


def _index(idf: str, bits: int) -> BlindIndex:
    return BlindIndex(suite_id=0xFF01, index_id="exact", idf=idf,
                      normalize="nfc-casefold-v1", truncate_bits=bits,
                      projected_population=POPULATION)


class Baseline(models.Model):
    seq = models.IntegerField(unique=True)
    email = models.EmailField(db_index=True)


class HmacB15(models.Model):
    seq = models.IntegerField(unique=True)
    email = Encrypted(models.EmailField(),
                      column_uuid="018f3c2e-0000-7000-8000-0000000c0012",
                      index=_index("hmac-sha512", 15))
    email_bidx = Encrypted.index_column("email", db_index=True)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000c0011")


class HmacB9(models.Model):
    seq = models.IntegerField(unique=True)
    email = Encrypted(models.EmailField(),
                      column_uuid="018f3c2e-0000-7000-8000-0000000c0022",
                      index=_index("hmac-sha512", 9))
    email_bidx = Encrypted.index_column("email", db_index=True)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000c0021")


class ArgonB15(models.Model):
    seq = models.IntegerField(unique=True)
    email = Encrypted(models.EmailField(),
                      column_uuid="018f3c2e-0000-7000-8000-0000000c0032",
                      index=_index("argon2id", 15))
    email_bidx = Encrypted.index_column("email", db_index=True)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000c0031")


class ArgonB9(models.Model):
    seq = models.IntegerField(unique=True)
    email = Encrypted(models.EmailField(),
                      column_uuid="018f3c2e-0000-7000-8000-0000000c0042",
                      index=_index("argon2id", 9))
    email_bidx = Encrypted.index_column("email", db_index=True)

    fieldseal = FieldsealMeta(table_uuid="018f3c2e-0000-7000-8000-0000000c0041")


#: Configuration name -> (model, idf, truncate_bits). The baseline has none.
CONFIGURATIONS = {
    "baseline": (Baseline, None, None),
    "hmac-b15": (HmacB15, "hmac-sha512", 15),
    "hmac-b9": (HmacB9, "hmac-sha512", 9),
    "argon2id-b15": (ArgonB15, "argon2id", 15),
    "argon2id-b9": (ArgonB9, "argon2id", 9),
}
