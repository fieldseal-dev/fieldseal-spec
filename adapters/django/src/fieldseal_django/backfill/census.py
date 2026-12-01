"""The in-place census (PROCEDURE §8), alone.

A full pass in cursor order, rate-limited as a run is, reading stored bytes
and classifying them as `verify` does (`verify._tally`, which calls
`encrypt.classify`): no decrypt, no key, no write and no lock, under any
read mode. `verify` runs the census, with its count per
`(suite_id, key_id)` and in either shape, and its sample, in one pass of
its own; this is the in-place count, for a caller that holds a client in
another read mode, such as the tests checking what a run left. In place an
`envelope` is §6.2's `current` and a `non_envelope` its `pending`.
"""

from __future__ import annotations

from typing import Any

from django.db import connections

from ..apps import get_client
from . import cursor
from .ratelimit import TokenBucket
from .verify import ColumnResult, _tally


def census(
    model: Any,
    alias: str,
    pk: Any,
    fields: list[Any],
    *,
    batch_size: int,
    bucket: TokenBucket,
) -> dict[str, dict[str, int]]:
    """Per column, by `column_uuid` hex: NULLs, envelopes, non-envelopes.

    Not a snapshot: it runs while the application writes, so the counts are
    exact only for rows no one wrote during the pass.
    """
    connection = connections[alias]
    is_ciphertext = get_client().is_ciphertext
    tallies = [ColumnResult(column=f.name, column_uuid=f.column_uuid.hex())
               for f in fields]
    targets = [(f, None) for f in fields]
    after = None
    while True:
        bucket.take(batch_size)
        rows = cursor.select_batch(
            connection, model, pk, targets,
            after=after, limit=batch_size, lock=False)
        for row in rows:
            for i, (f, tally) in enumerate(zip(fields, tallies,
                                               strict=True)):
                _tally(tally, row, i, f, None, is_ciphertext)
        if len(rows) < batch_size:
            return {t.column_uuid: {"null": t.null, "envelope": t.current,
                                    "non_envelope": t.pending + t.anomalous}
                    for t in tallies}
        after = rows[-1].key
