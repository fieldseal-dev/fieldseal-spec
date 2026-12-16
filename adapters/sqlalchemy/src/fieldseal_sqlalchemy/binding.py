"""What `install()` attaches to each declared column (`docs/31` §4, §4.1).

A binding holds the client and the parts of a column's context that are fixed
at declaration (table and column UUIDs, `tenant_bound`), and it is the only
place this package calls the core's value-path operations: `encrypt`,
`decrypt` and `blind_index`, each a call spec §11.3 permits (AD-1). The tenant
is read from the context variable at each call, never stored here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fieldseal import UNICODE_VERSION, FieldContext, Fieldseal, first_unassigned
from fieldseal.errors import InvalidArgument

from . import codec
from .context import require_tenant
from .errors import FieldsealUnindexable


@dataclass(eq=False)
class ColumnBinding:
    client: Fieldseal
    table_uuid: bytes
    column_uuid: bytes
    tenant_bound: bool
    kind: str
    #: `Class.attribute` where the column is mapped, else `table.column`.
    label: str
    indexes: list[IndexBinding] = field(default_factory=list)

    def context(self) -> FieldContext:
        """The column's context for this operation (spec §6.1). `row_id` is
        always None: L3-row is not in v0 (`docs/31` §4)."""
        return FieldContext(
            table_uuid=self.table_uuid,
            column_uuid=self.column_uuid,
            purpose="encrypt",
            tenant_id=require_tenant(self.label) if self.tenant_bound else None,
            row_id=None,
        )

    def seal(self, value: Any) -> tuple[bytes, dict[IndexBinding, bytes]]:
        """Encrypt `value` and derive every declared index of this column,
        serving and building, from the same rendering (`docs/31` §2.1, §2.3).

        The rendering is done once. A `string` column's index operand is the
        `str` itself, so a value the normalizer refuses is refused by the core
        where the text still is (`docs/09` §7.1); every other type's operand
        is exactly the bytes that are encrypted, so an index and its envelope
        never disagree about the value (#133's lesson in the Django adapter).
        """
        rendered = codec.render(self.kind, value)
        ctx = self.context()
        operand: str | bytes = value if self.kind == "string" else rendered
        derived: dict[IndexBinding, bytes] = {}
        for idx in self.indexes:
            derived[idx] = idx.derive(operand, ctx)
        return self.client.encrypt(rendered, ctx), derived

    def decrypt(self, raw: bytes) -> Any:
        """Decrypt and parse a stored value (`docs/31` §2.1 item 4).

        Under a non-strict read mode the core passes a value that is not an
        envelope through unchanged (spec §10.3); the codec is told so, so its
        refusal says "legacy plaintext" rather than "decrypted".
        """
        ctx = self.context()
        decrypted = self.client.is_ciphertext(raw)
        plaintext = self.client.decrypt(raw, ctx)
        return codec.parse(self.kind, plaintext, label=self.label,
                           decrypted=decrypted)


@dataclass(eq=False)
class IndexBinding:
    source: ColumnBinding
    index_id: str
    normalize: str
    building: bool
    label: str

    def derive(self, operand: str | bytes, ctx: FieldContext) -> bytes:
        """The index value under the source's context retargeted to this
        index (spec §7.2), or `FieldsealUnindexable` under `refuse`."""
        try:
            return self.source.client.blind_index(
                operand, ctx.for_index(self.index_id))
        except InvalidArgument:
            pass
        # Raised outside the `except`, so the core's error is not chained.
        raise unindexable(self.label, self.normalize, operand)


def unindexable(label: str, normalizer: str,
                operand: str | bytes) -> FieldsealUnindexable:
    """`docs/31` §10's refusal, in `docs/12` §10.2's message shape: the
    character and its position in code points for the person, the code point
    and the pinned Unicode version for the engineer. The position comes from
    the core's `first_unassigned`, never from a table of this package's own.
    """
    found = first_unassigned(operand) if isinstance(operand, str) else None
    if found is None:
        user = ("We can't save this value yet -- our systems don't recognise "
                "part of it. This is a gap on our side, not a problem with "
                "your value. Contact support and we can enter it manually.")
        detail = f"normalizer {normalizer!r} refused the value"
    else:
        n = found.offset + 1
        suffix = ("th" if 10 <= n % 100 <= 20
                  else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th"))
        user = (
            "We can't save this value yet. Our systems don't recognise the "
            f"character {chr(found.code_point)} ({n}{suffix} character). This "
            "is a gap on our side, not a problem with your value -- it's a "
            "character we haven't added support for yet. You can save with a "
            "different spelling, or contact support and we can enter it "
            "manually.")
        detail = (f"U+{found.code_point:04X} at code point {found.offset} is "
                  f"not assigned in Unicode {UNICODE_VERSION}, which "
                  f"{normalizer!r} is pinned to")
    return FieldsealUnindexable(
        f"{label}: the value cannot be indexed ({detail}). The index is "
        "declared on_unindexable='refuse', so nothing was written; "
        "on_unindexable='bucket' with a recorded override keeps such rows "
        "findable (docs/31 §10, docs/09 §7.2).",
        label=label, user_message=user)
