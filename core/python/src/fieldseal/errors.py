"""The error taxonomy of spec §9.

Spec §9 requires these to stay distinguishable: an implementation that collapses
them into one "decryption failed" is non-conformant, because an operator cannot
tell a migration bug from tampering without them. `.code` is the string the
vector suite and the conformance report use (docs/09 §9).

Two codes here are implementation-local and outside §9, as docs/09 §9 permits:
`CONFIGURATION_ERROR` for construction-time failures, and `INVALID_ARGUMENT`
for an operand refused at the API boundary before any cryptographic work
(an index purpose handed to `encrypt`, invalid UTF-8 handed to a text
normalizer). Neither ever reaches the vectors.
"""

from __future__ import annotations


class FieldsealError(Exception):
    code: str = "FIELDSEAL_ERROR"

    def __str__(self) -> str:  # pragma: no cover - trivial
        base = super().__str__()
        return f"[{self.code}] {base}" if base else f"[{self.code}]"


class FieldsealWarning(UserWarning):
    """What the client warns about (spec §10.3, §8; docs/09 §2 `on_warning`).

    A `UserWarning` subclass, so the default route is `warnings.warn` and the
    standard filters apply. It is also what `on_warning` is handed: one
    instance per warning, with `.kind` naming it and `str(w)` the message.
    Messages never carry key material or a plaintext (docs/10 §4).
    """

    kind: str = "WARNING"


class ReadModeWarning(FieldsealWarning):
    """Spec §10.3: `permissive` and `readonly` MUST warn while active."""

    kind = "READ_MODE_PASS_THROUGH"


class StaticKeyProviderWarning(FieldsealWarning):
    """Spec §8: `StaticKeyProvider` MUST warn outside test configuration."""

    kind = "STATIC_KEY_PROVIDER"


class UnknownFormatVersion(FieldsealError):
    code = "UNKNOWN_FORMAT_VERSION"


class SuiteNotAllowed(FieldsealError):
    code = "SUITE_NOT_ALLOWED"


class KeyUnavailable(FieldsealError):
    code = "KEY_UNAVAILABLE"


class AadMismatch(FieldsealError):
    code = "AAD_MISMATCH"


class TagInvalid(FieldsealError):
    code = "TAG_INVALID"


class CommitmentInvalid(FieldsealError):
    code = "COMMITMENT_INVALID"


class NotCiphertext(FieldsealError):
    code = "NOT_CIPHERTEXT"


class ModeViolation(FieldsealError):
    code = "MODE_VIOLATION"


class LengthExceeded(FieldsealError):
    code = "LENGTH_EXCEEDED"


class ContextLengthExceeded(FieldsealError):
    """Spec §6.1, §9 (G14): a `tenant_id` or `row_id` over 4,096 bytes.

    Raised at the API boundary of `encrypt`, `decrypt`, `rotate` and
    `blind_index` (and `unindexable_marker`), before any key acquisition and
    before any cryptographic work, on the same terms as `LengthExceeded`. Its
    own code, not `LENGTH_EXCEEDED` widened: that one means the plaintext.
    The message names the field, its length and the bound, never its bytes.
    """

    code = "CONTEXT_LENGTH_EXCEEDED"


class SuiteProvisional(FieldsealError):
    """Spec §4.8. Raised at the API boundary before key acquisition."""

    code = "SUITE_PROVISIONAL"


class ConfigurationError(FieldsealError):
    code = "CONFIGURATION_ERROR"


class InvalidArgument(FieldsealError):
    """Implementation-local (docs/09 §9): an operand refused at the API
    boundary. Not a §9 code, so never an `errors/` vector's outcome; the
    `blind-index/` family asserts it for the docs/09 §7.1 normalizer
    refusals (`unindexable-bucket`, and `refuse` since suite 0.8.0)."""

    code = "INVALID_ARGUMENT"


class MetricsHookWarning(FieldsealWarning):
    """A `metrics` hook raised and the client contained it (docs/10 §4).

    Its own class so that silencing `ReadModeWarning` or
    `StaticKeyProviderWarning` does not hide a metric that has stopped
    counting; silencing the base `FieldsealWarning` hides all three."""

    kind = "METRICS_HOOK_FAILED"
