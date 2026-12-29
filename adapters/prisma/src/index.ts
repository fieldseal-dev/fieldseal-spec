/**
 * @fieldseal/prisma -- transparent field-level encryption at rest for Prisma.
 *
 * Design: `docs/13-adapter-prisma.md`.
 *
 * **AD-1 (spec §11.3): this package contains no cryptography.** It calls the
 * core only where spec §11.3 permits, and `docs/13` lists each call. Installing it pulls in
 * `@fieldseal/core`, and that is where every cipher, KDF and random draw lives.
 * CI asserts this rather than trusting review, because it is the kind of rule
 * that decays one convenient import at a time.
 *
 * **Status: L1 + L2(b), and not usable in production.** Values encrypt and
 * decrypt transparently, index siblings are derived on write, and equality and
 * membership are rewritten onto the declared blind index with the spec §7.5
 * re-verification that makes the rewrite correct -- but only where the rows
 * come back to be checked. Everywhere the database answers instead, the shape
 * is refused rather than approximated, and `candidateScope()` is the explicit
 * opt-out, for reads only. A multi-row write is refused for a different reason
 * -- one payload is one envelope on every matched row (#250) -- and
 * `sharedEnvelopeScope()` is its explicit opt-in. Nothing here is frozen: the
 * suite identifier is provisional (spec §4.8), Gate 0b is open, and the project
 * does not invite production adoption (PRD §8).
 */

export { fieldsealExtension, plaintextReadHookFailures } from "./extension.ts";
export type {
  FieldsealExtensionOptions,
  ExtensionWarning,
  PlaintextReadHookFailure,
  QueryExtension,
} from "./extension.ts";

export { candidateScope } from "./candidates.ts";
export { sharedEnvelopeScope } from "./multiwrite.ts";
export { getTenant, tenantScope } from "./context.ts";

export {
  FieldsealAdapterError,
  FieldsealConfigurationError,
  FieldsealNotSupported,
} from "./errors.ts";
export { FieldsealUnindexable } from "./unindexable.ts";
export type { UnindexableDetail } from "./unindexable.ts";

export { FIELD_MAP_VERSION } from "./fieldmap.ts";
export type {
  EncryptedFieldDecl,
  FieldMap,
  IndexFieldDecl,
  ModelMap,
  RelationDecl,
  Storage,
} from "./fieldmap.ts";

export type { ScopedOverride } from "./client.ts";
export type { TenantResolver } from "./context.ts";
