/**
 * The internal handle on an extension, for the backfill frontend (docs/13
 * §10.3 item 2).
 *
 * `fieldsealExtension` builds a core client, validates the field map and
 * settles a context builder; the backfill must use exactly those, not rebuild
 * them from the options, or its derivations could differ from a write's. The
 * handle is kept in a module-private `WeakMap` keyed on the object
 * `fieldsealExtension` returns, the shape `plaintextReadHookFailures` uses, so
 * it adds nothing to that object and nothing to the public surface.
 *
 * **Not exported from the package entry** (`index.ts`), and a test holds that.
 * Only `extension.ts` (which records) and `backfill/` (which reads) import
 * this module, and a test holds that too.
 */

import type { Fieldseal } from "@fieldseal/core";

import type { buildContext, ContextOptions } from "./context.ts";
import type { deriveIndex } from "./derive.ts";
import type { ResolvedMap } from "./fieldmap.ts";

export interface ExtensionInternals {
  /** The core client the extension built, the same one its write path calls. */
  readonly client: Fieldseal;
  /** The validated, resolved field map. */
  readonly map: ResolvedMap;
  /** The write path's context builder... */
  readonly buildContext: typeof buildContext;
  /**
   * ...and the options it is given: the tenant resolver of the extension that
   * built it, and no ledger. The backfill builds its own extension, with no
   * `tenant` (docs/13 §10.2), and binds each row's tenant itself; it must not
   * reuse the application's handle, whose resolver reads the request.
   */
  readonly contextOptions: ContextOptions;
  /** The one blind-index derivation the write path calls (`derive.ts`). */
  readonly deriveIndex: typeof deriveIndex;
}

const internals = new WeakMap<object, ExtensionInternals>();

/** Called by `fieldsealExtension` for the object it returns. */
export function recordInternals(extension: object, value: ExtensionInternals): void {
  internals.set(extension, value);
}

/** The handle for an extension `fieldsealExtension` returned, else `undefined`. */
export function extensionInternals(extension: object): ExtensionInternals | undefined {
  return internals.get(extension);
}
