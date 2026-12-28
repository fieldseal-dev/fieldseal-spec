/**
 * The likely cause, in the error of a lookup that met another tenant's row
 * (`docs/13` §3, #556).
 *
 * A `tenant_bound` column's index is derived under the tenant, but it is only
 * `truncate_bits` long (spec §7.4), so another tenant's row can hold the same
 * index value. The database returns it, and it cannot be decrypted under the
 * tenant in scope: `COMMITMENT_INVALID`, or `KEY_UNAVAILABLE` where the
 * provider has not loaded that tenant's keys. Neither message says what to do.
 *
 * The row is not skipped. A damaged row, or one whose key is not loaded, raises
 * the same two errors, and skipping would turn it into "not found".
 */

import { FieldsealError } from "@fieldseal/core";

import type { RewriteIntent } from "./visitor/rewrite.ts";

export const TENANT_FILTER_HINT =
  ` -- raised while decrypting a row that a lookup on a tenant_bound field ` +
  `matched. The likely cause is another tenant's row: its blind-index value ` +
  `can equal the one looked up by chance (spec §7.4), and it cannot be ` +
  `decrypted under the tenant in scope. Filter on your own plaintext tenant ` +
  `field in the same \`where\`, as in \`{ email: value, tenantId: tenant }\`. If ` +
  `the query already does, the row is damaged or its key is not available, ` +
  `which look the same from here (docs/13 §3).`;

/** The models whose rows a lookup on a `tenant_bound` field chose. */
export function tenantLookups(intents: readonly RewriteIntent[]): ReadonlySet<string> {
  return new Set(intents.filter((i) => i.enc.tenantBound).map((i) => i.model.model));
}

/**
 * Add the hint to a decrypt error, in place: the caller rethrows the same
 * object, so its class, `code` and own fields are the core's. V8 copied the
 * message into `stack` when the error was made, and that copy is what a log or
 * an uncaught error prints, so it is changed too.
 */
export function nameTenantFilter(error: unknown): void {
  if (!(error instanceof FieldsealError)) return;
  if (error.code !== "COMMITMENT_INVALID" && error.code !== "KEY_UNAVAILABLE") return;
  const before = error.message;
  if (before.includes(TENANT_FILTER_HINT)) return;
  error.message = before + TENANT_FILTER_HINT;
  if (typeof error.stack === "string" && before !== "") {
    error.stack = error.stack.replace(before, () => error.message);
  }
}
