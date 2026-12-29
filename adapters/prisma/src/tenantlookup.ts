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
 * The row is not skipped. A damaged row, or one whose key is not loaded, can
 * raise the same two errors, and skipping would turn it into "not found". For
 * the same reason the hint is conditional: it blames another tenant's row only
 * for a query without the filter, and names what else it can be. The failing
 * row may also be a related one, loaded with the row the lookup matched.
 */

import { FieldsealError } from "@fieldseal/core";

import type { RewriteIntent } from "./visitor/rewrite.ts";

const LOOKUP = " -- raised by a query that looks up a tenant_bound field. ";
const ROW =
  `another tenant's row: its blind-index value can equal the one looked up by ` +
  `chance (spec §7.4), and it cannot be decrypted under the tenant in scope. ` +
  `If the filter is missing, add it to the same \`where\`, as in ` +
  `\`{ email: value, tenantId: tenant }\`. A related row loaded with it can be ` +
  `another tenant's too, and needs its own filter. If every model the query ` +
  `reads is filtered, `;

const HINTS = {
  COMMITMENT_INVALID:
    `${LOOKUP}If that query does not filter on your own plaintext tenant field, ` +
    `the likely cause is ${ROW}the row is damaged or was written under another ` +
    `key (docs/13 §3).`,
  KEY_UNAVAILABLE:
    `${LOOKUP}Either a key of the tenant in scope is not available, or that ` +
    `query does not filter on your own plaintext tenant field and met ${ROW}it ` +
    `is the key, or a damaged row (docs/13 §3).`,
} as const;

/** The models whose rows a lookup on a `tenant_bound` field chose. */
export function tenantLookups(intents: readonly RewriteIntent[]): ReadonlySet<string> {
  return new Set(intents.filter((i) => i.enc.tenantBound).map((i) => i.model.model));
}

/**
 * What to throw for a decrypt error in a row such a lookup read: a copy that
 * says the hint after its message, with the same class, `code` and own fields.
 * Any other error comes back as it is.
 *
 * A copy, because the object may not be ours to change: a key provider can
 * throw one stored error every time, or a frozen one, and the next read that
 * throws it need not be a lookup. `stack` starts with the message, and it is
 * what a log or an uncaught error prints, so the copy's says the hint too.
 */
export function namingTenantFilter(error: unknown): unknown {
  if (!(error instanceof FieldsealError)) return error;
  if (error.code !== "COMMITMENT_INVALID" && error.code !== "KEY_UNAVAILABLE") return error;
  const { message, stack } = error;
  const named = new FieldsealError(error.code, message + HINTS[error.code]);
  Object.setPrototypeOf(named, Object.getPrototypeOf(error) as object);
  for (const key of Reflect.ownKeys(error)) {
    if (key === "message" || key === "stack") continue;
    Object.defineProperty(named, key, {
      value: Reflect.get(error, key),
      enumerable: Object.prototype.propertyIsEnumerable.call(error, key),
      writable: true,
      configurable: true,
    });
  }
  if (typeof stack === "string") {
    named.stack = message === "" ? stack : stack.replace(message, () => named.message);
  }
  return named;
}
