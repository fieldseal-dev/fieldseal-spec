/**
 * Telling a nested `update`'s wrapper from its bare payload (#463).
 *
 * A nested `update` on a **to-one** relation takes either the wrapper,
 * `{ where?, data }`, or the bare payload, the target's own fields. Prisma
 * types the two as one union and its engine decides between them by checking
 * the whole value against each. The visitor used to guess from the key names
 * (`item["data"] ?? item` in the write pass, "no `where` and no `data`" in the
 * reject pass), and a target with a field named `data` or `where` broke the
 * guess: a bare `{ data: "secret" }` was walked as the wrapper, the visitor
 * found no declared field in `"secret"`, and the value -- and every sibling in
 * the payload -- reached the database as written. A *relation* named `data`
 * hid the nested writes under it the same way.
 *
 * Key names decide it only when the target has no such field, so this asks the
 * target's fields as well:
 *
 *  - A key other than `where` and `data`, or no `data` at all, or a `data` that
 *    is not a plain object (a string, a `Buffer`, a `Date`, a `Decimal`, an
 *    array, `null`): the wrapper is impossible, so it is the bare payload.
 *  - A key the target has no field for: the bare payload is impossible, so it
 *    is the wrapper. That is every wrapper on a target with neither field.
 *  - Both readable, and the map lists every column: a key of `data` that is
 *    not a field of the target cannot be in the wrapper's payload, so it is
 *    the bare payload (`{ data: { set: v } }`, `{ data: { create: … } }`).
 *  - Otherwise it reads both ways, and it is refused. Prisma 7.10.1 was seen to
 *    take the wrapper when both validate, but that is its union's resolution
 *    order, not a documented rule, and a wrong guess here is plaintext.
 *
 * On a **to-many** relation, `update` and `updateMany` take only the wrapper
 * (`{ where, data }`, both required), so there is nothing to tell apart.
 *
 * A map generated before 2026-12-02 lists no `columns`. The fields this still
 * knows -- encrypted columns, index siblings, relations and unique keys -- are
 * every field a misread could leak through or hide, so a plain `data` column it
 * cannot see costs a wrong reading of a payload with nothing encrypted in it,
 * never plaintext; and with no full list, the third rule above is not applied.
 */

import { FieldsealNotSupported } from "../errors.ts";
import type { RelationDecl, ResolvedModel } from "../fieldmap.ts";

/** Where a nested update's filter and payload are, once its shape is known. */
export interface NestedUpdate {
  /** The wrapper's `where`, or `undefined` for a bare payload. */
  readonly where: unknown;
  /** The row of the target's fields the update writes. */
  readonly payload: unknown;
}

/**
 * Split one item of a nested `update` / `updateMany` into its filter and its
 * payload, or refuse it when its shape cannot be decided.
 *
 * `path` names the edge for the refusal, as `Model.relation.update`.
 */
export function splitNestedUpdate(
  rel: RelationDecl,
  target: ResolvedModel,
  item: Record<string, unknown>,
  path: string,
): NestedUpdate {
  if (rel.isList) return { where: item["where"], payload: item["data"] };

  // Prisma treats a key whose value is `undefined` as absent.
  const keys = Object.keys(item).filter((k) => item[k] !== undefined);
  const data = item["data"];
  const bare: NestedUpdate = { where: undefined, payload: item };
  if (keys.some((k) => k !== "where" && k !== "data")) return bare;
  if (data === undefined || !isPlainRecord(data)) return bare;

  const wrapper: NestedUpdate = { where: item["where"], payload: data };
  if (!keys.every((k) => hasField(target, k))) return wrapper;

  if (target.columns !== undefined) {
    const dataKeys = Object.keys(data).filter((k) => data[k] !== undefined);
    if (dataKeys.some((k) => !hasField(target, k))) return bare;
  }

  const named = keys.filter((k) => hasField(target, k)).map((k) => `\`${k}\``);
  const wrapperSpelling = hasField(target, "where")
    ? `update the ${target.model} row through its own model`
    : `spell the wrapper \`{ where: {}, data: { … } }\``;
  throw new FieldsealNotSupported(
    `${path}: this payload reads both as the \`{ where, data }\` wrapper and as ` +
      `a bare update of ${target.model}, which has a field named ` +
      `${named.join(" and ")}. Which one Prisma takes decides which object the ` +
      `encrypted columns are in, and a wrong guess stores them as plaintext ` +
      `(#463). For the wrapper, ${wrapperSpelling}; for a bare update, give the ` +
      `field an update operation, \`{ data: { set: value } }\`.`,
  );
}

/** Whether `name` is a field of `model`, as far as the map can tell. */
function hasField(model: ResolvedModel, name: string): boolean {
  return (
    (model.columns?.some((c) => c.field === name) ?? false) ||
    model.relationByField.has(name) ||
    model.encryptedByField.has(name) ||
    model.indexByField.has(name) ||
    (model.uniqueKeys?.some((key) => key.includes(name)) ?? false)
  );
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}
