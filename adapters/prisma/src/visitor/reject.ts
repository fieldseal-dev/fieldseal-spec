/**
 * The analysis pass (pipeline step 3) -- the mandatory throw list (spec §10.2;
 * `docs/13` §4), and the plan for the L2 rewrite that step 5 applies.
 *
 * `docs/04` §3 records the failure this exists to prevent, measured against
 * `prisma-field-encryption`: an un-rewritten filter shape gets *the operand
 * encrypted instead*, and the query returns zero rows, silently, with no
 * error. `orderBy` on an encrypted field is deleted with a `console.error`.
 * Spec §10.2 requires an adapter to throw on all of it.
 *
 * The rule, from `docs/13` §4: **nothing on this list may silently degrade,
 * and nothing may be downgraded to a warning.**
 *
 * Three refusal families live here, and they are not the same family:
 *
 *  1. **Not serveable over ciphertext.** Substring, order, membership without
 *     an index, case-insensitivity. These are properties of the value that a
 *     randomized envelope does not preserve.
 *
 *  2. **SQL computing on envelope bytes** (G20, [#80]). `orderBy`, `distinct`,
 *     `groupBy.by`, `having`, and aggregate expressions over an encrypted
 *     column. These *do* return an answer, which is what makes them dangerous:
 *     `MIN()` over a ciphertext column returns whichever envelope sorts first,
 *     and it decrypts cleanly and is presented as the minimum. Measured on the
 *     Django adapter before the refusals were written: `Min("age")` over
 *     {30, 40} returned **40**. Every other failure in the family is loud or
 *     visibly absurd; that one is silent and plausible.
 *
 *  3. **Answered before spec §7.5 can run** (L2). An equality *is* serveable --
 *     rewritten onto the sibling blind index -- but only where the rows it
 *     selects come back to the extension to be decrypted and compared. Where
 *     the database answers instead (a `count`, a `LIMIT`, a join, a `DELETE`),
 *     the answer is computed over the §7.4 collision bucket and no later step
 *     can correct it.
 *
 * Family 2 is lifted by nothing. Families 1 and 3 differ: family 3 is what
 * `candidateScope()` hands over, because bucket semantics are a meaningful
 * thing for a caller to accept -- in a *read*. Where the lookup picks the rows a
 * write acts on, the scope does not lift it either: the write is done before
 * anybody can drop the rows that do not match (`Site.acts`).
 *
 * ---
 *
 * **The classification this file exists to make.** Measured against Prisma
 * 7.10.0 on 2026-08-27 (`docs/13` §2.0), exactly **two** `where`
 * sites in Prisma's whole surface select rows that come back to the extension:
 *
 *   1. the top-level `where` of `findMany`, and
 *   2. a relation `where` under `include` / `select`, where the matched rows
 *      arrive nested inside their parents.
 *
 * Everywhere else -- `count`, `aggregate`, `groupBy`, `findFirst` (its `LIMIT
 * 1` is applied below the extension and cannot be widened: `take` on
 * `findFirst` must be 1 or -1), `updateMany`, `deleteMany`, `update`, `delete`,
 * `upsert`, the unique inputs, the filters nested writes carry, relation
 * filters (`some`/`every`/`none`/`is`/`isNot`), and `_count` -- the database
 * computes the answer and only the answer comes back. Spec §10.2 states the
 * consequence directly: an adapter that cannot guarantee the rewrite, *"or a
 * filter path its interception surface does not reach"*, MUST reject.
 *
 * The walk below carries that classification as a `Site`, and every decision --
 * rewrite, refuse, or record an obligation for `verify.ts` -- reads it. One
 * walk, so the refusal and the rewrite can never disagree about what a site is.
 *
 * **Fail closed.** A leaf this cannot classify against the schema is a hard
 * error, not a passthrough (`docs/13` §2.1). The alternative is the correctness
 * cliff: a shape nobody thought about reaching the database unexamined.
 */

import { FieldsealNotSupported } from "../errors.ts";
import {
  type EncryptedFieldDecl,
  onlyBuilding,
  relationTarget,
  type ResolvedMap,
  type ResolvedModel,
} from "../fieldmap.ts";
import type { RewriteIntent } from "./rewrite.ts";
import { splitNestedUpdate } from "./nested-update.ts";

/** Scalar filter operators, and why each is refused over an envelope. */
const REFUSED_OPERATORS: Readonly<Record<string, string>> = {
  contains: "no substring matching over ciphertext (spec §7.1)",
  startsWith:
    "no prefix matching over ciphertext (spec §7.1). A §7.9 prefix index is " +
    "queried through its own declared predicate; spec §10.2 forbids rewriting " +
    "startsWith onto one, because the rewrite is sound only when the operand " +
    "length happens to equal the declared prefix length",
  endsWith: "no suffix matching over ciphertext (spec §7.1)",
  search: "no full-text search over ciphertext (spec §7.10)",
  lt: "no ordering over ciphertext (spec §4.7)",
  lte: "no ordering over ciphertext (spec §4.7)",
  gt: "no ordering over ciphertext (spec §4.7)",
  gte: "no ordering over ciphertext (spec §4.7)",
  mode: "case folding belongs to the normalizer, not the query (spec §7.5)",
};

/**
 * Aggregate keys Prisma accepts at the top level of an operation.
 *
 * `_count` is deliberately not here: `_count: { field: true }` counts non-NULL
 * rows and reads no envelope bytes, and it is *exact* over an encrypted column
 * because the write pass guarantees NULL stays NULL and a value stays not-NULL.
 * It is the one member of the family with nothing to refuse.
 */
const AGGREGATES = ["_min", "_max", "_sum", "_avg"] as const;

/** Keys under which an operation's write payload can appear (mirrors write.ts). */
const DATA_KEYS = ["data", "create", "update"] as const;

/**
 * Operations whose result this adapter does not treat as verifiable rows.
 *
 * Mostly because the result is a computed answer rather than entity rows. The
 * `*AndReturn` pair do return rows, and are here deliberately: Prisma restricts
 * relation `include` on them, so a nested obligation is unreachable there, and
 * being wrong in this direction only costs a refusal -- being wrong the other
 * way would record an obligation against rows that never arrive.
 */
const NO_ROWS = new Set([
  "count",
  "aggregate",
  "groupBy",
  "updateMany",
  "deleteMany",
  "createMany",
  "updateManyAndReturn",
  "createManyAndReturn",
]);

/** Why this level's `where` cannot carry a §7.5 obligation. */
interface Answered {
  readonly why: string;
  readonly fallback: string;
}

/**
 * What the rows selected at one level of the argument tree do next.
 *
 * `path === null` means they never reach the extension at all. `answered ===
 * null` means this level's own `where` selects rows that do, so an equality
 * here can be rewritten and re-verified.
 */
interface Site {
  readonly path: readonly string[] | null;
  /** The argument node at this level, for the `take`/`skip`/`distinct` checks. */
  readonly args: Record<string, unknown> | null;
  readonly answered: Answered | null;
  /** Non-null once inside an `OR` / `NOT`: a returned row is unattributable. */
  readonly combinator: string | null;
  /**
   * Non-null once the encrypted term sits where a *wider* index bucket yields
   * a *narrower* result -- `NOT`, and the negating relation wrappers. Names
   * the position, for the message.
   *
   * Tracked separately from `combinator` rather than read off it, because
   * under `OR: [{ NOT: { … } }]` the `OR` claims `combinator` first and the
   * negation would never be seen -- and that is exactly the shape
   * `candidateScope()` must still refuse (G24, [#100]).
   */
  readonly subtractive: string | null;
  /**
   * True where the rows this `where` selects are ones a statement *acts on*:
   * the operation's own `where` of a write, the filters and unique inputs of a
   * nested write, and any relation filter inside either. `candidateScope()`
   * does not lift these. A read hands the candidates over and leaves the caller
   * able to check them; a write has already changed or deleted the rows that do
   * not match, another tenant's among them on a `tenant_bound` field.
   */
  readonly acts: boolean;
}

/**
 * The operations that only read. Any other one *acts* on the rows its `where`
 * selects. Listed this way round so that a write Prisma adds later is refused
 * in `candidateScope()` until somebody has looked at it.
 */
const READS = new Set([
  "findMany",
  "findFirst",
  "findFirstOrThrow",
  "findUnique",
  "findUniqueOrThrow",
  "count",
  "aggregate",
  "groupBy",
]);

export interface AnalyzeOptions {
  /**
   * False inside `candidateScope()`: spec §7.5 becomes the caller's, so no
   * obligation is recorded and family-3 refusals are lifted, except where the
   * rows are written to (`Site.acts`). Families 1 and 2 are not lifted.
   */
  readonly verify: boolean;
}

interface Ctx {
  readonly map: ResolvedMap;
  readonly operation: string;
  readonly opts: AnalyzeOptions;
  readonly intents: RewriteIntent[];
}

/**
 * Refuse every shape this adapter cannot serve, and plan the rewrites for the
 * ones it can. Returns the intents for `applyRewrites` (step 5); throws before
 * returning anything if the operation is not serveable.
 */
export function analyzeOperation(
  model: ResolvedModel,
  operation: string,
  args: unknown,
  map: ResolvedMap,
  opts: AnalyzeOptions,
): RewriteIntent[] {
  const ctx: Ctx = { map, operation, opts, intents: [] };
  if (!isRecord(args)) return ctx.intents;

  if (operation === "findUnique" || operation === "findUniqueOrThrow") {
    refuseUniqueBy(model, args["where"]);
  }

  const site: Site = {
    // `findMany` is the only operation whose own `where` selects rows that come
    // back as a row set. Everything else is answered below the extension.
    answered: operation === "findMany" ? null : topLevelAnswered(operation),
    path: NO_ROWS.has(operation) ? null : [],
    args,
    combinator: null,
    subtractive: null,
    acts: !READS.has(operation),
  };
  analyzeNode(model, args, ctx, site);

  // Nested relation writes carry filters over *existing* rows -- the `where`
  // of a nested update/updateMany/upsert/deleteMany/connectOrCreate, and the
  // unique inputs of connect/disconnect/delete/set. The write pass encrypts
  // their payloads but must never touch their filters, so the filters are
  // walked here, exactly as the top-level `where` is -- and always as rows the
  // database acts on rather than returns.
  const writeSite: Site = {
    path: null,
    args: null,
    answered: NESTED_WRITE,
    combinator: null,
    subtractive: null,
    acts: true,
  };
  for (const key of DATA_KEYS) {
    const node = args[key];
    if (node === undefined) continue;
    for (const row of asArray(node)) walkWriteWheres(model, row, ctx, `${model.model}.${key}`, writeSite);
  }
  return ctx.intents;
}

/**
 * One level of the argument tree: an operation's own args, or the node under a
 * relation key in `include` / `select`. The same keys appear at both.
 */
function analyzeNode(
  model: ResolvedModel,
  node: Record<string, unknown>,
  ctx: Ctx,
  site: Site,
): void {
  if (node["where"] !== undefined) walkWhere(model, node["where"], ctx, `${model.model}.where`, site);
  if (node["orderBy"] !== undefined) walkOrderBy(model, node["orderBy"], ctx);
  if (node["cursor"] !== undefined) refuseCursor(model, node["cursor"]);
  if (node["distinct"] !== undefined) refuseDistinct(model, node["distinct"]);
  if (node["by"] !== undefined) refuseGroupBy(model, node["by"]);
  if (node["having"] !== undefined) refuseHaving(model, node["having"], ctx.map);
  for (const agg of AGGREGATES) {
    if (node[agg] !== undefined) refuseAggregate(model, agg, node[agg]);
  }
  if (isRecord(node["select"])) walkProjection(model, node["select"], ctx, site);
  if (isRecord(node["include"])) walkProjection(model, node["include"], ctx, site);
}

// ---------------------------------------------------------------- where ----

function walkWhere(
  model: ResolvedModel,
  node: unknown,
  ctx: Ctx,
  path: string,
  site: Site,
): void {
  if (!isRecord(node)) return;

  for (const [key, value] of Object.entries(node)) {
    if (key === "AND") {
      // A conjunction is safe: every returned row satisfies every term, so a
      // failed check on one term is a sound reason to drop the row.
      for (const branch of asArray(value)) walkWhere(model, branch, ctx, `${path}.AND`, site);
      continue;
    }
    if (key === "OR" || key === "NOT") {
      const poisoned: Site = {
        ...site,
        combinator: site.combinator ?? key,
        subtractive:
          key === "NOT" ? (site.subtractive ?? "negation (`NOT`)") : site.subtractive,
      };
      for (const branch of asArray(value)) walkWhere(model, branch, ctx, `${path}.${key}`, poisoned);
      continue;
    }

    const enc = model.encryptedByField.get(key);
    if (enc !== undefined) {
      scalarFilter(model, node, key, enc, value, ctx, path, site);
      continue;
    }

    const idx = model.indexByField.get(key);
    if (idx !== undefined) {
      throw new FieldsealNotSupported(
        `${model.model}.${key} is a blind-index sibling column and cannot be ` +
          `filtered on directly. Spec §7.4 mandates collisions in a truncated ` +
          `index, so the rows it selects are a superset of the answer, and spec ` +
          `§7.5 requires those candidates to be decrypted and re-verified before ` +
          `they reach you -- which the adapter cannot do for a filter it did not ` +
          `construct. Filter on ${model.model}.${idx.source} instead.`,
      );
    }

    const rel = model.relationByField.get(key);
    if (rel === undefined) refuseFieldReference(`${model.model}.${key}`, value, ctx.map, `${path}.${key}`);
    if (rel !== undefined) {
      if (isRecord(value)) {
        const target = relationTarget(ctx.map, model, rel);
        // Whatever the shape, a relation filter is resolved in the database as
        // a join or a subquery and only the *parent* rows come back.
        const sub: Site = {
          path: null,
          args: null,
          answered: relationFilterAnswered(model, key),
          combinator: site.combinator,
          subtractive: site.subtractive,
          acts: site.acts,
        };
        // A to-many filter wraps the target's where in some/every/none, and a
        // to-one filter in is/isNot -- but a to-one filter may also BE the
        // target's where directly (`patient: { email: … }`), with no wrapper.
        // Treating that form's operands as wheres walks right past them.
        const keys = Object.keys(value);
        if (keys.every((k) => RELATION_WRAPPERS.has(k))) {
          for (const [op, nested] of Object.entries(value)) {
            // `none` and `isNot` remove a parent from the answer when the
            // index bucket widens; `some`, `every` and `is` add one. Only the
            // first pair is subtractive (G24, [#100]).
            const inner: Site =
              NEGATING_WRAPPERS.has(op) && sub.subtractive === null
                ? { ...sub, subtractive: `negation (the relation filter \`${op}\`)` }
                : sub;
            walkWhere(target, nested, ctx, `${path}.${key}.${op}`, inner);
          }
        } else {
          walkWhere(target, value, ctx, `${path}.${key}`, sub);
        }
      }
    }
  }
}

/**
 * Refuse a filter that compares a column with an encrypted one in the database
 * (#577): `plainName: { equals: prisma.patient.fields.nickname }`.
 *
 * Prisma allows it wherever the two Prisma types match, and `storage: "base64"`
 * makes an encrypted column a `String` like any other. The database then
 * compares the value with an envelope, so `equals` matches nothing and a `NOT`
 * around it matches, and deletes, every row. The reference can sit at any depth
 * of the filter (`{ not: { equals: ref } }`), so the whole value is walked.
 *
 * An encrypted column on the *left* never gets here: `scalarFilter` refuses the
 * reference there, whatever it names. `candidateScope()` does not lift this:
 * there is no index bucket to hand over.
 */
function refuseFieldReference(label: string, value: unknown, map: ResolvedMap, path: string): void {
  if (Array.isArray(value)) {
    for (const v of value) refuseFieldReference(label, v, map, path);
    return;
  }
  if (!isRecord(value)) return;
  if (!isFieldReference(value)) {
    for (const v of Object.values(value)) refuseFieldReference(label, v, map, path);
    return;
  }
  const target = map.byModel.get(value.modelName);
  if (target?.encryptedByField.has(value.name) === true) {
    throw new FieldsealNotSupported(
      `${label}: this filter compares it with ${value.modelName}.${value.name}, an ` +
        `encrypted column, in the database. The column holds a randomized envelope ` +
        `(spec §4.4), so an equality matches nothing, a negated one matches every ` +
        `row, and an \`updateMany\` or \`deleteMany\` would act on them; spec §10.2 ` +
        `requires the adapter to raise instead. ${COMPARE_IN_CODE} (At ${path}.)`,
    );
  }
  if (target?.indexByField.has(value.name) === true) {
    throw new FieldsealNotSupported(
      `${label}: this filter compares it with ${value.modelName}.${value.name}, a ` +
        `blind-index column, in the database. Spec §7.4 mandates that rows with ` +
        `different values share an index value, and no step after this one re-checks ` +
        `them (spec §7.5). ${COMPARE_IN_CODE} (At ${path}.)`,
    );
  }
}

const COMPARE_IN_CODE =
  `Fetch the rows with findMany, compare the decrypted values in application code, ` +
  `and act on their primary keys. candidateScope() does not lift this.`;

/** Prisma's `prisma.<model>.fields.<name>`, by shape: the class is not exported. */
function isFieldReference(
  v: Record<string, unknown>,
): v is Record<string, unknown> & { readonly modelName: string; readonly name: string } {
  return (
    Object.getPrototypeOf(v) !== Object.prototype &&
    typeof v["modelName"] === "string" &&
    typeof v["name"] === "string" &&
    typeof v["typeName"] === "string"
  );
}

const RELATION_WRAPPERS = new Set(["some", "every", "none", "is", "isNot"]);
const NEGATING_WRAPPERS = new Set(["none", "isNot"]);

/**
 * One predicate on an encrypted column: rewritten, served as-is, or refused.
 *
 * The literal NULL forms are served untouched. `IS NULL` is exact over an
 * envelope column under spec §10.2's NULL-preservation invariant -- the write
 * pass stores an absence as NULL and a value as a non-NULL envelope, and the
 * sibling is NULL exactly when the source is -- so there is no collision class
 * and nothing for §7.5 to re-verify. Everything else needs the index.
 */
function scalarFilter(
  model: ResolvedModel,
  node: Record<string, unknown>,
  field: string,
  enc: EncryptedFieldDecl,
  value: unknown,
  ctx: Ctx,
  path: string,
  site: Site,
): void {
  const label = `${model.model}.${field}`;
  if (value === null) return; // IS NULL: exact, see above.
  const ref = isRecord(value) ? [value, ...Object.values(value).flatMap(asArray)] : [];
  for (const operand of ref) {
    if (!isRecord(operand) || !isFieldReference(operand)) continue;
    throw new FieldsealNotSupported(
      `${label}: this filter compares the encrypted column with the column ` +
        `${operand.modelName}.${operand.name} in the database. The column holds a ` +
        `randomized envelope (spec §4.4), and its blind index can be compared only ` +
        `with a value this adapter was given. ${COMPARE_IN_CODE} (At ${path}.${field}.)`,
    );
  }

  if (!isRecord(value)) {
    record(model, node, field, enc, [{ op: "equals", values: [value] }], null, ctx, site, path);
    return;
  }

  // Refused operators are checked across the whole object first, before the
  // rewritable ones. `{ equals: "x", mode: "insensitive" }` is one filter, and
  // reporting it as a plain equality would name the wrong reason -- `mode` is
  // what makes it unserveable, and G19's one-equality rule is why.
  for (const op of Object.keys(value)) {
    const reason = REFUSED_OPERATORS[op];
    if (reason !== undefined) {
      throw new FieldsealNotSupported(
        `${label}: \`${op}\` is not available on an encrypted column -- ${reason}. ` +
          `The column holds a randomized envelope, so this filter would compile ` +
          `to valid SQL and return a confidently wrong answer; spec §10.2 ` +
          `requires the adapter to raise instead. Spec §7.10 lists the honest ` +
          `fallback for each shape.`,
      );
    }
  }

  const ops: Array<{ op: "equals" | "in"; values: unknown[] }> = [];
  const residual: Record<string, unknown> = {};
  let hasResidual = false;

  for (const [op, operand] of Object.entries(value)) {
    if (op === "equals") {
      if (operand === null) {
        residual["equals"] = null; // IS NULL: exact, stays on the envelope column.
        hasResidual = true;
        continue;
      }
      ops.push({ op: "equals", values: [operand] });
      continue;
    }
    if (op === "not") {
      if (operand === null) {
        residual["not"] = null; // IS NOT NULL: equally exact.
        hasResidual = true;
        continue;
      }
      refuseSubtractive(label, "`not`", path, "", bucketAbsence(model, field));
    }
    if (op === "in") {
      // SQL `IN` never matches NULL, and neither does the rewritten predicate,
      // so a NULL target is dropped rather than tracked: no NULL row can arrive
      // to be matched against it.
      ops.push({ op: "in", values: asArray(operand).filter((v) => v !== null) });
      continue;
    }
    if (op === "notIn") {
      refuseSubtractive(
        label,
        "`notIn`",
        path,
        ` Spec §7.10 supports membership (N index values OR'd) but has no row for` +
          ` negated membership, and spec §10.2's rewrite permission names \`in\`` +
          ` only.`,
        bucketAbsence(model, field),
      );
    }
    if (op === "isSet") {
      residual["isSet"] = operand; // Mongo-only; this adapter has no Mongo support.
      hasResidual = true;
      continue;
    }

    // Fail closed: an operator the visitor does not know is not passed through.
    throw new FieldsealNotSupported(
      `${label}: \`${op}\` is not a filter shape this adapter recognises, and it ` +
        `will not be passed through unexamined on an encrypted column. Every ` +
        `un-rewritten shape reaching the database encrypts the operand and ` +
        `returns zero rows silently (docs/04 §3) -- the failure this adapter ` +
        `exists to prevent. If this shape is legitimate, it needs a visitor case ` +
        `and a test.`,
    );
  }

  if (ops.length === 0) return; // Only the exact NULL forms; nothing to rewrite.
  record(model, node, field, enc, ops, hasResidual ? residual : null, ctx, site, path);
}

/**
 * Record one rewrite, having established that the site can carry it.
 *
 * The order of the checks is deliberate: the site refusal comes before the
 * missing-index refusal, because declaring a blind index is a schema migration
 * and a caller sent to do one for a `count()` that will be refused anyway has
 * migrated for nothing.
 */
function record(
  model: ResolvedModel,
  node: Record<string, unknown>,
  field: string,
  enc: EncryptedFieldDecl,
  ops: Array<{ op: "equals" | "in"; values: unknown[] }>,
  residual: Record<string, unknown> | null,
  ctx: Ctx,
  site: Site,
  path: string,
): void {
  const label = `${model.model}.${field}`;
  const verify = ctx.opts.verify;
  // Computed here, used by the three refusals below, and deliberately *not*
  // reordered ahead of them -- see `bucketAbsence`.
  const absence = bucketAbsence(model, field);

  if (site.subtractive !== null) {
    refuseSubtractive(label, site.subtractive, path, "", absence);
  }

  if (site.answered !== null && (verify || site.acts)) {
    if (absence !== null) {
      // `site.answered.fallback` is kept rather than replaced: it names the
      // shape to run, and for the write family (`updateMany`, `deleteMany`,
      // `update`, `delete`, `upsert`, nested writes) swapping it for the
      // read-side tail would prescribe a remedy that never performs the write.
      // The counterfactual clause stays site-generic for the same reason --
      // "returns an answer rather than the rows" is false for the write family
      // and for the relation site, which are `findMany`s that do return rows.
      throw new FieldsealNotSupported(
        `${label}: ${site.answered.why} ${absence}: this path is refused over a ` +
          `blind index too, for the reason just given -- spec §7.5 requires ` +
          `candidates to be decrypted and compared before they count as ` +
          `results, and this one never presents them. ` +
          `${site.answered.fallback}${NO_BUCKET_RIDER} (At ${path}.)`,
      );
    }
    throw new FieldsealNotSupported(
      `${label}: ${site.answered.why} Spec §7.4 mandates that the index bucket ` +
        `holds rows whose value differs, so the answer would be computed over ` +
        `rows that do not match, and spec §7.5 requires candidates to be ` +
        `decrypted and compared before they count as results. Spec §10.2 ` +
        `requires rejecting a filter path the interception surface does not ` +
        `reach rather than serving it approximately. ${site.answered.fallback} ` +
        `${site.acts ? noScopeForWrites(enc) : SCOPE_OFFER} (At ${path}.)`,
    );
  }
  // Only `OR` reaches this: `NOT` is refused above, on every scope. The
  // closing sentence is what makes the difference matter -- the scope really
  // does lift an `OR`, because a widened bucket can only add rows to it.
  if (verify && site.combinator !== null) {
    if (absence !== null) {
      throw new FieldsealNotSupported(
        `${label}: an encrypted column under \`${site.combinator}\` is not ` +
          `available: ${absence}: a branch spec §7.5 cannot decide row by row ` +
          `is refused over a blind index too.${NO_BUCKET_TAIL} (At ${path}.)`,
      );
    }
    throw new FieldsealNotSupported(
      `${label}: an encrypted column under \`${site.combinator}\` is not ` +
        `available. A returned row may be there because the *other* branch ` +
        `matched, so spec §7.5 re-verification cannot decide it without ` +
        `evaluating the whole predicate in application code -- and dropping the ` +
        `row on a failed check would remove a legitimate result. Put the ` +
        `encrypted term in the operation's own \`where\` (or under \`AND\`), ` +
        `where every returned row must satisfy it, or run the branches as ` +
        `separate queries and merge. \`candidateScope()\` lifts this, at bucket ` +
        `semantics. (At ${path}.)`,
    );
  }

  const idx = model.indexBySource.get(field);
  if (idx === undefined) {
    // Reached only when no site refusal fired; `absence` is non-null here, and
    // this is the message that owns the remedy (declare an index) rather than
    // the ones above, which cannot honestly prescribe it.
    const building = onlyBuilding(model, field);
    if (building !== null) {
      throw new FieldsealNotSupported(
        `${label}: equality on this column has no serving blind index yet. ` +
          `Its index${building.length > 1 ? "es" : ""} ` +
          `${building.map((b) => `${model.model}.${b.field} ("${b.indexId}")`).join(", ")} ` +
          `${building.length > 1 ? "are" : "is"} declared building: derived on ` +
          `every write and never queried, because rows written before ` +
          `${building.length > 1 ? "they were" : "it was"} declared have no ` +
          `value in it until the reindex job fills them, and a lookup through ` +
          `it would silently miss those rows (spec §7.8, §10.2). Once all four ` +
          `conditions of tools/backfill/PROCEDURE.md §13.4 hold for it, remove ` +
          `\`building\` (or \`building: true\`) from the declaration to make ` +
          `it serve.`,
      );
    }
    throw new FieldsealNotSupported(
      `${label}: equality on an encrypted column needs a declared blind index. ` +
        `The suite is randomized -- every write of the same value produces a ` +
        `different envelope (spec §4.4) -- so comparing against the ciphertext ` +
        `matches nothing and would return an empty result, which is a wrong ` +
        `answer rather than an error. Declare a sibling index column, or fetch ` +
        `the rows and filter after decryption.`,
    );
  }

  const resultPath = verify && site.answered === null ? site.path : null;
  if (resultPath !== null) checkRowHazards(site, label);

  ctx.intents.push({ node, model, enc, idx, ops, residual, resultPath });
}

/** What a refused *read* over a bucket can still be run as. */
const SCOPE_OFFER =
  `If bucket semantics are what you want, say so explicitly with ` +
  `candidateScope(() => …) and take on §7.5 yourself.`;

/**
 * What a refused *write* says instead. It replaces the offer of the scope, so
 * that no message sends a caller to a route that refuses them again, and it
 * names the tenant filter on the field that needs one: the fetch the fallback
 * prescribes reads the same bucket (`docs/13` §3, #556).
 */
function noScopeForWrites(enc: EncryptedFieldDecl): string {
  return (
    `candidateScope() does not lift this: it hands over rows for you to check, ` +
    `and a write would already have changed the ones that do not match.` +
    (enc.tenantBound
      ? ` \`${enc.field}\` is tenant_bound, and another tenant's row can share ` +
        `its index value, so filter that findMany on your own plaintext tenant ` +
        `field too, as in \`{ ${enc.field}: value, tenantId: tenant }\`.`
      : "")
  );
}

/**
 * The shapes the database applies to the candidate set *before* §7.5 shrinks
 * it. Each is checked against the arguments at the obligation's own level: a
 * `take` on the parent of a nested obligation is fine, because dropping child
 * rows cannot change which parents matched.
 */
function checkRowHazards(site: Site, label: string): void {
  const args = site.args;
  if (args === null) return;
  const at = site.path !== null && site.path.length > 0 ? ` (under \`${site.path.join(".")}\`)` : "";

  for (const key of ["take", "skip"]) {
    if (args[key] === undefined) continue;
    throw new FieldsealNotSupported(
      `${label}: \`${key}\`${at} is not available together with a filter on an ` +
        `encrypted column. It compiles to LIMIT/OFFSET, which the database ` +
        `applies to the §7.4 index bucket before spec §7.5 re-verification drops ` +
        `the rows that do not match -- so the page comes back short and the next ` +
        `page starts in the wrong place. Spec §7.5 states outright that ` +
        `pagination built directly on an indexed encrypted column is incorrect, ` +
        `and gives the pattern: over-fetch, decrypt, filter, then paginate. ` +
        `Fetch the verified rows and slice them, or use candidateScope() and ` +
        `paginate the bucket yourself.`,
    );
  }
  if (args["cursor"] !== undefined) {
    throw new FieldsealNotSupported(
      `${label}: \`cursor\`${at} is not available together with a filter on an ` +
        `encrypted column. The cursor positions the database inside the §7.4 ` +
        `candidate set, which spec §7.5 re-verification then shrinks, so pages ` +
        `come back short and the caller cannot tell how far it actually got. ` +
        `Paginate over verified rows in application code, or use ` +
        `candidateScope() for bucket semantics.`,
    );
  }
  if (args["distinct"] !== undefined) {
    throw new FieldsealNotSupported(
      `${label}: \`distinct\`${at} is not available together with a filter on an ` +
        `encrypted column. Measured against Prisma 7.10.0: the dedup runs in the ` +
        `database, over the §7.4 candidate rows -- so the row it keeps may be one ` +
        `spec §7.5 then drops, while the row it discarded would have matched, and ` +
        `dropping the kept one cannot bring the discarded one back. Fetch the ` +
        `verified rows and deduplicate in application code.`,
    );
  }
}

// ------------------------------------------------- who answers this where ----

function topLevelAnswered(operation: string): Answered {
  switch (operation) {
    case "findFirst":
    case "findFirstOrThrow":
      return {
        why:
          `\`${operation}\` applies its LIMIT 1 below the extension -- it is not ` +
          `in the arguments, and it cannot be widened (measured against Prisma ` +
          `7.10.0: \`take\` on findFirst must be 1 or -1), and an extension ` +
          `cannot turn one operation into another.`,
        fallback:
          `So the database returns one candidate: a §7.4 collision comes back as ` +
          `the wrong row, and a true match sorted behind it comes back as null. ` +
          `Use findMany with the same where (plus orderBy) and take the first ` +
          `verified row.`,
      };
    case "count":
      return {
        why: `\`count\` is answered by the database, not by rows this adapter can re-verify.`,
        fallback:
          `The extension cannot turn a count into a row fetch, so it cannot ` +
          `verify what it counted. Use \`(await prisma.<model>.findMany({ where ` +
          `})).length\`, which counts verified rows.`,
      };
    case "aggregate":
    case "groupBy":
      return {
        why:
          `\`${operation}\` is answered by the database, not by rows this adapter ` +
          `can re-verify.`,
        fallback: `Fetch the verified rows with findMany and aggregate in application code.`,
      };
    case "updateMany":
    case "updateManyAndReturn":
      // The generic remedy below, followed literally for an `updateMany`, is
      // `updateMany({ where: { id: { in: pks } } })` -- which #250 refuses in
      // the write pass as soon as the payload writes an encrypted column. It is
      // named here, so the caller is not refused a second time for following
      // the first.
      return {
        why:
          operation === "updateMany"
            ? `\`updateMany\` acts on the rows the database selects, and none of ` +
              `them come back for spec §7.5 to check.`
            : `\`updateManyAndReturn\` acts on the rows the database selects, and ` +
              `they come back for spec §7.5 to check only once they are changed.`,
        fallback:
          `The statement would write to rows that do not hold the value. Fetch ` +
          `the verified rows with findMany first and act on their primary keys: ` +
          `one \`update\` per row when the payload writes an encrypted column, ` +
          `because a single \`${operation}\` over \`{ in: [...] }\` would store ` +
          `one envelope on every row and is refused for that (#250).`,
      };
    case "deleteMany":
    case "update":
    case "delete":
    case "upsert":
      return {
        why:
          `\`${operation}\` acts on the rows the database selects, and none of ` +
          `them come back for spec §7.5 to check.`,
        fallback:
          `The statement would ${operation.startsWith("delete") ? "delete" : "write to"} ` +
          `rows that do not hold the value. Fetch the verified rows with findMany ` +
          `first and act on their primary keys.`,
      };
    default:
      return {
        why: `\`${operation}\` does not return the rows this filter selects.`,
        fallback: `Fetch them with findMany, where spec §7.5 re-verification can run.`,
      };
  }
}

/**
 * Why this column carries no §7.4 bucket for a refusal to be *about*, or null.
 *
 * Three refusals below justify themselves with bucket mechanics -- an
 * exclusion drops the whole bucket, a database-answered operation computes
 * over one, an `OR` branch leaves a candidate undecidable -- and all three run
 * before the missing-index check in `record()`. On a column with no declared
 * index they describe a bucket that is not there, and the remedy each
 * prescribes (run the positive form instead) is refused on its own account.
 *
 * The ordering is deliberate and stays (see `record`): reversing it sends a
 * caller to run a schema migration for a shape that is refused *with* the
 * index too. So the fact travels in the message rather than in the order.
 * Spec §10.2, one clause up from G23: a refusal MUST NOT carry a false
 * justification.
 */
function bucketAbsence(model: ResolvedModel, field: string): string | null {
  if (model.indexBySource.get(field) !== undefined) return null;
  const building = onlyBuilding(model, field);
  if (building !== null) {
    const names = building.map((b) => `${model.model}.${b.field} ("${b.indexId}")`).join(", ");
    return (
      `${model.model}.${field} has no serving blind index -- its only ` +
      `${building.length > 1 ? `indexes, ${names}, are` : `index, ${names}, is`} ` +
      `still building and answers no lookup (spec §7.8) -- so there is no index ` +
      `column to compare against and the randomized envelope (spec §4.4) matches ` +
      `nothing -- in either direction. Its index serving would not make this ` +
      `shape available either`
    );
  }
  return (
    `${model.model}.${field} declares no blind index, so there is no index ` +
    `column to compare against and the randomized envelope (spec §4.4) matches ` +
    `nothing -- in either direction. Declaring one would not make this shape ` +
    `available either`
  );
}

/**
 * The fallback when there is no bucket: it works in either direction, and
 * unlike "run the positive form instead" it is not itself refused.
 */
const NO_BUCKET_TAIL =
  ` Fetch the rows and filter after decryption in application code, which is ` +
  `the honest fallback here either way.`;

/**
 * The rider the *answered* sites need instead. Those already carry an
 * operation-specific fallback naming the shape to run (findMany then act on
 * the ids, for the write family), and replacing it would drop the write; what
 * the missing index adds is that the encrypted term cannot be in the `where`
 * of that shape either.
 */
const NO_BUCKET_RIDER =
  ` With no index the encrypted term cannot go in the \`where\` at all: filter ` +
  `on the remaining criteria, decrypt, and apply the encrypted one in ` +
  `application code.`;

/**
 * The one filter-time refusal `candidateScope()` does not lift (G24, [#100];
 * spec §10.2's negation clause).
 *
 * The deciding argument is what the caller can do with what they were handed.
 * The scope hands over spec §7.5, and §7.5 is a *filter* obligation: under a
 * positive filter the caller holds a superset of the answer and reaches it by
 * dropping rows, which is the whole point of the opt-out. Under a negated one
 * they hold a *subset*, and no operation on it restores a row the database
 * already removed -- so the scope would be transferring a responsibility that
 * is not dischargeable from what it transfers with it.
 *
 * Every other message in this file offers the scope as the way to take bucket
 * semantics deliberately. That advice is false here, which is why this check
 * runs before all of them.
 */
function refuseSubtractive(
  label: string,
  position: string,
  at: string | null,
  extra = "",
  absence: string | null = null,
): never {
  if (absence !== null) {
    throw new FieldsealNotSupported(
      `${label}: ${position} is not available on an encrypted column: ${absence}: ` +
        `an encrypted column in a subtractive position is refused over a blind ` +
        `index too, because the SQL excludes the whole §7.4 bucket and the rows ` +
        `it should have kept never reach the adapter for spec §7.5 ` +
        `re-verification to put back (spec §10.2, decided by G24, ` +
        // `extra` is the operator's own reason (`notIn` and §7.10's missing
        // negated-membership row) and is true whether or not an index exists,
        // so it is carried here rather than dropped with the bucket paragraph.
        `[#100]).${extra}${NO_BUCKET_TAIL}${at === null ? "" : ` (At ${at}.)`}`,
    );
  }
  throw new FieldsealNotSupported(
    `${label}: ${position} is not available on an encrypted column.${extra} The ` +
      `SQL excludes whole index buckets, and spec §7.4 mandates that a bucket ` +
      `holds rows whose value differs -- so the query drops rows it should have ` +
      `kept, and they never reach the adapter for spec §7.5 re-verification to ` +
      `put back. A filter's false positives are recoverable; an exclusion's ` +
      `false negatives are not. Fetch the matching rows with the positive form ` +
      `and exclude their ids in application code. candidateScope() does not ` +
      `lift this: it hands over §7.5, and no operation on an exclusion's own ` +
      `result restores a row the database already removed (spec §10.2, decided ` +
      `by G24, [#100]).${at === null ? "" : ` (At ${at}.)`}`,
  );
}

function relationFilterAnswered(model: ResolvedModel, field: string): Answered {
  return {
    why:
      `this filter reaches the encrypted column through the relation ` +
      `\`${model.model}.${field}\`, so it is resolved in the database as a join ` +
      `or subquery and only the parent rows come back.`,
    fallback:
      `Spec §7.5 re-verification needs the encrypted column's decrypted value, ` +
      `which lives on the related model. Query that model directly and join on ` +
      `the result -- \`const owners = await prisma.<owner>.findMany({ where: { ` +
      `<col>: v }, select: { id: true, <col>: true } })\` (the column must stay ` +
      `in the projection, or there is nothing to verify against), then filter ` +
      `by \`{ in: owners.map(o => o.id) }\`.`,
  };
}

const NESTED_WRITE: Answered = {
  why:
    `this filter selects the existing rows a nested write acts on, and the ` +
    `database applies it -- the rows are not returned for checking.`,
  fallback:
    `Fetch the rows with findMany first, where spec §7.5 re-verification runs, ` +
    `and address the nested write by primary key.`,
};

const TO_ONE_INCLUDE: Answered = {
  why:
    `a to-one relation in \`include\`/\`select\` is not filtered -- the related ` +
    `row comes back regardless -- so this \`where\` selects nothing the adapter ` +
    `can verify.`,
  fallback: `Filter the owning model directly and join on the result.`,
};

const RELATION_COUNT: Answered = {
  why: `\`_count\` is computed by the database, not from rows this adapter can re-verify.`,
  fallback:
    `Include the relation with the same filter and count the verified rows in ` +
    `application code.`,
};

// ---------------------------------------------------- nested write filters ----

/** Walk one write payload for the filters nested relation writes carry. */
function walkWriteWheres(
  model: ResolvedModel,
  row: unknown,
  ctx: Ctx,
  path: string,
  site: Site,
): void {
  if (!isRecord(row)) return;
  for (const [key, value] of Object.entries(row)) {
    const rel = model.relationByField.get(key);
    if (rel === undefined || !isRecord(value)) continue;
    const target = relationTarget(ctx.map, model, rel);
    for (const [nestedOp, payload] of Object.entries(value)) {
      const p = `${path}.${key}.${nestedOp}`;
      // Unique inputs: shorthand equalities over the target's columns.
      if (
        nestedOp === "connect" ||
        nestedOp === "disconnect" ||
        nestedOp === "delete" ||
        nestedOp === "set"
      ) {
        for (const item of asArray(payload)) walkWhere(target, item, ctx, p, site);
        continue;
      }
      // The payload *is* the filter.
      if (nestedOp === "deleteMany") {
        for (const item of asArray(payload)) walkWhere(target, item, ctx, p, site);
        continue;
      }
      // Descend into the write payloads for deeper relation levels, by the
      // operation's own shape, as write.ts does. Guessing the shape from key
      // names took a payload with a field named `data` or `where` for a wrapper
      // and skipped its filters (#463).
      for (const item of asArray(payload)) {
        if (!isRecord(item)) continue;
        if (nestedOp === "update" || nestedOp === "updateMany") {
          const { where, payload: row } = splitNestedUpdate(rel, target, item, p);
          if (where !== undefined) walkWhere(target, where, ctx, `${p}.where`, site);
          walkWriteWheres(target, row, ctx, p, site);
          continue;
        }
        if (nestedOp === "create") {
          // The payload is the row itself.
          walkWriteWheres(target, item, ctx, p, site);
          continue;
        }
        if (nestedOp === "createMany") {
          // `{ data, skipDuplicates? }`, its `data` one row or an array of rows.
          for (const r of asArray(item["data"])) walkWriteWheres(target, r, ctx, p, site);
          continue;
        }
        // connectOrCreate `{ where, create }`; upsert `{ where?, create, update }`.
        // Anything else the write pass refuses as unrecognised; walking it the
        // same way here only adds refusals before that one.
        if (item["where"] !== undefined) walkWhere(target, item["where"], ctx, `${p}.where`, site);
        for (const dataKey of DATA_KEYS) {
          const nested = item[dataKey];
          if (nested === undefined) continue;
          for (const r of asArray(nested)) walkWriteWheres(target, r, ctx, p, site);
        }
      }
    }
  }
}

// -------------------------------------------------- G20: computing on bytes ----

function walkOrderBy(model: ResolvedModel, node: unknown, ctx: Ctx): void {
  for (const entry of asArray(node)) {
    if (!isRecord(entry)) continue;
    for (const [key, value] of Object.entries(entry)) {
      if (model.encryptedByField.has(key)) refuseOrder(model, key);
      const rel = model.relationByField.get(key);
      if (rel !== undefined) walkOrderBy(relationTarget(ctx.map, model, rel), value, ctx);
    }
  }
}

function refuseOrder(model: ResolvedModel, field: string): never {
  const idx = model.indexBySource.get(field);
  throw new FieldsealNotSupported(
    `${model.model}.${field}: \`orderBy\` over an encrypted column sorts envelope ` +
      `bytes -- a stable-looking order with no relation to the values (spec ` +
      `§7.10, §10.2 "All ORMs"). ` +
      (idx === undefined
        ? `Materialize the rows, decrypt, and sort in application code.`
        : `Materialize, decrypt and sort in application code; ordering by the ` +
          `${model.model}.${idx.field} sibling is permitted but orders by index ` +
          `value, which is a documented-meaningless tiebreaker, not value order.`),
  );
}

function refuseCursor(model: ResolvedModel, cursor: unknown): void {
  if (!isRecord(cursor)) return;
  for (const key of Object.keys(cursor)) {
    if (model.encryptedByField.has(key) || model.indexByField.has(key)) {
      throw new FieldsealNotSupported(
        `${model.model}.${key}: \`cursor\` pagination over an encrypted column or ` +
          `its index sibling is incorrect. A cursor needs a stable total order, ` +
          `and ciphertext has none; on the sibling, §7.4 collisions mean the ` +
          `cursor value does not identify a row. Spec §7.5: the correct pattern ` +
          `is over-fetch, decrypt, filter, then paginate. Paginate on the ` +
          `primary key instead.`,
      );
    }
  }
}

function refuseDistinct(model: ResolvedModel, distinct: unknown): void {
  for (const f of asArray(distinct)) {
    if (typeof f !== "string") continue;
    if (model.encryptedByField.has(f)) {
      throw new FieldsealNotSupported(
        `${model.model}.${f}: \`distinct\` over an encrypted column deduplicates ` +
          `nothing. A randomized suite writes a different envelope for every row ` +
          `(spec §4.4), so every value is distinct by construction and the ` +
          `result is one group per row (spec §7.10, §10.2 "All ORMs"). ` +
          `Materialize, decrypt, and deduplicate in application code.`,
      );
    }
  }
}

function refuseGroupBy(model: ResolvedModel, by: unknown): void {
  for (const f of asArray(by)) {
    if (typeof f !== "string") continue;
    if (model.encryptedByField.has(f)) {
      throw new FieldsealNotSupported(
        `${model.model}.${f}: \`groupBy\` over an encrypted column returns one ` +
          `group per row under keys that decrypt identically -- wrong counts, ` +
          `presented without error (spec §7.10, §10.2 "All ORMs"). Grouping by ` +
          `the blind-index sibling is the documented alternative, with the ` +
          `caveat that it groups by index value including §7.4 collisions.`,
      );
    }
    // A building index (spec §7.8) answers no lookup, and a grouping is one:
    // rows written before the index was declared hold NULL in its column until
    // the reindex job fills it, so they land in the NULL group and the counts
    // read as an answer (#485 review). Refused whatever `exposeIndexColumns`
    // says, since the key was served there before #485 too.
    const idx = model.indexByField.get(f);
    if (idx?.building === true) {
      throw new FieldsealNotSupported(
        `${model.model}.${f}: \`groupBy\` over the blind index "${idx.indexId}" ` +
          `on ${model.model}.${idx.source}, which is declared building, returns ` +
          `wrong groups presented without error. A building index answers no ` +
          `lookup (spec §7.8): rows written before it was declared hold NULL in ` +
          `${f} until the reindex job fills them (tools/backfill/PROCEDURE.md ` +
          `§13), so they are counted in the NULL group. Run the reindex job and ` +
          `drop \`building\` from the declaration first, or group by a serving ` +
          `index.`,
      );
    }
  }
}

function refuseHaving(model: ResolvedModel, having: unknown, map: ResolvedMap): void {
  if (!isRecord(having)) return;
  for (const [key, value] of Object.entries(having)) {
    if (key === "AND" || key === "OR" || key === "NOT") {
      for (const b of asArray(value)) refuseHaving(model, b, map);
      continue;
    }
    if (model.encryptedByField.has(key)) {
      throw new FieldsealNotSupported(
        `${model.model}.${key}: \`having\` over an encrypted column filters a ` +
          `grouping computed on envelope bytes, which is meaningless (spec ` +
          `§7.10). Materialize, decrypt, and aggregate in application code.`,
      );
    }
    if (AGGREGATES.includes(key as (typeof AGGREGATES)[number])) {
      refuseAggregate(model, key, value);
    }
    refuseFieldReference(`${model.model}.${key}`, value, map, `${model.model}.having.${key}`);
  }
}

function refuseAggregate(model: ResolvedModel, agg: string, node: unknown): void {
  if (!isRecord(node)) return;
  for (const [field, on] of Object.entries(node)) {
    if (on === false || on === undefined) continue;
    if (!model.encryptedByField.has(field)) continue;
    throw new FieldsealNotSupported(
      `${model.model}.${field}: \`${agg}\` over an encrypted column computes on ` +
        `envelope bytes (spec §7.10, §10.2 "All ORMs"). This is the failure in ` +
        `the family that is both silent and plausible: the byte-wise minimum ` +
        `envelope decrypts cleanly and is presented as the minimum. Measured on ` +
        `a shipping adapter, MIN over {30, 40} returned 40. Materialize, ` +
        `decrypt, and aggregate in application code.`,
    );
  }
}

/**
 * `select` / `include` can nest a whole operation's args under a relation.
 *
 * This is the second of the two verifiable `where` sites: a to-many relation's
 * matched rows arrive nested inside their parents, so an equality there can be
 * rewritten and re-verified in the returned tree. The path grows by the
 * relation key, and a to-one hop stays in the path -- `verify.ts` walks through
 * it -- even though a to-one's own `where` is not a filter.
 */
function walkProjection(
  model: ResolvedModel,
  node: Record<string, unknown>,
  ctx: Ctx,
  site: Site,
): void {
  for (const [key, value] of Object.entries(node)) {
    if (key === "_count") {
      // `_count: { select: { rel: { where: … } } }` -- a filter the database
      // turns into a number.
      if (isRecord(value) && isRecord(value["select"])) {
        const counted: Site = {
          path: null,
          args: null,
          answered: RELATION_COUNT,
          combinator: null,
          subtractive: null,
          acts: false,
        };
        walkProjection(model, value["select"], ctx, counted);
      }
      continue;
    }
    const rel = model.relationByField.get(key);
    if (rel === undefined || !isRecord(value)) continue;
    const target = relationTarget(ctx.map, model, rel);
    const path = site.path === null ? null : [...site.path, key];
    const child: Site = {
      path,
      args: value,
      answered: path === null ? (site.answered ?? UNREACHABLE_ROWS) : rel.isList ? null : TO_ONE_INCLUDE,
      combinator: null,
      subtractive: null,
      // A projection only reads, under a write too: `update` returns the
      // relation's rows and does nothing to them.
      acts: false,
    };
    analyzeNode(target, value, ctx, child);
  }
}

const UNREACHABLE_ROWS: Answered = {
  why: `the rows this filter selects are not returned by this operation.`,
  fallback: `Fetch them with findMany, where spec §7.5 re-verification can run.`,
};

// --------------------------------------------------------------- unique ----

function refuseUniqueBy(model: ResolvedModel, where: unknown): void {
  if (!isRecord(where)) return;
  for (const key of Object.keys(where)) {
    const enc = model.encryptedByField.has(key);
    const idx = model.indexByField.has(key);
    if (!enc && !idx) continue;
    throw new FieldsealNotSupported(
      `${model.model}.${key}: \`findUnique\` requires a unique column, and neither ` +
        `an encrypted column nor a blind-index sibling can be one -- spec §7.10 ` +
        `states this normatively. A randomized envelope differs on every write, ` +
        `and §7.4 *mandates* collisions in a truncated index, so a UNIQUE ` +
        `constraint there would reject legitimate distinct values as the table ` +
        `fills. Use \`findMany\` with an equality filter, which is rewritten onto ` +
        `the declared index and re-verified under §7.5, and take the first row; ` +
        `or fetch by primary key. This refusal is structural, so ` +
        `candidateScope() does not lift it.`,
    );
  }
}

// ---------------------------------------------------------------- utils ----

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [v];
}
