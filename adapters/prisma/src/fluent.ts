/**
 * Prisma's fluent relation reads (#518): `prisma.holder.findUnique(…).dataText()`.
 *
 * **What the extension is handed.** A fluent call reaches `$allOperations` as
 * the *parent's* operation: `model: "Holder"`, `operation: "findUnique"`, and
 * the parent's args with the relation added as a `select` --
 * `{ where: { id }, select: { dataText: true } }`. Those args are byte for byte
 * the args of an ordinary `select: { dataText: true }`. What tells the two
 * apart is not in `args` at all: Prisma passes its request parameters beside
 * them as the undocumented `__internalParams`, whose `dataPath` is `[]` for the
 * ordinary select and `["select", "dataText"]` for the fluent call. A chained
 * call (`.dataText().holder()`) accumulates the pairs. `include` and `select`
 * never populate it. Measured against Prisma 7.10.1, 2026-12-21, and pinned in
 * `tests/prisma-private-api.test.ts`.
 *
 * **What `query(args)` returns.** Prisma applies the `dataPath` inside its own
 * request handler, below the extension, so the extension's `await query(args)`
 * resolves to the **unpacked child** -- the `DataText` row, or for a to-many
 * relation the array of rows -- not to `{ dataText: { … } }`. The read pass
 * walked that against the parent's shape, found none of the parent's columns,
 * and handed back the stored envelope as the value. The re-verify pass looked
 * for the relation key the obligation recorded, found none, and skipped spec
 * §7.5 entirely: a filtered fluent read returned §7.4 collision rows as
 * matches.
 *
 * So the analyse, write and rewrite passes keep the root model and root args --
 * that is what the args tree is -- and only the two result passes are pointed
 * at the target: the read pass walks the relation's model, and each obligation
 * loses the relation chain from the front of its result path.
 *
 * **Why a missing `dataPath` is an error, not `[]`.** The peer range is
 * `@prisma/client >=7.10.0 <8`. A later 7.x that stops passing
 * `__internalParams`, or moves `dataPath`, would otherwise reopen both defects
 * silently in production, where this repository's CI never runs. The check
 * costs an ordinary query nothing while Prisma keeps passing it.
 */

import { FieldsealConfigurationError, FieldsealNotSupported } from "./errors.ts";
import { relationTarget, type ResolvedMap, type ResolvedModel } from "./fieldmap.ts";
import type { Obligation } from "./visitor/rewrite.ts";

/** Where a fluent call's result is rooted. `chain` is empty for every other call. */
export interface FluentTarget {
  /** The model whose rows `query(args)` resolves to. */
  readonly model: ResolvedModel;
  /** The relation fields walked from the operation's model, in order. */
  readonly chain: readonly string[];
}

/**
 * Read and validate the fluent path Prisma passes beside `args`.
 *
 * Fails closed on everything but `[]` and repeated `["select", <relation>]`
 * pairs, each resolved through the field map from the model before it.
 */
export function fluentTarget(
  internalParams: unknown,
  model: ResolvedModel,
  operation: string,
  map: ResolvedMap,
): FluentTarget {
  const dataPath = readDataPath(internalParams, model, operation);
  if (dataPath.length === 0) return { model, chain: [] };

  const shown = JSON.stringify(dataPath);
  if (dataPath.length % 2 !== 0) {
    throw unexpected(model, operation, shown, `it has an odd number of segments`);
  }
  let current = model;
  const chain: string[] = [];
  for (let i = 0; i < dataPath.length; i += 2) {
    const kind = dataPath[i]!;
    const field = dataPath[i + 1]!;
    if (kind !== "select") {
      throw unexpected(
        model,
        operation,
        shown,
        `segment ${String(i)} is "${kind}", and a fluent call has only ever ` +
          `been seen to add "select"`,
      );
    }
    const rel = current.relationByField.get(field);
    if (rel === undefined) {
      throw unexpected(
        model,
        operation,
        shown,
        `"${field}" is not a relation of ${current.model} in the field map`,
      );
    }
    if (rel.isList && i + 2 < dataPath.length) {
      // Prisma's fluent types end at a to-many relation, and its unpacking
      // reads a key off the array, which yields nothing. There is no row set
      // to walk, so there is nothing to decrypt or verify against.
      throw unexpected(
        model,
        operation,
        shown,
        `${current.model}.${field} is a list, and a fluent call cannot go ` +
          `on past one`,
      );
    }
    current = relationTarget(map, current, rel);
    chain.push(field);
  }
  return { model: current, chain };
}

/**
 * Re-root every obligation at the unpacked result.
 *
 * An obligation whose path does not start with the fluent chain names rows the
 * fluent call does not return. None is recorded today -- the only verifiable
 * site under a `findUnique`, `create` and the like is a relation `where` under
 * the `select` the fluent call itself added -- but a path that cannot exist in
 * the result would be walked silently and verify nothing, which is the defect
 * this module closes. So it is refused rather than dropped.
 */
export function rerootObligations(
  obligations: readonly Obligation[],
  target: FluentTarget,
): Obligation[] {
  const { chain } = target;
  if (chain.length === 0) return [...obligations];
  return obligations.map((o) => {
    const starts =
      o.resultPath.length >= chain.length && chain.every((f, i) => o.resultPath[i] === f);
    if (!starts) {
      throw new FieldsealNotSupported(
        `fieldseal: ${o.model}.${o.field} was filtered through its blind index, ` +
          `and spec §7.5 requires the matched rows to be re-verified -- but the ` +
          `rows it filters land at \`${o.resultPath.join(".") || "(the top)"}\`, ` +
          `outside the relation this fluent call returns ` +
          `(\`.${chain.join("().")}()\`), so they would never be checked. The ` +
          `adapter refuses rather than returning them unchecked; read the ` +
          `relation with \`include\` or \`select\` instead.`,
      );
    }
    return { ...o, resultPath: o.resultPath.slice(chain.length) };
  });
}

function readDataPath(
  internalParams: unknown,
  model: ResolvedModel,
  operation: string,
): readonly string[] {
  const dataPath =
    typeof internalParams === "object" && internalParams !== null
      ? (internalParams as { dataPath?: unknown }).dataPath
      : undefined;
  if (Array.isArray(dataPath) && dataPath.every((s) => typeof s === "string")) {
    return dataPath as readonly string[];
  }
  const what =
    typeof internalParams !== "object" || internalParams === null
      ? "no `__internalParams` beside the arguments"
      : `a \`__internalParams.dataPath\` that is ${describe(dataPath)}, not a list of strings`;
  throw new FieldsealConfigurationError(
    `fieldseal: Prisma passed ${what} for ${model.model}.${operation} (installed ` +
      `@prisma/client: ${prismaVersion()}). The extension reads it to tell a ` +
      `fluent relation read, such as \`findUnique(…).posts()\`, from an ordinary ` +
      `\`select\`: the two arrive with identical arguments, and the fluent one's ` +
      `result is the relation's rows, not the parent's. Without it the extension ` +
      `would return stored envelopes as values and skip spec §7.5 ` +
      `re-verification, silently, so every query is refused instead. The ` +
      `adapter was verified against @prisma/client 7.10.1; use that version, ` +
      `and report the one above as an issue. If another ` +
      `extension calls fieldseal's \`$allOperations\` directly, it must pass ` +
      `Prisma's \`__internalParams\` through unchanged.`,
  );
}

function describe(v: unknown): string {
  if (v === undefined) return "missing";
  if (v === null) return "null";
  return Array.isArray(v) ? "a list with a non-string entry" : `a ${typeof v}`;
}

function unexpected(
  model: ResolvedModel,
  operation: string,
  shown: string,
  why: string,
): FieldsealNotSupported {
  return new FieldsealNotSupported(
    `fieldseal: ${model.model}.${operation} arrived as a fluent relation read ` +
      `with the path ${shown}, which the adapter does not recognise: ${why}. It ` +
      `cannot tell which rows the result holds, so it cannot decrypt them or ` +
      `re-verify a filter on them, and refuses rather than guess. Read the ` +
      `relation with \`include\` or \`select\` instead.`,
  );
}

/**
 * The installed `@prisma/client` version, for the error above only. Looked up
 * when the error is raised, never on the query path, and through
 * `process.getBuiltinModule` so that loading this module imports nothing a
 * non-Node runtime lacks.
 */
function prismaVersion(): string {
  try {
    const mod = (
      globalThis as {
        process?: { getBuiltinModule?: (id: string) => unknown };
      }
    ).process?.getBuiltinModule?.("node:module") as
      | { createRequire: (from: string) => (id: string) => unknown }
      | undefined;
    if (mod === undefined) return "unknown";
    const pkg = mod.createRequire(import.meta.url)("@prisma/client/package.json") as {
      version?: unknown;
    };
    return typeof pkg.version === "string" ? pkg.version : "unknown";
  } catch {
    return "unknown";
  }
}
