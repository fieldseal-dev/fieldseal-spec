/**
 * The extension: one top-level `query.$allOperations` component.
 *
 * That component is the only one that can touch writes *and* filters
 * (`docs/04` §3). The `result` component is read-side only and adds virtual
 * fields, which cannot be used in `where` or `orderBy`; `$use` middleware is
 * deprecated. So everything happens here.
 *
 * Pipeline, per operation (`docs/13` §2):
 *
 *   1. model === undefined (raw ops) -> passthrough + warning, or throw
 *   2. no encrypted column on this model            -> passthrough
 *   3. ANALYSE  walk args: refuse forbidden shapes (§4), plan the rewrites;
 *               walk the write payloads in check mode for their refusals
 *   4. WRITE    encrypt declared columns, derive index siblings
 *   5. WHERE    rewrite equality/`in` onto the sibling index, record the
 *               spec §7.5 obligations the rewrite incurs
 *   6. await query(args)      -- async: KMS acquisition awaits here (L4, warm.ts)
 *   7. READ     decrypt declared columns in the result tree
 *   8. RE-VERIFY discharge the obligations: drop §7.4 collision rows
 *
 * A fluent relation read (`findUnique(…).posts()`, #518) runs steps 3-6 on the
 * operation's own model and args, and steps 7-8 on the relation it returns:
 * Prisma unpacks the relation below the extension, so the result is the
 * relation's rows. `fluent.ts` reads which relation from Prisma's
 * `__internalParams.dataPath`, and refuses every operation when that is gone.
 *
 * Steps 5 and 8 land together, deliberately: a rewrite without re-verification
 * returns collision rows as matches, which is the wrong-answer failure this
 * adapter exists to refuse. Step 3 keeps refusing equality wherever step 8
 * cannot reach -- which, measured against Prisma 7.10.0, is everywhere except
 * the top-level `where` of `findMany` and a relation `where` under
 * `include`/`select`. Measured against Prisma 7.10.0, 2026-08-27; the
 * classification is `docs/13` §2.0.
 *
 * `candidateScope(fn)` is the documented opt-out: inside it nothing is
 * recorded, step 8 does not run, and the database answers a read over the §7.4
 * bucket. A write whose rows a lookup picks stays refused (`visitor/reject.ts`).
 *
 * **Steps 4-5 and steps 7-8 are each atomic.** Every mutation the visitors make
 * is journalled (`journal.ts`) and a pass that throws is rolled back before the
 * error leaves. That exists for L4: `warm.ts` runs a pass again after awaiting
 * `warm()`, and a retry over a half transformed tree would encrypt an envelope
 * a second time instead of failing.
 *
 * **Ordering.** Register fieldseal *last*. Measured against Prisma 7.10.0: the
 * extension registered first is outermost, so the one registered last sits
 * closest to the engine -- which is where this must be, so that every other
 * extension sees plaintext rather than envelopes. ("Last" reading like "runs
 * last" is exactly backwards, which is why it is written down.)
 */

import type { FieldContext, Fieldseal, ReadMode, Warning } from "@fieldseal/core";

import { inCandidateScope } from "./candidates.ts";
import { buildClient, type ClientOptions, type ScopedOverride } from "./client.ts";
import { buildContext, type ContextOptions, type TenantResolver } from "./context.ts";
import { deriveIndex } from "./derive.ts";
import { FieldsealConfigurationError, FieldsealNotSupported } from "./errors.ts";
import { fluentTarget, rerootObligations } from "./fluent.ts";
import {
  FIELD_MAP_VERSION,
  type FieldMap,
  READABLE_FIELD_MAP_VERSIONS,
  resolveMap,
} from "./fieldmap.ts";
import { recordInternals } from "./internals.ts";
import { Journal } from "./journal.ts";
import { tenantLookups } from "./tenantlookup.ts";
import { analyzeOperation } from "./visitor/reject.ts";
import { applyReads } from "./visitor/read.ts";
import { applyRewrites, type Obligation } from "./visitor/rewrite.ts";
import { verifyResult } from "./visitor/verify.ts";
import { applyWrites, type WriteCtx } from "./visitor/write.ts";
import { ContextLedger, providerCanWarm, runPass } from "./warm.ts";

/**
 * The first time `onPlaintextRead` threw or rejected, once per `fieldsealExtension()` call
 * (#298). The read went on. Later failures are counted
 * (`plaintextReadHookFailures`), not reported. Never carries the value.
 */
export interface PlaintextReadHookFailure {
  readonly kind: "plaintext-read-hook-failed";
  readonly message: string;
  /** What the hook threw or rejected with. */
  readonly error: unknown;
}

/** What the extension's `onWarning` receives: the core's warnings and the adapter's. */
export type ExtensionWarning = Warning | PlaintextReadHookFailure;

const hookFailures = new WeakMap<object, { count: number }>();

function isThenable(v: unknown): v is PromiseLike<unknown> {
  return (
    (typeof v === "object" || typeof v === "function") &&
    v !== null &&
    typeof (v as { then?: unknown }).then === "function"
  );
}

/**
 * How many times `onPlaintextRead` failed for the extension
 * `fieldsealExtension()` returned, the reported first failure included: a
 * throw counts at once, an async hook's rejection when it settles. A read
 * retried by L4 counts each failed call. Zero for anything else.
 */
export function plaintextReadHookFailures(extension: object): number {
  return hookFailures.get(extension)?.count ?? 0;
}

export interface FieldsealExtensionOptions {
  /** The generated field map (see `generator/`). */
  readonly fieldMap: FieldMap;
  readonly keyProvider: ClientOptions["keyProvider"];
  readonly allowedSuites: readonly number[];
  readonly writeSuite: number;
  readonly readMode?: ReadMode | undefined;
  /** Spec §7.6: an explicit, logged, reviewed declaration, in code. */
  readonly cardinalityOverride?: readonly ScopedOverride[] | undefined;
  /** docs/09 §7.2: the same ceremony, for `on_unindexable: "bucket"`. */
  readonly unindexableOverride?: readonly ScopedOverride[] | undefined;
  readonly tenant?: TenantResolver | undefined;
  /**
   * Raw operations carry an opaque SQL template the extension cannot inspect
   * (`docs/04` §3). Default is passthrough plus a warning; strict deployments
   * opt into the throw.
   */
  readonly strictRaw?: boolean | undefined;
  readonly onRawOperation?: ((operation: string) => void) | undefined;
  /**
   * Called with the model and field (never the value) per plaintext read. It
   * may be async. A throw or a rejection does not fail the read (#298). The
   * return type is `unknown`, not `void | Promise<void>`, so a hook whose body
   * is an expression (`(m, f) => seen.push(...)`) still typechecks; a
   * returned thenable is the only return value the extension looks at.
   */
  readonly onPlaintextRead?: ((model: string, field: string) => unknown) | undefined;
  /**
   * Core warnings, plus the adapter's own `"plaintext-read-hook-failed"`
   * (`ExtensionWarning`). The core client is handed only the core's kinds.
   */
  readonly onWarning?: ((w: ExtensionWarning) => void) | undefined;
  /** Leave index sibling columns in returned objects. Off by default. */
  readonly exposeIndexColumns?: boolean | undefined;
  /**
   * L4: on `KEY_UNAVAILABLE`, `await client.warm(...)` for the contexts the
   * operation asked for and run the pass again (`warm.ts`, `docs/13` §5).
   *
   * On by default, and inert unless the key provider implements `warm`, so a
   * `StaticKeyProvider` deployment behaves exactly as before. Both other
   * shipped providers depend on it after a restart: an `EnvelopeKeyProvider`
   * deployment would otherwise serve `KEY_UNAVAILABLE` for every read until an
   * operator warms the cache by hand, and a `DerivedKeyProvider` one would
   * serve it for every read of a tenant's data until that tenant is warmed or
   * written (its tenantless data reads either way; #480).
   *
   * Set `false` to keep the stricter property that no query ever blocks on the
   * key service: the miss is then raised, as it is in every sync adapter.
   */
  readonly warmOnKeyMiss?: boolean | undefined;
  readonly armProvisionalSuites?: boolean | undefined;
}

/**
 * What `$extends` is handed. Structural, so no Prisma type import is needed.
 *
 * `$allOperations` sits at the **top level of `query`**, not under
 * `$allModels`. That is the difference between seeing raw operations and not:
 * `query.$allModels.$allOperations` wraps model operations only, and
 * `$queryRaw` / `$executeRaw` are client-level, so they never reach it.
 * `docs/13` §2's pipeline step 1 -- "model === undefined (raw ops)" -- is only
 * reachable from here. Measured against Prisma 7.10.0, 2026-08-27.
 *
 * `__internalParams` is Prisma's own request parameters, passed beside `args`
 * and not part of its documented surface. Only its `dataPath` is read
 * (`fluent.ts`, #518); it is typed `unknown` and narrowed there, so no Prisma
 * type is imported for it.
 */
export interface QueryExtension {
  readonly name: string;
  readonly query: {
    $allOperations(params: {
      model?: string | undefined;
      operation: string;
      args: unknown;
      query: (args: unknown) => Promise<unknown>;
      __internalParams?: unknown;
    }): Promise<unknown>;
  };
}

export function fieldsealExtension(opts: FieldsealExtensionOptions): QueryExtension {
  const map = validateMap(opts.fieldMap);
  const client: Fieldseal = buildClient(map, opts);
  const exposeIndexColumns = opts.exposeIndexColumns === true;
  // Armed once, at construction: whether a provider can warm is a property of
  // the deployment, not of a request, and deciding it per operation would put a
  // capability check on the value path for no gain.
  const l4 = opts.warmOnKeyMiss !== false && providerCanWarm(opts.keyProvider);

  // A hook that fails must not fail a read the core already counted (#298),
  // whether it throws or returns a promise that rejects. First failure
  // reported, the rest counted; never the value.
  const failures = { count: 0 };
  const userHook = opts.onPlaintextRead;
  const hookFailed = (model: string, field: string, error: unknown): void => {
    failures.count += 1;
    if (failures.count > 1) return;
    const failure: PlaintextReadHookFailure = {
      kind: "plaintext-read-hook-failed",
      message:
        `fieldseal: onPlaintextRead failed for ${model}.${field}; the read ` +
        `went on and was counted. Later failures of the hook are counted ` +
        `(plaintextReadHookFailures), not reported.`,
      error,
    };
    // The core's default `onWarning` is a silent no-op, which would swallow
    // this. `console.error` works in every runtime.
    if (opts.onWarning === undefined) {
      console.error(failure.message, error);
      return;
    }
    try {
      const returned: unknown = opts.onWarning(failure);
      if (isThenable(returned)) {
        returned.then(undefined, (reportError: unknown) => {
          console.error(failure.message, error, reportError);
        });
      }
    } catch (reportError) {
      // This guard covers the adapter's own warning only, whether `onWarning`
      // throws or is async and rejects. An `onWarning` that fails on a core
      // warning (such as "plaintext-read") is the core's to contain, which it
      // does since #542.
      console.error(failure.message, error, reportError);
    }
  };
  const onPlaintextRead =
    userHook === undefined
      ? undefined
      : (model: string, field: string): void => {
          try {
            const returned: unknown = userHook(model, field);
            if (isThenable(returned)) {
              // An async hook's failure arrives later, off the read. It goes
              // through the same count and report path, and the handler also
              // keeps it from becoming an unhandled rejection.
              returned.then(undefined, (error: unknown) => {
                hookFailed(model, field, error);
              });
            }
          } catch (error) {
            hookFailed(model, field, error);
          }
        };

  const extension: QueryExtension = {
    name: "fieldseal",
    query: {
      async $allOperations({ model, operation, args, query, __internalParams }) {
          // 1. Raw operations: `model` is undefined and the SQL is opaque.
          if (model === undefined) {
            if (opts.strictRaw === true) {
              throw new FieldsealNotSupported(
                `fieldseal: \`${operation}\` is a raw operation and strictRaw is ` +
                  `set. Raw SQL parameters are never encrypted by any ORM ` +
                  `surveyed (spec §10.2, "All ORMs"), and the extension cannot ` +
                  `inspect the template to tell whether it touches an encrypted ` +
                  `column. Use the model API, or unset strictRaw and accept that ` +
                  `raw parameters and results are unprotected.`,
              );
            }
            opts.onRawOperation?.(operation);
            return query(args);
          }

          // 2. Every schema model is in the map, declared or not -- the
          //    undeclared ones as relation-only entries, because a write can
          //    reach an encrypted column *through* them and the walks below
          //    must be able to follow. A model the map does not carry is
          //    therefore a stale or edited map, and passing it through would
          //    reopen exactly that bypass.
          const resolved = map.byModel.get(model);
          if (resolved === undefined) {
            throw new FieldsealConfigurationError(
              `fieldseal: the model "${model}" is not in the field map, which ` +
                `was generated by ${map.source.generator}. The map is emitted ` +
                `from the same schema as the client, so a model the client can ` +
                `name but the map cannot means the map is stale or was edited. ` +
                `Re-run \`prisma generate\`. It is refused rather than passed ` +
                `through because an unmapped model is a route around the ` +
                `pipeline for every encrypted model it relates to.`,
            );
          }

          // A fluent relation read (#518): which relation's rows `query(args)`
          // will resolve to. Read before any work, and for every model
          // operation, because a Prisma that stopped passing the path must
          // fail loudly rather than reopen the envelope return and the skipped
          // §7.5 check (`fluent.ts`).
          const fluent = fluentTarget(__internalParams, resolved, operation, map);

          // The ledger is what makes L4 need no second walk: `context.ts`
          // reports every context a pass builds, index-key siblings included,
          // and that is exactly the set to warm. Per PASS, not per operation:
          // the §5.5 cache can evict between the write pass and the read pass
          // (the write pass's own derivations advance the use counter), and a
          // warm that saved the write pass says nothing about the read side's
          // misses. One shared ledger made the read-pass retry depend on WHERE
          // the write-pass miss landed -- a miss on the operation's last
          // context marked everything warmed, and the read pass then raised
          // KEY_UNAVAILABLE for a row already committed.
          const passScope = (): { ledger: ContextLedger | null; context: ContextOptions } => {
            const ledger = l4 ? new ContextLedger() : null;
            return {
              ledger,
              context: {
                resolver: opts.tenant,
                ...(ledger !== null ? { record: (c: FieldContext) => ledger.add(c) } : {}),
              },
            };
          };

          // 3. Refuse before doing any work: a shape that will not be served
          //    should not first have its operands encrypted or fingerprinted.
          //    The same walk plans the rewrites, so a refusal and a rewrite can
          //    never disagree about what a `where` site is. It touches no key
          //    and so cannot miss one -- it is outside the retry deliberately,
          //    and the intents it plans survive a rollback because a rollback
          //    restores the nodes they point at.
          const intents = analyzeOperation(resolved, operation, args, map, {
            verify: !inCandidateScope(),
          });

          const writePass = passScope();
          const argsJournal = new Journal();
          const writeCtx: WriteCtx = {
            client,
            map,
            operation,
            rootArgs: args,
            context: writePass.context,
            journal: argsJournal,
          };
          //    The write walk's own refusals belong here too: the #250 shared
          //    envelope, a hand-written index sibling, an `increment` on an
          //    encrypted column, an unknown nested write. None needs a key, and
          //    raised from step 4 they came after every column walked before
          //    the refused one was encrypted -- and, under L4, after a KMS
          //    fetch for a statement that was never going to run.
          applyWrites(resolved, args, { ...writeCtx, check: true });

          // 4 + 5, under one journal and one retry. Together, because step 5
          // can miss a key after step 4 has already encrypted the payload: two
          // separate retries would re-run step 4 over its own ciphertext.
          let obligations: Obligation[] = [];
          await runPass(
            () => {
              // 4. Encrypt and derive.
              applyWrites(resolved, args, writeCtx);
              // 5. Rewrite equality/`in` onto the sibling index, and take on
              //    the §7.5 debt each rewrite creates.
              obligations = applyRewrites(intents, {
                client,
                operation,
                rootArgs: args,
                context: writePass.context,
                journal: argsJournal,
              });
            },
            argsJournal,
            client,
            writePass.ledger,
          );

          // A fluent call's result is the relation's rows, so the obligations,
          // recorded against the args tree, are re-rooted at it -- before the
          // statement runs, so that a refusal writes nothing, and with the
          // caller's args handed back as they came.
          let toVerify: Obligation[];
          try {
            toVerify = rerootObligations(obligations, fluent);
          } catch (e) {
            argsJournal.rollback();
            throw e;
          }

          // 6. The await a sync adapter cannot do. `warm.ts` has already used
          //    it if a key was missing; the query engine has not acquired a
          //    connection yet, so nothing was held open across it.
          let result: unknown;
          try {
            result = await query(args);
          } catch (e) {
            // The database refused the statement. Hand the caller their own
            // `data` object back rather than the encrypted rewrite of it, so a
            // retry after a constraint violation is theirs to make.
            argsJournal.rollback();
            throw e;
          }
          argsJournal.commit();

          // 7 + 8, under their own journal, their own retry, and their own
          // ledger -- a context the write pass warmed may have been evicted
          // while the query ran, and carrying its warmed mark across would
          // misread that miss as "warming did not help". A miss here is on the
          // decrypt side and the rows are already in hand, so the retry costs
          // a warm and a second pass over the result -- never a second query,
          // which for a write would be a second row.
          const readPass = passScope();
          const resultJournal = new Journal();
          return await runPass(
            () => {
              // 7. Decrypt, against the model whose rows came back: the
              //    operation's own, or a fluent call's relation (#518).
              const decrypted = applyReads(fluent.model, result, {
                client,
                map,
                operation,
                rootArgs: args,
                context: readPass.context,
                exposeIndexColumns,
                onPlaintextRead,
                journal: resultJournal,
                tenantLookups: tenantLookups(intents),
              });
              // 8. Discharge the obligations: a blind index is a filter, never
              //    an answer (spec §7.5). Nothing is recorded inside
              //    candidateScope().
              //    A fluent read over a missing parent returns no rows at
              //    all, so there is nothing to verify.
              return toVerify.length === 0 || (fluent.chain.length > 0 && decrypted == null)
                ? decrypted
                : verifyResult(decrypted, toVerify, resultJournal);
            },
            resultJournal,
            client,
            readPass.ledger,
          );
      },
    },
  };
  hookFailures.set(extension, failures);
  recordInternals(extension, {
    client,
    map,
    buildContext,
    contextOptions: { resolver: opts.tenant },
    deriveIndex,
  });
  return extension;
}

function validateMap(fieldMap: FieldMap): ReturnType<typeof resolveMap> {
  if (fieldMap === undefined || fieldMap === null) {
    throw new FieldsealConfigurationError(
      `fieldseal: \`fieldMap\` is required. It is emitted by the fieldseal ` +
        `Prisma generator at \`prisma generate\`; add a generator block to your ` +
        `schema and import the file it writes. Prisma 7 does not expose \`///\` ` +
        `annotations at runtime, so there is nothing to fall back to.`,
    );
  }
  if (!READABLE_FIELD_MAP_VERSIONS.includes(fieldMap.version)) {
    throw new FieldsealConfigurationError(
      `fieldseal: the field map is version ${String(fieldMap.version)} and this ` +
        `release reads versions ${READABLE_FIELD_MAP_VERSIONS.join(" and ")} ` +
        `(it writes ${String(FIELD_MAP_VERSION)}). Re-run \`prisma ` +
        `generate\`. A map is refused rather than read optimistically because a ` +
        `half-understood map means a column quietly treated as plaintext.`,
    );
  }
  return resolveMap(fieldMap);
}
