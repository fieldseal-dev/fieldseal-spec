/**
 * What the user gives the frontend, and the client it builds from it (docs/13
 * §10.2).
 *
 * The user writes a module whose default export is
 * `defineBackfill(({ job }) => ({ prisma, extension }))`: their base
 * `PrismaClient`, with its driver adapter, and the options they pass to
 * `fieldsealExtension`, `fieldMap` among them. The frontend builds its own
 * extension from those options and its own extended client from that base
 * client. It never holds the application's client.
 *
 * It overrides two options, and prints both at start:
 *
 *  - `tenant` is removed. The adapter consults a `tenant` callback before
 *    `tenantScope`, so a callback that returns a constant would make a write
 *    under `tenantScope("t-row")` store under the callback's tenant, with
 *    nothing raised: the guessed context PROCEDURE §6.3 forbids.
 *  - `strictRaw` is `false`, for the frontend's own client only: its reads of
 *    stored bytes and its state tables are raw SQL.
 */

import { fieldsealExtension, type FieldsealExtensionOptions } from "../extension.ts";
import { type ExtensionInternals, extensionInternals } from "../internals.ts";
import { Db, detectDialect, type RawClient } from "./db.ts";
import { BackfillError } from "./procedure.ts";

/** The jobs a configuration may be asked to serve (PROCEDURE §1, §8). */
export type BackfillJob = "encrypt" | "rotate" | "reindex" | "clear" | "verify";

export interface BackfillConfig {
  /** The user's base `PrismaClient`, with its driver adapter. Not extended. */
  readonly prisma: object;
  /** The options the user passes to `fieldsealExtension`. */
  readonly extension: FieldsealExtensionOptions;
}

export interface BackfillContext {
  /** The job being run, so that `verify` can be given `readMode: "readonly"` (PROCEDURE §2 item 4). */
  readonly job: BackfillJob;
}

const BRAND: unique symbol = Symbol.for("fieldseal.prisma.backfill.definition");

export interface BackfillDefinition {
  readonly [BRAND]: true;
  readonly build: (context: BackfillContext) => BackfillConfig | Promise<BackfillConfig>;
}

/** The default export of a backfill configuration module (docs/13 §10.2). */
export function defineBackfill(
  fn: (context: BackfillContext) => BackfillConfig | Promise<BackfillConfig>,
): BackfillDefinition {
  return { [BRAND]: true, build: fn };
}

export function isDefinition(value: unknown): value is BackfillDefinition {
  return typeof value === "object" && value !== null && (value as Record<symbol, unknown>)[BRAND] === true;
}

/** An interactive transaction's client: raw statements, and a delegate per model. */
export type TxClient = RawClient & Record<string, unknown>;

export interface TransactionOptions {
  readonly maxWait: number;
  readonly timeout: number;
  readonly isolationLevel?: string;
}

/** The extended client, as far as the frontend uses it. */
export interface ExtendedClient extends RawClient {
  $transaction<T>(fn: (tx: TxClient) => Promise<T>, options?: TransactionOptions): Promise<T>;
  $disconnect(): Promise<void>;
}

/** The frontend's own client, built from the user's configuration. */
export interface FrontendClient {
  /** The extended client the frontend issues every statement through. */
  readonly prisma: ExtendedClient;
  readonly internals: ExtensionInternals;
  /** Raw statements outside any transaction. */
  readonly db: Db;
  /** The two overrides, as lines to print at start (PROCEDURE §9 item 3). */
  readonly overrides: readonly string[];
  /** Disconnect the base client. */
  readonly close: () => Promise<void>;
}

export async function buildClient(config: BackfillConfig): Promise<FrontendClient> {
  const base = config.prisma as {
    $extends?: unknown;
    $transaction?: unknown;
    $disconnect?: () => Promise<void>;
  };
  if (typeof base.$extends !== "function" || typeof base.$transaction !== "function") {
    throw new BackfillError(
      "`prisma` is not a PrismaClient: the configuration must return the user's base client, not an extended one " +
        "and not the options (docs/13 §10.2).",
    );
  }
  if (config.extension === undefined || config.extension === null || typeof config.extension !== "object") {
    throw new BackfillError(
      "`extension` must be the options passed to fieldsealExtension (docs/13 §10.2): `fieldMap`, `keyProvider`, ...",
    );
  }
  const options: FieldsealExtensionOptions = { ...config.extension, tenant: undefined, strictRaw: false };
  const extension = fieldsealExtension(options);
  const internals = extensionInternals(extension);
  if (internals === undefined) {
    throw new BackfillError("the extension carries no internal handle; this is a bug in @fieldseal/prisma.");
  }
  const prisma = (base.$extends as (e: unknown) => unknown).call(config.prisma, extension) as ExtendedClient;
  const dialect = await detectDialect(prisma);
  const overrides = [
    "client overrides for this run: " +
      (config.extension.tenant === undefined
        ? "tenant callback: none given, and none is used (each row's tenant is bound from its tenant column, " +
          "PROCEDURE §5.5)"
        : "tenant callback: REMOVED (each row's tenant is bound from its tenant column with tenantScope, " +
          "PROCEDURE §5.5; a callback would be consulted first and could bind another tenant, docs/13 §10.2)") +
      "; strictRaw: false" +
      (config.extension.strictRaw === true
        ? " (OVERRIDDEN from true: the frontend's own raw statements are its own, docs/13 §10.2)"
        : " (the frontend's own raw statements are its own, docs/13 §10.2)"),
  ];
  return {
    prisma,
    internals,
    db: new Db(prisma, dialect),
    overrides,
    close: async () => {
      await base.$disconnect?.call(config.prisma);
    },
  };
}
