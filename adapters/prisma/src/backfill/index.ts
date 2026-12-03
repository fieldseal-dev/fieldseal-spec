/**
 * `@fieldseal/prisma/backfill`: the backfill frontend's library entry (docs/13
 * §10.1, §10.2).
 *
 * `defineBackfill` is what a user's `fieldseal.backfill.ts` exports; `runBackfill`
 * is what the `fieldseal-prisma-backfill` bin calls, and what a user who cannot
 * load a module either way runs from a script of their own.
 *
 * The procedure is `tools/backfill/PROCEDURE.md`, version 5.
 */

export { defineBackfill } from "./define.ts";
export type { BackfillConfig, BackfillContext, BackfillDefinition, BackfillJob } from "./define.ts";
export { runBackfill } from "./cli.ts";
export type { RunEnv } from "./cli.ts";
export { BackfillError, PROCEDURE_VERSION } from "./procedure.ts";
