#!/usr/bin/env node
/**
 * `fieldseal-prisma-backfill`: the backfill frontend (docs/13 §10).
 *
 *     fieldseal-prisma-backfill [--config ./fieldseal.backfill.ts] init
 *     fieldseal-prisma-backfill encrypt Patient --in-place email --tenant tenantId
 *
 * `--config` names the module whose default export is
 * `defineBackfill(({ job }) => ({ prisma, extension }))`; it is `import()`ed, so a
 * `.ts` module loads through Node's type stripping (docs/13 §10.2).
 */

import { runBackfill } from "./cli.ts";

try {
  process.exitCode = await runBackfill(process.argv.slice(2));
} catch (e) {
  // Not a refusal: a database or a configuration error nobody anticipated. Its message, and its stack for a bug.
  process.stderr.write(`error: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
  process.exitCode = 1;
}
