/**
 * The backfill frontend's constants and its one error class
 * (`tools/backfill/PROCEDURE.md`, version 5).
 *
 * A frontend is a thin program over one adapter. Everything that decides what a
 * run stores is the procedure's; what is under `backfill/` is the Prisma
 * spelling of it (docs/13 §10).
 */

import { readFileSync } from "node:fs";

/** The `procedure_version` this frontend implements and writes. */
export const PROCEDURE_VERSION = 5;

/**
 * A refusal or a stop the operator has to act on.
 *
 * The message is this package's own text. It never carries a database or core
 * error message, because either can quote a value (PROCEDURE §9 item 5).
 */
export class BackfillError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BackfillError";
  }
}

/** This package's version, from its own `package.json` (two levels up from `src/` and from `dist/`). */
export function packageVersion(): string {
  const text = readFileSync(new URL("../../package.json", import.meta.url), "utf8");
  return (JSON.parse(text) as { version: string }).version;
}

/** The `frontend` column of a run row: `prisma/<package version>` (docs/13 §10.1). */
export function frontendId(): string {
  return `prisma/${packageVersion()}`;
}
