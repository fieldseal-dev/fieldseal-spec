/**
 * Raw SQL, over a Prisma client or the transaction client of an interactive
 * `$transaction`, in the two dialects PROCEDURE version 5 targets: Postgres and
 * SQLite (§3).
 *
 * Every statement is written with `?` placeholders and quoted names, and every
 * value is a bound parameter (docs/13 §10.4). A statement's dialect is the
 * database's, so the one place that spells it is here.
 */

import { BackfillError } from "./procedure.ts";

export type Dialect = "sqlite" | "postgres";

/** What a Prisma client and a Prisma transaction client both have. */
export interface RawClient {
  $queryRawUnsafe(query: string, ...values: unknown[]): Promise<unknown>;
  $executeRawUnsafe(query: string, ...values: unknown[]): Promise<number>;
}

/** A SQL name, quoted for either dialect (a double quote inside is doubled). */
export function quote(name: string): string {
  return `"${name.split('"').join('""')}"`;
}

/** A table, with its schema where the field map records one (`@@schema`). */
export function quoteTable(table: { readonly name: string; readonly schema: string | null }): string {
  return table.schema === null ? quote(table.name) : `${quote(table.schema)}.${quote(table.name)}`;
}

/** One connection's worth of raw statements. */
export class Db {
  readonly dialect: Dialect;
  readonly #raw: RawClient;

  constructor(raw: RawClient, dialect: Dialect) {
    this.#raw = raw;
    this.dialect = dialect;
  }

  /** The same dialect over another client, typically a transaction's. */
  over(raw: RawClient): Db {
    return new Db(raw, this.dialect);
  }

  /**
   * `?` placeholders become `$1`, `$2`, ... on Postgres. A `?` inside a quoted identifier or a string literal is part
   * of the name or the text, not a placeholder, and is left as it is (a doubled quote inside either is an escaped
   * one, so it does not end the quoted span).
   */
  #sql(text: string): string {
    if (this.dialect === "sqlite") return text;
    let n = 0;
    return text.replace(/"(?:[^"]|"")*"|'(?:[^']|'')*'|\?/g, (token) => (token === "?" ? `$${String(++n)}` : token));
  }

  async query(text: string, params: readonly unknown[] = []): Promise<Record<string, unknown>[]> {
    const rows = await this.#raw.$queryRawUnsafe(this.#sql(text), ...params);
    return rows as Record<string, unknown>[];
  }

  /** Rows changed. */
  async execute(text: string, params: readonly unknown[] = []): Promise<number> {
    return await this.#raw.$executeRawUnsafe(this.#sql(text), ...params);
  }
}

/** A raw integer (a `bigint` from the driver, or a number) as a number. */
export function num(value: unknown): number {
  if (typeof value === "bigint") return Number(value);
  if (typeof value === "number") return value;
  if (typeof value === "string") return Number(value);
  throw new BackfillError(`the database returned ${typeof value} where a count was expected`);
}

/**
 * Which dialect a client speaks. Postgres is asked first, because a refused
 * `version()` on SQLite leaves nothing in a server log and the reverse would.
 */
export async function detectDialect(raw: RawClient): Promise<Dialect> {
  try {
    await raw.$queryRawUnsafe("SELECT version() AS v");
    return "postgres";
  } catch {
    // Not Postgres, or not reachable: the SQLite probe settles which.
  }
  try {
    await raw.$queryRawUnsafe("SELECT sqlite_version() AS v");
    return "sqlite";
  } catch {
    throw new BackfillError(
      "the database is neither Postgres nor SQLite, or it cannot be reached. " +
        "PROCEDURE version 5 targets Postgres and SQLite (§3); MySQL is out of scope.",
    );
  }
}
