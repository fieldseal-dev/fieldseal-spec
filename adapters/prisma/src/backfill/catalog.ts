/**
 * The catalog check (docs/13 §10.3 item 1, moved here from step 2 of §10.6):
 * the field map's primary key must be the database's, and the columns a run
 * names must exist in the table.
 *
 * The map is generated from the schema and the database is migrated from it, so
 * the two can differ only when one moved without the other. A cursor over a key
 * that is not the table's would skip or repeat rows, silently, so a mismatch is
 * refused, naming both sides. `PRAGMA table_info` on SQLite, `information_schema`
 * on Postgres.
 */

import { Db, quote, quoteTable } from "./db.ts";
import type { ColumnType } from "./legacytypes.ts";
import { BackfillError } from "./procedure.ts";

export interface Catalog {
  readonly exists: boolean;
  /** Column name to the database's own type name, as the catalog gives it. */
  readonly columns: ReadonlyMap<string, string>;
  /** The primary key's columns, in key order. Empty for a table with none. */
  readonly primaryKey: readonly string[];
  /** Postgres only: each column's type as the legacy-type check reads it (#456). Empty on SQLite. */
  readonly types: ReadonlyMap<string, ColumnType>;
}

export async function readCatalog(db: Db, table: { readonly name: string; readonly schema: string | null }): Promise<Catalog> {
  if (db.dialect === "sqlite") {
    const rows = await db.query(`PRAGMA table_info(${quote(table.name)})`);
    const key = rows
      .filter((r) => Number(r["pk"]) > 0)
      .sort((a, b) => Number(a["pk"]) - Number(b["pk"]))
      .map((r) => String(r["name"]));
    return {
      exists: rows.length > 0,
      columns: new Map(rows.map((r) => [String(r["name"]), String(r["type"]).toLowerCase()])),
      primaryKey: key,
      types: new Map(),
    };
  }
  const schema = [table.schema];
  // `pg_type` for whether a user-defined type is an enum, which `information_schema` does not say (#456).
  const columns = await db.query(
    "SELECT c.column_name AS name, c.data_type AS type, c.udt_name AS udt, " +
      "CAST(c.datetime_precision AS INTEGER) AS dtp, " +
      "CASE WHEN c.domain_name IS NULL THEN 0 ELSE 1 END AS is_domain, " +
      "CASE WHEN t.typtype = 'e' THEN 1 ELSE 0 END AS is_enum " +
      "FROM information_schema.columns c " +
      "LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = c.udt_schema " +
      "LEFT JOIN pg_catalog.pg_type t ON t.typnamespace = n.oid AND t.typname = c.udt_name " +
      "WHERE c.table_schema = COALESCE(CAST(? AS TEXT), current_schema()) AND c.table_name = ?",
    [...schema, table.name],
  );
  const key = await db.query(
    "SELECT kcu.column_name AS name FROM information_schema.table_constraints tc " +
      "JOIN information_schema.key_column_usage kcu ON kcu.constraint_name = tc.constraint_name " +
      "AND kcu.constraint_schema = tc.constraint_schema AND kcu.table_schema = tc.table_schema " +
      "AND kcu.table_name = tc.table_name " +
      "WHERE tc.constraint_type = 'PRIMARY KEY' " +
      "AND tc.table_schema = COALESCE(CAST(? AS TEXT), current_schema()) AND tc.table_name = ? " +
      "ORDER BY kcu.ordinal_position",
    [...schema, table.name],
  );
  return {
    exists: columns.length > 0,
    columns: new Map(columns.map((r) => [String(r["name"]), String(r["type"]).toLowerCase()])),
    primaryKey: key.map((r) => String(r["name"])),
    types: new Map(
      columns.map((r) => [
        String(r["name"]),
        {
          dataType: String(r["type"]).toLowerCase(),
          udtName: String(r["udt"]),
          datetimePrecision: r["dtp"] === null || r["dtp"] === undefined ? null : Number(r["dtp"]),
          isEnum: Number(r["is_enum"]) === 1,
          isDomain: Number(r["is_domain"]) === 1,
        },
      ]),
    ),
  };
}

/**
 * Refuse a table whose primary key is not the map's, naming both sides, and one
 * that lacks a column the run reads or writes.
 */
export function checkCatalog(
  modelName: string,
  table: { readonly name: string; readonly schema: string | null },
  mapKey: readonly { readonly field: string; readonly column: string }[],
  catalog: Catalog,
  needed: readonly { readonly field: string; readonly column: string }[],
): void {
  const where = quoteTable(table);
  const source = "the database catalog (PRAGMA table_info / information_schema)";
  if (!catalog.exists) {
    throw new BackfillError(
      `${modelName}: the field map names the table ${where}, and ${source} has no such table. ` +
        "The map is generated from the schema; migrate the database or regenerate the client so that they agree.",
    );
  }
  if (mapKey.length === 0) {
    throw new BackfillError(
      `${modelName} has no primary key in the field map. The cursor is the primary key (PROCEDURE §5.1), ` +
        "and a table without one is refused.",
    );
  }
  if (catalog.primaryKey.length === 0) {
    throw new BackfillError(
      `${modelName}: the field map says the primary key is (${mapKey.map((k) => k.column).join(", ")}), ` +
        `and the database's table ${where} has no primary key (${source}). ` +
        "The cursor is the primary key (PROCEDURE §5.1), and a table without one is refused.",
    );
  }
  const same =
    mapKey.length === catalog.primaryKey.length && mapKey.every((k, i) => k.column === catalog.primaryKey[i]);
  if (!same) {
    throw new BackfillError(
      `${modelName}: the field map says the primary key is (${mapKey.map((k) => k.column).join(", ")}), ` +
        `but the database's table ${where} has (${catalog.primaryKey.join(", ")}) (${source}). ` +
        "A cursor over the wrong key would skip or repeat rows. The map is generated from the schema, and the " +
        "database is migrated from it: regenerate and migrate so that the two agree (docs/13 §10.3 item 1).",
    );
  }
  const missing = needed.filter((n) => !catalog.columns.has(n.column));
  if (missing.length > 0) {
    throw new BackfillError(
      `${modelName}: the field map names ${missing.map((m) => `${m.field} (column ${m.column})`).join(", ")}, ` +
        `which the database's table ${where} does not have (${source}). ` +
        "Migrate the database or regenerate the client so that they agree.",
    );
  }
}
