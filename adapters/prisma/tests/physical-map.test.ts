/**
 * The field map's physical names, column types and primary key
 * (docs/13 §10.3 item 1), read from a real DMMF.
 */

import { createRequire } from "node:module";

import { describe, expect, it } from "vitest";

import { buildFieldMap, type Datamodel } from "../src/generator/emit.ts";
import { FIELD_MAP_VERSION, physicalModel, READABLE_FIELD_MAP_VERSIONS } from "../src/fieldmap.ts";

const require_ = createRequire(import.meta.url);
const { getDMMF } = require_("@prisma/internals") as {
  getDMMF: (o: { datamodel: string }) => Promise<{ datamodel: Datamodel }>;
};

const SCHEMA = `
datasource db {
  provider = "postgresql"
}

enum Role {
  ADMIN
  USER
}

/// @fieldseal(table_uuid: "018f3c2e-0000-7000-8000-0000000000aa")
model Account {
  id    BigInt @id @map("account_id")
  /// @fieldseal(encrypted, column_uuid: "018f3c2e-0000-7000-8000-000000000001")
  email Bytes  @map("email_enc")
  role  Role
  born  DateTime?
  items Item[]

  @@map("accounts")
}

model Item {
  tenant Int
  sku    String
  price  Decimal
  owner  Account @relation(fields: [ownerId], references: [id])
  ownerId BigInt @map("owner_id")

  @@id([sku, tenant])
}

model Loose {
  a String
  b String

  @@unique([a, b])
}
`;

describe("the physical names in the map", () => {
  it("come without a version bump: the map stays version 3", () => {
    expect(FIELD_MAP_VERSION).toBe(3);
    expect(READABLE_FIELD_MAP_VERSIONS).toEqual([2, 3]);
  });

  it("carries table, columns and primaryKey for every model, declared or not", async () => {
    const dmmf = await getDMMF({ datamodel: SCHEMA });
    const map = buildFieldMap(dmmf.datamodel, "t");
    expect(map.version).toBe(3);
    const by = new Map(map.models.map((m) => [m.model, m]));

    const account = by.get("Account")!;
    expect(account.table).toEqual({ name: "accounts", schema: null });
    expect(account.columns).toEqual([
      { field: "id", column: "account_id", type: "BigInt", kind: "scalar" },
      { field: "email", column: "email_enc", type: "Bytes", kind: "scalar" },
      { field: "role", column: "role", type: "Role", kind: "enum" },
      { field: "born", column: "born", type: "DateTime", kind: "scalar" },
    ]);
    expect(account.primaryKey).toEqual(["id"]);

    // Undeclared, with a compound key: `@@id` order, not field order.
    const item = by.get("Item")!;
    expect(item.table).toEqual({ name: "Item", schema: null });
    expect(item.columns?.map((c) => `${c.field}:${c.column}:${c.type}`)).toEqual([
      "tenant:tenant:Int",
      "sku:sku:String",
      "price:price:Decimal",
      "ownerId:owner_id:BigInt",
    ]);
    expect(item.primaryKey).toEqual(["sku", "tenant"]);
    // uniqueKeys is unchanged by this.
    expect(item.uniqueKeys).toEqual([["sku", "tenant"]]);

    // No @id and no @@id: null, and the unique key is still a unique key.
    const loose = by.get("Loose")!;
    expect(loose.primaryKey).toBeNull();
    expect(loose.uniqueKeys).toEqual([["a", "b"]]);
  });

  it("takes the database schema from the model", () => {
    const map = buildFieldMap(
      {
        models: [
          {
            name: "M",
            dbName: null,
            schema: "tenant_a",
            fields: [{ name: "id", type: "Int", kind: "scalar", isList: false, isRequired: true, isId: true }],
          },
        ],
      },
      "t",
    );
    expect(map.models[0]!.table).toEqual({ name: "M", schema: "tenant_a" });
  });

  it("physicalModel is null for a model without the physical fields", () => {
    const bare = { model: "P", tableUuid: null, encrypted: [], indexes: [], relations: [] };
    expect(physicalModel(bare)).toBeNull();
    const full = {
      ...bare,
      table: { name: "P", schema: null },
      columns: [],
      primaryKey: null,
    };
    expect(physicalModel(full)).toEqual({
      table: { name: "P", schema: null },
      columns: [],
      primaryKey: null,
    });
  });
});
