/**
 * #463: a nested to-one `update` takes the `{ where?, data }` wrapper or the
 * bare payload, and the two can only be told apart through the target's
 * fields. Reading `item["data"] ?? item` took any payload with a key named
 * `data` for the wrapper, so on a model with a field of that name the visitor
 * walked the wrong object and the encrypted columns went through as written.
 *
 * Every shape here either stores an envelope or is refused; the rows are read
 * back with raw SQL, because a read through the extension proves nothing about
 * what the database holds.
 */

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { FieldsealNotSupported } from "../src/index.ts";
import { loose, makeClient, rawColumn } from "./helpers.ts";

const { base, prisma } = makeClient();
const lp = loose(prisma);

async function clear(): Promise<void> {
  await base.leaf.deleteMany({});
  await base.relNamed.deleteMany({});
  await base.dataItem.deleteMany({});
  await base.dataText.deleteMany({});
  await base.dataBytes.deleteMany({});
  await base.dataBlob.deleteMany({});
  await base.plainNamed.deleteMany({});
  await base.holder.deleteMany({});
}

beforeEach(clear);
afterAll(async () => {
  await clear();
  await base.$disconnect();
});

/** A holder with one of each child, written through the extension. */
async function holder(): Promise<string> {
  const row = await lp["holder"]!["create"]!({
    data: {
      label: "h",
      dataText: { create: { data: "first" } },
      dataBytes: { create: { data: "first" } },
      dataBlob: { create: { data: Buffer.from("first") } },
      plainNamed: { create: { email: "first@example.com" } },
      relNamed: { create: {} },
      items: { create: [{ id: "item-1", data: "first" }] },
    },
  });
  return row["id"] as string;
}

const updateChild = (id: string, relation: string, update: unknown) =>
  lp["holder"]!["update"]!({ where: { id }, data: { [relation]: { update } } });

async function childId(table: "DataText" | "DataBytes" | "DataBlob" | "PlainNamed", holderId: string) {
  const rows = await base.$queryRawUnsafe<Array<{ id: string }>>(
    `SELECT "id" FROM "${table}" WHERE "holderId" = '${holderId}'`,
  );
  return rows[0]!.id;
}

function storedText(raw: unknown): string {
  if (raw === null || raw === undefined) return "";
  return typeof raw === "string" ? raw : Buffer.from(raw as Uint8Array).toString("latin1");
}

/** The column holds neither the plaintext nor its base64, and is not empty. */
function expectSealed(raw: unknown, plaintext: string): void {
  const text = storedText(raw);
  expect(text.length).toBeGreaterThan(0);
  expect(text).not.toContain(plaintext);
  expect(text).not.toContain(Buffer.from(plaintext).toString("base64"));
}

describe("#463: a nested to-one update on a target with a field named `data`", () => {
  it("encrypts a bare `{ data: value }` on an encrypted base64 column", async () => {
    const id = await holder();
    await updateChild(id, "dataText", { data: "secret-a" });
    expectSealed(await rawColumn(base, "DataText", "data", await childId("DataText", id)), "secret-a");
    const back = await prisma.dataText.findUnique({ where: { holderId: id } });
    expect(back?.data).toBe("secret-a");
  });

  it("encrypts a bare `{ data: { set: value } }`", async () => {
    const id = await holder();
    await updateChild(id, "dataText", { data: { set: "secret-b" } });
    expectSealed(await rawColumn(base, "DataText", "data", await childId("DataText", id)), "secret-b");
    expect((await prisma.dataText.findUnique({ where: { holderId: id } }))?.data).toBe("secret-b");
  });

  it("encrypts a bare `{ data: Buffer }` on an `as: \"bytes\"` column", async () => {
    const id = await holder();
    await updateChild(id, "dataBlob", { data: Buffer.from("secret-c") });
    expectSealed(await rawColumn(base, "DataBlob", "data", await childId("DataBlob", id)), "secret-c");
    const back = await prisma.dataBlob.findUnique({ where: { holderId: id } });
    expect(Buffer.from(back!.data as Uint8Array).toString()).toBe("secret-c");
  });

  // The second check's case: Prisma rejects most strings for a `Bytes` column,
  // but one that is valid base64 is decoded and stored, so a default `Bytes`
  // column leaked the decoded bytes too.
  it("encrypts a bare `{ data: <valid base64> }` on a default Bytes column", async () => {
    const id = await holder();
    const b64 = Buffer.from("secret-b64").toString("base64");
    await updateChild(id, "dataBytes", { data: b64 });
    const raw = await rawColumn(base, "DataBytes", "data", await childId("DataBytes", id));
    expectSealed(raw, "secret-b64");
    expect(storedText(raw)).not.toContain(b64);
    expect((await prisma.dataBytes.findUnique({ where: { holderId: id } }))?.data).toBe(b64);
  });

  it("encrypts the sibling of a *plain* Json column named `data`", async () => {
    const id = await holder();
    await updateChild(id, "plainNamed", { data: { k: 1 }, email: "secret-e@example.com" });
    const cid = await childId("PlainNamed", id);
    expectSealed(await rawColumn(base, "PlainNamed", "email", cid), "secret-e@example.com");
    const back = await prisma.plainNamed.findUnique({ where: { holderId: id } });
    expect(back?.email).toBe("secret-e@example.com");
    expect(back?.data).toEqual({ k: 1 });
  });

  // The third check's case: a rule that took any `where` key for the wrapper
  // made this one leak, where `item["data"] ?? item` had happened to get it
  // right. A column named `where` decides nothing either.
  it("encrypts the sibling of a plain column named `where`", async () => {
    const id = await holder();
    await updateChild(id, "plainNamed", { where: "x", email: "secret-f@example.com" });
    const cid = await childId("PlainNamed", id);
    expectSealed(await rawColumn(base, "PlainNamed", "email", cid), "secret-f@example.com");
    const back = await prisma.plainNamed.findUnique({ where: { holderId: id } });
    expect(back?.where).toBe("x");
    expect(back?.email).toBe("secret-f@example.com");
  });

  it("encrypts the explicit wrapper `{ where: {}, data: { data } }`", async () => {
    const id = await holder();
    await updateChild(id, "dataText", { where: {}, data: { data: "secret-h" } });
    expectSealed(await rawColumn(base, "DataText", "data", await childId("DataText", id)), "secret-h");
    expect((await prisma.dataText.findUnique({ where: { holderId: id } }))?.data).toBe("secret-h");
  });

  // A behaviour change: this stored an envelope before, because the guess
  // happened to fall the right way. It reads as the wrapper around a payload
  // and as a bare payload whose `data` is `{ data: "s" }`, and only Prisma's
  // full type check can tell which, so it is refused with the two explicit
  // spellings named, and nothing is written.
  it("refuses `{ data: { data: value } }`, which reads both ways, and writes nothing", async () => {
    const id = await holder();
    const cid = await childId("DataText", id);
    const before = storedText(await rawColumn(base, "DataText", "data", cid));
    const err = await updateChild(id, "dataText", { data: { data: "s" } }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FieldsealNotSupported);
    expect(String((err as Error).message)).toMatch(/where: \{\}, data/);
    expect(storedText(await rawColumn(base, "DataText", "data", cid))).toBe(before);
  });

  it("refuses a payload whose `where` and `data` both name fields of the target", async () => {
    const id = await holder();
    await expect(
      updateChild(id, "plainNamed", { where: {}, data: { email: "secret-g@example.com" } }),
    ).rejects.toThrow(FieldsealNotSupported);
    const cid = await childId("PlainNamed", id);
    expect(storedText(await rawColumn(base, "PlainNamed", "email", cid))).not.toContain("secret-g");
  });

  it("encrypts a nested create under a *relation* named `data`", async () => {
    const id = await holder();
    await updateChild(id, "relNamed", { data: { create: { id: "leaf-1", text: "secret-i" } } });
    expectSealed(await rawColumn(base, "Leaf", "text", "leaf-1"), "secret-i");
    expect((await prisma.leaf.findUnique({ where: { id: "leaf-1" } }))?.text).toBe("secret-i");
  });

  // The reject pass had the same guess: a bare payload with a `data` key had
  // its relation filters skipped, so an encrypted column inside a nested
  // `connect` reached the database as a plaintext operand instead of being
  // refused (Leaf.text has no index, so equality on it is refused).
  it("still examines the filters inside a bare payload with a `data` key", async () => {
    const id = await holder();
    await updateChild(id, "relNamed", { data: { create: { id: "leaf-2", text: "x" } } });
    await expect(
      updateChild(id, "relNamed", { data: { connect: { id: "leaf-2", text: "secret-k" } } }),
    ).rejects.toThrow(FieldsealNotSupported);
    await expect(
      lp["holder"]!["create"]!({
        data: { label: "h2", relNamed: { create: { data: { connect: { id: "leaf-2", text: "secret-k" } } } } },
      }),
    ).rejects.toThrow(FieldsealNotSupported);
  });

  it("does not touch the to-many side, where the wrapper is the only shape", async () => {
    const id = await holder();
    await lp["holder"]!["update"]!({
      where: { id },
      data: { items: { update: { where: { id: "item-1" }, data: { data: "secret-j" } } } },
    });
    expectSealed(await rawColumn(base, "DataItem", "data", "item-1"), "secret-j");
    await lp["holder"]!["update"]!({
      where: { id },
      data: { items: { updateMany: { where: { id: "item-1" }, data: { data: "secret-k" } } } },
    });
    expectSealed(await rawColumn(base, "DataItem", "data", "item-1"), "secret-k");
    expect((await prisma.dataItem.findUnique({ where: { id: "item-1" } }))?.data).toBe("secret-k");
  });

  it("is unchanged on a target with no `data` or `where` field", async () => {
    const id = await holder();
    // Leaf has neither: through RelNamed's to-many `data` edge, both forms of
    // the list wrapper, and on the to-one side DataText's sibling shapes above.
    await updateChild(id, "relNamed", { data: { create: { id: "leaf-3", text: "x" } } });
    await updateChild(id, "relNamed", {
      data: { update: { where: { id: "leaf-3" }, data: { text: "secret-l" } } },
    });
    expectSealed(await rawColumn(base, "Leaf", "text", "leaf-3"), "secret-l");
  });
});
