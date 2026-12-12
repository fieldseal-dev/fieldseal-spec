/**
 * The two-column shape's legacy read (PROCEDURE §6.3 step 1, §5.2 step 6, §7.4; #420), against a stub client, so
 * that each kind of error the read can raise is pinned on both legs. The real refusals, which only SQLite can hold,
 * are in `backfill-encrypt.test.ts` (the run), `backfill-verify.test.ts` (the sample) and `backfill-bin.test.ts`
 * (the process's output).
 */

import { describe, expect, it } from "vitest";

import { isConversionRefusal, readLegacy, Unreadable } from "../src/backfill/legacy.ts";

type Rows = Record<number, Record<string, unknown>>;

/** A client whose read of `bad[key][field]` raises `error`, and of the whole batch raises it if any cell does. */
function stub(rows: Rows, bad: Record<number, Record<string, unknown>> = {}) {
  const calls: string[] = [];
  const cell = (id: number, fields: string[]): Record<string, unknown> => {
    const row = rows[id]!;
    for (const f of fields) if (bad[id]?.[f] !== undefined) throw bad[id]![f];
    return { id, ...Object.fromEntries(fields.map((f) => [f, row[f]])) };
  };
  const fieldsOf = (select: Record<string, boolean>) => Object.keys(select).filter((f) => f !== "id");
  return {
    calls,
    finder: {
      async findMany(args: unknown) {
        const a = args as { where: { id: { in: number[] } }; select: Record<string, boolean> };
        calls.push(`many ${a.where.id.in.join(",")}`);
        return a.where.id.in.filter((id) => rows[id] !== undefined).map((id) => cell(id, fieldsOf(a.select)));
      },
      async findUnique(args: unknown) {
        const a = args as { where: { id: number }; select: Record<string, boolean> };
        calls.push(`one ${String(a.where.id)} ${fieldsOf(a.select).join(",")}`);
        return rows[a.where.id] === undefined ? null : cell(a.where.id, fieldsOf(a.select));
      },
    },
  };
}

const keys = (...ids: number[]) => ids.map((id) => ({ text: String(id), value: id }));
const p2023 = Object.assign(new Error("Expected an integer in column 'a', got string: secret"), {
  name: "PrismaClientKnownRequestError",
  code: "P2023",
  meta: { modelName: "M" },
});
const dbError = Object.assign(new Error("database is locked"), {
  name: "PrismaClientKnownRequestError",
  code: "P1008",
  meta: { driverAdapterError: { cause: { originalCode: "SQLITE_BUSY" } } },
});

describe("readLegacy (#420)", () => {
  it("reads a clean batch with one findMany", async () => {
    const s = stub({ 1: { a: 1, b: 2 }, 2: { a: 3, b: 4 } });
    const out = await readLegacy(s.finder, "id", keys(1, 2), ["a", "b"]);
    expect([...out.entries()]).toEqual([["1", { id: 1, a: 1, b: 2 }], ["2", { id: 2, a: 3, b: 4 }]]);
    expect(s.calls).toEqual(["many 1,2"]);
  });

  it("pins a value the client cannot convert on its own row and field, and reads every other value", async () => {
    const s = stub({ 1: { a: 1, b: 2 }, 2: { a: "x", b: 4 }, 3: { a: 5, b: "y" } }, { 2: { a: p2023 }, 3: { b: new SyntaxError("Cannot convert secret to a BigInt") } });
    const out = await readLegacy(s.finder, "id", keys(1, 2, 3), ["a", "b"]);
    expect(out.get("1")).toEqual({ id: 1, a: 1, b: 2 });
    expect(out.get("2")).toEqual({ id: 2, a: new Unreadable("RENDERING_REFUSED"), b: 4 });
    expect(out.get("3")).toEqual({ id: 3, a: 5, b: new Unreadable("RENDERING_REFUSED") });
    // A row that reads alone is not read field by field.
    expect(s.calls).toEqual(["many 1,2,3", "one 1 a,b", "one 2 a,b", "one 2 a", "one 2 b", "one 3 a,b", "one 3 a", "one 3 b"]);
  });

  it("records an error it cannot tell is a refusal of the value as INTERNAL (#418)", async () => {
    const s = stub({ 1: { a: 1 } }, { 1: { a: new TypeError("something else") } });
    const out = await readLegacy(s.finder, "id", keys(1), ["a"]);
    expect(out.get("1")).toEqual({ id: 1, a: new Unreadable("INTERNAL") });
  });

  it("throws a database error, from the batch's read or from a row's, so that the batch aborts (§5.4)", async () => {
    await expect(readLegacy(stub({ 1: { a: 1 } }, { 1: { a: dbError } }).finder, "id", keys(1), ["a"])).rejects.toBe(dbError);
    // The batch's read fails on the client, and a row's read then fails in the database.
    const s = stub({ 1: { a: 1, b: 2 } }, { 1: { a: p2023 } });
    let n = 0;
    const finder = {
      findMany: s.finder.findMany,
      async findUnique(args: unknown) {
        n += 1;
        if (n === 2) throw dbError;
        return await s.finder.findUnique(args);
      },
    };
    await expect(readLegacy(finder, "id", keys(1), ["a", "b"])).rejects.toBe(dbError);
  });

  it("leaves out a row that is gone, as the batch's read would", async () => {
    const s = stub({ 1: { a: "x" } }, { 1: { a: p2023 } });
    const out = await readLegacy(s.finder, "id", keys(1, 9), ["a"]);
    expect([...out.keys()]).toEqual(["1"]);
  });

  it("leaves out a row deleted between its field-by-field reads, with nothing of it kept", async () => {
    const rows: Rows = { 1: { a: "x", b: 2 }, 2: { a: 3, b: 4 } };
    const s = stub(rows, { 1: { a: p2023 } });
    const finder = {
      findMany: s.finder.findMany,
      async findUnique(args: unknown) {
        // Row 1 goes after its field `a` was read (and refused), before its field `b` is.
        if (s.calls.at(-1) === "one 1 a") delete rows[1];
        return await s.finder.findUnique(args);
      },
    };
    const out = await readLegacy(finder, "id", keys(1, 2), ["a", "b"]);
    expect([...out.entries()]).toEqual([["2", { id: 2, a: 3, b: 4 }]]);
    expect(s.calls).toEqual(["many 1,2", "one 1 a,b", "one 1 a", "one 1 b", "one 2 a,b"]);
  });

  it("isConversionRefusal: the client's conversion of a fetched value, and nothing the database raised", () => {
    expect(isConversionRefusal(p2023)).toBe(true);
    expect(isConversionRefusal({ name: "PrismaClientKnownRequestError", code: "P2005" })).toBe(true);
    expect(isConversionRefusal(new SyntaxError("x"))).toBe(true);
    expect(isConversionRefusal(new RangeError("x"))).toBe(true);
    expect(isConversionRefusal(new Error("[DecimalError] Invalid argument: x"))).toBe(true);
    expect(isConversionRefusal(new Error("Invalid argument: [DecimalError] x"))).toBe(false);
    expect(isConversionRefusal({ message: "[DecimalError] Invalid argument: x" })).toBe(false);
    expect(isConversionRefusal({ ...p2023, meta: { driverAdapterError: { cause: { originalCode: "SQLITE_MISMATCH" } } } })).toBe(false);
    expect(isConversionRefusal(dbError)).toBe(false);
    expect(isConversionRefusal(new TypeError("x"))).toBe(false);
    expect(isConversionRefusal({ name: "PrismaClientValidationError" })).toBe(false);
  });
});
