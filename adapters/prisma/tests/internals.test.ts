/**
 * The internal handle on the extension (docs/13 §10.3 item 2) and its fence.
 *
 * The handle is how the backfill frontend reaches the exact client, map,
 * context builder and derivation the write path uses. It must stay off the
 * package entry, and no file but `extension.ts` (which records it) and
 * `backfill/` (which will read it) may import it.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import * as entry from "../src/index.ts";
import { extensionInternals } from "../src/internals.ts";
import { clearDb, loose, makeClient, rawColumn } from "./helpers.ts";

const SRC = join(fileURLToPath(new URL(".", import.meta.url)), "..", "src");

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? sourceFiles(join(dir, e.name))
      : e.name.endsWith(".ts")
        ? [join(dir, e.name)]
        : [],
  );
}

describe("the handle stays internal", () => {
  it("is not on the package entry", () => {
    expect(Object.keys(entry)).not.toContain("extensionInternals");
    expect(Object.keys(entry)).not.toContain("recordInternals");
    const text = readFileSync(join(SRC, "index.ts"), "utf8");
    expect(text).not.toMatch(/extensionInternals|recordInternals|internals\.ts|confighash/);
  });

  it("is imported by extension.ts and backfill/ only", () => {
    const allowed = (rel: string) =>
      rel === "internals.ts" || rel === "extension.ts" || rel.startsWith(`backfill${"/"}`);
    const offenders = sourceFiles(SRC)
      .map((f) => relative(SRC, f).split("\\").join("/"))
      .filter((rel) => !allowed(rel))
      .filter((rel) =>
        /from\s+["'](\.\.?\/)+internals(\.ts|\.js)?["']|import\(\s*["'](\.\.?\/)+internals/.test(
          readFileSync(join(SRC, rel), "utf8"),
        ),
      );
    expect(offenders).toEqual([]);
  });
});

describe("round trip", () => {
  const { base, prisma, extension } = makeClient({ readMode: "permissive" });
  const lp = loose(prisma);
  beforeEach(async () => {
    await clearDb(base);
  });
  afterAll(async () => {
    await base.$disconnect();
  });

  it("returns nothing for an object that is not an extension", () => {
    expect(extensionInternals({})).toBeUndefined();
  });

  it("holds the client, the map and a derivation equal to the write path's", async () => {
    const internals = extensionInternals(extension);
    expect(internals).toBeDefined();
    const { client, map, buildContext, contextOptions, deriveIndex } = internals!;

    expect(client.readMode).toBe("permissive");
    expect([...map.byModel.keys()].sort()).toEqual(
      [
        "BinTenant", "DataBlob", "DataBytes", "DataItem", "DataText", "Folder", "FolderNote", "Holder", "Leaf", "Ledger", "Mistyped",
        "Pair", "Patient", "Person", "PlainNamed", "Priced", "Rebuild", "Referral", "Reindexed", "RelNamed",
        "TenantDoc", "TextKeyed", "Texted", "Typed", "UuidKeyed", "Verified", "Visit",
      ].sort(),
    );

    const value = "Round.Trip@Example.com";
    const row = await lp["patient"]!["create"]!({
      data: { email: value, nickname: value, note: "n", age: 1, plainName: "p" },
    });
    const stored = Buffer.from((await rawColumn(base, "Patient", "emailBidx", row.id)) as Uint8Array);

    const model = map.byModel.get("Patient")!;
    const enc = model.encryptedByField.get("email")!;
    const idx = model.indexBySource.get("email")!;
    const fieldCtx = buildContext(model, enc, {}, "create", contextOptions);
    const derived = deriveIndex(client, idx, enc, value, fieldCtx, "Patient.email", contextOptions);
    expect(Buffer.from(derived).equals(stored)).toBe(true);
  });
});
