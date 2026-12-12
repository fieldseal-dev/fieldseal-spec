/**
 * The bin, as a user runs it (docs/13 §10.1, §10.2): a `.ts` configuration
 * module loaded through Node's type stripping, the subcommands and flags, and
 * the second-client recipe when the generated client cannot be loaded.
 *
 * SQLite only: the configuration module names its database.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { baseClient, dropStateTables, emptyLedger, plantLedger, resetFixture } from "./backfill-helpers.ts";
import { BACKEND } from "./helpers.ts";

const PACKAGE = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(PACKAGE, "src", "backfill", "bin.ts");
const FIXTURE_DB = join(PACKAGE, "tests", "fixture", "fixture.db");
// Inside the package, so that bare imports resolve from its node_modules; `.tmp-gen-*` is gitignored.
let dir = "";

const url = (...parts: string[]): string => pathToFileURL(join(PACKAGE, ...parts)).href;

function bin(args: string[], cwd = PACKAGE) {
  const r = spawnSync(process.execPath, ["--no-warnings=ExperimentalWarning", BIN, ...args], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, FIELDSEAL_TEST_DB: "sqlite" },
  });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

const admin = baseClient();

beforeAll(() => {
  dir = mkdtempSync(join(PACKAGE, ".tmp-gen-bin-"));
  writeFileSync(
    join(dir, "fieldseal.backfill.ts"),
    `import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { StaticKeyProvider, SUITE_FF01 } from "@fieldseal/core";

import { defineBackfill } from "${url("src", "backfill", "index.ts")}";
import { PrismaClient } from "${url("tests", "fixture", "generated", "prisma", "client.ts")}";
import { fieldsealFieldMap } from "${url("tests", "fixture", "generated", "fieldseal-map.ts")}";

export default defineBackfill(({ job }) => ({
  prisma: new PrismaClient({ adapter: new PrismaBetterSqlite3({ url: ${JSON.stringify(`file:${FIXTURE_DB}`)} }) }),
  extension: {
    fieldMap: fieldsealFieldMap,
    keyProvider: new StaticKeyProvider({
      dek: Buffer.alloc(32, 1),
      indexKey: Buffer.alloc(32, 2),
      keyId: Buffer.alloc(16, 3),
    }),
    allowedSuites: [SUITE_FF01],
    writeSuite: SUITE_FF01,
    armProvisionalSuites: true,
    readMode: job === "verify" ? "readonly" : "permissive",
    unindexableOverride: [
      { model: "Person", field: "legalName", reason: "fixture", approvedBy: "tests", date: "2026-12-02" },
    ],
    onWarning: () => {},
  },
}));
`,
  );
  // A generated client whose relative import does not name its file, as `prisma-client` writes under `bundler`.
  mkdirSync(join(dir, "generated", "prisma"), { recursive: true });
  writeFileSync(join(dir, "generated", "prisma", "client.ts"), `import "./internal/class";\nexport class PrismaClient {}\n`);
  writeFileSync(join(dir, "generated", "prisma", "enums.ts"), `export {};\n`);
  writeFileSync(
    join(dir, "needs-client.ts"),
    `import { PrismaClient } from "./generated/prisma/client.ts";\nexport default PrismaClient;\n`,
  );
});

afterAll(async () => {
  await resetFixture(admin);
  await admin.$disconnect();
  if (dir !== "") rmSync(dir, { recursive: true, force: true });
});

describe.skipIf(BACKEND !== "sqlite")("fieldseal-prisma-backfill", () => {
  it("runs init and encrypt from a .ts configuration module, with --config", async () => {
    await emptyLedger(admin);
    await dropStateTables(admin);
    await plantLedger(admin, [
      { seq: 1n, orgId: 7, legacyTag: "one" },
      { seq: 2n, orgId: 8, legacyTag: "two" },
    ]);
    const config = join(dir, "fieldseal.backfill.ts");
    const init = bin(["--config", config, "init"]);
    expect(init.err).toBe("");
    expect(init.code).toBe(0);
    expect(init.out).toContain("Created fieldseal_backfill_runs, fieldseal_backfill_failures, fieldseal_backfill_columns.");

    const run = bin([
      "encrypt", "Ledger", "--config", config, "--source", "tag=legacyTag", "--acknowledge-preexisting-backups",
      "--rows-per-second", "100000", "--sqlite-yield", "0.1",
    ]);
    expect(run.err).toBe("");
    expect(run.code).toBe(0);
    expect(run.out).toContain("job encrypt, new, table ledger_rows");
    const report = JSON.parse(run.out.trim().split("\n").at(-1)!) as Record<string, unknown>;
    expect(report).toMatchObject({ status: "complete", values_written: 2, rows_scanned: 2 });

    const again = bin(["encrypt", "Ledger", "--config", config, "--source", "tag=legacyTag"]);
    // The table holds rows and no acknowledgement was given: refused with text 1.
    expect(again.code).toBe(1);
    expect(again.out).toContain("This table already holds data.");
    await emptyLedger(admin);
    await dropStateTables(admin);
  });

  it("defaults --config to ./fieldseal.backfill.ts, and says so when there is none", () => {
    const r = bin(["init"], dir === "" ? PACKAGE : join(dir, "generated"));
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/no configuration module at .*fieldseal\.backfill\.ts/);
    const here = bin(["init"], dir);
    // The default names the file in the working directory: it is found, and it runs.
    expect(here.err).toBe("");
    expect(here.code).toBe(0);
  });

  it("prints the second-client recipe when the generated client's own import cannot be found", () => {
    const r = bin(["--config", join(dir, "needs-client.ts"), "init"]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("Cannot find module");
    expect(r.err).toContain('importFileExtension = "ts"');
    expect(r.err).toContain("second client");
  });

  it("refuses a module that does not export a definition, an unknown subcommand and the jobs not built", () => {
    writeFileSync(join(dir, "plain.ts"), `export default 1;\n`);
    expect(bin(["--config", join(dir, "plain.ts"), "init"]).err).toMatch(/does not export a backfill definition/);
    const unknown = bin(["frobnicate"]);
    expect(unknown.code).toBe(2);
    expect(unknown.err).toContain("unknown subcommand");
    const help = bin(["--help"]);
    expect(help.code).toBe(0);
    expect(help.out).toContain("rotate and clear are not built yet");
    const clear = bin(["--config", join(dir, "fieldseal.backfill.ts"), "clear", "Ledger"]);
    expect(clear.code).toBe(1);
    expect(clear.err).toContain("`clear` is not built yet");
    expect(bin(["encrypt", "Ledger", "--frobnicate"]).code).toBe(2);
  });

  it("#420, BF-16: a legacy value the client cannot read reaches neither stdout nor stderr, in encrypt or verify", async () => {
    // Prisma's errors for these values quote them (`got string: …`, `Cannot convert … to a BigInt`), and the bin
    // prints any error nobody anticipated with its stack. Before #420 the run ended on one, and printed it.
    const SECRET = "bin-unreadable-legacy-61f0";
    await dropStateTables(admin);
    await admin.$executeRawUnsafe(`DELETE FROM "verified_rows"`);
    for (const id of [1, 2, 3]) {
      await admin.$executeRawUnsafe(`INSERT INTO "verified_rows" ("id", "legacy_count") VALUES (?, ?)`, id, id * 1000);
    }
    await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_count" = ? WHERE "id" = 2`, SECRET);
    await admin.$executeRawUnsafe(`UPDATE "verified_rows" SET "legacy_count" = CAST(? AS BLOB) WHERE "id" = 3`, SECRET);
    const config = join(dir, "fieldseal.backfill.ts");
    expect(bin(["--config", config, "init"]).code).toBe(0);
    const runs = [
      bin([
        "encrypt", "Verified", "--config", config, "--source", "count=legacyCount", "--acknowledge-preexisting-backups",
        "--rows-per-second", "100000", "--sqlite-yield", "0.1",
      ]),
      bin(["verify", "Verified", "--config", config, "--source", "count=legacyCount", "--sample", "100"]),
    ];
    for (const r of runs) {
      for (const stream of [r.out, r.err]) {
        expect(stream).not.toContain(SECRET);
        expect(stream.toLowerCase()).not.toContain(Buffer.from(SECRET).toString("hex"));
      }
      expect(r.err).not.toMatch(/\n\s+at /); // no stack: nothing escaped as an unexpected error
    }
    expect(runs[0]!.code).toBe(0);
    const report = JSON.parse(runs[0]!.out.trim().split("\n").at(-1)!) as Record<string, unknown>;
    expect(report).toMatchObject({ status: "complete", values_written: 1, values_failed: 2, failures_by_code: { RENDERING_REFUSED: 2 } });
    // Row 1 is the only one converted; the census counts it, and the sample has nothing to compare it against wrongly.
    expect(runs[1]!.code).toBe(0);
    await admin.$executeRawUnsafe(`DELETE FROM "verified_rows"`);
    await dropStateTables(admin);
  });
});
