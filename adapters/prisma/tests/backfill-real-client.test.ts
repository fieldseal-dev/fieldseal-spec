/**
 * A configuration module that imports a real generated Prisma client, through
 * the bin (docs/13 §10.2, §10.5).
 *
 * The `prisma-client` generator writes its relative imports with an extension
 * taken from the nearest tsconfig.json, or from `importFileExtension`, and a
 * `.ts` module loads through Node's type stripping only if every relative
 * import it reaches names its `.ts` file. Two clients are generated here by the
 * installed `prisma` CLI, in directories of their own:
 *
 *  - the route §10.2 documents, `importFileExtension = "ts"` and
 *    `moduleFormat = "esm"`, which the bin loads, and through which `init` and
 *    `encrypt` run and convert real rows;
 *  - one generated under `moduleResolution: "bundler"`, which writes
 *    extensionless imports, which the bin cannot load, and for which it prints
 *    the second-client recipe. That checks the heuristic against real output.
 *
 * Needs `npm run build` first (the configuration module imports
 * `@fieldseal/prisma/backfill`, which is the built package, and the generator is
 * the built `dist/generator/bin.js`), as generator.test.ts does. SQLite only.
 * Slow: each `prisma generate` is a few seconds.
 */

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { BACKEND } from "./helpers.ts";

const PACKAGE = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(PACKAGE, "src", "backfill", "bin.ts");
const GENERATOR = join(PACKAGE, "dist", "generator", "bin.js");
const PRISMA = join(PACKAGE, "node_modules", "prisma", "build", "index.js");

const dirs: string[] = [];

function generate(dir: string, schema: string): void {
  writeFileSync(join(dir, "schema.prisma"), schema, "utf8");
  writeFileSync(
    join(dir, "prisma.config.ts"),
    `import { defineConfig } from "prisma/config";\nexport default defineConfig({ schema: "schema.prisma" });\n`,
    "utf8",
  );
  const r = spawnSync(process.execPath, [PRISMA, "generate"], { cwd: dir, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`prisma generate failed\n${r.stdout}${r.stderr}`);
}

function shim(dir: string): string {
  const sh = join(dir, "fieldseal-gen");
  writeFileSync(sh, `#!/bin/sh\nexec node "${GENERATOR}" "$@"\n`, "utf8");
  chmodSync(sh, 0o755);
  return sh;
}

const MODEL = `
datasource db {
  provider = "sqlite"
}

/// @fieldseal(table_uuid: "018f3c2e-0000-7000-8000-0000000000a1")
model Account {
  id          Int     @id
  /// @fieldseal(encrypted, column_uuid: "018f3c2e-0000-7000-8000-0000000000a2")
  email       Bytes?
  /// @fieldseal(index: "email", index_id: "exact", suite_id: "0xFF01", idf: "hmac-sha512",
  ///            normalize: "nfc-casefold-v1", truncate_bits: 15, projected_population: 100000)
  emailBidx   Bytes?
  legacyEmail String? @map("legacy_email")
}
`;

const KEYS = `new StaticKeyProvider({ dek: Buffer.alloc(32, 1), indexKey: Buffer.alloc(32, 2), keyId: Buffer.alloc(16, 3) })`;

function bin(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, ["--no-warnings=ExperimentalWarning", BIN, ...args], { cwd, encoding: "utf8" });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

describe.skipIf(BACKEND !== "sqlite")("a real generated client, through the bin (docs/13 §10.2, §10.5)", () => {
  let good = "";
  let bundler = "";

  beforeAll(() => {
    expect(existsSync(GENERATOR), "run `npm run build` first: the generator under test is dist/generator/bin.js").toBe(true);
    // Inside the package, so that bare imports resolve from its node_modules; `.tmp-gen-*` is gitignored.
    good = mkdtempSync(join(PACKAGE, ".tmp-gen-real-"));
    bundler = mkdtempSync(join(PACKAGE, ".tmp-gen-bundler-"));
    dirs.push(good, bundler);

    generate(
      good,
      `generator client {
  provider            = "prisma-client"
  output              = "./generated/prisma"
  importFileExtension = "ts"
  moduleFormat        = "esm"
}

generator fieldseal {
  provider   = "${shim(good)}"
  output     = "./generated"
  importPath = "@fieldseal/prisma"
}
${MODEL}`,
    );

    // Under `bundler` the generator writes extensionless imports (docs/13 §10.2).
    mkdirSync(bundler, { recursive: true });
    writeFileSync(
      join(bundler, "tsconfig.json"),
      JSON.stringify({ compilerOptions: { module: "esnext", moduleResolution: "bundler", target: "es2022", strict: true } }),
    );
    generate(
      bundler,
      `generator client {
  provider = "prisma-client"
  output   = "./generated/prisma"
}
${MODEL}`,
    );
  }, 120_000);

  afterAll(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  });

  function config(dir: string, db: string): string {
    const path = join(dir, "fieldseal.backfill.ts");
    writeFileSync(
      path,
      `import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { StaticKeyProvider, SUITE_FF01 } from "@fieldseal/core";

import { defineBackfill } from "@fieldseal/prisma/backfill";
import { PrismaClient } from "./generated/prisma/client.ts";
import { fieldsealFieldMap } from "./generated/fieldseal-map.ts";

export default defineBackfill(({ job }) => ({
  prisma: new PrismaClient({ adapter: new PrismaBetterSqlite3({ url: ${JSON.stringify(`file:${db}`)} }) }),
  extension: {
    fieldMap: fieldsealFieldMap,
    keyProvider: ${KEYS},
    allowedSuites: [SUITE_FF01],
    writeSuite: SUITE_FF01,
    armProvisionalSuites: true,
    readMode: job === "verify" ? "readonly" : "permissive",
    onWarning: () => {},
  },
}));
`,
    );
    return path;
  }

  it("the client generated with importFileExtension = \"ts\" loads, and init and encrypt convert real rows", async () => {
    const generated = readFileSync(join(good, "generated", "prisma", "client.ts"), "utf8");
    expect(generated).toMatch(/from "\.\/internal\/class\.ts"/);

    const db = join(good, "accounts.db");
    const Database = createRequire(import.meta.url)("better-sqlite3") as new (p: string) => {
      exec(s: string): void;
      prepare(s: string): { all(): Record<string, unknown>[] };
      close(): void;
    };
    const raw = new Database(db);
    raw.exec(`CREATE TABLE "Account" ("id" INTEGER PRIMARY KEY, "email" BLOB, "emailBidx" BLOB, "legacy_email" TEXT)`);
    raw.exec(
      `INSERT INTO "Account" ("id", "legacy_email") VALUES (1, 'one@example.com'), (2, 'two@example.com'), (3, NULL), (4, 'four@example.com')`,
    );
    raw.close();

    const path = config(good, db);
    const init = bin(["--config", path, "init"], good);
    expect(init.err).toBe("");
    expect(init.code).toBe(0);
    expect(init.out).toContain("Created fieldseal_backfill_runs");

    const run = bin(
      ["--config", path, "encrypt", "Account", "--source", "email=legacyEmail", "--acknowledge-preexisting-backups",
       "--rows-per-second", "100000", "--sqlite-yield", "0.1"],
      good,
    );
    expect(run.err).toBe("");
    expect(run.code).toBe(0);
    const report = JSON.parse(run.out.trim().split("\n").at(-1)!) as Record<string, unknown>;
    expect(report).toMatchObject({ status: "complete", rows_scanned: 4, values_written: 3, values_null: 1, values_failed: 0 });

    // The rows converted: an envelope and an index value where there was a legacy value, through the real client.
    const check = new Database(db);
    const rows = check.prepare(`SELECT "id", length("email") AS n, "emailBidx" IS NOT NULL AS indexed FROM "Account" ORDER BY "id"`).all();
    check.close();
    expect(rows.map((r) => Number(r["n"]) > 40)).toEqual([true, true, false, true]);
    expect(rows.map((r) => Number(r["indexed"]) === 1)).toEqual([true, true, false, true]);

    // And they read back through the extension, from the same generated client.
    const { PrismaClient } = (await import(pathToFileURL(join(good, "generated", "prisma", "client.ts")).href)) as {
      PrismaClient: new (o: unknown) => { $extends(e: unknown): any; $disconnect(): Promise<void> };
    };
    const { fieldsealFieldMap } = (await import(pathToFileURL(join(good, "generated", "fieldseal-map.ts")).href)) as {
      fieldsealFieldMap: never;
    };
    const { PrismaBetterSqlite3 } = await import("@prisma/adapter-better-sqlite3");
    const { StaticKeyProvider, SUITE_FF01 } = await import("@fieldseal/core");
    const { fieldsealExtension } = await import("../src/index.ts");
    const base = new PrismaClient({ adapter: new PrismaBetterSqlite3({ url: `file:${db}` }) });
    const app = base.$extends(
      fieldsealExtension({
        fieldMap: fieldsealFieldMap,
        keyProvider: new StaticKeyProvider({ dek: Buffer.alloc(32, 1), indexKey: Buffer.alloc(32, 2), keyId: Buffer.alloc(16, 3) }),
        allowedSuites: [SUITE_FF01],
        writeSuite: SUITE_FF01,
        armProvisionalSuites: true,
        onWarning: () => {},
      }),
    );
    try {
      expect(await app.account.findUnique({ where: { id: 2 } })).toMatchObject({ email: "two@example.com" });
      expect(await app.account.findMany({ where: { email: "four@example.com" } })).toHaveLength(1);
    } finally {
      await base.$disconnect();
    }
  }, 120_000);

  it("a client generated under moduleResolution bundler writes extensionless imports, and the bin prints the second-client recipe", () => {
    const generated = readFileSync(join(bundler, "generated", "prisma", "client.ts"), "utf8");
    // Real output, not a stand-in: the import the bin cannot load.
    expect(generated).toMatch(/from "\.\/internal\/class"/);
    expect(generated).not.toMatch(/from "\.\/internal\/class\.ts"/);

    const path = config(bundler, join(bundler, "none.db"));
    const r = bin(["--config", path, "init"], bundler);
    expect(r.code).toBe(1);
    expect(r.err).toContain("Cannot find module");
    // The recipe, from docs/13 §10.2: the second generator block, and where to import from.
    expect(r.err).toContain("generator backfillClient");
    expect(r.err).toContain('importFileExtension = "ts"');
    expect(r.err).toContain('moduleFormat        = "esm"');
    expect(r.err).toContain("second client");
    // The bin did not run anything: no stack trace.
    expect(r.err).not.toMatch(/\n\s+at /);
  }, 60_000);
});
