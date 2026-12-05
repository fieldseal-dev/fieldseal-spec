/**
 * A second process on a SQLite file (tests/peers/sqlite-peer.mjs), spawned by a
 * test: the lock tests of docs/13 §10.5 and the BF-58 / BF-64 probe.
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PEER = join(dirname(fileURLToPath(import.meta.url)), "peers", "sqlite-peer.mjs");
const PACKAGE = join(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURE_DB = join(dirname(fileURLToPath(import.meta.url)), "fixture", "fixture.db");

export class Peer {
  readonly lines: string[] = [];
  readonly #child: ChildProcessWithoutNullStreams;
  readonly #waiters: { want: (l: string) => boolean; resolve: (l: string) => void }[] = [];
  readonly exited: Promise<number | null>;
  stderr = "";

  /** `options` for the SQLite peer, or the argv of another script (run with `cwd` the package, type stripping on). */
  constructor(options: Record<string, unknown> | { script: string; args: string[] }) {
    const other = "script" in options && typeof options["script"] === "string";
    this.#child = other
      ? spawn(process.execPath, ["--no-warnings=ExperimentalWarning", options["script"] as string, ...(options["args"] as string[])], {
          stdio: ["pipe", "pipe", "pipe"],
          cwd: PACKAGE,
          env: { ...process.env, FIELDSEAL_TEST_DB: "sqlite" },
        })
      : spawn(process.execPath, [PEER, JSON.stringify(options)], { stdio: ["pipe", "pipe", "pipe"] });
    let buffer = "";
    this.#child.stdout.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      for (let at = buffer.indexOf("\n"); at >= 0; at = buffer.indexOf("\n")) {
        const line = buffer.slice(0, at);
        buffer = buffer.slice(at + 1);
        this.lines.push(line);
        for (const w of [...this.#waiters]) {
          if (w.want(line)) {
            this.#waiters.splice(this.#waiters.indexOf(w), 1);
            w.resolve(line);
          }
        }
      }
    });
    this.#child.stderr.on("data", (c: Buffer) => void (this.stderr += c.toString("utf8")));
    this.exited = new Promise((resolve) => this.#child.on("close", resolve));
  }

  /** The first line, past or future, that starts with `prefix`. */
  async line(prefix: string, timeoutMs = 20_000): Promise<string> {
    const seen = this.lines.find((l) => l.startsWith(prefix));
    if (seen !== undefined) return seen;
    return await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`peer printed no "${prefix}" line in ${String(timeoutMs)} ms: ${this.lines.join(" | ")} ${this.stderr}`)),
        timeoutMs,
      );
      this.#waiters.push({
        want: (l) => l.startsWith(prefix),
        resolve: (l) => {
          clearTimeout(timer);
          resolve(l);
        },
      });
    });
  }

  /** A probe's stop line; the last line is then its JSON. */
  async stop(): Promise<{ waits: number[]; errors: string[] }> {
    this.#child.stdin.write("stop\n");
    await this.exited;
    return JSON.parse(this.lines.at(-1)!) as { waits: number[]; errors: string[] };
  }

  kill(): void {
    this.#child.kill("SIGKILL");
  }
}

/** A fresh copy of the fixture database, in a directory of its own, in the given journal mode. */
export function freshDatabase(journal: "delete" | "wal"): { path: string; url: string; remove: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "fs-lock-"));
  const path = join(dir, "db.sqlite");
  copyFileSync(FIXTURE_DB, path);
  const Database = createRequire(import.meta.url)("better-sqlite3") as new (p: string) => {
    pragma(s: string): unknown;
    prepare(s: string): { all(): { name: string }[] };
    exec(s: string): unknown;
    close(): void;
  };
  const db = new Database(path);
  // A clean copy: the shared fixture is whatever the last test file left, and the tests here plant their own rows
  // (`seq` 1..N). Every table is emptied and the backfill state tables are dropped, so that `init` creates them.
  const tables = db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).all();
  for (const { name } of tables) {
    const quoted = `"${name.replaceAll('"', '""')}"`;
    db.exec(name.startsWith("fieldseal_backfill_") ? `DROP TABLE ${quoted}` : `DELETE FROM ${quoted}`);
  }
  db.pragma(`journal_mode = ${journal}`);
  db.close();
  return { path, url: `file:${path}`, remove: () => rmSync(dir, { recursive: true, force: true }) };
}

/** The application writing one row through the extension, from another process (tests/peers/app-write.ts). */
export function appWrite(seq: number, value: string): Peer {
  return new Peer({ script: join(PACKAGE, "tests", "peers", "app-write.ts"), args: [String(seq), value] });
}

/** The same, for one `Rebuild` row's `email` under the live declarations (BF-38). */
export function appWriteRebuild(id: string, value: string): Peer {
  return new Peer({ script: join(PACKAGE, "tests", "peers", "app-write-rebuild.ts"), args: [id, value] });
}

export const realSleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

/**
 * A configuration module for the bin over the fixture database, as a user writes one (docs/13 §10.2). Its keys are
 * not the suite's: what a process started through it writes is not read back by the tests.
 */
export function writeBinConfig(dir: string, options: { readyFile?: string } = {}): string {
  const path = join(dir, "fieldseal.backfill.ts");
  // A readiness signal for the parent: the file is written, synchronously, just before this process runs its run-row
  // insert. better-sqlite3 then waits in its busy handler (synchronously, so the process cannot say so itself), which
  // is the state the parent needs this process to be in.
  const ready =
    options.readyFile === undefined
      ? ""
      : `import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
{
  const proto = createRequire(import.meta.url)("better-sqlite3").prototype;
  const prepare = proto.prepare;
  proto.prepare = function (sql) {
    const stmt = prepare.call(this, sql);
    if (!/^\\s*INSERT INTO "?fieldseal_backfill_runs/i.test(sql)) return stmt;
    for (const method of ["run", "get", "all", "iterate"]) {
      const original = stmt[method].bind(stmt);
      stmt[method] = (...args) => {
        writeFileSync(${JSON.stringify(options.readyFile)}, "ready");
        return original(...args);
      };
    }
    return stmt;
  };
}
`;
  const url = (...parts: string[]): string => pathToFileURL(join(PACKAGE, ...parts)).href;
  writeFileSync(
    path,
    `import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { StaticKeyProvider, SUITE_FF01 } from "@fieldseal/core";

import { defineBackfill } from "${url("src", "backfill", "index.ts")}";
import { PrismaClient } from "${url("tests", "fixture", "generated", "prisma", "client.ts")}";
import { fieldsealFieldMap } from "${url("tests", "fixture", "generated", "fieldseal-map.ts")}";
${ready}
export default defineBackfill(() => ({
  prisma: new PrismaClient({ adapter: new PrismaBetterSqlite3({ url: ${JSON.stringify(`file:${FIXTURE_DB}`)} }) }),
  extension: {
    fieldMap: fieldsealFieldMap,
    keyProvider: new StaticKeyProvider({ dek: Buffer.alloc(32, 1), indexKey: Buffer.alloc(32, 2), keyId: Buffer.alloc(16, 3) }),
    allowedSuites: [SUITE_FF01],
    writeSuite: SUITE_FF01,
    armProvisionalSuites: true,
    readMode: "permissive",
    unindexableOverride: [
      { model: "Person", field: "legalName", reason: "fixture", approvedBy: "tests", date: "2026-12-02" },
    ],
    onWarning: () => {},
  },
}));
`,
  );
  return path;
}

/** The bin as a process of its own, started now and finished later. */
export function spawnBin(args: string[], cwd: string): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--no-warnings=ExperimentalWarning", join(PACKAGE, "src", "backfill", "bin.ts"), ...args], {
      cwd,
      env: { ...process.env, FIELDSEAL_TEST_DB: "sqlite" },
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (c: Buffer) => void (out += c.toString("utf8")));
    child.stderr.on("data", (c: Buffer) => void (err += c.toString("utf8")));
    child.on("close", (code) => resolve({ code, out, err }));
  });
}
