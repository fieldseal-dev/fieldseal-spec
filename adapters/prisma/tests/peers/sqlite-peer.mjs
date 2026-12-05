// A second process on a SQLite file, for the backfill's lock tests (docs/13 §10.4, §10.5).
//
// SQLite's write lock is the whole database, and a writer in another process waits in its busy
// handler. Neither direction can be tested from one process: better-sqlite3 waits synchronously,
// so a second connection in the test's own process would stop the event loop the first needs.
//
// usage: node sqlite-peer.mjs '<json>'. One of
//   { mode: "hold",  db, journal, holdMs, sql }          BEGIN IMMEDIATE, the statement, a hold, COMMIT
//   { mode: "write", db, journal, timeout, sql }         one write, with its own busy timeout
//   { mode: "probe", db, timeout, sql, everyMs }         a write every `everyMs`, until a line on stdin
// It prints one line per event ("locked", "committed", "start", "done <ms>", "error <code> <ms>",
// and for a probe a JSON object last) and exits 0.
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const Database = createRequire(import.meta.url)("better-sqlite3");
const opts = JSON.parse(process.argv[2]);
const now = () => performance.now();
const say = (line) => process.stdout.write(`${line}\n`);

function open(timeout) {
  const db = new Database(opts.db, { timeout: timeout ?? 5000 });
  if (opts.journal) db.pragma(`journal_mode = ${opts.journal}`);
  return db;
}

if (opts.mode === "hold") {
  const db = open(5000);
  db.exec("BEGIN IMMEDIATE");
  db.exec(opts.sql);
  say("locked");
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, opts.holdMs);
  db.exec("COMMIT");
  say("committed");
  db.close();
} else if (opts.mode === "write") {
  const db = open(opts.timeout);
  say("start");
  const t0 = now();
  try {
    db.exec(opts.sql);
    say(`done ${Math.round(now() - t0)}`);
  } catch (e) {
    say(`error ${e.code} ${Math.round(now() - t0)}`);
  }
  db.close();
} else if (opts.mode === "probe") {
  const db = open(opts.timeout);
  const waits = [];
  const errors = [];
  let stop = false;
  createInterface({ input: process.stdin }).on("line", () => {
    stop = true;
  });
  say("start");
  while (!stop) {
    const t0 = now();
    try {
      db.exec(opts.sql);
      waits.push(now() - t0);
    } catch (e) {
      errors.push(String(e.code));
    }
    await new Promise((r) => setTimeout(r, opts.everyMs));
  }
  say(JSON.stringify({ waits, errors }));
  db.close();
  process.exit(0);
} else {
  throw new Error(`unknown mode ${opts.mode}`);
}
