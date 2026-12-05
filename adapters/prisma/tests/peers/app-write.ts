// The application, in another process: one write of one row through the fieldseal extension (BF-07 on SQLite).
// usage: node app-write.ts SEQ VALUE   (the Ledger's `tag`, which is encrypted and not tenant-bound)
import { loose, makeClient } from "../helpers.ts";

const [seq, value] = process.argv.slice(2);
const { base, prisma } = makeClient({ readMode: "permissive" });
// Connected and warm before "start", so that the write itself is what waits.
await base.$connect();
await loose(prisma)["ledger"]!["count"]!();
process.stdout.write("start\n");
const t0 = performance.now();
await loose(prisma)["ledger"]!["update"]!({ where: { seq: BigInt(seq!) }, data: { tag: value } });
process.stdout.write(`done ${String(Math.round(performance.now() - t0))}\n`);
await base.$disconnect();
