// The application, in another process: one write of one Rebuild row through the fieldseal extension, under the live
// declarations, so that it derives both of email's indexes (BF-38 on SQLite).
// usage: node app-write-rebuild.ts ID VALUE
import { loose, makeClient } from "../helpers.ts";

const [id, value] = process.argv.slice(2);
const { base, prisma } = makeClient({ readMode: "permissive" });
// Connected and warm before "start", so that the write itself is what waits.
await base.$connect();
await loose(prisma)["rebuild"]!["count"]!();
process.stdout.write("start\n");
const t0 = performance.now();
await loose(prisma)["rebuild"]!["update"]!({ where: { id }, data: { email: value } });
process.stdout.write(`done ${String(Math.round(performance.now() - t0))}\n`);
await base.$disconnect();
