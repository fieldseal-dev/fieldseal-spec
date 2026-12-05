/**
 * The two things the backfill takes from `node:crypto`: a SHA-256 and a random
 * UUID.
 *
 * The one module under `src/` that imports `node:crypto`, and it holds nothing
 * else. `tools/backfill/PROCEDURE.md` §4 calls the configuration hash a change
 * detector over public configuration, not cryptographic code in AD-1's sense
 * (spec §11.3). The run id is minted here too, so that this is the only file
 * under the exclusion (docs/13 §10.2, the AD-1 paragraph, and §10.3). CI's
 * AD-1 grep skips this file by name and checks that it stays this small.
 */

import { createHash, randomUUID } from "node:crypto";

export function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function newRunId(): string {
  return randomUUID();
}
