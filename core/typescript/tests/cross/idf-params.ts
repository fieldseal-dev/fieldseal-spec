import type { Argon2Params } from "../../src/blindindex.ts";

/**
 * The Argon2id cost an index case states, from its declaration's `idf_params`
 * and nowhere else (docs/08 §4.7, #582).
 *
 * The cost changes the derived bytes (spec §7.3), so a case that does not state
 * it is refused, never derived under this core's default. Shared by the consumer
 * and the producer: a producer that read past it would write a document that
 * states one cost and carries an index derived under another. The values
 * themselves are checked where the core validates the declaration, as for every
 * other member.
 */
export function argon2Of(caseId: string, declaration: { idf: string; idf_params?: unknown }): Argon2Params | undefined {
  const { idf, idf_params: params } = declaration;
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    throw new Error(`${caseId}: declaration.idf_params is not an object (docs/08 §4.7)`);
  }
  const want = idf === "argon2id" ? ["memory_kib", "time_cost"] : [];
  const got = Object.keys(params).sort();
  if (got.join() !== want.join()) {
    throw new Error(`${caseId}: ${idf} takes idf_params [${want.join(", ")}], not [${got.join(", ")}] (docs/08 §4.7)`);
  }
  if (idf !== "argon2id") return undefined;
  const { time_cost, memory_kib } = params as { time_cost: number; memory_kib: number };
  return { timeCost: time_cost, memoryKib: memory_kib };
}
