/**
 * Cross-implementation producer (docs/08 §4.7, docs/14 §3).
 *
 * Encrypts every case in vectors/cross/corpus.json through the REAL
 * production path -- runtime CSPRNG, no test-mode injection; nothing from
 * src/testing is imported here -- resolving key_ref against
 * vectors/keys/test-keys.json. The output differs on every run and is a CI
 * artifact, never committed.
 *
 * Usage: node tests/cross/produce.ts --out <file> [--corpus <file>]
 *
 * `--corpus` is for `tests/cross.test.ts`, which gives it a case the shared corpus
 * does not hold. CI passes none.
 */

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Fieldseal } from "../../src/api.ts";
import type { IndexDeclaration } from "../../src/blindindex.ts";
import type { FieldContext } from "../../src/context.ts";
import { StaticKeyProvider } from "../../src/keyprovider.ts";
import { argon2Of } from "./idf-params.ts";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const VECTORS = join(REPO, "vectors");

function hex(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "hex"));
}

interface KeyEntry {
  suite_id: string;
  key_id: string;
  tenant_dek: string;
  tenant_index_key: string;
}

/**
 * One index case's inputs, as `cross/corpus.json` gives them.
 *
 * The `declaration` block travels with the case because a cross producer
 * derives through a **constructed client**, not through primitives: spec §7.4's
 * truncation band and §7.6's cardinality gate run at construction, so a
 * consumer that cannot rebuild the declaration cannot build the client that
 * re-derives the value. `projected_population` and `on_unindexable` affect no
 * derived byte and gate construction absolutely.
 */
interface IndexCase {
  case: string;
  key_ref: string;
  declaration: {
    index_id: string;
    /** The index's declared suite, string form (docs/08 §3). Required since cross/v3 (spec §7.2, #213). */
    suite_id: string;
    idf: string;
    /** `time_cost` and `memory_kib` under `argon2id`, empty under `hmac-sha512` (docs/08 §4.7). */
    idf_params: Record<string, unknown>;
    normalize: string;
    truncate_bits: number;
    projected_population: number;
    on_unindexable: string;
    unindexable_override?: { reason: string; approved_by: string; date: string };
  };
  context: Record<string, string | null>;
  value_text?: string;
  value_bytes?: string;
  value_marker?: boolean;
}

/**
 * The operand a case derives from.
 *
 * Exactly one of `value_text` / `value_bytes` / `value_marker` is present per
 * docs/08 §4.7. A case violating that gets a named error rather than a
 * non-null assertion's confusing one -- and the corpus is generated, so the
 * violation this guards against is a *generator* change, which is exactly the
 * kind that should say what it broke. Mirrors `consume.ts`'s helper: the two
 * sides of one contract should read the same (raised in the #103 review).
 */
function valueOf(c: IndexCase): string | Uint8Array {
  if (c.value_text !== undefined) return c.value_text;
  if (c.value_bytes !== undefined) return hex(c.value_bytes);
  throw new Error(`${c.case}: no value_text, value_bytes or value_marker (docs/08 §4.7)`);
}

/**
 * The declared suite of an index case, read from the case itself.
 *
 * Required, and never substituted: not the key's suite, not this client's write
 * suite, not a default (docs/08 §4.7, spec §7.2, #213). A corpus case without it
 * is malformed and stops the producer by name, rather than building a
 * declaration that the core would then refuse for a less useful reason.
 */
function declaredSuiteOf(c: IndexCase): number {
  const s = c.declaration.suite_id as unknown;
  if (typeof s !== "string" || !/^0x[0-9A-F]{4}$/.test(s)) {
    throw new Error(`${c.case}: declaration.suite_id must be a 0xXXXX suite id (cross/v3, docs/08 §4.7); got ${JSON.stringify(s)}`);
  }
  return parseInt(s.slice(2), 16);
}

/** The corpus's declaration, as the core's registry wants it. */
function declOf(c: IndexCase): IndexDeclaration {
  const d = c.declaration;
  const argon2 = argon2Of(c.case, d);
  return {
    tableUuid: hex(c.context.table_uuid!),
    columnUuid: hex(c.context.column_uuid!),
    indexId: d.index_id,
    suiteId: declaredSuiteOf(c),
    idf: d.idf as IndexDeclaration["idf"],
    ...(argon2 !== undefined ? { argon2 } : {}),
    normalize: d.normalize as IndexDeclaration["normalize"],
    truncateBits: d.truncate_bits,
    projectedPopulation: d.projected_population,
    onUnindexable: d.on_unindexable as NonNullable<IndexDeclaration["onUnindexable"]>,
    ...(d.unindexable_override !== undefined
      ? {
          unindexableOverride: {
            reason: d.unindexable_override.reason,
            approvedBy: d.unindexable_override.approved_by,
            date: d.unindexable_override.date,
          },
        }
      : {}),
  };
}

function clientFor(k: KeyEntry, indexes: IndexDeclaration[] = []): Fieldseal {
  const suiteId = parseInt(k.suite_id.slice(2), 16);
  return new Fieldseal(
    {
      keyProvider: new StaticKeyProvider({ dek: hex(k.tenant_dek), keyId: hex(k.key_id), indexKey: hex(k.tenant_index_key) }),
      allowedSuites: [suiteId],
      writeSuite: suiteId,
      indexes,
      onWarning: () => {},
    },
    // Spec §4.8: writing under a provisional suite is armed deliberately.
    { armProvisionalSuites: true },
  );
}

function ctxFrom(c: Record<string, string | null>): FieldContext {
  return {
    tableUuid: hex(c.table_uuid!),
    columnUuid: hex(c.column_uuid!),
    tenantId: c.tenant_id === null ? null : hex(c.tenant_id!),
    rowId: c.row_id === null ? null : hex(c.row_id!),
    purpose: c.purpose!,
  };
}

function commit(): string {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO, encoding: "utf-8" }).trim();
  } catch {
    return "unknown";
  }
}

const outFlag = process.argv.indexOf("--out");
if (outFlag === -1 || process.argv[outFlag + 1] === undefined) {
  console.error("usage: produce.ts --out <file> [--corpus <file>]");
  process.exit(2);
}
const outPath = process.argv[outFlag + 1]!;
const corpusFlag = process.argv.indexOf("--corpus");
const corpusPath = corpusFlag === -1 ? join(VECTORS, "cross", "corpus.json") : process.argv[corpusFlag + 1]!;

const corpus = JSON.parse(readFileSync(corpusPath, "utf-8")) as {
  suite_id: string;
  cases: { case: string; key_ref: string; context: Record<string, string | null>; plaintext: string }[];
  index_cases?: IndexCase[];
};
const keys = (JSON.parse(readFileSync(join(VECTORS, "keys", "test-keys.json"), "utf-8")) as { keys: Record<string, KeyEntry> }).keys;
const indexCases = corpus.index_cases ?? [];

// One client per key_ref, carrying every declaration that ref's index cases
// need. Deduplicated on the registry's own key (table + column + index_id) --
// the corpus asserts that two cases sharing one key share one declaration, so
// a duplicate here is the same object and a *conflict* would have failed
// generation rather than construction.
const declsFor = (ref: string): IndexDeclaration[] => {
  const seen = new Map<string, IndexDeclaration>();
  for (const c of indexCases.filter((x) => x.key_ref === ref)) {
    seen.set(`${c.context.table_uuid!}/${c.context.column_uuid!}/${c.declaration.index_id}`, declOf(c));
  }
  return [...seen.values()];
};
const clients = new Map(Object.entries(keys).map(([ref, k]) => [ref, clientFor(k, declsFor(ref))]));

const pkg = JSON.parse(readFileSync(join(REPO, "core", "typescript", "package.json"), "utf-8")) as { version: string };
const doc = {
  schema: indexCases.length > 0 ? "fieldseal-vectors/cross/v3" : "fieldseal-vectors/cross/v1",
  producer: {
    implementation: "typescript",
    version: pkg.version,
    commit: commit(),
    produced_at: new Date().toISOString().replace(/\.\d{3}Z$/, "+00:00"),
  },
  suite_id: corpus.suite_id,
  index_cases: indexCases.map((c) => {
    const client = clients.get(c.key_ref)!;
    const ctx = ctxFrom(c.context);
    // The marker is a derivation with no plaintext: a bucketed column's
    // reserved index value, which an adapter derives for every value the
    // normalizer refuses. It goes through its own operation, not `blindIndex`.
    const index = c.value_marker === true
      ? client.unindexableMarker(ctx)
      : // Text as text, never its encoding (spec §7.1 / G16 part A): a
        // producer that encoded first would have collapsed two distinct values
        // into one before the core saw them, which is the false match the text
        // path exists to prevent. `value_bytes` is only for an `identity`
        // column, where the bytes *are* the value.
        client.blindIndex(valueOf(c), ctx);
    return {
      id: `cross/typescript/index/${c.case}`,
      key_ref: c.key_ref,
      declaration: c.declaration,
      context: c.context,
      ...(c.value_text !== undefined ? { value_text: c.value_text } : {}),
      ...(c.value_bytes !== undefined ? { value_bytes: c.value_bytes } : {}),
      ...(c.value_marker === true ? { value_marker: true } : {}),
      index: Buffer.from(index).toString("hex"),
    };
  }),
  cases: corpus.cases.map((c) => ({
    id: `cross/typescript/${c.case}`,
    key_ref: c.key_ref,
    context: c.context,
    plaintext: c.plaintext,
    envelope: Buffer.from(clients.get(c.key_ref)!.encrypt(hex(c.plaintext), ctxFrom(c.context))).toString("hex"),
  })),
};

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(doc, null, 1) + "\n");
console.error(
  `wrote ${outPath} (${doc.cases.length} cases, ${doc.index_cases.length} index cases, ` +
    `producer typescript@${doc.producer.commit.slice(0, 12)})`,
);
