#!/usr/bin/env python3
"""The identifier tripwire: do the two stacks declare the same column?

    python check_declarations.py

**Why this exists.** The failure it prevents has no error message worth
reading. A `column_uuid` that differs between the two declarations produces
`COMMITMENT_INVALID` on read -- a decrypt-side error for a write-side
configuration mistake, raised arbitrarily far from the cause. An *index*
declaration that differs is worse: it raises nothing at all. The row is
stored, it is decryptable, and it simply stops being findable by the other
stack. Spec §7.8 calls a changed `idf`, `normalize` or `truncate_bits` a NEW
index requiring a backfill; two stacks that never agreed on one are that
situation from the first row.

**Joined on `column_uuid`, because spec §6.1 makes it the column's immutable
identity.** The join key is the identity; everything else is a comparison.

| Divergence | What it would cause |
|---|---|
| same `column_uuid`, different `table_uuid` | undecryptable rows |
| same `column_uuid`, different index declaration | silent lookup miss |
| `column_uuid` on one side only | one stack cannot see a column the other writes |
| same `column_uuid`, different `(table, column)` | two stacks at different columns |

That last row is why the Prisma schema declares no `@map`/`@@map`: with no
mapping there, `(model, field)` **is** `(table, column)`, so the physical-name
half is closed by the same comparison, without parsing the `.prisma` file.

**Both sides are resolved rather than as-written.** Prisma's side is the field
map its generator emitted at `prisma generate`; Django's is a runtime dump
through the adapter's own accessors (`directory/dump_declarations.py`). An
`ast` parse of `models.py` would be the mistake `checks.py` E006 names:
comparing as-declared inputs lets two declarations that agree textually and
differ operationally register as a match.

**What this is not.** It is a *diagnostic*, not the proof. Declaring the same
UUID does not prove either stack uses it -- the scenario proves that, by
moving bytes through the database. This exists so that a drift fails with a
message naming the drifted parameter, instead of surfacing as
`COMMITMENT_INVALID` forty lines into the narration.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
DJANGO_DIR = HERE / "django"
FIELD_MAP = HERE / "prisma" / "generated" / "fieldseal-map.ts"

#: The generator version this checker understands. Bumping the field map is a
#: change in what a declaration *means*, so it is refused rather than read
#: optimistically -- a half-understood map is a column quietly treated as
#: plaintext. Version 3 (#330) added `building: true` on an index that is
#: derived on every write and serves no lookup; this checker compares the
#: serving index only, and refuses a building one below.
EXPECTED_MAP_VERSION = 3

#: The logical types this demo's shared model is allowed to use.
#:
#: **Why only three, now that they all agree.** When this demo was built the
#: other types did not survive a trip between the two adapters, in three
#: different failure classes (measured 2026-09-08/09): a `date` Django wrote
#: came back from Prisma as an instant and, rewritten, became unreadable to
#: Django; a `Decimal` had no Prisma declaration and lost precision through a
#: binary64; a `boolean` was `b"True"` on one side and `b"true"` on the other.
#: That was a specification gap, G25 (#123), and spec §3.6 closed it on
#: 2026-09-18: all eight logical types now have one rendering, which both
#: adapters implement and the `codec/` vector family pins.
#:
#: The restriction stays until the demo is widened on purpose, because
#: widening it changes the checked-in transcript. It is scope now, not a
#: workaround, and a new column outside these three should be added together
#: with that change rather than by editing this tuple alone.
PORTABLE_LOGICAL_TYPES = ("string", "int", "bytes")


def _fail(message: str) -> None:
    sys.stdout.flush()
    print(f"\ncheck_declarations: FAILED\n\n{message}", file=sys.stderr)
    raise SystemExit(1)


def _uuid_key(value: str) -> str:
    """A UUID's identity, however it was written."""
    return value.replace("-", "").lower()


def _hyphenate(key: str) -> str:
    return "-".join([key[:8], key[8:12], key[12:16], key[16:20], key[20:]])


# -- the two sides ---------------------------------------------------------


def load_prisma() -> dict[str, Any]:
    """The generated field map, as JSON.

    `renderModule()` quotes every key and value with `JSON.stringify`, so the
    object literal in that TypeScript file is valid JSON and needs no parser
    of its own. Nothing here evaluates the file.
    """
    if not FIELD_MAP.exists():
        _fail(
            f"{FIELD_MAP} does not exist. Run `npx prisma generate` in "
            f"`prisma/` first -- the field map is the Prisma side of this "
            f"comparison, and it is a build product, not a committed file."
        )
    text = FIELD_MAP.read_text("utf-8")
    marker = "export const fieldsealFieldMap"
    try:
        start = text.index("{", text.index(marker))
    except ValueError:
        _fail(
            f"{FIELD_MAP} does not contain a `{marker}` object literal. The "
            f"generator's output shape changed; this checker reads it as JSON."
        )
    # `raw_decode` from the opening brace, rather than a scan to the file's
    # last `}`. The module holds exactly one object literal today; a `rindex`
    # would silently widen to swallow a second export or a trailing helper and
    # then fail somewhere inside `json.loads`, reporting a parse error for
    # what is actually a change in the generator's output shape. Refusing the
    # trailer says which of the two happened.
    try:
        raw, end = json.JSONDecoder().raw_decode(text, start)
    except json.JSONDecodeError as e:
        _fail(
            f"{FIELD_MAP}: the `{marker}` object literal is not valid JSON "
            f"({e}). `renderModule()` quotes every key and value with "
            f"`JSON.stringify`, so this means the generator stopped emitting "
            f"plain data."
        )
    trailer = text[end:].strip()
    if trailer not in ("", ";"):
        _fail(
            f"{FIELD_MAP}: unexpected content after the field map object -- "
            f"{trailer[:80]!r}. This checker reads the module as one JSON "
            f"object and nothing else; a generator emitting more than that is "
            f"a shape change to look at rather than to parse around."
        )
    if raw.get("version") != EXPECTED_MAP_VERSION:
        _fail(
            f"field map version is {raw.get('version')!r}, and this checker "
            f"understands {EXPECTED_MAP_VERSION}. A map emitted by a "
            f"different generator version says something different about what "
            f"a declaration means; reading it optimistically is how a column "
            f"gets quietly treated as plaintext."
        )

    columns: dict[str, Any] = {}
    for model in raw["models"]:
        indexes = {
            i["source"]: i
            for i in model["indexes"]
            if i.get("building") is not True
        }
        for i in model["indexes"]:
            # A building index (#330, spec §7.8) is a rebuild in progress. The
            # Django side of this demo declares serving indexes only, so the two
            # stacks could not be compared on it; say so rather than skip it.
            if i.get("building") is True:
                _fail(
                    f"{FIELD_MAP}: the index on {model['model']}.{i['source']} "
                    f"(`{i['field']}`, index_id {i['indexId']!r}) is declared "
                    f"building. This demo compares the two stacks' serving "
                    f"indexes only; it declares no rebuild."
                )
            # The map version did not change when the declared suite was added
            # (#213), so a map generated before it passes the version check
            # above and has no `suiteId`. Say so, rather than a KeyError.
            if not isinstance(i.get("suiteId"), int):
                _fail(
                    f"{FIELD_MAP}: the index on {model['model']}."
                    f"{i['source']} carries no declared suite (`suiteId`). "
                    f"The map predates #213, or was edited: re-run "
                    f"`npx prisma generate` in `prisma/` so it is rebuilt "
                    f"from `schema.prisma`, which must state `suite_id`."
                )
        for enc in model["encrypted"]:
            idx = indexes.get(enc["field"])
            columns[_uuid_key(enc["columnUuid"])] = {
                "table_uuid": _uuid_key(model["tableUuid"] or ""),
                "model": model["model"],
                # No `@map`/`@@map` in this schema, so the model and field
                # names ARE the physical names. That is a property of the
                # schema, asserted below rather than assumed here.
                "table": model["model"],
                "field": enc["field"],
                "column": enc["field"],
                "logical_type": enc["valueType"],
                "storage": enc["storage"],
                "tenant_bound": enc["tenantBound"],
                "index": None
                if idx is None
                else {
                    "index_id": idx["indexId"],
                    # The generated map carries the suite as a number, from the
                    # validated annotation; rendered here as Django's dump
                    # renders it, so the two compare as strings.
                    "declared_suite_id": f"0x{idx['suiteId']:04X}",
                    "idf": idx["idf"],
                    "normalize": idx["normalize"],
                    "truncate_bits": idx["truncateBits"],
                    "projected_population": idx["projectedPopulation"],
                    "on_unindexable": idx["onUnindexable"],
                    "skewed": idx["skewed"],
                    "argon2": idx.get("argon2"),
                    "sibling_column": idx["field"],
                },
            }
    return {"generator": raw["generator"], "columns": columns}


def load_django() -> dict[str, Any]:
    """Django's resolved view, dumped by a Django process.

    A subprocess rather than an import: this checker never sets up Django, so
    it cannot accidentally resolve anything itself, and the dump is produced
    by the same runtime accessors the adapter uses to encrypt.
    """
    env = dict(os.environ)
    env.setdefault("DJANGO_SETTINGS_MODULE", "settings")
    proc = subprocess.run(
        [sys.executable, "-m", "directory.dump_declarations"],
        cwd=DJANGO_DIR,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        _fail(
            "the Django declaration dump failed:\n\n"
            + (proc.stderr.strip() or "(no output)")
        )
    raw = json.loads(proc.stdout)
    return {
        "resolved_by": raw["resolved_by"],
        "columns": {_uuid_key(k): v for k, v in raw["columns"].items()},
    }


# -- the comparison --------------------------------------------------------

#: Compared field by field, with what a divergence would cause. The message is
#: the point: a mismatch has to name the parameter and its consequence, not
#: report that two dictionaries differ.
COMPARED = {
    "table_uuid": (
        "the two stacks would derive different record keys for this column, "
        "so rows written by one are undecryptable by the other "
        "(COMMITMENT_INVALID, spec §6.3)"
    ),
    "table": (
        "the two stacks are pointed at different tables while claiming one "
        "column identity"
    ),
    "column": (
        "the two stacks are pointed at different columns while claiming one "
        "column identity"
    ),
    "logical_type": (
        "the two stacks would encrypt different bytes for the same value, so "
        "a read from the other side decrypts successfully and returns the "
        "wrong thing -- or refuses"
    ),
    "storage": (
        "one stack writes raw envelope bytes and the other base64 ASCII into "
        "the same column; the reader fails at the length gate, pointing at "
        "the envelope rather than at the column"
    ),
    "tenant_bound": (
        "one stack binds the tenant into the derived key and the other does "
        "not, so every row one writes is undecryptable by the other"
    ),
}

#: Deliberately NOT compared, each for a reason worth stating.
#:
#: - `noun` (Prisma) / `unindexable_noun` (Django): what to call the value in
#:   a user-facing refusal (docs/12 §10.2). It shapes a sentence, not a byte.
#: - nullability: a property of the physical column, which the two stacks
#:   share by construction. `check_schema_shape.py` compares it against the
#:   database, where there is one answer rather than two declarations.
#: - `prismaType`: the storage type, already implied by `storage`.
NOT_COMPARED = ("noun", "nullable", "prismaType")

#: Index parameters whose divergence has a consequence worth more than the
#: generic one. The declared suite (spec 7.2, #213) is the `suite_id` inside
#: the index-key context, so two stacks declaring different suites derive
#: different keys and different index values for the same plaintext.
INDEX_PARAM_CONSEQUENCE = {
    "declared_suite_id": (
        "the two stacks declare the blind index under different suites, so "
        "the `suite_id` in the index context differs and the derived keys and "
        "index values differ for the same plaintext: a lookup written by one "
        "silently misses rows written by the other. Nothing raises. The "
        "declared suite is fixed for the life of an index (spec 7.2, 7.8); "
        "this is the declaration's suite, not the write suite"
    ),
}

INDEX_CONSEQUENCE = (
    "the blind indexes derived by the two stacks differ, so a lookup written "
    "by one silently misses rows written by the other. Nothing raises: the "
    "row is stored, it is decryptable, and it is simply not found. Spec §7.8 "
    "makes a changed `{param}` a NEW index requiring a full backfill."
)


def compare(django: dict[str, Any], prisma: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    dj, pr = django["columns"], prisma["columns"]

    for key in sorted(set(dj) - set(pr)):
        c = dj[key]
        problems.append(
            f"{_hyphenate(key)}: declared by Django only "
            f"({c['model']}.{c['field']}). Prisma cannot see a column Django "
            f"writes: a read through it returns the raw envelope bytes and a "
            f"filter on it goes unexamined."
        )
    for key in sorted(set(pr) - set(dj)):
        c = pr[key]
        problems.append(
            f"{_hyphenate(key)}: declared by Prisma only "
            f"({c['model']}.{c['field']}). Django cannot see a column Prisma "
            f"writes: it is not an `Encrypted` field, so nothing decrypts it."
        )

    for key in sorted(set(dj) & set(pr)):
        d, p = dj[key], pr[key]
        label = f"{_hyphenate(key)} ({d['model']}.{d['field']})"

        portable = ", ".join(PORTABLE_LOGICAL_TYPES)
        if d["logical_type"] is None:
            # Not "an unportable type" -- an unknown one. The dump could not
            # say what bytes Django would write for it, so there is nothing to
            # compare, and saying "its logical type is None" would describe
            # the checker's state rather than the declaration's problem.
            problems.append(
                f"{label}: {d['declared_type']} has no entry in "
                f"directory/dump_declarations.py's LOGICAL_TYPES, so this "
                f"checker cannot say what bytes Django writes for it -- let "
                f"alone whether Prisma writes the same ones. Add the mapping "
                f"there first; if the answer is not one of {portable}, read "
                f"this file's PORTABLE_LOGICAL_TYPES before adding the column."
            )
        elif d["logical_type"] not in PORTABLE_LOGICAL_TYPES:
            problems.append(
                f"{label}: {d['declared_type']} renders as "
                f"{d['logical_type']!r}. Spec §3.6 pins every logical type, but "
                f"this demo's model is restricted to {portable} until the demo "
                f"is widened together with its transcript; see this file's "
                f"PORTABLE_LOGICAL_TYPES."
            )
        if p["logical_type"] not in PORTABLE_LOGICAL_TYPES:
            problems.append(
                f"{label}: Prisma declares `as: \"{p['logical_type']}\"`, which "
                f"is outside {portable} for the same reason."
            )

        for what, consequence in COMPARED.items():
            if d[what] != p[what]:
                problems.append(
                    f"{label}: {what} differs -- Django {d[what]!r}, Prisma "
                    f"{p[what]!r}. Consequence: {consequence}."
                )

        di, pi = d["index"], p["index"]
        if (di is None) != (pi is None):
            has, lacks = ("Django", "Prisma") if pi is None else ("Prisma", "Django")
            problems.append(
                f"{label}: {has} declares a blind index and {lacks} does not. "
                f"{lacks} cannot serve an equality on this column at all, and "
                f"if it writes rows they carry no index value -- so they are "
                f"invisible to the other stack's lookups while being perfectly "
                f"readable. Nothing raises."
            )
        elif di is not None and pi is not None:
            for param in sorted(set(di) | set(pi)):
                if di.get(param) != pi.get(param):
                    problems.append(
                        f"{label}: index {param} differs -- Django "
                        f"{di.get(param)!r}, Prisma {pi.get(param)!r}. "
                        f"Consequence: "
                        + INDEX_PARAM_CONSEQUENCE.get(
                            param, INDEX_CONSEQUENCE.format(param=param)
                        )
                    )
    return problems


def report(django: dict[str, Any], prisma: dict[str, Any]) -> None:
    print("fieldseal patient-directory demo -- declaration check")
    print()
    print(f"  Prisma  {FIELD_MAP.relative_to(HERE).as_posix()}")
    print(f"          emitted by {prisma['generator']}")
    print("  Django  directory.models, resolved through")
    print(f"          {django['resolved_by']}")
    print()
    for key in sorted(django["columns"]):
        d = django["columns"][key]
        print(f"  {_hyphenate(key)}")
        print(
            f"      {d['model']}.{d['field']}  ->  "
            f"\"{d['table']}\".\"{d['column']}\"   "
            f"{d['logical_type']}, {d['storage']}"
        )
        idx = d["index"]
        if idx is None:
            print("      no blind index: equality on this column is refused")
        else:
            print(
                f"      index {idx['index_id']}: {idx['idf']} / "
                f"{idx['normalize']} / {idx['truncate_bits']} bits / "
                f"declared suite {idx['declared_suite_id']} / "
                f"P={idx['projected_population']}  ->  "
                f"\"{idx['sibling_column']}\""
            )
    print()


def main() -> int:
    prisma = load_prisma()
    django = load_django()
    problems = compare(django, prisma)
    report(django, prisma)

    if problems:
        _fail("\n\n".join(f"- {p}" for p in problems))

    columns = len(django["columns"])
    indexes = sum(1 for c in django["columns"].values() if c["index"] is not None)
    print(
        f"  {columns} encrypted column(s), {indexes} blind index(es): the two "
        f"stacks agree on every compared field."
    )
    print(
        "  Not compared, deliberately: "
        + ", ".join(NOT_COMPARED)
        + " -- see NOT_COMPARED."
    )
    print()
    print(
        "  This is a diagnostic, not the proof. Declaring the same UUID does "
        "not\n  prove either stack uses it -- run the scenario for that."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
