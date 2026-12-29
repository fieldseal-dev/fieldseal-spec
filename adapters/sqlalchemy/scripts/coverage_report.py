"""The SQLAlchemy adapter's docs/14 §4 report, from its coverage matrix.

The table under "Coverage matrix" in adapters/sqlalchemy/REFERENCE.md names, on
every row, the tests that prove it. This reads that table and the JUnit XML of a
pytest run, and takes each row's status from the tests it names:

- `pass`: every named test ran and passed;
- `fail`: one failed, was skipped, or did not run;
- `not-implemented`: an honest ❌ row that names none;
- `unverified`: a row that claims behaviour and names no test.

Only `pass` and `not-implemented` are acceptable; anything else, or a failing test
anywhere in the run, exits 1. The claim and the documentation cannot drift apart that
way (docs/14 §4, "An adapter's report").

A citation is `module.function` in backticks,
`test_lookups.test_a_collision_is_dropped`, and counts every parameter set of that
function. Anything else in the third cell but an em dash is an error, so a misspelt
citation is not read as none. A skipped test fails its row unless it was skipped for a
platform capability (docs/08 §5 item 7), which the codec harness says in its skip
message. A module that `importorskip` skips whole reports no function, so its rows
fail as "no such test ran".

A row whose path names one database, "on SQLite (" or "on Postgres (", is scored only
on that database's leg (FIELDSEAL_TEST_DB) and left out of the other leg's report
(docs/14 §4). Any other FIELDSEAL_TEST_DB value is refused, since such a row could not
be assigned to a leg.

Adapted from adapters/hibernate/scripts/coverage_report.py rather than shared with it:
the table's heading, the citation, the XML's names and every sentence of the report
differ, and what is left in common is the four statuses above.

Usage, with the adapter installed:

    python -m pytest tests -q --junitxml=junit.xml
    python scripts/coverage_report.py junit.xml > conformance-sqlalchemy-adapter.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from importlib.metadata import version
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent  # adapters/sqlalchemy
REPO = ROOT.parent.parent
REFERENCE = ROOT / "REFERENCE.md"
HEADING = "## Coverage matrix"
HEADER = ["Path", "Behaviour", "Test"]
CITATION = re.compile(r"`(test_\w+)\.(test_\w+)`")
LEGS = {"on SQLite (": "sqlite", "on Postgres (": "postgres"}

#: (module, function, parameters or "") -> status
Run = Mapping[tuple[str, str, str], str]


def matrix(text: str) -> list[dict[str, Any]]:
    """The rows of the table under HEADING, each with the tests it cites."""
    if text.count(f"\n{HEADING}\n") != 1:
        raise SystemExit(f"coverage matrix: REFERENCE.md has no single {HEADING!r}")
    section = text.split(f"\n{HEADING}\n", 1)[1].split("\n## ", 1)[0]
    lines = [ln for ln in section.splitlines() if ln.startswith("|")]
    table = [[c.strip() for c in ln.strip().strip("|").split(" | ")]
             for ln in lines]
    if len(table) < 3 or table[0] != HEADER or lines[1] != "|---|---|---|":
        raise SystemExit("coverage matrix: the table does not start with "
                         f"| {' | '.join(HEADER)} |")
    rows = []
    for line, cells in zip(lines[2:], table[2:], strict=True):
        if len(cells) != 3:
            raise SystemExit(
                f"coverage matrix: a row without three cells: {line}")
        path, behaviour, tests = cells
        if CITATION.sub("", tests).strip(" ,") not in ("", "—"):
            raise SystemExit("coverage matrix: a test cell that holds more than "
                             f"`module.function` citations: {tests}")
        rows.append({"path": path, "behaviour": behaviour,
                     "tests": [".".join(c) for c in CITATION.findall(tests)]})
    return rows


def results(junit: Path) -> dict[tuple[str, str, str], str]:
    """Each test case's status from pytest's JUnit XML."""
    out: dict[tuple[str, str, str], str] = {}
    for case in ET.parse(junit).getroot().iter("testcase"):
        module = case.get("classname", "").rpartition(".")[2]
        name, _, params = case.get("name", "").partition("[")
        skipped = case.find("skipped")
        if case.find("failure") is not None or case.find("error") is not None:
            status = "fail"
        elif skipped is not None:
            status = ("skipped-capability" if "platform capability not held"
                      in (skipped.get("message") or "") else "skipped")
        else:
            status = "pass"
        key = (module, name, params)
        # a test that fails and then errors in teardown is two cases
        if out.get(key) != "fail":
            out[key] = status
    return out


def row_status(row: Mapping[str, Any], run: Run) -> tuple[str, list[str]]:
    if not row["tests"]:
        if row["behaviour"].startswith("❌"):
            return "not-implemented", []
        return "unverified", ["claims behaviour and names no test"]
    problems = []
    for cite in row["tests"]:
        module, _, function = cite.partition(".")
        hits = [s for (m, f, _), s in run.items()
                if (m, f) == (module, function)]
        if not hits:
            problems.append(f"{cite}: no such test ran")
        elif "fail" in hits:
            problems.append(f"{cite}: failed")
        elif "skipped" in hits:
            problems.append(f"{cite}: skipped, and not for a capability")
        elif "pass" not in hits:
            problems.append(f"{cite}: nothing passed")
    return ("fail" if problems else "pass"), problems


def leg(row: Mapping[str, Any]) -> str | None:
    """The one database a row is scored on, or None for both."""
    return next((db for marker, db in LEGS.items() if marker in row["path"]),
                None)


def commit() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True,
            text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def build(readme: str, run: Run, database: str) -> tuple[dict[str, Any], list[str]]:
    """The report, and every reason it must fail."""
    rows, problems, other_leg = [], [], 0
    for r in matrix(readme):
        if leg(r) not in (None, database):
            other_leg += 1
            continue
        status, why = row_status(r, run)
        rows.append({**r, "status": status})
        problems += [f"{r['path']}: {p}" for p in why]
    failing = sorted(f"{m}.{f}" + (f"[{p}" if p else "")
                     for (m, f, p), s in run.items() if s == "fail")
    problems += [f"failing test {t}" for t in failing]
    counts = {s: sum(1 for r in rows if r["status"] == s)
              for s in ("pass", "fail", "not-implemented", "unverified")}
    ok = not problems
    codec = [s for (m, f, _), s in run.items()
             if (m, f) == ("test_codec_vectors", "test_codec_vector")]
    manifest = json.loads(
        (REPO / "vectors/MANIFEST.json").read_text(encoding="utf-8"))
    project = tomllib.loads(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    passed = sum(1 for s in run.values() if s == "pass")
    skipped = sum(1 for s in run.values() if s.startswith("skipped"))
    report = {
        "schema": "fieldseal-conformance/v1",
        "implementation": {"name": "sqlalchemy-adapter",
                           "version": project["version"],
                           "commit": commit(), "language": "python"},
        "vector_suite_version": manifest["vector_suite_version"],
        "spec_version": manifest["spec_version"],
        "claimed_levels": {"L1": ok, "L2": ok, "L3": False, "L3-row": False,
                           "L4": False},
        "suites_supported": ["0xFF01"],
        "provisional_suites": True,
        "environment": {
            "database": database,
            "orm": "SQLAlchemy " + version("sqlalchemy"),
            "python": ".".join(map(str, sys.version_info[:3])),
            "os": sys.platform,
        },
        "pinned_decisions": {
            "codec-renderings":
                "spec §3.6, all eight logical types, from the Python type the "
                "column declares (docs/31 §2.2), pinned by the codec/ family in "
                "MANIFEST.adapter_files and run through the adapter's own codec: "
                f"{codec.count('pass')} pass, {codec.count('skipped-capability')} "
                "skipped for a capability Python lacks "
                "(date-as-utc-midnight-instant, millisecond-instants).",
            "storage-forms":
                "binary only: the column is LargeBinary (BLOB on SQLite, bytea on "
                "Postgres) and holds the envelope (docs/31 §2.2).",
            "l2-surface":
                "L2 (a) and (b): `==` and `in_` on the encrypted column are "
                "rewritten onto its serving index, and the index column takes the "
                "same two. Through a Session or an AsyncSession every returned row "
                "is decrypted and compared under the index's normalizer (spec "
                "§7.5); a shape whose rows cannot be compared is refused, or "
                "returns the unverified bucket under fieldseal_candidates=True "
                "where a wrong match cannot change the answer beyond repair "
                "(docs/31 §3.2).",
            "tenant-source":
                "a ContextVar bound by tenant_scope(): a str as its UTF-8 bytes, "
                "bytes as is, an empty value refused; a tenant-bound column with "
                "none fails closed (docs/31 §4).",
        },
        "harness_notes": [
            "This package runs no vector families and claims no L0: it contains no "
            "cryptography (AD-1, spec §11.3). The families, and the "
            "pinned_decisions keys docs/14 §4 obliges a core to carry, belong to "
            "the Python core's own report. The keys above are this adapter's own, "
            "which docs/14 §4 permits.",
            "coverage_matrix is parsed out of REFERENCE.md and each row's status is "
            "the status of the tests that row names. A row naming a test that did "
            "not run fails this report.",
            "L3 (tenant binding) works through a ContextVar, the documented side "
            "channel spec §10.1 marks partial for this ORM. There is no partial "
            "value here, so it is recorded false: false does not mean not "
            "implemented. L3-row and L4 are not built.",
            "The suite runs against SQLite and PostgreSQL as separate CI legs; "
            "this report describes the leg that produced it (environment.database).",
            f"{other_leg} row(s) of the matrix name the other database (\"on SQLite "
            "(\" or \"on Postgres (\" in the path) and are scored on that leg's "
            "report, not this one.",
        ],
        "results": [],
        "held_out": [],
        "out_of_band": [],
        "async_companions": False,
        "coverage_matrix": {
            "source": "adapters/sqlalchemy/REFERENCE.md#coverage-matrix",
            "rows": rows,
            "summary": {"rows": len(rows),
                        **{k.replace("-", "_"): v for k, v in counts.items()},
                        "tests_named": sum(len(r["tests"]) for r in rows)},
        },
        "suite": {"total": len(run), "passed": passed, "failed": len(failing),
                  "skipped": skipped},
        "summary": {"pass": passed,
                    "fail": len(failing) + counts["fail"] + counts["unverified"],
                    "skipped": skipped, "held_out": 0},
    }
    return report, problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="docs/14 §4 report from REFERENCE.md's coverage matrix")
    parser.add_argument("junit", type=Path,
                        help="the file pytest wrote with --junitxml")
    junit = parser.parse_args(argv).junit
    database = os.environ.get("FIELDSEAL_TEST_DB", "sqlite")
    if database not in LEGS.values():
        raise SystemExit(
            f"FIELDSEAL_TEST_DB is {database!r}: this report scores only "
            f"{' or '.join(sorted(LEGS.values()))}, so its per-database rows "
            "cannot be assigned to a leg")
    if not junit.is_file():
        raise SystemExit(f"{junit} does not exist: run pytest with "
                         f"--junitxml={junit} first")
    run = results(junit)
    if not run:
        raise SystemExit(f"{junit} holds no test case")
    report, problems = build(REFERENCE.read_text(encoding="utf-8"), run, database)
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    for p in problems:
        print(f"coverage matrix: {p}", file=sys.stderr)
    s = report["coverage_matrix"]["summary"]
    print(f"coverage matrix: {s['rows']} rows, {s['pass']} pass, "
          f"{s['not_implemented']} not implemented, {len(problems)} problems",
          file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
