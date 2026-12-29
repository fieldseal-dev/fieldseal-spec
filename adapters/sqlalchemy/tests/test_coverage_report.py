"""`scripts/coverage_report.py` (`docs/14` §4): it exits 1 whenever a row's
claim is not proved by the run, and only then."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts/coverage_report.py"
_spec = importlib.util.spec_from_file_location("coverage_report", SCRIPT)
assert _spec is not None and _spec.loader is not None
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)

OK = '<testcase classname="tests.test_a" name="test_one"/>'
PARAMS = ('<testcase classname="tests.test_a" name="test_many[x]"/>'
          '<testcase classname="tests.test_a" name="test_many[a[b].c]"/>')
CAPABILITY = ('<testcase classname="tests.test_a" name="test_many[cap]">'
              '<skipped type="pytest.skip" message="platform capability not '
              "held: ['x']\"/></testcase>")
ROW = "| a path | ✅ works | `test_a.test_one`, `test_a.test_many` |"


@pytest.fixture
def report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
           capsys: pytest.CaptureFixture[str]) -> Any:
    """Runs the script over the given rows and test cases: its exit code, the
    report and what it said."""
    monkeypatch.setenv("FIELDSEAL_TEST_DB", "sqlite")

    def run(rows: str = ROW, cases: str = OK + PARAMS,
            header: str = "| Path | Behaviour | Test |\n|---|---|---|"
            ) -> tuple[int, Any, str]:
        reference, junit = tmp_path / "REFERENCE.md", tmp_path / "junit.xml"
        reference.write_text(f"# x\n\n## Coverage matrix\n\n{header}\n{rows}\n\n"
                          "Not built: y.\n\n## Hazards\n\n| a | b |\n",
                          encoding="utf-8")
        junit.write_text("<testsuites><testsuite>" + cases
                         + "</testsuite></testsuites>", encoding="utf-8")
        monkeypatch.setattr(cr, "REFERENCE", reference)
        code = cr.main([str(junit)])
        out = capsys.readouterr()
        return code, json.loads(out.out), out.err

    return run


def _statuses(doc: Any) -> list[str]:
    return [r["status"] for r in doc["coverage_matrix"]["rows"]]


def test_a_proved_matrix_passes(report: Any) -> None:
    code, doc, err = report(
        rows=ROW + "\n| row binding | ❌ not built | — |",
        cases=OK + PARAMS + CAPABILITY)
    assert code == 0 and "0 problems" in err
    assert _statuses(doc) == ["pass", "not-implemented"]
    assert doc["claimed_levels"] == {"L1": True, "L2": True, "L3": False,
                                     "L3-row": False, "L4": False}
    assert doc["suite"] == {"total": 4, "passed": 3, "failed": 0,
                            "skipped": 1}


def _with(child: str, name: str = "test_one") -> str:
    return (f'<testcase classname="tests.test_a" name="{name}">{child}'
            "</testcase>")


@pytest.mark.parametrize(("rows", "cases", "status", "says"), [
    ("| p | ✅ | `test_a.test_gone` |", OK, "fail", "no such test ran"),
    ("| p | ✅ | `test_b.test_one` |", OK, "fail", "no such test ran"),
    # a longer name is another test
    ("| p | ✅ | `test_a.test_on` |", OK, "fail", "no such test ran"),
    (ROW, PARAMS + _with('<failure message="m"/>'), "fail",
     "test_a.test_one: failed"),
    (ROW, OK + PARAMS + _with('<failure message="m"/>', "test_many[y]"),
     "fail", "test_a.test_many: failed"),
    (ROW, PARAMS + _with('<error message="m"/>'), "fail",
     "test_a.test_one: failed"),
    # failed, then again in teardown, in either order
    (ROW, PARAMS + _with('<failure message="m"/>') + OK, "fail",
     "test_a.test_one: failed"),
    (ROW, PARAMS + _with('<skipped message="no asyncpg"/>'), "fail",
     "test_a.test_one: skipped"),
    (ROW, OK + PARAMS + _with('<skipped message="no"/>', "test_many[y]"),
     "fail", "test_a.test_many: skipped"),
    # a module importorskip() skipped whole
    (ROW, '<testcase classname="" name="tests.test_a"><skipped message="could '
          'not import"/></testcase>', "fail", "no such test ran"),
    (ROW, OK + CAPABILITY, "fail", "test_a.test_many: nothing passed"),
    ("| p | ✅ works | — |", OK, "unverified", "names no test"),
    ("| p | 🛑 refused | — |", OK, "unverified", "names no test"),
    ("| p | ⚠️ documented | |", OK, "unverified", "names no test"),
], ids=["missing", "another-module", "a-prefix", "failed", "failed-param",
        "errored", "failed-then-listed-again", "skipped", "skipped-param",
        "module-skipped", "only-capability-skips", "uncited", "uncited-refusal",
        "uncited-warning"])
def test_an_unproved_row_fails(report: Any, rows: str, cases: str,
                               status: str, says: str) -> None:
    code, doc, err = report(rows=rows, cases=cases)
    assert code == 1 and says in err
    assert _statuses(doc) == [status]
    assert doc["claimed_levels"]["L1"] is doc["claimed_levels"]["L2"] is False
    assert doc["summary"]["fail"] >= 1


def test_a_failing_test_no_row_cites_fails_too(report: Any) -> None:
    code, doc, err = report(cases=OK + PARAMS + _with(
        '<failure message="m"/>', "test_other[z]"))
    assert code == 1 and "failing test test_a.test_other[z]" in err
    assert _statuses(doc) == ["pass"]


@pytest.mark.parametrize("rows", [
    "| p | ✅ | `test_a.test_one`, `test_one` |",
    "| p | ✅ | test_a.test_one |",
    "| p | ✅ | see the tests |",
    "| p | ✅ |",
    "| p | ✅ | `test_a.test_one` | x |",
])
def test_a_malformed_row_is_an_error(report: Any, rows: str) -> None:
    with pytest.raises(SystemExit, match="coverage matrix"):
        report(rows=rows)


def test_a_table_that_moved_is_an_error(report: Any) -> None:
    with pytest.raises(SystemExit, match="does not start with"):
        report(header="| Path | Behaviour |\n|---|---|")
    with pytest.raises(SystemExit, match="no single"):
        cr.matrix("# x\n\n## What is built\n\n| Path |\n")


def test_a_per_database_row_is_scored_on_its_leg(
        report: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = ROW + "\n| x on Postgres (y) | ✅ | `test_a.test_pg` |"
    code, doc, _ = report(rows=rows)
    assert code == 0 and _statuses(doc) == ["pass"]
    monkeypatch.setenv("FIELDSEAL_TEST_DB", "postgres")
    code, doc, _ = report(rows=rows)
    assert code == 1 and _statuses(doc) == ["pass", "fail"]
    monkeypatch.setenv("FIELDSEAL_TEST_DB", "mysql")
    with pytest.raises(SystemExit, match="mysql"):
        report(rows=rows)


def test_no_results_is_an_error(report: Any, tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="does not exist"):
        cr.main([str(tmp_path / "none.xml")])
    with pytest.raises(SystemExit, match="no test case"):
        report(cases="")
