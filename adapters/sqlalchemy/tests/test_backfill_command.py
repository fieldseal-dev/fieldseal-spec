"""`fieldseal-sqlalchemy backfill` as an operator runs it (`docs/31` §12.2,
§12.3; PROCEDURE §9)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa

from fieldseal_sqlalchemy import cli
from fieldseal_sqlalchemy.backfill import (
    earlier,
    report,
    state,
    state_metadata,
)

from .backfill_harness import (
    NEW_KEY,
    NEWER_KEY,
    App,
    TwoVersions,
    database_url,
    emails,
    leaks,
)
from .conftest import DB

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

SQLITE = DB == "sqlite"
SEEN = "--acknowledge-preexisting-backups"
KEPT = "--acknowledge-in-place-conversion"
PROCEDURE = (Path(__file__).parents[3] / "tools/backfill/PROCEDURE.md"
             ).read_text(encoding="utf-8")


class Tool:
    """The command, with a setup module over the test's database."""

    def __init__(self, open_app: Callable[..., App], capsys: Any,
                 monkeypatch: Any) -> None:
        self.app = open_app()
        self.jobs: list[str] = []
        self.capsys = capsys
        self.output = ""

        def setup(job: str) -> Any:
            self.jobs.append(job)
            return open_app().engine

        module = types.ModuleType("bf_setup")
        module.setup = setup  # type: ignore[attr-defined]
        module.not_callable = 3  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "bf_setup", module)
        self.module = module

    def __call__(self, *args: str, setup: str = "bf_setup:setup"
                 ) -> tuple[int, str, str]:
        self.capsys.readouterr()
        code = cli.main(["backfill", *args, "--setup", setup])
        out, err = self.capsys.readouterr()
        self.output += out + err
        return code, out, err


@pytest.fixture
def tool(open_app: Any, capsys: Any, monkeypatch: Any) -> Tool:
    return Tool(open_app, capsys, monkeypatch)


def text(number: int) -> str:
    """§9's text of that number, from the procedure itself."""
    part = PROCEDURE.split(f"\n**{number}. ", 1)[1]
    found = re.search(r"```\n(.*?)\n```", part, re.S)
    assert found is not None
    return found[1]


def test_the_texts_are_the_procedures() -> None:
    assert report.PREEXISTING_BACKUPS == text(1)
    assert report.IN_PLACE_CONVERSION == text(6)


def test_bf01_a_run_through_the_command(tool: Tool) -> None:
    values = emails(12)
    tool.app.seed("email_old", values)
    code, out, err = tool("encrypt", "bf_person", "--columns", "email",
                          "--source", "email=email_old", SEEN,
                          "--rows-per-second", "100000",
                          "--sqlite-yield", "0.1")
    assert (code, err) == (0, "")
    assert tool.jobs == ["encrypt"]
    lines = out.splitlines()
    assert "job encrypt, new, table bf_person" in lines[0]
    assert lines[1].startswith('config: {"columns":')
    assert "batch_seconds=1" in lines[2]
    assert ("sqlite_yield=0.1" in lines[2]) == SQLITE
    assert "lag throttling: not active" in lines[3]
    doc = json.loads(lines[-1])
    assert (doc["status"], doc["values_written"], doc["fully_converted"],
            doc["failures_by_code"]) == ("complete", 12, True, {})
    assert "NOT fully converted" not in out
    assert list(tool.app.values("email").values()) == values
    assert leaks(tool.output, tool.app, values) == []


def test_bf10_a_table_with_rows_needs_the_acknowledgement(
        tool: Tool) -> None:
    args = ("encrypt", "bf_person", "--columns", "email", "--source",
            "email=email_old")
    assert tool(*args)[0] == 0  # an empty table needs none
    tool.app.seed("email_old", ["a@x.com"])
    before = tool.app.stored(), tool.app.runs()
    code, out, err = tool(*args)
    assert code == 1
    assert out == text(1) + "\n"
    assert SEEN in err and "Nothing was written" in err
    assert (tool.app.stored(), tool.app.runs()) == before
    assert tool(*args, SEEN)[0] == 0


def test_bf27_an_in_place_run_on_postgres_needs_the_conversion_flag(
        tool: Tool) -> None:
    """None is named on SQLite, whose conversions keep the value or fail."""
    tool.app.seed("email", [b"a@x.com"])
    args = ("encrypt", "bf_person", "--columns", "email")
    code, out, err = tool(*args, SEEN)
    if SQLITE:
        assert code == 0
        return
    assert code == 1
    assert out == text(6) + "\n  bf_person.email\n"
    assert KEPT in err and SEEN not in err
    assert tool.app.runs() == []
    code, out, err = tool(*args)
    assert out == text(1) + "\n" + text(6) + "\n  bf_person.email\n"
    assert SEEN in err and KEPT in err
    assert tool(*args, SEEN, KEPT)[0] == 0
    # nor for two columns, whose legacy column was not converted
    tool.app.sql("UPDATE bf_person SET email_old = 'b@x.com'")
    assert tool(*args, SEEN, "--source", "email=email_old")[0] == 0


def test_a_stopped_run_is_resumed_without_acknowledging_again(
        tool: Tool) -> None:
    tool.app.seed("note_old", emails(20),
                  tenant=lambda i: None if i < 7 else "acme")
    code, out, err = tool(
        "encrypt", "bf_person", "--columns", "note", "--source",
        "note=note_old", "--tenant", "tenant", SEEN, "--max-failures", "3",
        "--rows-per-second", "100000")
    assert code == 1 and "stopped at --max-failures" in err
    # the first line after the start's says so (PROCEDURE §9 item 4)
    assert out.splitlines()[4] == report.NOT_CONVERTED
    (run_id, _), = tool.app.runs()
    code, out, _ = tool("resume", run_id, "--rows-per-second", "100000")
    assert code == 0 and "resumed" in out.splitlines()[0]
    doc = json.loads(out.splitlines()[-1])
    assert doc["values_written"] == 13
    assert doc["failures_by_code"] == {"CONTEXT_UNAVAILABLE": 7}
    assert doc["fully_converted"] is False
    assert tool.jobs == ["encrypt", "resume"]
    code, _, err = tool("resume", run_id)
    assert code == 1 and "`complete`, not `running`" in err
    assert tool("resume", "nope")[0] == 1


def test_abandon_and_what_it_says(tool: Tool) -> None:
    tool.app.seed("email_old", emails(12))
    kw: dict[str, Any] = {"sources": {"email": "email_old"}}
    run_id = tool.app.killed(2, **kw)
    code, _, err = tool("encrypt", "bf_person", "--columns", "email",
                        "--source", "email=email_old", SEEN)
    assert code == 1 and run_id in err and "backfill resume" in err
    code, out, _ = tool("abandon", run_id)
    assert code == 0 and "What it wrote stays written" in out
    assert tool("abandon", run_id)[0] == 1
    assert tool.app.runs() == [(run_id, "abandoned")]


def test_init_and_a_database_without_the_tables(tool: Tool) -> None:
    state_metadata.drop_all(tool.app.engine)
    code, _, err = tool("encrypt", "bf_person", "--columns", "email")
    assert code == 1 and "backfill init" in err
    code, out, _ = tool("init")
    assert code == 0
    assert all(t.name in out for t in state._TABLES)
    assert tool("init")[1] == "All three state tables already exist.\n"
    assert tool.jobs[-1] == "init"


def test_bf16_a_database_error_is_named_by_type_only(
        tool: Tool, monkeypatch: Any) -> None:
    def broken(*args: Any) -> None:
        raise sa.exc.DataError("x", None, ValueError("a@secret.example"))

    monkeypatch.setattr(state, "require_tables", broken)
    code, out, err = tool("encrypt", "bf_person", "--columns", "email")
    assert code == 1
    assert "a ValueError" in err and "secret" not in out + err


@pytest.mark.parametrize("setup, message", [
    ("bf_setup", "is not <module>:<function>"),
    ("bf_nowhere:setup", "no module named 'bf_nowhere'"),
    ("bf_setup:nothing", "is not a function"),
    ("bf_setup:not_callable", "is not a function")])
def test_a_setup_that_cannot_be_used(
        tool: Tool, setup: str, message: str) -> None:
    code, _, err = tool("init", setup=setup)
    assert code == 2 and message in err


def test_what_the_setup_returns_is_checked(tool: Tool, tmp_path: Path) -> None:
    returned: list[Any] = [None]
    tool.module.setup = lambda job: returned[0]  # type: ignore[attr-defined]
    assert "returned a NoneType" in tool("init")[2]
    returned[0] = sa.create_engine(database_url(tmp_path), execution_options={
        "schema_translate_map": {None: "elsewhere"}})
    code, _, err = tool("init")
    assert code == 1 and "schema_translate_map" in err
    returned[0] = sa.create_engine(database_url(tmp_path))
    code, _, err = tool("init")
    assert code == 1 and "install() was never called" in err
    if SQLITE:
        from sqlalchemy.ext.asyncio import create_async_engine
        returned[0] = create_async_engine("sqlite+aiosqlite://")
        code, _, err = tool("init")
        assert code == 2 and "async engine" in err


@pytest.mark.parametrize("args, message", [
    (("--source", "email"), "COLUMN=LEGACY_COLUMN"),
    (("--source", "email=email_old", "--source", "email=note_old"), "twice"),
    (("--batch-size", "0"), "--batch-size"),
    (("--rows-per-second", "inf"), "--rows-per-second")])
def test_bad_arguments_are_refused_before_anything_is_read(
        tool: Tool, args: tuple[str, ...], message: str) -> None:
    code, _, err = tool("encrypt", "bf_person", "--columns", "email", *args)
    assert code == 1 and message in err


def test_alembic_leaves_the_state_tables_alone(tool: Tool) -> None:
    """docs/31 §12.7: with `state_metadata` beside the application's."""
    from alembic.autogenerate import produce_migrations
    from alembic.migration import MigrationContext

    def proposed(target: Any) -> list[str]:
        with tool.app.engine.connect() as c:
            script = produce_migrations(MigrationContext.configure(c), target)
        assert script.upgrade_ops is not None
        return [type(op).__name__ + " " + str(getattr(op, "table_name", ""))
                for op in script.upgrade_ops.ops]

    ours = {t.name for t in state._TABLES}
    alone = proposed(tool.app.md)
    assert {f"DropTableOp {n}" for n in ours} <= set(alone)
    both = proposed([tool.app.md, state_metadata])
    assert not [op for op in both if op.split()[-1] in ours]


# -- reindex and its check -------------------------------------------------

def test_bf33_reindex_through_the_command(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    values = emails(12)
    first = open_app()
    first.seed("email_old", values)
    first.go(sources={"email": "email_old"})
    tool = Tool(lambda: open_app(email_new={}), capsys, monkeypatch)
    assert report.REINDEX_END == text(7)
    fill = ("reindex", "bf_person", "--target", "email=v2",
            "--rows-per-second", "100000")
    # before the run, the check compares nothing, which is not a pass
    code, out, err = tool(*fill, "--check")
    assert code == 1 and "compared nothing" in err
    assert "none has a value in v2" in out
    # no acknowledgement: no plaintext is converted (PROCEDURE §9 item 1)
    code, out, err = tool(*fill)
    assert (code, err) == (0, "")
    assert report.REINDEX_END in out and report.NOT_INDEXED not in out
    doc = json.loads(out.splitlines()[-1])
    assert (doc["job"], doc["index_complete"], doc["values_written"]) == (
        "reindex", True, 12)
    assert "fully_converted" not in doc
    code, out, err = tool(*fill, "--check", "--sample", "5")
    assert (code, err) == (0, "")
    doc = json.loads(out.splitlines()[-1])
    assert (doc["n"], doc["targets"][0]["sampled"],
            doc["targets"][0]["matched"]) == (5, 5, 5)
    assert "reservoir sampling" in doc["method"]
    assert set(tool.jobs) == {"reindex"}
    # a planted value, and one for no value
    tool.app.sql("UPDATE bf_person SET email_new = :v WHERE id = 1",
                 {"v": b"\x00\x01"})
    code, out, err = tool(*fill, "--check")
    assert code == 1 and "1 mismatch(es) and 0 failure(s)" in err
    assert "A mismatch is a row" in out
    tool.app.sql("UPDATE bf_person SET email = NULL WHERE id = 1")
    # a value that no longer decrypts is a failure, and not a pass either
    damaged = bytearray(tool.app.raw("email")[2])
    damaged[-1] ^= 1
    tool.app.sql("UPDATE bf_person SET email = :v WHERE id = 2",
                 {"v": bytes(damaged)})
    code, _, err = tool(*fill, "--check")
    assert code == 1 and "0 mismatch(es) and 1 failure(s)" in err
    code, out, _ = tool(*fill)
    assert code == 0 and out.splitlines()[4] == report.NOT_INDEXED
    assert report.REINDEX_END in out
    assert json.loads(out.splitlines()[-1])["index_complete"] is False
    assert leaks(tool.output, tool.app, values) == []


def test_bf45_a_column_with_no_envelope_passes_the_check(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    tool = Tool(lambda: open_app(email_new={}), capsys, monkeypatch)
    code, out, err = tool("reindex", "bf_person", "--target", "email=v2",
                          "--check")
    assert (code, err) == (0, "")
    assert "holds no envelope" in out


@pytest.mark.parametrize("args, message", [
    (("--target", "email"), "COLUMN=INDEX_ID"),
    (("--target", "email=v2", "--sample", "5"), "add --check"),
    (("--target", "email=v2", "--check", "--sample", "0"), "at least 1")])
def test_bad_reindex_arguments_are_refused(
        open_app: Any, capsys: Any, monkeypatch: Any,
        args: tuple[str, ...], message: str) -> None:
    tool = Tool(lambda: open_app(email_new={}), capsys, monkeypatch)
    code, _, err = tool("reindex", "bf_person", *args)
    assert code == 1 and message in err
    assert tool.app.runs() == []


def test_a_run_left_running_blocks_another_job(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(20))
    run_id = app.killed(2, sources={"email": "email_old"})
    tool = Tool(lambda: open_app(email_new={}), capsys, monkeypatch)
    code, _, err = tool("reindex", "bf_person", "--target", "email=v2")
    assert code == 1 and run_id in err


# -- verify ----------------------------------------------------------------

def test_bf62_verifys_exit_status(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    app = open_app()
    values = emails(5)
    app.seed("email_old", values)
    tool = Tool(lambda: open_app(mode="readonly"), capsys, monkeypatch)
    check = ("verify", "bf_person", "--columns", "email",
             "--rows-per-second", "100000")
    named = (*check, "--source", "email=email_old")
    ready = "The strict switch's requirements verify can see hold"

    def status(*args: str) -> tuple[int, str]:
        code, out, err = tool(*args)
        # the positive line and the gate's answer never disagree
        doc = json.loads(out.splitlines()[-1])
        assert (ready in out) == doc["strict_gate"]
        assert ("NOT ready to switch" in out) != doc["strict_gate"]
        assert (err == "") == (code == 0)
        assert report.VERIFY_PLAINTEXT_READS in out
        return code, out

    # rows no run has reached: the census does not set the default status
    assert status(*named)[0] == 0
    assert status(*named, "--gate", "strict")[0] == 1
    app.go(sources={"email": "email_old"})
    assert status(*named)[0] == 0
    code, out = status(*named, "--gate", "strict")
    assert code == 0
    assert "for bf_person (email): no pending" in out
    # a shape that is not stated, and one a recorded run contradicts
    code, out = status(*check, "--gate", "strict")
    assert code == 1 and "NOT DETERMINABLE for email" in out
    code, out = status(*check, "--in-place", "email", "--gate", "strict")
    assert code == 1 and "recorded the legacy column email_old" in out
    # a planted mismatch
    app.sql("UPDATE bf_person SET email_old = 'other@x.com' WHERE id = 1")
    code, out = status(*named)
    assert code == 1 and "A mismatch is a value" in out
    assert status(*named, "--gate", "strict")[0] == 1
    app.sql("UPDATE bf_person SET email_old = :v WHERE id = 1",
            {"v": values[1]})
    # an envelope that does not decrypt, with nothing else wrong
    whole = app.raw("email")[2]
    app.sql("UPDATE bf_person SET email = :v WHERE id = 2",
            {"v": whole[:-1] + bytes([whole[-1] ^ 1])})
    assert status(*named)[0] == 1
    assert status(*named, "--gate", "strict")[0] == 1
    app.sql("UPDATE bf_person SET email = :v WHERE id = 2", {"v": whole})
    assert status(*named, "--gate", "strict")[0] == 0
    # a planted plaintext
    app.sql("UPDATE bf_person SET email = :v WHERE id = 2",
            {"v": b"plain@x.com"})
    assert status(*named)[0] == 0
    assert status(*named, "--gate", "strict")[0] == 1
    assert set(tool.jobs) == {"verify"}
    assert leaks(tool.output, app, [*values, "plain@x.com", "other@x.com"]
                 ) == []


def test_verify_says_when_there_are_no_state_tables_and_which_mode(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    app = open_app()
    state_metadata.drop_all(app.engine)
    tool = Tool(lambda: open_app(mode="readonly"), capsys, monkeypatch)
    code, out, _ = tool("verify", "bf_person", "--in-place", "email,note",
                        "--tenant", "tenant", "--gate", "strict")
    assert code == 0 and report.VERIFY_NO_STATE_TABLES in out
    assert json.loads(out.splitlines()[-1])["state_tables"] is False
    tool = Tool(open_app, capsys, monkeypatch)
    code, out, err = tool("verify", "bf_person", "--columns", "email")
    assert code == 1 and out == "" and "read_mode='readonly'" in err
    assert tool("verify", "bf_person", "--columns", "email", "--sample", "0"
                )[0] == 1


# -- rotate, and clear with its check --------------------------------------

def test_bf13_rotate_through_the_command(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    keys = {"key_provider": TwoVersions()}
    values = emails(12)
    app = open_app(client=keys)
    app.seed("email_old", values)
    app.go(sources={"email": "email_old"})
    keys["key_provider"].active = NEW_KEY
    tool = Tool(lambda: open_app(client=keys), capsys, monkeypatch)
    assert report.ROTATE_END == text(2)
    turn = ("rotate", "bf_person", "--columns", "email",
            "--rows-per-second", "100000")
    code, out, err = tool(*turn)
    assert (code, err) == (0, "")
    assert report.ROTATE_END in out and report.NOT_ROTATED not in out
    doc = json.loads(out.splitlines()[-1])
    assert (doc["job"], doc["values_written"], doc["fully_converted"]) == (
        "rotate", 12, True)
    # an envelope that does not decrypt: the report's first line says so
    app.sql("UPDATE bf_person SET email = :v WHERE id = 1",
            {"v": app.raw("email")[1][:-1] + b"\x00\x00"})
    keys["key_provider"].active = NEWER_KEY
    code, out, _ = tool(*turn)
    assert code == 0 and out.splitlines()[4] == report.NOT_ROTATED
    assert "failed with" in out and "11, current 0" in out
    assert leaks(tool.output, app, values) == []


def test_bf46_clear_through_the_command(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("note_old", ["secret note"] * 6,
             tenant=lambda i: ("tenant-one", "tenant-two")[i % 2])
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    before = app.runs()
    tool = Tool(open_app, capsys, monkeypatch)
    assert (report.CLEAR_START, report.CLEAR_END) == (text(8), text(9))
    scope = ("clear", "bf_person", "--columns", "note", "--tenant", "tenant",
             "--scope", "tenant-one", "--rows-per-second", "100000")
    code, out, err = tool(*scope)
    assert code == 1 and out.strip() == report.CLEAR_START
    assert "--acknowledge-lookups-end was not given" in err
    assert app.runs() == before
    code, out, err = tool(*scope, "--check")
    assert code == 1 and "NOT at the gate" in out and "not at the gate" in err
    code, out, err = tool(*scope, "--acknowledge-lookups-end")
    assert (code, err) == (0, "")
    assert out.splitlines()[4].startswith("prefilter: an equality on tenant")
    assert report.CLEAR_END in out
    doc = json.loads(out.splitlines()[-1])
    assert (doc["values_written"], doc["scope_cleared"]) == (3, True)
    assert "fully_converted" not in doc
    code, out, err = tool(*scope, "--check")
    assert (code, err) == (0, "")
    doc = json.loads(out.splitlines()[-1])
    assert (doc["at_gate"], doc["rows_in_scope"], doc["all_rows"]) == (
        True, 3, False)
    digest = hashlib.sha256(b"tenant-one").hexdigest()
    assert doc["scope"] == digest and out.count(digest) == 2
    assert leaks(tool.output, app, ["secret note", "tenant-one",
                                    "tenant-two"]) == []


def test_bf56_a_scope_no_row_is_in_is_said_apart(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    tool = Tool(open_app, capsys, monkeypatch)
    tool.app.seed("email_old", emails(2), tenant="acme")
    scope = ("clear", "bf_person", "--columns", "note", "--tenant", "tenant",
             "--scope", "acne")
    said = "No row of the table is in this scope."
    code, out, _ = tool(*scope, "--check")
    assert code == 0 and "At the gate" in out
    assert any(line.startswith(said) and "the digest above" in line
               for line in out.splitlines())
    code, out, _ = tool(*scope, "--acknowledge-lookups-end")
    assert code == 0 and said in out
    state_metadata.drop_all(tool.app.engine)
    code, out, _ = tool(*scope, "--check")
    assert code == 0 and report.NO_STATE_TABLE in out
    assert json.loads(out.splitlines()[-1])["earlier_runs_compared"] is False


def test_bf47_clear_of_every_row_and_a_resume_by_the_command(
        open_app: Any, capsys: Any, monkeypatch: Any) -> None:
    app = open_app()
    app.seed("email_old", emails(5))
    app.go(sources={"email": "email_old"})
    tool = Tool(open_app, capsys, monkeypatch)
    base = ("clear", "bf_person", "--columns", "email")
    code, _, err = tool(*base, "--acknowledge-lookups-end")
    assert code == 1 and "--all-rows" in err
    code, out, _ = tool(*base, "--all-rows", "--acknowledge-lookups-end")
    assert code == 0 and "prefilter: none" in out
    # a clear run is resumed by naming its tenant again
    p = app.clear_plan(scope="acme")
    run = earlier.new_run(p)
    code, _, err = tool("resume", run.run_id)
    assert code == 1 and "Name the tenant again" in err
    code, out, _ = tool("resume", run.run_id, "--scope", "acme")
    assert code == 0 and "job clear, resumed" in out
