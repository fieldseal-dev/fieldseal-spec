"""The `rotate` job over a live database: PROCEDURE §7's scenarios (`docs/31`
§12.9), each test citing the ids it covers."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from typing import Any

import pytest
from fieldseal import read_header

from fieldseal_sqlalchemy import tenant_scope
from fieldseal_sqlalchemy.backfill import BackfillError, runner, state

from .backfill_harness import (
    FAST,
    NEW_KEY,
    NEWER_KEY,
    U_EMAIL,
    App,
    Kill,
    TwoVersions,
    drive,
    emails,
    in_thread,
    kill_after,
    leaks,
)
from .conftest import KEY_ID

pytestmark = pytest.mark.filterwarnings(
    "ignore::fieldseal.errors.FieldsealWarning")

Open = Callable[..., App]
TWO = {"email": "email_old"}
RESERVED = b"\x02" + b"\x00" * 130  # `fmt_ver` 0x02, over 111 bytes


@pytest.fixture
def keys() -> TwoVersions:
    return TwoVersions()


@pytest.fixture
def app(open_app: Open, keys: TwoVersions) -> App:
    return open_app(client={"key_provider": keys}, email_new={})


def convert(app: App, values: list[Any], start: int = 0) -> None:
    app.seed("email_old", values, start=start)
    app.go(sources=TWO)


def under(app: App, column: str = "email") -> dict[int, bytes | None]:
    """The key each envelope is under, by id."""
    found = {}
    for i, v in app.raw(column).items():
        header = None if v is None else read_header(v)
        found[i] = None if header is None else bytes(header.key_id)
    return found


def test_bf11_every_kind_of_value(app: App, keys: TwoVersions) -> None:
    values = emails(12, "old")
    convert(app, values)
    keys.active = NEW_KEY
    convert(app, emails(3, "new"), start=12)
    app.seed("email", [None, b"plain@x.com", RESERVED], start=15)
    app.sql("UPDATE bf_person SET touched = 1")
    before = app.stored()
    run = app.rotate().run
    assert (run.status, run.rows_scanned, run.values_written,
            run.values_current, run.values_null, run.values_anomalous,
            run.values_failed) == ("complete", 18, 12, 3, 1, 2, 0)
    after = app.stored()
    assert set(list(under(app).values())[:15]) == {NEW_KEY}
    changed = [i for i in range(18) if after["email"][i] != before["email"][i]]
    assert changed == list(range(12))
    # every index, and every other column, keeps its bytes
    del before["email"], after["email"]
    assert after == before
    assert None not in list(after["email_new"].values())[:15]
    app.sql("DELETE FROM bf_person WHERE id >= 15")
    assert list(app.values("email").values())[:12] == values
    for i, v in enumerate(values):
        assert app.find("email", v) == [i]


def test_bf11_a_value_not_under_the_write_suite_is_rotated(
        app: App, keys: TwoVersions, monkeypatch: Any) -> None:
    """0xFF02 has no implementation in this build, so the client only says
    that it is the write suite: the values are under the key a write uses."""
    convert(app, emails(4))
    before = app.raw("email")
    monkeypatch.setattr(type(app.client), "write_suite",
                        property(lambda self: 0xFF02))
    p, run = app.begin_rotate()
    assert p.config["write_suite"] == 0xFF02
    assert drive(p, run).run.values_written == 4
    after = app.raw("email")
    assert all(after[i] != before[i] for i in before)
    assert list(app.values("email").values()) == emails(4)


def test_the_plaintext_passes_through_no_codec(app: App, keys: TwoVersions
                                               ) -> None:
    """Bytes that are not a value of the column's type any more are rotated
    as they are."""
    b = app.t.c.email.type._slot.binding
    app.seed("email", [app.client.encrypt(b"\xff\xfe", b.context())])
    keys.active = NEW_KEY
    assert app.rotate().run.values_written == 1
    assert app.client.decrypt(app.raw("email")[0], b.context()) == b"\xff\xfe"


def test_bf12_killed_and_resumed_then_a_new_run(app: App, keys: TwoVersions
                                                ) -> None:
    convert(app, emails(25))
    keys.active = NEW_KEY
    p, run = app.begin_rotate()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(3))  # 1 + 2 + 4 rows
    before = app.raw("email")
    assert list(under(app).values()) == [NEW_KEY] * 7 + [KEY_ID] * 18
    outcome = app.resume(run.run_id)
    assert (outcome.run.values_written, outcome.process_rows) == (25, 18)
    after = app.raw("email")
    assert {i: after[i] for i in range(7)} == {i: before[i] for i in range(7)}
    again = app.rotate().run
    assert (again.values_written, again.values_current) == (0, 25)
    assert app.raw("email") == after


def test_bf12_a_resume_under_another_write_suite_is_refused(
        app: App, monkeypatch: Any) -> None:
    convert(app, emails(20))
    p, run = app.begin_rotate()
    with pytest.raises(Kill):
        drive(p, run, hooks=kill_after(2))
    monkeypatch.setattr(type(app.client), "write_suite",
                        property(lambda self: 0xFF02))
    with pytest.raises(BackfillError, match="Differs: write_suite"):
        app.resume(run.run_id)


def test_bf13_an_envelope_that_does_not_decrypt_fails_alone(
        app: App, keys: TwoVersions) -> None:
    convert(app, emails(5))
    damaged = bytearray(app.raw("email")[2])
    damaged[-1] ^= 1
    app.sql("UPDATE bf_person SET email = :v WHERE id = 2",
            {"v": bytes(damaged)})
    keys.active = NEW_KEY
    outcome = app.rotate()
    assert (outcome.run.status, outcome.run.values_written) == ("complete", 4)
    assert app.failures() == [("2", U_EMAIL, "COMMITMENT_INVALID")]
    assert app.raw("email")[2] == bytes(damaged)


def test_bf13_an_envelope_under_a_destroyed_key(app: App, keys: TwoVersions
                                                ) -> None:
    convert(app, emails(2))
    keys.active = NEW_KEY
    del keys.deks[KEY_ID]
    assert app.rotate().failures_by_code == {"KEY_UNAVAILABLE": 2}


# -- the write key id (PROCEDURE §7.2) -------------------------------------

def test_the_probe_runs_once_a_batch_for_each_context(
        app: App, keys: TwoVersions, monkeypatch: Any) -> None:
    app.seed("note_old", ["n"] * 7, tenant=lambda i: ("a", "b")[i % 2])
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    keys.active = NEW_KEY
    probes: list[Any] = []
    real = type(app.client).encrypt

    def encrypt(self: Any, value: Any, ctx: Any) -> bytes:
        if value == b"":
            probes.append(ctx.tenant_id)
        return real(self, value, ctx)

    monkeypatch.setattr(type(app.client), "encrypt", encrypt)
    p, run = app.begin_rotate(["note"], "tenant")
    outcome = drive(p, run)
    assert outcome.run.values_written == 7
    # batches of 1, 2 and 4 rows: none carries a key id to the next
    assert probes == [b"a", b"b", b"a", b"b", b"a"]


def test_a_probe_that_fails_is_not_tried_again_in_its_batch(
        app: App, monkeypatch: Any) -> None:
    from fieldseal.errors import KeyUnavailable
    convert(app, emails(7))
    tried: list[int] = []

    def encrypt(self: Any, value: Any, ctx: Any) -> bytes:
        tried.append(1)
        raise KeyUnavailable("gone")

    monkeypatch.setattr(type(app.client), "encrypt", encrypt)
    monkeypatch.setattr(type(app.client), "warm_blocking",
                        lambda self, contexts: None)
    assert app.rotate().failures_by_code == {"KEY_UNAVAILABLE": 7}
    assert len(tried) == 2 * 3  # each batch once, and once after the warm-up


def test_a_key_activated_during_a_run_is_used_from_the_next_batch(
        app: App, keys: TwoVersions) -> None:
    convert(app, emails(25))
    keys.active = NEW_KEY

    def activate(seq: int) -> None:
        if seq == 3:
            keys.active = NEWER_KEY

    app.rotate(hooks=runner.Hooks(between_batches=activate))
    assert list(under(app).values()) == [NEW_KEY] * 7 + [NEWER_KEY] * 18
    again = app.rotate().run
    assert (again.values_written, again.values_current) == (7, 18)


def test_a_key_id_the_probe_did_not_find_stops_the_process(
        app: App, keys: TwoVersions) -> None:
    """A provider whose key id depends on something the context does not
    carry: a stop, and nothing recorded (PROCEDURE §7.3 step 2)."""
    convert(app, emails(5))
    before = app.stored()
    turns = itertools.cycle([NEW_KEY, NEWER_KEY])

    class Flapping(TwoVersions):
        def encryption_key(self, ctx: Any) -> Any:
            if ctx.purpose == "encrypt":
                self.active = next(turns)
            return super().encryption_key(ctx)

    keys.__class__ = Flapping
    p, run = app.begin_rotate()
    with pytest.raises(runner.KeyIdMismatch, match="still `running`"):
        drive(p, run)
    after = app.run(run.run_id)
    assert (after.status, after.batch_seq, after.values_failed) == (
        "running", 0, 0)
    assert app.failures() == [] and app.stored() == before


# -- tenants, and the application ------------------------------------------

def test_a_rotated_value_that_is_no_envelope_fails_its_value(
        app: App, keys: TwoVersions, monkeypatch: Any) -> None:
    app.seed("email_old", emails(2))
    app.go(sources={"email": "email_old"})
    before = app.stored()
    keys.active = NEW_KEY
    monkeypatch.setattr(type(app.client), "rotate",
                        lambda self, stored, ctx: b"no envelope")
    run = app.rotate().run
    assert (run.status, run.values_written, run.values_failed) == (
        "complete", 0, 2)
    assert {code for _, _, code in app.failures()} == {"INTERNAL"}
    assert app.stored() == before


def test_each_value_is_rotated_under_its_own_rows_tenant(
        app: App, keys: TwoVersions) -> None:
    app.seed("note_old", ["same"] * 6,
             tenant=lambda i: ("acme", "globex")[i % 2])
    app.go(columns=["note"], sources={"note": "note_old"}, tenant="tenant")
    app.sql("UPDATE bf_person SET tenant = NULL WHERE id = 4")
    app.sql("UPDATE bf_person SET tenant = 'acme' WHERE id = 5")
    before = app.raw("note")
    keys.active = NEW_KEY
    with tenant_scope("someone-else"):  # never used by the run
        outcome = app.rotate(["note"], "tenant")
    assert outcome.run.values_written == 4
    assert outcome.failures_by_code == {"CONTEXT_UNAVAILABLE": 1,
                                        "COMMITMENT_INVALID": 1}
    after = app.raw("note")
    assert (after[4], after[5]) == (before[4], before[5])
    app.sql("DELETE FROM bf_person WHERE id >= 4")
    assert app.values("note", "acme") == {0: "same", 2: "same"}
    assert app.values("note", "globex") == {1: "same", 3: "same"}


def test_an_application_write_to_a_selected_row_is_not_lost(
        app: App, open_app: Open, keys: TwoVersions) -> None:
    convert(app, emails(3))
    keys.active = NEW_KEY
    other = open_app(client={"key_provider": keys}, email_new={})
    writes: list[Any] = []

    def update() -> None:
        import sqlalchemy as sa
        with other.engine.begin() as c:
            c.execute(sa.update(other.t).where(
                other.t.c.id == sa.bindparam("k")),
                [{"k": 0, "email": "theirs@x.com"}])

    def after_select(rows: Any) -> None:
        if not writes:
            writes.append(in_thread(update))
            writes[0][0].join(0.3)
            assert writes[0][0].is_alive()

    app.rotate(hooks=runner.Hooks(after_select=after_select))
    writes[0][0].join(30)
    assert "error" not in writes[0][1]
    assert app.values("email")[0] == "theirs@x.com"


# -- what a run records and refuses ----------------------------------------

def test_the_configuration_records_the_suite_and_no_index(app: App) -> None:
    _, run = app.begin_rotate()
    doc = json.loads(app.run(run.run_id).config)
    assert (doc["job"], doc["write_suite"], doc["scope"]) == (
        "rotate", 0xFF01, None)
    assert [c["indexes"] for c in doc["columns"]] == [[]]


def test_a_new_run_is_held_to_no_earlier_run(app: App, open_app: Open,
                                             keys: TwoVersions) -> None:
    """It derives no index value, so another declaration of one is not its
    business."""
    convert(app, emails(2))
    keys.active = NEW_KEY
    other = open_app(client={"key_provider": keys},
                     email_new={"truncate_bits": 14})
    with pytest.raises(BackfillError):
        other.begin(sources=TWO)
    assert other.rotate().run.values_written == 2
    assert other.said == []


def test_a_readonly_client_and_a_missing_tenant_are_refused(
        open_app: Open) -> None:
    with pytest.raises(BackfillError, match="`rotate` writes"):
        open_app(mode="readonly").rotate()
    with pytest.raises(BackfillError, match="names no tenant column"):
        open_app().rotate(["note"])
    assert open_app().runs() == []


def test_bf64_a_batch_cut_off_leaves_its_rest_for_the_next(
        app: App, keys: TwoVersions, monkeypatch: Any) -> None:
    convert(app, emails(20))
    keys.active = NEW_KEY
    now, calls = [0.0], list[int]()
    real = type(app.client).rotate

    def rotate(self: Any, *args: Any) -> bytes:
        calls.append(1)
        now[0] += 0.001 if len(calls) <= 7 else 0.6
        return real(self, *args)

    monkeypatch.setattr(type(app.client), "rotate", rotate)
    p, run = app.begin_rotate()
    outcome = drive(p, run, limits=FAST, clock=lambda: now[0])
    assert (outcome.run.values_written, outcome.batch_rows_max,
            len(calls)) == (20, 4, 20)


def test_bf16_no_value_reaches_the_state_tables(app: App, keys: TwoVersions
                                                ) -> None:
    values = emails(5)
    convert(app, values)
    app.sql("UPDATE bf_person SET email = :v WHERE id = 1",
            {"v": app.raw("email")[1][:-1] + b"\x00"})
    keys.active = NEW_KEY
    app.rotate()
    dump = json.dumps([list(map(str, r)) for t in state._TABLES
                       for r in app.sql(f"SELECT * FROM {t.name}")])
    assert "rotate" in dump and leaks(dump, app, values) == []
