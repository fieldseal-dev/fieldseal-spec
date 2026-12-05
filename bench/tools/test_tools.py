"""Tests for bench/tools: the data set, the order, the summariser's rules.

Stdlib and pytest only. Run from the repository root:

    python -m pytest bench/tools -q
"""

from __future__ import annotations

import itertools
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import calibrate
import corpus
import drafts
import orchestrate
import summarise
from schema import RESULTS_SCHEMA

# -- corpus ------------------------------------------------------------------

def test_the_generator_reproduces_its_golden_values():
    for i, v in corpus.GOLDEN["values"].items():
        assert corpus.value(i) == v
    assert [corpus.term(k, 100_000) for k in range(3)] == \
        corpus.GOLDEN["terms_100000"]


def test_values_are_30_byte_ascii_and_distinct():
    values = [corpus.value(i) for i in range(5000)]
    assert len(set(values)) == len(values)
    assert {len(v.encode("ascii")) for v in values} == {30}
    assert corpus.value(9_999_999).endswith(".9999999@example.org")
    with pytest.raises(ValueError):
        corpus.value(10**7)


def test_terms_are_present_or_absent_as_they_say():
    rows = 1000
    present = absent = 0
    for k in range(20_000):
        is_present, i = corpus.term(k, rows)
        assert (0 <= i < rows) if is_present else (rows <= i < 2 * rows)
        present += is_present
        absent += not is_present
    # 90/10 in expectation (docs/30 §3.2); 20,000 draws land within 1%.
    assert abs(absent / (present + absent) - 0.10) < 0.01


# -- orchestrator ------------------------------------------------------------

def test_each_round_runs_every_configuration_once():
    seq = orchestrate.order(4, 5)
    assert all(seq[r * 4:(r + 1) * 4].count(c) == 1
               for r in range(5) for c in range(4))
    assert orchestrate.order(1, 3) == [0, 0, 0]


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6])
def test_over_the_square_each_configuration_follows_each_other_equally(n):
    rows = orchestrate.williams(n)
    assert len(rows) == (n if n % 2 == 0 else 2 * n)
    follows = {}
    for row in rows:
        assert sorted(row) == list(range(n))
        for a, b in itertools.pairwise(row):
            follows[(a, b)] = follows.get((a, b), 0) + 1
    assert set(follows) == {(a, b) for a in range(n) for b in range(n)
                            if a != b}
    assert len(set(follows.values())) == 1
    # And every configuration opens a round once per n rounds.
    assert sorted(r[0] for r in rows[:n]) == list(range(n))


def test_five_rounds_of_five_do_not_keep_the_same_neighbours():
    # The rotation this replaced always ran c + 1 after c.
    seq = orchestrate.order(5, 5)
    rounds = [seq[r * 5:(r + 1) * 5] for r in range(5)]
    after_0 = {row[row.index(0) + 1] for row in rounds if row[-1] != 0}
    assert len(after_0) > 1


CTL = {"argon2id": {"median": 1}, "hmac_sha512": {"median": 1}}


def _doc(runs=5, **machine):
    m = {"class": "workstation", "git_dirty": False, "power_source": "ac",
         "git_commit": "abc"}
    m.update(machine)
    order_ = ["base", "enc"] * runs
    return {"machine": m, "smoke": False,
            "plan": {"configurations": [{"name": "base"}, {"name": "enc"}]},
            "order": order_,
            "runs": [{"checked": True, "configuration": c} for c in order_],
            "drift": {"drifted": False}, "control_start": CTL,
            "control_end": CTL,
            "git_end": {"git_commit": "abc", "git_dirty": False}}


def test_a_clean_workstation_session_is_not_a_draft():
    assert drafts.reasons(_doc()) == []


@pytest.mark.parametrize("change,expect", [
    ({"git_dirty": True}, "git_dirty"),
    ({"git_dirty": None}, "git_dirty"),
    ({"class": "workstation", "power_source": "battery"}, "mains"),
    ({"class": "workstation", "power_source": None}, "mains"),
    ({"class": "dedicated", "power_source": None}, "mains"),
    ({"class": "dedicated", "name": "no-such-machine"}, "bench/machines"),
    ({"class": "dedicated"}, "bench/machines"),
    ({"class": "shared"}, "ratios only"),
    ({"class": None}, "no machine class"),
])
def test_what_makes_a_session_a_draft(change, expect):
    reasons = drafts.reasons(_doc(**change))
    assert any(expect in r for r in reasons), reasons


def test_fewer_than_five_runs_or_a_smoke_run_is_a_draft():
    assert any("fewer than 5" in r for r in drafts.reasons(_doc(runs=4)))
    doc = _doc()
    doc["smoke"] = True
    assert any("smoke" in r for r in drafts.reasons(doc))


def test_a_failed_run_leaves_four_checked_and_makes_a_draft():
    doc = _doc()
    doc["runs"][0]["checked"] = False
    reasons = drafts.reasons(doc)
    assert any("failed its check" in r for r in reasons)
    assert any("base (4)" in r for r in reasons)


def test_a_drift_or_a_missing_control_makes_a_draft():
    doc = _doc()
    doc["drift"] = {"drifted": True}
    assert any("drifted" in r for r in drafts.reasons(doc))
    doc = _doc()
    doc["control_start"] = {"error": "boom"}
    assert any("did not run" in r for r in drafts.reasons(doc))


def test_an_interrupted_session_is_a_draft():
    # Stopped during the end control: every run, no end control.
    doc = _doc()
    del doc["control_end"], doc["drift"], doc["git_end"]
    assert any("did not finish" in r for r in drafts.reasons(doc))
    # Killed part-way through the runs.
    doc = _doc()
    doc["runs"] = doc["runs"][:3]
    assert any("did not finish" in r for r in drafts.reasons(doc))


def test_a_change_to_the_repository_during_the_session_is_a_draft():
    doc = _doc()
    doc["git_end"] = {"git_commit": "def", "git_dirty": False}
    assert any("commit changed" in r for r in drafts.reasons(doc))
    doc["git_end"] = {"git_commit": "abc", "git_dirty": True}
    assert any("at the end" in r for r in drafts.reasons(doc))


def test_invoke_records_a_failure_and_a_timeout(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("import sys\nprint('working', file=sys.stderr)\n"
                   "raise RuntimeError('the reason')\n")
    got = orchestrate._invoke(["{python}", str(bad)])
    assert got["checked"] is False and got["exit_code"] == 1
    assert "RuntimeError: the reason" in got["error"]
    noise = tmp_path / "noise.py"
    noise.write_text("print('not json')\n")
    assert orchestrate._invoke(["{python}", str(noise)])["checked"] is False
    slow = tmp_path / "slow.py"
    slow.write_text("import time\ntime.sleep(30)\n")
    got = orchestrate._invoke(["{python}", str(slow)], timeout=0.5)
    assert got["checked"] is False and "timed out" in got["error"]
    good = tmp_path / "good.py"
    good.write_text("print('x')\nprint('{\"checked\": true, \"n\": 3}')\n")
    got = orchestrate._invoke(["{python}", str(good)])
    assert got["checked"] is True and got["n"] == 3


def test_drift_is_measured_against_the_start():
    start = {"argon2id": {"median": 100.0}, "hmac_sha512": {"median": 10.0}}
    end = {"argon2id": {"median": 111.0}, "hmac_sha512": {"median": 10.0}}
    got = calibrate.drift(start, end)
    assert got["argon2id"] == 0.11 and got["drifted"]
    end["argon2id"]["median"] = 109.0
    assert not calibrate.drift(start, end)["drifted"]


# -- summariser --------------------------------------------------------------

def test_percentile_counts_follow_docs30_s6():
    assert [summarise.needed(q) for q in summarise.PERCENTILES] == \
        [20, 100, 1000, 10_000]


def test_the_median_is_nearest_rank_too():
    values = [100, 200, 300, 1000] * 5
    stats = summarise.run_stats({"samples": values})
    assert stats["median"] == stats["p50"] == 200
    assert summarise.median([5, 1, 3, 2]) == 2


def test_a_run_below_twenty_samples_has_no_median():
    got = summarise.configuration("x", [_run(19) for _ in range(5)])
    assert "median" not in got and got["median_not_reached"]["needed"] == 20


def test_percentiles_are_nearest_rank():
    values = list(range(1, 101))
    assert summarise.percentile(values, 0.5) == 50
    assert summarise.percentile(values, 0.9) == 90
    assert summarise.percentile(values, 0.99) == 99
    assert summarise.percentile(values, 1.0) == 100
    assert summarise.percentile([7], 0.999) == 7


def _run(n, base=1000, checked=True):
    return {"checked": checked, "unit": "ns",
            "samples": [base + i for i in range(n)], "ops": n,
            "elapsed_ns": n * base}


def test_a_tail_has_a_spread_only_when_each_run_reaches_it():
    each = summarise.configuration("x", [_run(1000) for _ in range(5)])
    assert "spread" in each["tails"]["p99"]
    pooled = summarise.configuration("x", [_run(200) for _ in range(5)])
    assert "pooled_no_spread" in pooled["tails"]["p99"]
    assert pooled["tails"]["p99.9"]["not_reached"]


def test_a_failed_run_carries_no_number():
    got = summarise.configuration("x", [_run(50), _run(50, checked=False)])
    assert got["runs_checked"] == 1 and got["samples_per_run"] == [50]


def _runs(bases, n=50):
    return [_run(n, b) for b in bases]


def test_a_difference_is_claimed_only_when_ranges_do_not_overlap():
    enc = summarise.configuration("e", _runs([5000, 5100, 5050, 5020, 5080]))
    base = summarise.configuration("b", _runs([1000, 1100, 1050, 1020, 1080]))
    vs = summarise.versus(enc, base)
    assert vs["claimed"] and "not_claimed" not in vs
    assert vs["difference"]["min"] < vs["difference"]["median"] \
        < vs["difference"]["max"]
    close = summarise.configuration("c", _runs([1050, 1150, 1100, 1120, 1130]))
    got = summarise.versus(close, base)
    assert not got["claimed"] and "spread" in got["not_claimed"]


def test_touching_ranges_overlap():
    base = summarise.configuration("b", _runs([1000, 1100] * 3))
    touch = summarise.configuration("t", _runs([1100, 1200] * 3))
    assert not summarise.versus(touch, base)["claimed"]


def test_nothing_is_claimed_below_five_checked_runs():
    base = summarise.configuration("b", _runs([1000]))
    enc = summarise.configuration("e", _runs([1001]))
    got = summarise.versus(enc, base)
    assert not got["claimed"] and "fewer than 5" in got["not_claimed"]
    # Four checked of five, on one side, is still below the floor.
    four = summarise.configuration(
        "f", _runs([9000] * 4) + [_run(50, 9000, checked=False)])
    base5 = summarise.configuration("b", _runs([1000] * 5))
    assert not summarise.versus(four, base5)["claimed"]


def test_the_ratio_and_its_range():
    enc = summarise.configuration("e", _runs([4000, 4200, 4100, 4050, 4150]))
    base = summarise.configuration("b", _runs([1000, 1050, 1020, 1010, 1040]))
    r = summarise.versus(enc, base)["ratio"]
    # Run medians are base + 24 (the 25th of 50 samples, nearest-rank).
    assert r["median"] == pytest.approx(4124 / 1044)
    assert r["min"] == pytest.approx(4024 / 1074)
    assert r["max"] == pytest.approx(4224 / 1024)
    assert r["min"] < r["median"] < r["max"]


def test_batched_means_have_a_median_and_no_tails():
    runs = [{"checked": True, "unit": "ns",
             "batch_means": [5.0 + i / 100 for i in range(25)]}
            for _ in range(5)]
    got = summarise.configuration("x", runs)
    assert got["kind"] == "batched-mean" and "tails" not in got
    assert got["median"]["median"] == pytest.approx(5.12)


def _results(runs_by_config, **extra):
    configs = [{"name": "base", "params": {}},
               {"name": "enc", "params": {"baseline": "base"}}]
    runs = []
    for name, rs in runs_by_config.items():
        for r in rs:
            runs.append({**r, "configuration": name,
                         "database": {"engine": "postgres", "version": "16",
                                      "host": "127.0.0.1"}})
    doc = {"schema": RESULTS_SCHEMA, "family": "adapter-overhead",
           "workload": "W4",
           "machine": {"class": "workstation", "name": "m1",
                       "git_dirty": False, "power_source": "ac",
                       "git_commit": "abc"},
           "plan": {"configurations": configs},
           "order": [r["configuration"] for r in runs],
           "runs": runs, "control_start": CTL, "control_end": CTL,
           "drift": {"drifted": False},
           "git_end": {"git_commit": "abc", "git_dirty": False}}
    doc.update(extra)
    return doc


def test_the_table_names_the_machine_and_the_database():
    doc = _results({"base": _runs([1000] * 5), "enc": _runs([3000] * 5)},
                   note="a note")
    text = summarise.table(summarise.summarise(doc))
    assert "m1, class `workstation`" in text
    assert "postgres 16 at 127.0.0.1" in text
    assert "Note: a note" in text and "**Draft:**" not in text
    assert "| p90 | p99 | p99.9 | Max |" in text


def test_an_interrupted_file_with_no_recorded_reasons_reads_as_a_draft():
    doc = _results({"base": _runs([1000] * 5), "enc": _runs([3000] * 5)})
    del doc["control_end"]
    summary = summarise.summarise(doc)
    assert any("did not finish" in r for r in summary["draft_reasons"])
    assert "**Draft:**" in summarise.table(summary)


def test_an_unknown_schema_is_refused():
    with pytest.raises(SystemExit):
        summarise.summarise({"schema": "fieldseal-bench/0"})
    assert RESULTS_SCHEMA == "fieldseal-bench/1"
