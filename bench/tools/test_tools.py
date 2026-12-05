"""Tests for bench/tools: the data set, the order, the summariser's rules.

Stdlib and pytest only. Run from the repository root:

    python -m pytest bench/tools -q
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import calibrate
import corpus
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

def test_each_round_rotates_so_no_configuration_always_runs_first():
    assert orchestrate.order(3, 3) == [0, 1, 2, 1, 2, 0, 2, 0, 1]
    seq = orchestrate.order(4, 5)
    assert all(seq[r * 4:(r + 1) * 4].count(c) == 1
               for r in range(5) for c in range(4))


def _doc(**machine):
    m = {"class": "dedicated", "git_dirty": False, "power_source": "ac"}
    m.update(machine)
    ctl = {"argon2id": {"median": 1}, "hmac_sha512": {"median": 1}}
    return {"machine": m, "runs": [{"checked": True}], "drift":
            {"drifted": False}, "control_start": ctl, "control_end": ctl}


def test_a_clean_dedicated_session_is_not_a_draft():
    assert orchestrate.draft_reasons(_doc(), 5, False) == []


@pytest.mark.parametrize("machine,runs,expect", [
    ({"git_dirty": True}, 5, "git_dirty"),
    ({"git_dirty": None}, 5, "git_dirty"),
    ({}, 4, "below 5"),
    ({"class": "workstation", "power_source": "battery"}, 5, "mains"),
    ({"class": "workstation", "power_source": None}, 5, "mains"),
    ({"class": "shared"}, 5, "ratios only"),
])
def test_what_makes_a_session_a_draft(machine, runs, expect):
    reasons = orchestrate.draft_reasons(_doc(**machine), runs, False)
    assert any(expect in r for r in reasons), reasons


def test_a_failed_run_or_a_drift_makes_a_draft():
    doc = _doc()
    doc["runs"].append({"checked": False})
    doc["drift"]["drifted"] = True
    reasons = orchestrate.draft_reasons(doc, 5, False)
    assert any("check" in r for r in reasons)
    assert any("drifted" in r for r in reasons)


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


def test_a_difference_is_claimed_only_when_ranges_do_not_overlap():
    enc = summarise.configuration("e", [_run(50, 5000), _run(50, 5100)])
    base = summarise.configuration("b", [_run(50, 1000), _run(50, 1100)])
    vs = summarise.versus(enc, base)
    assert vs["claimed"]
    assert vs["difference"]["min"] < vs["difference"]["median"] \
        < vs["difference"]["max"]
    close = summarise.configuration("c", [_run(50, 1050), _run(50, 1150)])
    assert not summarise.versus(close, base)["claimed"]


def test_an_unknown_schema_is_refused():
    with pytest.raises(SystemExit):
        summarise.summarise({"schema": "fieldseal-bench/0"})
    assert RESULTS_SCHEMA == "fieldseal-bench/1"
