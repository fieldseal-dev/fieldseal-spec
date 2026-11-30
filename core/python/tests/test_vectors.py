"""pytest wrapper around the vector harness."""

from __future__ import annotations

import pytest
from run_vectors import run

REPORT = run()


@pytest.mark.parametrize(
    "result", REPORT["results"], ids=[r["id"] for r in REPORT["results"]])
def test_vector(result):
    assert result["status"] == "pass", result.get("reason", "")


def test_held_out_families_are_not_run():
    """A held-out family must be reported as not-run, never as passed or
    skipped -- 'skipped' already means 'this implementation does not claim that
    suite', which is a different statement (docs/14 §4).

    The suite holds nothing out as of 0.6.0-provisional, so this guards the
    rule rather than a case. It used to also assert that
    `blind-index/argon2id.json` was the held-out family; that assertion is now
    `test_argon2id_family_is_pinned_and_run` below, which is the same fact
    from the other side.
    """
    for h in REPORT["held_out"]:
        assert h["status"] == "not-run"


def test_argon2id_family_is_pinned_and_run():
    """Argon2id is derived and counted, not merely present.

    The family was held out of the suite until 2026-08-31 (docs/07 §7), which
    meant this core's harness never derived an Argon2id index -- it refused
    anything but HMAC. A report that counted the file without running it, or a
    harness that quietly fell back to HMAC, would both look green here, so
    assert on derived results rather than on the manifest.
    """
    ids = {r["id"] for r in REPORT["results"] if r["status"] == "pass"}
    argon2 = {i for i in ids if i.startswith("blind-index/argon2id/")}
    assert argon2, "no Argon2id vector was run"
    # The assertion shapes are the ones the hold-out hid: they carried no
    # idf_params until the family was promoted, and both cores treat a missing
    # cost as malformed rather than as "the minimum" (docs/08 §4.4, #62).
    assert any(i.endswith("/unindexable-marker-b15") for i in argon2)
    assert any(i.endswith("/unindexable-bucketed-b15") for i in argon2)
    # A vector off the minima is the only one that can tell a harness that
    # derives at the declared cost from one that derives at its default and
    # happens to agree (docs/08 §4.4; the #108 review caught the TypeScript
    # marker check doing exactly that). Both raised-cost shapes, and the
    # primitive's #pipeline companion, must be present and passing.
    assert any(i.endswith("/raised-cost-t4-b15") for i in argon2)
    assert any(i.endswith("/raised-cost-t4-b15#pipeline") for i in argon2)
    assert any(i.endswith("/unindexable-marker-t4-b15") for i in argon2)
    assert not REPORT["held_out"]


def test_runs_the_invalid_utf8_refusal_vectors_in_both_idf_families():
    """Suite 0.8.0 (G26): docs/09 §7.1 clause 5 on the bytes path, the
    premise docs/14 §4's representability route rests on."""
    ids = {r["id"] for r in REPORT["results"] if r["status"] == "pass"}
    for idf in ("hmac-sha512", "argon2id"):
        for which in ("high", "low"):
            vid = f"blind-index/{idf}/invalid-utf8-{which}-surrogate-b15"
            assert vid in ids, vid


def test_out_of_band_uses_only_docs14_statuses_and_bases():
    """docs/14 §4 (G26): `not-run` is the only non-verdict status, and every
    entry says how it was established."""
    for o in REPORT["out_of_band"]:
        assert o["status"] in ("pass", "fail", "not-run"), o
        assert o.get("basis") in ("direct", "seam", "representability"), o


def test_harness_notes_do_not_contradict_the_results():
    """The #108 review found the TypeScript report describing
    `blind-index/argon2id.json` as held out and not iterated while listing
    30 of its results as passing: `harness_notes` is emitted verbatim
    (docs/14 §4) and nothing asserted on it. A note that names a file whose
    vectors appear in `results` may not say the file was held out or not run.
    """
    import re

    ran = {"/".join(r["id"].split("/")[:2]) for r in REPORT["results"]}
    for note in REPORT["harness_notes"]:
        for fam in re.findall(r"([\w-]+/[\w-]+)\.json", note):
            if fam in ran:
                assert not re.search(
                    r"held out|held-out|not-run|not iterated", note, re.I), note


def test_argon2_params_reads_the_vector_not_the_core():
    """`_argon2_params` is where docs/08 §4.4's rule lives for this core.
    Three things the #108 reviewers asked to see pinned rather than inferred
    from a green run: an HMAC vector's empty `idf_params` yields no Argon2
    parameters at all; a missing cost is an error naming the key, not a bare
    KeyError; and a vector declaring a `version`, `parallelism` or
    `output_len` other than §7.3's is refused rather than silently derived
    at the constant."""
    from run_vectors import _argon2_params

    assert _argon2_params({"idf": "hmac-sha512", "idf_params": {}}) is None
    with pytest.raises(KeyError, match="idf_params.time_cost"):
        _argon2_params({"idf": "argon2id"})
    with pytest.raises(KeyError, match="idf_params.time_cost"):
        _argon2_params({"idf": "argon2id", "idf_params": {"time_cost": 3}})
    ok = _argon2_params({"idf": "argon2id",
                         "idf_params": {"time_cost": 4, "memory_kib": 32768,
                                        "version": 19, "parallelism": 1,
                                        "output_len": 64}})
    assert ok is not None and (ok.time_cost, ok.memory_kib) == (4, 32768)
    with pytest.raises(ValueError, match="parallelism"):
        _argon2_params({"idf": "argon2id",
                        "idf_params": {"time_cost": 3, "memory_kib": 32768,
                                       "parallelism": 2}})


def test_a_vector_the_harness_cannot_derive_is_a_recorded_failure(monkeypatch):
    """The #108 review stripped `idf_params` from the eight Argon2id
    assertion vectors in a copy of the suite: the TypeScript harness recorded
    eight failures and emitted its report; this one aborted with
    `KeyError('idf_params')` and emitted nothing -- no artifact for the CI
    gate. `run_blind_index` now has the per-vector boundary `run_envelope`
    and `run_errors` already had. The same boundary is what keeps the
    `argon2` extra from being a hard dependency of the *report* (a green one
    still needs it): without it, `run()` raised ModuleNotFoundError from
    inside the core and this module errored at collection."""
    import json

    import run_vectors
    from run_vectors import VECTORS, run_blind_index

    doc = json.loads(
        (VECTORS / "blind-index" / "argon2id.json").read_text("utf-8"))
    marker = next(v for v in doc["vectors"]
                  if v["id"].endswith("/unindexable-marker-b15"))
    malformed = json.loads(json.dumps(marker))
    del malformed["inputs"]["idf_params"]
    results: list[dict] = []
    run_blind_index({"vectors": [malformed]}, results)
    assert [(r["id"], r["status"]) for r in results] == [
        (marker["id"], "fail")]
    assert "idf_params" in results[0]["reason"]

    primitive = next(v for v in doc["vectors"] if "assertion" not in v)

    def no_argon2(*_a, **_k):
        raise ModuleNotFoundError("No module named 'argon2'", name="argon2")

    monkeypatch.setattr(run_vectors, "idf", no_argon2)
    results = []
    run_blind_index({"vectors": [primitive]}, results)
    assert {r["id"]: r["status"] for r in results} == {
        primitive["id"]: "fail", primitive["id"] + "#pipeline": "fail"}
    assert all("argon2 extra" in r["reason"] for r in results)


def test_l0_not_claimed_against_a_frozen_format():
    """The suite is provisional (spec §4.8), so a green run must still say so
    -- otherwise the report reads as conformance to a format nobody froze."""
    assert REPORT["provisional_suites"] is True
    assert REPORT["vector_suite_version"].endswith("-provisional")


def test_no_two_vectors_share_an_expected_envelope():
    """A vector whose expected output duplicates another's tests nothing while
    reporting as a passing case, and inflates the count into implying breadth
    the suite does not have. envelope/ff01/purpose-max-index-id was exactly
    that until 2026-08-22."""
    import json

    from run_vectors import VECTORS
    doc = json.loads((VECTORS / "envelope" / "ff01.json").read_text("utf-8"))
    seen: dict[str, str] = {}
    for v in doc["vectors"]:
        env = v["expected"]["envelope"]
        assert env not in seen, f"{v['id']} duplicates {seen.get(env)}"
        seen[env] = v["id"]

def test_carries_every_pinned_decision_key_docs14_requires():
    """docs/14 §4 fixes the key set so two reports can be diffed key by key.
    The TypeScript harness has asserted this since G15; the Python one did
    not, which is how a report could have drifted a key without any test
    noticing (G17, issue #67)."""
    for key in ("decrypt-order", "aad-mismatch", "api-boundary-order",
                "unimplemented-registered-suite", "commitment-construction",
                "key-material-ownership", "index-role-use-budget",
                "wrong-typed-operand"):
        assert REPORT["pinned_decisions"].get(key), key


# docs/14 §4: the keys every core MUST carry *test-backed* -- the generator
# runs the tests each one cites, and claims no level if one is missing or red.
TEST_BACKED = ("index-role-use-budget",  # #225
               "wrong-typed-operand",    # #254 to-do 3
               "decrypt-order")          # #279, decided 2026-11-30


@pytest.mark.parametrize("key", TEST_BACKED)
def test_test_backed_key_is_backed_and_cites_its_tests(key):
    """docs/14 §4: a test-backed pinned decision's text must quote every test
    the generator runs for it, so the text and the run cannot drift apart,
    and on this green run every one of them must have run and passed --
    which is what lets L0 stand."""
    from run_vectors import PINNED_TESTS
    text = REPORT["pinned_decisions"][key]
    cited = PINNED_TESTS.get(key)
    assert cited, key
    for nodeid in cited:
        assert nodeid in text, nodeid
    notes = [n for n in REPORT["harness_notes"]
             if n.startswith(f"pinned_decisions.{key} ")]
    assert len(notes) == 1, notes
    assert notes[0].endswith(". backed"), notes[0]
    assert REPORT["claimed_levels"]["L0"] is True


def test_decrypt_order_is_worded_by_the_spec_s_outcomes():
    """docs/14 §4's `decrypt-order` row (#254 to-do 3): the operand step
    first, then recognition by spec §3.4's outcomes with floors named as the
    spec names them -- never this core's internal thresholds (`len<1`,
    `len<51`), on which two cores that agree on every outcome would diff.
    And (#279) the text names where this core's decrypt refuses a bad
    context, which the tests it cites measure; each cited test must exist,
    so the declaration cannot outlive its measurement."""
    import re

    import test_parity
    text = REPORT["pinned_decisions"]["decrypt-order"]
    assert text.startswith("an operand that is not bytes"), text
    assert not re.search(r"len\s*(<|>|≤|≥|<=|>=)", text), text
    for outcome in ("NOT_CIPHERTEXT", "UNKNOWN_FORMAT_VERSION",
                    "minimum envelope length", "111"):
        assert outcome in text, outcome
    assert "CONFIGURATION_ERROR" in text, text
    cited = re.findall(r"tests/test_parity\.py::(\w+)", text)
    assert cited, text
    for name in cited:
        assert callable(getattr(test_parity, name, None)), name


def test_a_missing_backing_test_withholds_the_level():
    """docs/14 §4's "did not run" branch, without mutating source: a cited
    node id that does not exist is `missing`, never a pass. `run()` turns any
    non-pass into L0 false, and `main()` exits 1 on L0 false."""
    from run_vectors import run_pinned_tests
    pins = run_pinned_tests({"index-role-use-budget": (
        "tests/test_index_role_budget.py::TestIndexRoleUseBudget::"
        "test_does_not_exist",)})
    pin = pins["index-role-use-budget"]
    assert pin["status"] == "missing", pin
    assert set(pin["tests"].values()) == {"missing"}


def _junit_cases(*results):
    """junit `testcase` elements for test_x's parametrisations, in order:
    each result is (param, outcome), outcome one of pass/failure/error/
    skipped."""
    import xml.etree.ElementTree as ET
    suite = ET.Element("testsuite")
    for param, outcome in results:
        case = ET.SubElement(suite, "testcase", classname="tests.test_x",
                             name=f"test_x[{param}]")
        if outcome != "pass":
            ET.SubElement(case, outcome)
    return list(ET.fromstring(ET.tostring(suite)).iter("testcase"))


@pytest.mark.parametrize("results, expected", [
    ((("a", "failure"), ("b", "pass")), "fail"),
    ((("a", "pass"), ("b", "failure")), "fail"),
    ((("a", "error"), ("b", "pass")), "fail"),
    ((("a", "pass"), ("b", "skipped")), "fail"),
    ((("a", "pass"), ("b", "pass")), "pass"),
], ids=["fail-then-pass", "pass-then-fail", "error-then-pass",
        "pass-then-skip", "all-pass"])
def test_a_parametrised_backing_test_passes_only_if_every_case_does(
        results, expected):
    """docs/14 §4: L0 must not stand on a red backing test. A function-level
    node id covers every parametrisation, and one bad case fails it in either
    order. Built from a small junit document, so no failing test file runs."""
    from run_vectors import _classify_junit_cases, _junit_address
    nid = "tests/test_x.py::test_x"
    got = _classify_junit_cases(_junit_cases(*results),
                                {_junit_address(nid): nid}, {nid: "missing"})
    assert got == {nid: expected}, got


def test_a_node_id_no_junit_case_names_stays_missing():
    from run_vectors import _classify_junit_cases, _junit_address
    nid = "tests/test_y.py::test_y"
    got = _classify_junit_cases(_junit_cases(("a", "pass")),
                                {_junit_address(nid): nid}, {nid: "missing"})
    assert got == {nid: "missing"}, got


def test_does_not_declare_decisions_the_spec_has_taken_over():
    """G15 (#48) closed these four into the text; a report still declaring one
    would misreport the core as making a choice it no longer makes."""
    for key in ("unknown-format-version-set", "provisional-arming",
                "rotate-in-permissive", "normalizer-text-over-bytes"):
        assert key not in REPORT["pinned_decisions"], key
