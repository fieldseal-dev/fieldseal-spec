"""The cross producer and consumer at `cross/v3` (docs/08 §4.7, spec §7.2,
#213): the declared suite travels in each index case's declaration, and the
consumer builds the declaration from it, fails without it, and fails on a
schema it does not recognise (`cross/v2` included). The Argon2id cost travels
the same way, in `idf_params` (#582).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cross_consume  # noqa: E402
import cross_produce  # noqa: E402
import pytest  # noqa: E402


def _consume(tmp_path: Path, doc: dict) -> dict:
    f = tmp_path / "cross-python.json"
    f.write_text(json.dumps(doc), "utf-8")
    return cross_consume.consume([f])


def _failures(verdict: dict) -> list[dict]:
    return [p for p in verdict["pairs"] if p["status"] != "pass"]


def test_the_producer_emits_v3_with_the_ff02_case_and_the_consumer_passes_it(
        tmp_path):
    doc = cross_produce.produce()
    assert doc["schema"] == "fieldseal-vectors/cross/v3"
    ff02 = [c for c in doc["index_cases"]
            if c["declaration"]["suite_id"] == "0xFF02"]
    assert [c["id"] for c in ff02] == [
        "cross/python/index/exact-ascii-suite-ff02"]
    assert all("suite_id" in c["declaration"] for c in doc["index_cases"])
    verdict = _consume(tmp_path, doc)
    assert _failures(verdict) == []
    assert verdict["summary"]["index"] == len(doc["index_cases"])


def test_the_ff02_case_differs_from_the_same_value_under_ff01(tmp_path):
    doc = cross_produce.produce()
    by_case = {c["id"].rsplit("/", 1)[1]: c for c in doc["index_cases"]}
    assert (by_case["exact-ascii-suite-ff02"]["index"]
            != by_case["exact-ascii"]["index"])


def test_a_v3_index_case_without_suite_id_fails(tmp_path):
    doc = cross_produce.produce()
    broken = copy.deepcopy(doc)
    del broken["index_cases"][0]["declaration"]["suite_id"]
    failed = _failures(_consume(tmp_path, broken))
    assert [p["id"] for p in failed] == [broken["index_cases"][0]["id"]]
    assert "suite_id" in failed[0]["reason"]


def test_a_consumer_does_not_substitute_the_write_suite(tmp_path):
    doc = cross_produce.produce()
    broken = copy.deepcopy(doc)
    for c in broken["index_cases"]:
        if c["declaration"]["suite_id"] == "0xFF02":
            c["declaration"]["suite_id"] = "0xFF01"
    failed = _failures(_consume(tmp_path, broken))
    assert [p["id"] for p in failed] == [
        "cross/python/index/exact-ascii-suite-ff02"]
    assert "index differs" in failed[0]["reason"]


def test_cross_v2_and_unknown_schemas_fail_closed(tmp_path):
    doc = cross_produce.produce()
    for schema in ("fieldseal-vectors/cross/v2",
                   "fieldseal-vectors/cross/v4", None):
        broken = dict(doc, schema=schema)
        failed = _failures(_consume(tmp_path, broken))
        assert [p["kind"] for p in failed] == ["document"], schema
        assert "unrecognised producer schema" in failed[0]["reason"]


RAISED = "cross/pinned/index/argon2id-raised-cost"


def _raised_cost_doc() -> dict:
    """The producer's document plus one `argon2id` case at `time_cost` 4,
    whose index is the pinned vector's and not one this core derived here."""
    pinned = json.loads(
        (cross_consume.VECTORS / "blind-index" / "argon2id.json")
        .read_text("utf-8"))
    v = next(v for v in pinned["vectors"]
             if v["id"] == "blind-index/argon2id/raised-cost-t4-b15")
    doc = cross_produce.produce()
    doc["index_cases"].append({
        "id": RAISED, "key_ref": "tenant-a-dek-v1",
        "declaration": {
            "index_id": v["index_id"], "suite_id": v["suite_id"],
            "idf": v["idf"],
            "idf_params": {k: v["idf_params"][k]
                           for k in ("memory_kib", "time_cost")},
            "normalize": v["normalize"], "truncate_bits": v["truncate_bits"],
            "projected_population": 100_000, "on_unindexable": "refuse"},
        "context": v["context"], "value_text": v["plaintext_preimage"],
        "index": v["expected"]["index"]})
    return doc


def test_the_consumer_derives_under_the_cost_the_case_states(tmp_path):
    assert _failures(_consume(tmp_path, _raised_cost_doc())) == []


@pytest.mark.parametrize("wrong", [{"time_cost": 3}, {"memory_kib": 40960}])
def test_a_wrong_cost_fails_that_case_alone(tmp_path, wrong):
    doc = _raised_cost_doc()
    doc["index_cases"][-1]["declaration"]["idf_params"] |= wrong
    failed = _failures(_consume(tmp_path, doc))
    assert [p["id"] for p in failed] == [RAISED]
    assert "index differs" in failed[0]["reason"]


@pytest.mark.parametrize("idf, params, reason", [
    ("argon2id", None, "idf_params is not an object"),
    ("argon2id", {}, "argon2id takes idf_params"),
    ("argon2id", {"time_cost": 4}, "argon2id takes idf_params"),
    ("argon2id", {"memory_kib": 32768}, "argon2id takes idf_params"),
    ("argon2id", {"time_cost": 4, "memory_kib": 32768, "parallelism": 1},
     "argon2id takes idf_params"),
    ("argon2id", {"time_cost": 2, "memory_kib": 32768}, "time_cost must be"),
    ("argon2id", {"time_cost": "4", "memory_kib": 32768}, "time_cost must be"),
    ("hmac-sha512", None, "idf_params is not an object"),
    ("hmac-sha512", {"time_cost": 4, "memory_kib": 32768},
     "hmac-sha512 takes idf_params"),
])
def test_a_case_that_misstates_its_cost_is_refused(
        tmp_path, idf, params, reason):
    """Never derived under the default, which for some of these would give
    the producer's own bytes."""
    doc = _raised_cost_doc()
    case = doc["index_cases"][-1 if idf == "argon2id" else 0]
    assert case["declaration"]["idf"] == idf
    if params is None:
        del case["declaration"]["idf_params"]
    else:
        case["declaration"]["idf_params"] = params
    failed = _failures(_consume(tmp_path, doc))
    assert [p["id"] for p in failed] == [case["id"]]
    assert reason in failed[0]["reason"]


def test_the_producer_declares_the_cost_the_corpus_states():
    """The corpus has no `argon2id` case today. The producer copies the
    declaration into its document, so it must derive under the same one."""
    case = _raised_cost_doc()["index_cases"][-1]
    case["case"] = case["id"]
    argon2 = cross_produce.decl_of(case).argon2
    assert (argon2.time_cost, argon2.memory_kib) == (4, 32768)
    del case["declaration"]["idf_params"]["time_cost"]
    with pytest.raises(ValueError, match="argon2id takes idf_params"):
        cross_produce.decl_of(case)
