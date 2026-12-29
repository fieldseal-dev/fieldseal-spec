"""A local guard on the cross-language producer (`cross_produce.py`).

The cross job hands its document to the Python, TypeScript and Java cores.
This runs the same command on the database under test, SQLite or Postgres, and
gives the document to the Python consumer that job uses, unmodified. It also
alters the document one value at a time and expects that consumer to fail,
because a check that cannot go red proves nothing.

The producer runs in a process of its own, as in CI.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fieldseal import Argon2Params

from fieldseal_sqlalchemy import codec

from .cross_produce import TENANT, UUIDS

ADAPTER = Path(__file__).resolve().parents[1]
CONSUMER = ADAPTER.parents[1] / "core" / "python" / "tests" / "cross_consume.py"

Doc = dict[str, Any]


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "FIELDSEAL_TEST_MODE"}
    return subprocess.run(
        [sys.executable, *args], cwd=ADAPTER, capture_output=True, text=True,
        encoding="utf-8",
        env=env | {"PYTHONPATH": str(ADAPTER), "PYTHONIOENCODING": "utf-8"})


def _produce(out: Path) -> Doc:
    result = _run("tests/cross_produce.py", "--out", str(out))
    assert result.returncode == 0, result.stderr
    doc: Doc = json.loads(out.read_text("utf-8"))
    return doc


def _consume(doc: Doc, tmp_path: Path) -> tuple[int, Doc]:
    """The Python consumer's exit status and verdict on `doc`."""
    path, verdict = tmp_path / "cross-sqlalchemy.json", tmp_path / "verdict.json"
    path.write_text(json.dumps(doc), "utf-8")
    result = _run(str(CONSUMER), str(path), "--verdict", str(verdict))
    assert verdict.exists(), result.stderr
    return result.returncode, json.loads(verdict.read_text("utf-8"))


@pytest.fixture(scope="module")
def produced(tmp_path_factory: pytest.TempPathFactory) -> Doc:
    return _produce(tmp_path_factory.mktemp("cross") / "cross-sqlalchemy.json")


def _case(doc: Doc, case_id: str) -> Doc:
    found: Doc = next(c for c in doc["cases"] + doc["index_cases"]
                      if c["id"] == f"cross/sqlalchemy/{case_id}")
    return found


def test_the_python_consumer_reads_every_case(
        produced: Doc, tmp_path: Path) -> None:
    status, verdict = _consume(produced, tmp_path)
    assert status == 0, verdict["pairs"]
    assert verdict["producers"] == ["sqlalchemy"]
    assert verdict["summary"] == {
        "pass": len(produced["cases"]) + len(produced["index_cases"]),
        "fail": 0, "skipped": 0, "envelope": len(produced["cases"]),
        "index": len(produced["index_cases"]), "document": 0}


def _flip_index(case: Doc) -> None:
    stored = bytearray.fromhex(case["index"])
    stored[0] ^= 1
    case["index"] = stored.hex()


def _other_tenant(case: Doc) -> None:
    case["context"]["tenant_id"] = b"tenant-0002".hex()


def _default_time_cost(case: Doc) -> None:
    case["declaration"]["idf_params"]["time_cost"] = Argon2Params().time_cost


def _default_memory(case: Doc) -> None:
    case["declaration"]["idf_params"]["memory_kib"] = Argon2Params().memory_kib


def _no_tenant(case: Doc) -> None:
    case["context"]["tenant_id"] = None


def _other_column(case: Doc) -> None:
    case["context"]["column_uuid"] = UUIDS["types.blob"].replace("-", "")


@pytest.mark.parametrize("case_id, alter", [
    ("index/email-exact", _flip_index),
    ("index/argon2id", _flip_index),
    ("index/argon2id-raised-cost", _default_time_cost),
    ("index/argon2id-raised-cost", _default_memory),
    ("index/bucket-marker", _flip_index),
    ("index/tenant-bound", _no_tenant),
    ("index/email-exact", _other_column),
    ("tenant-bound", _other_tenant),
    ("string", _other_column),
])
def test_one_altered_value_fails_the_consumer(
        produced: Doc, tmp_path: Path, case_id: str,
        alter: Callable[[Doc], None]) -> None:
    doc = copy.deepcopy(produced)
    alter(_case(doc, case_id))
    status, verdict = _consume(doc, tmp_path)
    assert status == 1
    assert [p["id"] for p in verdict["pairs"] if p["status"] != "pass"] \
        == [f"cross/sqlalchemy/{case_id}"]


def test_contexts_are_the_declared_ones(produced: Doc) -> None:
    """The producer reads each context from the adapter's binding, so a
    binding that named the wrong column would agree with itself."""
    declared = {
        "string": "types.text", "string-empty": "types.text",
        "int": "types.count", "decimal": "types.amount",
        "float": "types.ratio", "boolean": "types.flag", "date": "types.born",
        "datetime": "types.seen", "bytes": "types.blob",
        "indexed-column": "contact.email", "tenant-bound": "doc.body",
        "index/email-exact": "contact.email", "index/email-fold": "contact.email",
        "index/email-non-ascii": "contact.email",
        "index/digits-only": "contact.phone",
        "index/argon2id": "contact.national_id",
        "index/argon2id-raised-cost": "contact.passport_no",
        "index/identity-int": "contact.member_no",
        "index/suite-ff02": "contact.archive_ref",
        "index/legal-name": "contact.legal_name",
        "index/bucket-marker": "contact.legal_name",
        "index/tenant-bound": "doc.handle",
    }
    for case in produced["cases"] + produced["index_cases"]:
        name = declared.pop(case["id"].removeprefix("cross/sqlalchemy/"))
        assert case["context"] == {
            "table_uuid": UUIDS[name.split(".")[0]].replace("-", ""),
            "column_uuid": UUIDS[name].replace("-", ""),
            "tenant_id": TENANT.encode().hex() if name.startswith("doc.")
            else None,
            "row_id": None,
            "purpose": "index:exact" if "/index/" in case["id"] else "encrypt",
        }, case["id"]
    assert not declared


def test_it_covers_what_the_adapter_decides(produced: Doc) -> None:
    ids = {c["id"].removeprefix("cross/sqlalchemy/") for c in produced["cases"]}
    assert ids >= set(codec._RENDER), "a logical type has no case"

    declarations = [c["declaration"] for c in produced["index_cases"]]
    assert {d["idf"] for d in declarations} == {"argon2id", "hmac-sha512"}
    assert {d["normalize"] for d in declarations} \
        == {"identity", "digits-only-v1", "nfc-casefold-v1"}
    assert {d["suite_id"] for d in declarations} == {"0xFF01", "0xFF02"}
    assert produced["suite_id"] == "0xFF01"

    fold = [_case(produced, f"index/{i}") for i in ("email-exact", "email-fold")]
    assert fold[0]["value_text"] != fold[1]["value_text"]
    assert fold[0]["index"] == fold[1]["index"]

    marker = _case(produced, "index/bucket-marker")
    assert marker["value_marker"] is True
    assert marker["declaration"]["unindexable_override"]

    # docs/08 §4.7: what it cannot produce is declared.
    assert [x["shape"] for x in produced["producer"]["limitations"]] \
        == ["row_id-present"]


def test_each_argon2id_case_states_the_cost_it_was_derived_under(
        produced: Doc) -> None:
    """docs/08 §4.7: a consumer derives under `idf_params` (#582). One case at
    the default cost and one with both parameters above it, so a consumer that
    ignored either would derive other bytes."""
    default = Argon2Params()
    assert _case(produced, "index/argon2id")["declaration"]["idf_params"] == {
        "memory_kib": default.memory_kib, "time_cost": default.time_cost}
    raised = _case(produced, "index/argon2id-raised-cost")
    assert raised["declaration"]["idf_params"] == {
        "memory_kib": 65536, "time_cost": 4}
    assert default.memory_kib < 65536 and default.time_cost < 4


def test_two_runs_share_no_envelope(produced: Doc, tmp_path: Path) -> None:
    """Spec §4.4: the producer is on the runtime CSPRNG, not a test seam.
    The indexes are deterministic, and equal."""
    second = _produce(tmp_path / "second.json")
    assert [c["plaintext"] for c in produced["cases"]] \
        == [c["plaintext"] for c in second["cases"]]
    assert not {c["envelope"] for c in produced["cases"]} \
        & {c["envelope"] for c in second["cases"]}
    assert produced["index_cases"] == second["index_cases"]
