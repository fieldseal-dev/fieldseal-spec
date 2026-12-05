"""The W4 harness fails a run, with no numbers, on a wrong answer and on a
key-cache eviction (docs/30 §5.3, §3.1). SQLite, a few rows, each step a
subprocess as the orchestrator runs it. From the repository root:

    python -m pytest bench/adapter-overhead/django -q
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
W4 = os.path.join(HERE, "w4.py")
ROWS = 60


def _w4(*argv: str, state: str, ok: bool = True) -> dict:
    env = {k: v for k, v in os.environ.items() if k != "FIELDSEAL_TEST_MODE"}
    done = subprocess.run(
        [sys.executable, W4, *argv, "--db", "sqlite", "--rows", str(ROWS),
         "--state-dir", state],
        capture_output=True, text=True, cwd=REPO, env=env, check=False)
    assert (done.returncode == 0) == ok, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.fixture(scope="module")
def state(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("w4"))
    _w4("prepare", "--configs", "baseline,hmac-b15", "--load-workers", "1",
        state=path)
    return path


def _run(config: str, state: str, *extra: str, ok: bool = True) -> dict:
    return _w4("run", "--config", config, "--lookups", "30", "--warmup", "2",
               *extra, state=state, ok=ok)


def test_a_clean_run_is_checked_and_carries_its_samples(state):
    got = _run("hmac-b15", state)
    assert got["checked"] and len(got["samples"]) == 30
    assert got["cache_evictions"] and not any(got["cache_evictions"].values())
    assert got["code"]["fieldseal"].startswith("core/python/src/")


def test_a_wrong_answer_fails_the_run_and_drops_its_numbers(state, tmp_path):
    template = os.path.join(state, f"w4_baseline_{ROWS}.sqlite3")
    saved = tmp_path / "baseline.sqlite3"
    with open(template, "rb") as f:
        saved.write_bytes(f.read())
    try:
        conn = sqlite3.connect(template)
        with conn:
            # Every row but the pre-check's (rows // 3), so the run reaches
            # the timed loop and its comparisons are what catch it.
            conn.execute("UPDATE w4app_baseline SET email = 'x' || email "
                         "WHERE seq != ?", (ROWS // 3,))
        conn.close()
        got = _run("baseline", state, ok=False)
    finally:
        with open(template, "wb") as f:
            f.write(saved.read_bytes())
    assert got["checked"] is False
    assert "wrong answer" in got["error"]
    assert "samples" not in got


def test_an_eviction_fails_the_run_and_drops_its_numbers(state):
    # A one-entry cache: the DEK and the index key evict each other. The
    # adapter's read path then finds the DEK gone and refuses, rather than
    # fetching it again inside a timed lookup; either way the run fails.
    got = _run("hmac-b15", state, "--cache-capacity", "1", ok=False)
    assert got["checked"] is False
    assert "evicted" in got["error"] or "KeyUnavailable" in got["error"]
    assert "samples" not in got and "candidates" not in got


def test_test_mode_is_refused(state):
    env = {**os.environ, "FIELDSEAL_TEST_MODE": "1"}
    done = subprocess.run(
        [sys.executable, W4, "run", "--config", "baseline", "--lookups", "1",
         "--warmup", "0", "--db", "sqlite", "--rows", str(ROWS),
         "--state-dir", state], capture_output=True, text=True, cwd=REPO,
        env=env, check=False)
    assert done.returncode != 0 and "FIELDSEAL_TEST_MODE" in done.stderr
