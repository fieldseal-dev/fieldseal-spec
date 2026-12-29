"""Every scenario of PROCEDURE §10 is a test that cites its id, or is named
here with why it is not (`docs/31` §12.9)."""

from __future__ import annotations

import re
from pathlib import Path

HERE = Path(__file__).parent
PROCEDURE = HERE.parents[2] / "tools/backfill/PROCEDURE.md"

#: The sample check compares the pair its own pass read, so it reads no row
#: again.
NOT_APPLICABLE = {"BF-66"}


def test_every_scenario_is_a_test_or_is_named_here() -> None:
    table = PROCEDURE.read_text(encoding="utf-8")
    listed = set(re.findall(r"^\| (BF-\d+k?) ", table, re.M))
    assert len(listed) == 69
    cited = {f"BF-{m}" for path in HERE.glob("test_backfill_*.py")
             for m in re.findall(r"^def test_bf(\d+k?)_",
                                 path.read_text(encoding="utf-8"), re.M)}
    assert cited <= listed
    assert listed - cited == NOT_APPLICABLE
