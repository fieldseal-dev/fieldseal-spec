"""The README's "Rows you already have", run as printed (`docs/31` §12).

The code is taken from the README, so the text cannot drift from what is tested.
The quickstart is run from the built wheel by `tools/release/smoke.py`.
"""

from __future__ import annotations

import os
import re
import shlex
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

README = Path(__file__).parents[1] / "README.md"


def test_the_backfill_command_runs_as_printed(tmp_path: Path) -> None:
    blocks = {b.splitlines()[0]: b for b in (
        textwrap.dedent(found[2]) for found in re.finditer(
            r"^( *)```(?:python|sh)\n(.*?)^\1```$",
            README.read_text("utf-8"), re.M | re.S))}
    app = tmp_path / "app"
    app.mkdir()
    old = "    id: Mapped[int] = mapped_column(primary_key=True)\n"
    models = blocks["# app/models.py"]
    assert models.count(old) == 1
    (app / "models.py").write_text(models.replace(
        old, old + "    email_legacy: Mapped[str | None]\n"), "utf-8")
    (app / "backfill.py").write_text(blocks["# app/backfill.py"], "utf-8")
    db = blocks["# app/db.py"]
    keys = db[db.index("keys = "):db.index("engine = ")]
    (app / "keys.py").write_text(
        "import os\nfrom fieldseal.keyprovider import StaticKeyProvider\n"
        + keys, "utf-8")
    with sqlite3.connect(tmp_path / "app.db") as c:
        c.executescript(
            "CREATE TABLE patient (id INTEGER PRIMARY KEY, email_legacy TEXT, "
            "email BLOB, email_bidx BLOB); INSERT INTO patient "
            "(email_legacy) VALUES ('ada@example.com'), (NULL)")
    env = {**os.environ, "FIELDSEAL_KEY_ID": "00" * 16,
           "FIELDSEAL_DEK": "11" * 32, "FIELDSEAL_INDEX_KEY": "22" * 32}
    script = "\n".join(b for first, b in blocks.items()
                       if first.startswith("fieldseal-sqlalchemy "))
    lines = [shlex.split(line) for line in
             script.replace("\\\n", " ").splitlines() if line]
    assert [line[1:3] for line in lines] == [
        ["lock", "app.models:Base"], ["backfill", "init"],
        ["backfill", "encrypt"], ["backfill", "verify"],
        ["backfill", "reindex"],
        ["backfill", "reindex"], ["backfill", "rotate"],
        ["backfill", "clear"]]

    def tool(args: list[str]) -> str:
        done = subprocess.run(
            [sys.executable, "-c", "import sys; from fieldseal_sqlalchemy"
             ".cli import main; sys.exit(main())", *args],
            cwd=tmp_path, env=env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout

    lock, init, encrypt, verify, fill, check, rotate, clear = (
        args for _, *args in lines)
    for args in (lock, init):
        tool(args)
    assert '"values_written": 1' in tool(encrypt)
    assert '"strict_gate": true' in tool(verify)
    with sqlite3.connect(tmp_path / "app.db") as c:
        rows = c.execute("SELECT length(email), length(email_bidx) "
                         "FROM patient ORDER BY id").fetchall()
        c.execute("ALTER TABLE patient ADD COLUMN email_v2 BLOB")
    assert rows == [(126, 2), (None, None)]

    # *Fill a new index*: the second index, declared, locked and filled
    index = models[models.index("    email_bidx:"):].rstrip("\n")
    second = index.replace("email_bidx", "email_v2").replace(
        'source="email"', 'source="email", index_id="v2", building=True')
    with (app / "models.py").open("a", encoding="utf-8") as f:
        f.write(second + "\n")
    tool(lock)
    assert '"index_complete": true' in (out := tool(fill))
    assert '"values_written": 1' in out
    assert '"matched": 1, "mismatched": 0' in tool(check)
    assert '"values_written": 0' in tool(fill)

    # *Rotate keys*: the value is under the one key there is
    assert '"values_current": 1' in tool(rotate)

    # *Erase a tenant*: a second table, whose column is tenant-bound
    with (app / "models.py").open("a", encoding="utf-8") as f:
        f.write(textwrap.dedent("""

            class Visit(Base):
                __tablename__ = "visit"
                __table_args__ = {"info": fieldseal_table(
                    "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a60")}

                id: Mapped[int] = mapped_column(primary_key=True)
                tenant_id: Mapped[str]
                note_old: Mapped[str | None]
                note: Mapped[str | None] = mapped_column(Encrypted(
                    str, column="018f6c2e-6a40-7a1e-9a3b-6c1d2e3f4a61",
                    tenant_bound=True))
                note_bidx: Mapped[bytes | None] = mapped_column(
                    IndexColumn(BlindIndex(
                        source="note", suite_id=0xFF01, truncate_bits=15,
                        projected_population=100_000)))
            """))
    with sqlite3.connect(tmp_path / "app.db") as c:
        c.executescript(
            "CREATE TABLE visit (id INTEGER PRIMARY KEY, tenant_id TEXT, "
            "note_old TEXT, note BLOB, note_bidx BLOB); INSERT INTO visit "
            "(tenant_id, note_old) VALUES ('acme', 'a'), ('globex', 'g')")
    tool(lock)
    tool(["backfill", "encrypt", "visit", "--setup", "app.backfill:setup",
          "--source", "note=note_old", "--tenant", "tenant_id",
          "--acknowledge-preexisting-backups"])
    assert '"values_written": 1' in tool(clear)
    assert '"at_gate": true' in tool([
        a if a != "--acknowledge-lookups-end" else "--check" for a in clear])
    with sqlite3.connect(tmp_path / "app.db") as c:
        assert c.execute("SELECT note IS NULL, note_bidx IS NULL FROM visit "
                         "ORDER BY id").fetchall() == [(0, 1), (0, 0)]
