"""Cross-language producer: rows written through **SQLAlchemy**, read by any
core (`docs/08` §4.7, `docs/14` §3).

The cores' own cross harness proves that a value one core encrypts decrypts in
another. It cannot prove that the bytes this adapter puts in a column are
those bytes, because three decisions between an application value and the
stored column are the adapter's: the codec's rendering (`42` is not
self-evidently `b"42"`), the context it assembles from the declarations and
the tenant context variable, and what it hands the core as an index operand.

So this writes rows through a real installed engine and a `Session` (runtime
CSPRNG, no test-mode injection), reads the raw columns back past the types,
and emits a standard `fieldseal-vectors/cross/v3` document that the existing
consumers read unmodified. A mismatched blind index is a silent lookup miss,
not an error, so the index half is the more valuable one (`docs/07` §7).

**What is read and what is stated.** Contexts come from the bindings
`install()` attached, and index declarations from the registry the client
validated, never restated here. The expected plaintexts are written out by
hand: taken from the codec, they would agree with it by construction.

Keys are resolved by `key_ref` against `vectors/keys/test-keys.json`, the
public file every producer uses. `FIELDSEAL_TEST_DB` picks the database, as
for the test suite; CI produces from SQLite, and `test_cross_produce.py` runs
this on both.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import sqlalchemy as sa
from fieldseal import FieldContext, Fieldseal, index_registry_key
from fieldseal.keyprovider import StaticKeyProvider
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

import fieldseal_sqlalchemy
from fieldseal_sqlalchemy import (
    BlindIndex,
    Encrypted,
    IndexColumn,
    Override,
    fieldseal_table,
    install,
    tenant_scope,
)
from tests.conftest import url, write_lock

REPO = Path(__file__).resolve().parents[3]
KEY_REF = "tenant-a-dek-v1"
TENANT = "tenant-0001"

#: Every table's and column's surrogate UUID (spec §6.1), by the name a case
#: is looked up under.
T = "018f6c2e-6a40-7a1e-9a3b-6c1d2e3f5"
UUIDS = {
    "contact": T + "100", "contact.email": T + "101", "contact.phone": T + "102",
    "contact.national_id": T + "103", "contact.member_no": T + "104",
    "contact.archive_ref": T + "105", "contact.legal_name": T + "106",
    "contact.passport_no": T + "107",
    "types": T + "200", "types.text": T + "201", "types.count": T + "202",
    "types.amount": T + "203", "types.ratio": T + "204", "types.flag": T + "205",
    "types.born": T + "206", "types.seen": T + "207", "types.blob": T + "208",
    "doc": T + "300", "doc.body": T + "301", "doc.handle": T + "302",
}


def declare() -> SimpleNamespace:
    """The mapped classes. A function, so that importing this module declares
    nothing: the adapter refuses statements over a column no `install()`
    bound, and the test process installs others."""

    class Base(DeclarativeBase):
        pass

    def enc(kind: type[Any], name: str, **kw: Any) -> Encrypted:
        return Encrypted(kind, column=UUIDS[name], **kw)

    def index(source: str, **kw: Any) -> IndexColumn:
        args: dict[str, Any] = dict(
            source=source, suite_id=0xFF01, idf="hmac-sha512",
            truncate_bits=15, projected_population=100_000)
        return IndexColumn(BlindIndex(**(args | kw)))

    class Contact(Base):
        """One index per declaration shape, each on a column of its own: two
        serving indexes over one source are refused at startup."""

        __tablename__ = "fs_cross_contact"
        __table_args__ = {"info": fieldseal_table(UUIDS["contact"])}
        id: Mapped[int] = mapped_column(primary_key=True)
        email: Mapped[str | None] = mapped_column(enc(str, "contact.email"))
        email_bidx: Mapped[bytes | None] = mapped_column(index("email"))
        phone: Mapped[str | None] = mapped_column(enc(str, "contact.phone"))
        phone_bidx: Mapped[bytes | None] = mapped_column(
            index("phone", normalize="digits-only-v1"))
        # The default cost, which is what an application gets unless it says
        # otherwise, and below it a raised one.
        national_id: Mapped[str | None] = mapped_column(
            enc(str, "contact.national_id"))
        national_id_bidx: Mapped[bytes | None] = mapped_column(
            index("national_id", idf="argon2id"))
        # Both parameters of spec §7.3 above their minimum, so a consumer that
        # reads neither `idf_params` member, or only one, derives other bytes
        # (docs/08 §4.7, #582).
        passport_no: Mapped[str | None] = mapped_column(
            enc(str, "contact.passport_no"))
        passport_no_bidx: Mapped[bytes | None] = mapped_column(
            index("passport_no", idf="argon2id", time_cost=4,
                  memory_kib=65536))
        # Not a string, so the operand is the codec's rendering of it.
        member_no: Mapped[int | None] = mapped_column(
            enc(int, "contact.member_no"))
        member_no_bidx: Mapped[bytes | None] = mapped_column(
            index("member_no", normalize="identity"))
        # Declared under a suite other than the write suite (spec §7.2, #213).
        archive_ref: Mapped[str | None] = mapped_column(
            enc(str, "contact.archive_ref"))
        archive_ref_bidx: Mapped[bytes | None] = mapped_column(
            index("archive_ref", suite_id=0xFF02))
        legal_name: Mapped[str | None] = mapped_column(
            enc(str, "contact.legal_name"))
        legal_name_bidx: Mapped[bytes | None] = mapped_column(index(
            "legal_name", on_unindexable="bucket",
            unindexable_override=Override(
                reason="cross-producer fixture: a name must stay enterable",
                approved_by="tests", date="2026-12-28")))

    class Types(Base):
        """One column for each logical type of spec §3.6."""

        __tablename__ = "fs_cross_types"
        __table_args__ = {"info": fieldseal_table(UUIDS["types"])}
        id: Mapped[int] = mapped_column(primary_key=True)
        text: Mapped[str | None] = mapped_column(enc(str, "types.text"))
        count: Mapped[int | None] = mapped_column(enc(int, "types.count"))
        amount: Mapped[Decimal | None] = mapped_column(enc(Decimal, "types.amount"))
        ratio: Mapped[float | None] = mapped_column(enc(float, "types.ratio"))
        flag: Mapped[bool | None] = mapped_column(enc(bool, "types.flag"))
        born: Mapped[dt.date | None] = mapped_column(enc(dt.date, "types.born"))
        seen: Mapped[dt.datetime | None] = mapped_column(
            enc(dt.datetime, "types.seen"))
        blob: Mapped[bytes | None] = mapped_column(enc(bytes, "types.blob"))

    class Doc(Base):
        """Both columns bound to the tenant, the index through its source."""

        __tablename__ = "fs_cross_doc"
        __table_args__ = {"info": fieldseal_table(UUIDS["doc"])}
        id: Mapped[int] = mapped_column(primary_key=True)
        body: Mapped[str | None] = mapped_column(
            enc(str, "doc.body", tenant_bound=True))
        handle: Mapped[str | None] = mapped_column(
            enc(str, "doc.handle", tenant_bound=True))
        handle_bidx: Mapped[bytes | None] = mapped_column(index("handle"))

    return SimpleNamespace(Base=Base, Contact=Contact, Types=Types, Doc=Doc)


class Producer:
    def __init__(self, engine: Engine, client: Fieldseal) -> None:
        self.engine = engine
        self.client = client
        self.cases: list[dict[str, Any]] = []
        self.index_cases: list[dict[str, Any]] = []

    def save(self, row: Any) -> Any:
        """One row through the unit of work, detached with its id loaded."""
        with Session(self.engine, expire_on_commit=False) as session:
            session.add(row)
            session.commit()
        return row

    def _raw(self, column: sa.Column[Any], pk: int) -> bytes:
        """What the database holds, read past the types, which would
        decrypt it."""
        with self.engine.connect() as c:
            value = c.exec_driver_sql(
                f'SELECT "{column.name}" FROM "{column.table.name}" '
                f"WHERE id = {int(pk)}").scalar_one()
        if not isinstance(value, (bytes, memoryview)):
            raise TypeError(f"{column} holds {type(value).__name__}, not bytes")
        return bytes(value)

    @staticmethod
    def _context(ctx: FieldContext) -> dict[str, Any]:
        return {
            "table_uuid": ctx.table_uuid.hex(),
            "column_uuid": ctx.column_uuid.hex(),
            "tenant_id": None if ctx.tenant_id is None else ctx.tenant_id.hex(),
            "row_id": None if ctx.row_id is None else ctx.row_id.hex(),
            "purpose": ctx.purpose,
        }

    def envelope(self, case_id: str, row: Any, name: str,
                 plaintext: bytes) -> None:
        column = type(row).__table__.c[name]
        self.cases.append({
            "id": f"cross/sqlalchemy/{case_id}",
            "key_ref": KEY_REF,
            "context": self._context(column.type._slot.binding.context()),
            "plaintext": plaintext.hex(),
            "envelope": self._raw(column, row.id).hex(),
        })

    def index(self, case_id: str, row: Any, name: str,
              value: str | bytes | None) -> None:
        """The index column beside `name`. `value=None` is a value the
        normalizer refuses, for which the adapter stored the §7.2 marker."""
        column = type(row).__table__.c[f"{name}_bidx"]
        binding = column.type._slot.binding
        ctx = binding.source.context().for_index(binding.index_id)
        # The declaration the client validated, as it derives under it: not
        # the `BlindIndex`, a constant or the write suite (spec §7.2, #213).
        d = self.client.indexes[index_registry_key(
            ctx.table_uuid, ctx.column_uuid, binding.index_id)]
        declaration: dict[str, Any] = {
            "index_id": d.index_id,
            "suite_id": f"0x{d.suite_id:04X}",
            "idf": d.idf,
            "idf_params": {} if d.argon2 is None else {
                "memory_kib": d.argon2.memory_kib,
                "time_cost": d.argon2.time_cost},
            "normalize": d.normalize,
            "truncate_bits": d.truncate_bits,
            "projected_population": d.projected_population,
            "on_unindexable": d.on_unindexable,
        }
        # The validated index does not carry the approval itself, and a
        # consumer cannot build a bucket declaration without it.
        override = column.type.declaration.unindexable_override
        if override is not None:
            declaration["unindexable_override"] = {
                "reason": override.reason, "approved_by": override.approved_by,
                "date": override.date}
        case: dict[str, Any] = {
            "id": f"cross/sqlalchemy/index/{case_id}",
            "key_ref": KEY_REF,
            "declaration": declaration,
            "context": self._context(ctx),
        }
        if value is None:
            case["value_marker"] = True
        elif isinstance(value, bytes):
            case["value_bytes"] = value.hex()
        else:
            case["value_text"] = value
        case["index"] = self._raw(column, row.id).hex()
        self.index_cases.append(case)


def _write(p: Producer, m: SimpleNamespace) -> None:
    row = p.save(m.Types(
        text="日本語とEmoji 🔐", count=-45, amount=Decimal("1234.50"),
        ratio=0.1, flag=True, born=dt.date(1815, 12, 10),
        # An offset, so the UTC rendering is a decision and not an echo.
        seen=dt.datetime(2026, 12, 28, 6, 30, 0, 123456,
                         tzinfo=dt.timezone(dt.timedelta(hours=-6))),
        blob=bytes([0, 255, 128, 10])))
    p.envelope("string", row, "text", "日本語とEmoji 🔐".encode())
    p.envelope("int", row, "count", b"-45")
    p.envelope("decimal", row, "amount", b"1234.5")
    p.envelope("float", row, "ratio", b"0.1")
    p.envelope("boolean", row, "flag", b"true")
    p.envelope("date", row, "born", b"1815-12-10")
    p.envelope("datetime", row, "seen", b"2026-12-28T12:30:00.123456Z")
    p.envelope("bytes", row, "blob", b"\x00\xff\x80\x0a")
    # A value, not an absence.
    p.envelope("string-empty", p.save(m.Types(text="")), "text", b"")

    ada = p.save(m.Contact(
        email="ada@example.com", phone="+1 (555) 010-4477",
        national_id="AB-123456-C", passport_no="X1234567", member_no=4501,
        archive_ref="Case-0001", legal_name="Ada Lovelace"))
    p.envelope("indexed-column", ada, "email", b"ada@example.com")
    p.index("email-exact", ada, "email", "ada@example.com")
    # MUST land on the same index value as `email-exact` (spec §7.5).
    p.index("email-fold", p.save(m.Contact(email="ADA@EXAMPLE.COM")),
            "email", "ADA@EXAMPLE.COM")
    p.index("email-non-ascii", p.save(m.Contact(email="renée@example.com")),
            "email", "renée@example.com")
    p.index("digits-only", ada, "phone", "+1 (555) 010-4477")
    p.index("argon2id", ada, "national_id", "AB-123456-C")
    p.index("argon2id-raised-cost", ada, "passport_no", "X1234567")
    p.index("identity-int", ada, "member_no", b"4501")
    p.index("suite-ff02", ada, "archive_ref", "Case-0001")
    p.index("legal-name", ada, "legal_name", "Ada Lovelace")
    # The case only an adapter can produce: no caller asked for the marker.
    # U+0378 is unassigned in every published version of Unicode.
    p.index("bucket-marker", p.save(m.Contact(legal_name="Ada\u0378 Lovelace")),
            "legal_name", None)

    with tenant_scope(TENANT):
        doc = p.save(m.Doc(body="tenant-scoped body", handle="ada@example.com"))
        p.envelope("tenant-bound", doc, "body", b"tenant-scoped body")
        p.index("tenant-bound", doc, "handle", "ada@example.com")


def _commit() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True,
            text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def produce() -> dict[str, Any]:
    keys = json.loads((REPO / "vectors" / "keys" / "test-keys.json")
                      .read_text("utf-8"))["keys"]
    key = keys[KEY_REF]
    suite = int(key["suite_id"], 16)
    m = declare()
    metadata = m.Base.metadata
    engine = sa.create_engine(url(), hide_parameters=True)
    try:
        metadata.drop_all(engine)
        metadata.create_all(engine)
        client = install(
            engine, metadata=metadata, lockfile=write_lock(metadata),
            client=dict(
                key_provider=StaticKeyProvider(
                    key_id=bytes.fromhex(key["key_id"]),
                    tenant_dek=bytes.fromhex(key["tenant_dek"]),
                    tenant_index_key=bytes.fromhex(key["tenant_index_key"])),
                allowed_suites={suite}, write_suite=suite, read_mode="strict",
                # Spec §4.8: writing under a provisional suite is an
                # affirmative act here as everywhere.
                arm_provisional_suites=True))
        p = Producer(engine, client)
        _write(p, m)
        metadata.drop_all(engine)
    finally:
        engine.dispose()
    return {
        "schema": "fieldseal-vectors/cross/v3",
        "producer": {
            "implementation": "sqlalchemy",
            "version": fieldseal_sqlalchemy.__version__,
            "commit": _commit(),
            # docs/08 §4.7: the context shapes an adapter cannot produce are
            # named in the artifact. Every registered normalizer is declared
            # above, so none is listed.
            "limitations": [
                {"shape": "row_id-present",
                 "reason": "L3-row binding is not in v0 (docs/31 §4)"}],
            "produced_at": dt.datetime.now(dt.timezone.utc).isoformat(
                timespec="seconds"),
        },
        "suite_id": key["suite_id"],
        "index_cases": p.index_cases,
        "cases": p.cases,
    }


def main() -> int:
    ap = argparse.ArgumentParser(prog="cross_produce (sqlalchemy)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    doc = produce()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=1) + "\n", "utf-8")
    print(f"wrote {args.out} ({len(doc['cases'])} cases, "
          f"{len(doc['index_cases'])} index cases, "
          f"producer sqlalchemy@{doc['producer']['commit'][:12]})",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
