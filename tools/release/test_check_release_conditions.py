"""The adapter-to-core dependency check in check_release_conditions.py (#483),
for the Django and SQLAlchemy wheels, the Prisma tarball and the Hibernate POM
in the Maven Central bundle; and its check that the directory holds every
published package once, all at one version (#563).

Until #483 the check passed an adapter wheel with no requirement on the core
at all (reproduced on the real Django wheel), and never read the version of
the Prisma tarball's `@fieldseal/core` dependency. `smoke.py` installs both
wheels together, so it cannot see either.

Each case takes the real artifacts that `build_dists.py` made, breaks the
adapter's dependency on the core one way, and asserts the check fails with a
message naming it; the unbroken artifacts must pass first. A case about the set
takes the whole directory, less one artifact or with one changed. The npm
range reader is tested on its own as well.

    python tools/release/build_dists.py --out dist-release
    python tools/release/test_check_release_conditions.py dist-release

Without a directory, only the range-reader tests run.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_release_conditions as c  # noqa: E402

DIST: Path | None = None


def contains(spec: str, *versions: str) -> list[bool]:
    allowed = c.npm_range(spec)
    assert allowed is not None, f"{spec!r} was not read"
    return [allowed.contains(v, prereleases=True) for v in versions]


def test_caret_on_a_zero_minor_stays_in_the_minor() -> None:
    assert contains("^0.2.1", "0.2.0", "0.2.1", "0.2.999", "0.3.0") == [False, True, True, False]


def test_caret_on_zero_zero_stays_in_the_patch() -> None:
    assert contains("^0.0.3", "0.0.3", "0.0.4") == [True, False]


def test_caret_on_a_major() -> None:
    assert contains("^1.2.3", "1.2.3", "1.9.0", "2.0.0") == [True, True, False]


def test_tilde() -> None:
    assert contains("~0.2.1", "0.2.1", "0.2.9", "0.3.0") == [True, True, False]


def test_comparators() -> None:
    assert contains(">=0.2.0 <0.3.0", "0.1.9", "0.2.0", "0.2.9", "0.3.0") == [False, True, True, False]
    assert contains("0.2.1", "0.2.1", "0.2.2") == [True, False]


def test_forms_a_release_has_no_use_for_are_not_read() -> None:
    for spec in ("*", "", "latest", "0.2.x", "^0.2.1 || ^0.3.0", "0.2.0 - 0.2.9", "file:../core", "^0.2"):
        assert c.npm_range(spec) is None, spec


# --- Plants on the real artifacts ------------------------------------------


def run(path: Path, check: Callable[[Path], None]) -> list[str]:
    c.failures.clear()
    check(path)
    found = list(c.failures)
    c.failures.clear()
    return found


ADAPTER_WHEELS = ("fieldseal_django", "fieldseal_sqlalchemy")


def adapter_wheel(dist: Path, name: str = "fieldseal_django") -> Path:
    (path,) = sorted(dist.glob(f"{name}-*.whl"))
    return path


def adapter_tarball(dist: Path) -> Path:
    (path,) = sorted(dist.glob("fieldseal-prisma-*.tgz"))
    return path


def rewrite_wheel(src: Path, dst: Path, edit: Callable[[str], str]) -> None:
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item)
            if item.filename.endswith(".dist-info/METADATA"):
                data = edit(data.decode()).encode()
            zout.writestr(item, data)


def rewrite_tarball(src: Path, dst: Path, edit: Callable[[dict[str, object]], None]) -> None:
    with tarfile.open(src) as tin, tarfile.open(dst, "w:gz") as tout:
        for member in tin.getmembers():
            f = tin.extractfile(member)
            data = f.read() if f is not None else None
            if member.name == "package/package.json" and data is not None:
                manifest = json.loads(data)
                edit(manifest)
                data = json.dumps(manifest, indent=2).encode()
                member.size = len(data)
            tout.addfile(member, io.BytesIO(data) if data is not None else None)


def java_bundle(dist: Path) -> Path:
    (path,) = sorted(dist.glob("fieldseal-java-*-bundle.zip"))
    return path


ADAPTER_POM = re.compile(r"fieldseal-hibernate-[^/]*\.pom$")


def rewrite_bundle(src: Path, dst: Path, edit: Callable[[str], str], drop: str = "") -> None:
    """The Hibernate POM edited, its checksums recomputed so a case's finding is
    the edit and not a stale checksum; entries ending in `drop` left out."""
    with zipfile.ZipFile(src) as zin:
        files = {n: zin.read(n) for n in zin.namelist() if not (drop and n.endswith(drop))}
    for name in [n for n in files if ADAPTER_POM.search(n)]:
        files[name] = edit(files[name].decode()).encode()
        for algo in ("md5", "sha1"):
            files[f"{name}.{algo}"] = hashlib.new(algo, files[name]).hexdigest().encode()
    with zipfile.ZipFile(dst, "w") as zout:
        for name, data in files.items():
            zout.writestr(name, data)


def bundle_case(edit: Callable[[str], str], *fragments: str, drop: str = "") -> None:
    assert DIST is not None
    src = java_bundle(DIST)
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / src.name
        rewrite_bundle(src, dst, edit, drop)
        found = run(dst, c.bundle)
    for fragment in fragments:
        assert any(fragment in f for f in found), f"no finding with {fragment!r} in {found}"


def core_dependency(pom: str) -> str:
    (block,) = re.findall(r"<dependency>\s*<groupId>dev\.fieldseal</groupId>\s*"
                          r"<artifactId>fieldseal-core</artifactId>.*?</dependency>", pom, re.S)
    return str(block)


def wheel_case(edit: Callable[[str], str], *fragments: str) -> None:
    """The same edit to each adapter's wheel, and each must be refused."""
    assert DIST is not None
    for name in ADAPTER_WHEELS:
        src = adapter_wheel(DIST, name)
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / src.name
            rewrite_wheel(src, dst, edit)
            found = run(dst, c.wheel)
        for fragment in fragments:
            assert any(fragment in f for f in found), f"{name}: no finding with {fragment!r} in {found}"


def release_case(change: Callable[[Path], None], *wanted: str) -> None:
    """The whole directory, changed one way: the findings are exactly `wanted`,
    each given by how it starts."""
    assert DIST is not None
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "dist"
        shutil.copytree(DIST, out)
        change(out)
        found = run(out, c.release)
    assert len(found) == len(wanted), found
    for start in wanted:
        assert any(f.startswith(start) for f in found), f"no finding starting {start!r} in {found}"


def another_version(metadata: str) -> str:
    """The wheel's own version changed within its minor, so that its range on
    the core still passes and only the version differs."""
    this, _, _ = minors()
    return re.sub(r"^Version: .*$", f"Version: {this}.998", metadata, count=1, flags=re.MULTILINE)


def tarball_case(edit: Callable[[dict[str, object]], None], *fragments: str) -> None:
    assert DIST is not None
    src = adapter_tarball(DIST)
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / src.name
        rewrite_tarball(src, dst, edit)
        found = run(dst, c.tarball)
    for fragment in fragments:
        assert any(fragment in f for f in found), f"no finding with {fragment!r} in {found}"


def core_line(metadata: str) -> str:
    (line,) = re.findall(r"^Requires-Dist: fieldseal\b.*$", metadata, re.MULTILINE)
    return str(line)


def minors() -> tuple[str, str, str]:
    """The adapter's own minor, the next one, and the one after that, as
    `MAJOR.MINOR`. The plants name ranges by them rather than by a release,
    so they still break the artifacts the same way after a version bump:
    written against 0.2.x, `^0.3.0` stood for the next minor until 0.3.0
    made it the right range."""
    assert DIST is not None
    version = adapter_wheel(DIST).name.split("-")[1]
    major, minor = (int(p) for p in version.split(".")[:2])
    return f"{major}.{minor}", f"{major}.{minor + 1}", f"{major}.{minor + 2}"


def deps(manifest: dict[str, object], field: str = "dependencies") -> dict[str, str]:
    table = manifest.setdefault(field, {})
    assert isinstance(table, dict)
    return table


def plant_unbroken_artifacts_pass() -> None:
    assert DIST is not None
    assert run(DIST, c.release) == []
    # And a copy that goes through the rewrite unchanged, so a case's failure
    # is its edit and not the rewriting.
    with tempfile.TemporaryDirectory() as tmp:
        for name in ADAPTER_WHEELS:
            dst = Path(tmp) / adapter_wheel(DIST, name).name
            rewrite_wheel(adapter_wheel(DIST, name), dst, lambda m: m)
            assert run(dst, c.wheel) == []
        dst = Path(tmp) / adapter_tarball(DIST).name
        rewrite_tarball(adapter_tarball(DIST), dst, lambda m: None)
        assert run(dst, c.tarball) == []
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / java_bundle(DIST).name
        rewrite_bundle(java_bundle(DIST), dst, lambda p: p)
        assert run(dst, c.bundle) == []


def plant_release_without_an_adapter_wheel() -> None:
    for name in ADAPTER_WHEELS:
        release_case(lambda out: adapter_wheel(out, name).unlink(),
                     f"{name.replace('_', '-')}: there is no wheel")


def plant_release_without_an_adapter_sdist() -> None:
    for name in ADAPTER_WHEELS:
        release_case(lambda out: next(out.glob(f"{name}-*.tar.gz")).unlink(),
                     f"{name.replace('_', '-')}: there is no sdist")


def plant_release_without_a_tarball_or_the_bundle() -> None:
    release_case(lambda out: adapter_tarball(out).unlink(), "@fieldseal/prisma: there is no npm tarball")
    release_case(lambda out: java_bundle(out).unlink(), "dist: holds 0 Maven Central bundles")


def plant_release_with_an_adapter_wheel_at_another_version() -> None:
    for name in ADAPTER_WHEELS:
        def change(out: Path) -> None:
            assert DIST is not None
            rewrite_wheel(adapter_wheel(DIST, name), adapter_wheel(out, name), another_version)
        # the range on the core is judged against the adapter's own version
        release_case(change, f"{name.replace('_', '-')}: its wheel is at {minors()[0]}.998, and `fieldseal`")


def plant_release_with_an_adapter_sdist_at_another_version() -> None:
    for name in ADAPTER_WHEELS:
        def change(out: Path) -> None:
            path = next(out.glob(f"{name}-*.tar.gz"))
            path.rename(out / f"{name}-{minors()[0]}.998.tar.gz")
        release_case(change, f"{name.replace('_', '-')}: its sdist is at {minors()[0]}.998, and `fieldseal`")


def plant_release_with_a_stale_wheel_beside_the_new_one() -> None:
    def change(out: Path) -> None:
        src = adapter_wheel(out, "fieldseal_sqlalchemy")
        rewrite_wheel(src, out / "fieldseal_sqlalchemy-stale.whl", lambda m: m)
    release_case(change, "fieldseal-sqlalchemy: has 2 wheels")


def plant_release_with_a_package_nobody_releases() -> None:
    def change(out: Path) -> None:
        rewrite_wheel(adapter_wheel(out), out / "other.whl",
                      lambda m: re.sub(r"^Name: .*$", "Name: fieldseal-other", m, count=1, flags=re.MULTILINE))
    release_case(change, "fieldseal-other: has a wheel, and is not a package")


def plant_pom_without_the_core() -> None:
    bundle_case(lambda p: p.replace(core_dependency(p), ""), "0 dependencies on the core")


def plant_pom_with_the_next_minor() -> None:
    this, after, _ = minors()
    bundle_case(lambda p: p.replace(core_dependency(p), core_dependency(p).replace(
        f"<version>{this}.", f"<version>{after}.")), "does not pin the core")


def plant_pom_with_the_core_optional() -> None:
    bundle_case(lambda p: p.replace(core_dependency(p), core_dependency(p).replace(
        "</dependency>", "<optional>true</optional></dependency>")), "plain install would leave it out")


def plant_pom_with_the_core_provided() -> None:
    bundle_case(lambda p: p.replace(core_dependency(p), core_dependency(p).replace(
        "<scope>compile</scope>", "<scope>provided</scope>")), "plain install would leave it out")


def plant_bundle_without_a_javadoc_jar() -> None:
    bundle_case(lambda p: p, "javadoc.jar", drop="fieldseal-hibernate-" + java_version() + "-javadoc.jar")


def java_version() -> str:
    assert DIST is not None
    return java_bundle(DIST).name.split("-")[2]


def plant_wheel_without_the_core() -> None:
    wheel_case(lambda m: m.replace(core_line(m) + "\n", ""), "0 requirements on the core")


def plant_wheel_with_the_core_twice() -> None:
    this, after, _ = minors()
    wheel_case(lambda m: m.replace(core_line(m), core_line(m) + f"\nRequires-Dist: fieldseal>={this}.0,<{after}"),
               "2 requirements on the core")


def plant_wheel_with_the_core_behind_an_extra() -> None:
    wheel_case(lambda m: m.replace(core_line(m), core_line(m) + ' ; extra == "core"'), "has a marker")


def plant_wheel_with_no_upper_bound() -> None:
    this, _, _ = minors()
    wheel_case(lambda m: m.replace(core_line(m), f"Requires-Dist: fieldseal[argon2]>={this}.0"),
               "does not pin the core")


def plant_wheel_with_the_next_minor() -> None:
    this, _, beyond = minors()
    wheel_case(lambda m: m.replace(core_line(m), f"Requires-Dist: fieldseal[argon2]>={this}.0,<{beyond}"),
               "does not pin the core")


def plant_tarball_without_the_core() -> None:
    def edit(m: dict[str, object]) -> None:
        del deps(m)["@fieldseal/core"]
    tarball_case(edit, "in no field")


def plant_tarball_with_the_core_as_a_peer() -> None:
    def edit(m: dict[str, object]) -> None:
        deps(m, "peerDependencies")["@fieldseal/core"] = deps(m).pop("@fieldseal/core")
    tarball_case(edit, "in ['peerDependencies']")


def plant_tarball_with_the_core_also_optional() -> None:
    def edit(m: dict[str, object]) -> None:
        deps(m, "optionalDependencies")["@fieldseal/core"] = deps(m)["@fieldseal/core"]
    tarball_case(edit, "in ['dependencies', 'optionalDependencies']")


def plant_tarball_with_the_next_minor() -> None:
    _, after, _ = minors()
    tarball_case(lambda m: deps(m).__setitem__("@fieldseal/core", f"^{after}.0"), "does not pin the core")


def plant_tarball_with_no_upper_bound() -> None:
    this, _, _ = minors()
    tarball_case(lambda m: deps(m).__setitem__("@fieldseal/core", f">={this}.0"), "does not pin the core")


def plant_tarball_with_any_version() -> None:
    tarball_case(lambda m: deps(m).__setitem__("@fieldseal/core", "*"), "not a range this check reads")


def plant_tarball_with_two_minors() -> None:
    this, after, _ = minors()
    tarball_case(lambda m: deps(m).__setitem__("@fieldseal/core", f"^{this}.0 || ^{after}.0"),
                 "not a range this check reads")


def plant_tarball_with_a_pre_release_floor() -> None:
    this, _, _ = minors()
    tarball_case(lambda m: deps(m).__setitem__("@fieldseal/core", f"^{this}.0-rc.1"), "does not pin the core")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        DIST = Path(sys.argv[1])
    prefixes = ("test_", "plant_") if DIST is not None else ("test_",)
    if DIST is None:
        print("no artifact directory given: running the range-reader tests only")
    # The unbroken artifacts first: every plant assumes they pass.
    cases = sorted(((n, f) for n, f in globals().items() if n.startswith(prefixes) and callable(f)),
                   key=lambda nf: (nf[0] != "plant_unbroken_artifacts_pass", nf[0]))
    failed = 0
    for name, case in cases:
        try:
            case()
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
    print(f"{len(cases) - failed}/{len(cases)} passed")
    sys.exit(1 if failed else 0)
