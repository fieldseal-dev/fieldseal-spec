"""Check built release artifacts against PRD §8's five experimental-release conditions.

    python tools/release/check_release_conditions.py dist-release

It reads the artifacts themselves -- a wheel's METADATA, an npm tarball's
package.json and README, the POMs in the Maven Central bundle and the README
inside each jar -- not the source tree, so what it checks is what would
be uploaded. Stdlib only. Exit status 1 on any failure.

Before the conditions, the set itself: every published package is there, once,
a Python package as a wheel and an sdist, nothing else is, and all of them are
at one version. The publish jobs upload whatever the directory holds, so a
package left out of the build would otherwise be left out of the release with
nothing said.

What each condition is checked by, stated so the check does not overclaim:

1. Below 1.0, maturity marker set -- here: every version's major is 0; every
   wheel carries a `Development Status` classifier of 3 or lower. A POM has no
   such field; its description's warning (condition 3) stands in for it.
2. Provisional suites only, arming gate as specified -- NOT checked here. A
   text scan cannot tell a default that arms from an error message explaining
   how to arm, or from an adapter passing the caller's own choice through; the
   first version of this script tried and flagged exactly those. `smoke.py`
   checks it behaviourally against the installed artifacts: every registered
   suite is provisional, and an unarmed client refuses to write.
3. The warning comes first -- here: every registry description starts with the
   warning, and every README carries the warning block before its first
   paragraph of body text.
4. The honest limitations travel with it -- here: each README names the
   limitation topics the spec requires implementations to document. A keyword
   check, not a reading: it catches a limitation deleted, not one reworded
   into something false.
5. No overclaiming -- here: descriptions and READMEs contain none of a short
   list of claims (production-ready, battle-tested, audited, ...). The rest of
   condition 5 -- release notes and announcements -- is a human review.
"""

from __future__ import annotations

import email.parser
import hashlib
import io
import json
import re
import sys
import tarfile
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

# `build`, which the release jobs install to make the artifacts, depends on
# `packaging`, so it is there wherever this script runs after a build.
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import InvalidSdistFilename, canonicalize_name, parse_sdist_filename
from packaging.version import InvalidVersion, Version

WARN = "EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA"
README_WARN = "**Experimental release: not independently reviewed, not for production data.**"
README_MUST = ("re-encrypted", "format may change", "arm")

# Spec §2, §2.3, §3.3, §5.5, §7.3, §8.1 for every package; adapters add the
# §7 normalizer-equality and §10.2 raw-SQL and cache items.
LIMITS_ALL = {
    "§2 compromised process": r"compromised|keys are in",
    "§2.3 logs": r"\blogs?\b",
    "§3.3 storage overhead": r"overhead",
    "§5.5 DEK cache exposure": r"memory dump|swap|core file",
    "§7.3 Argon2id cost": r"Argon2id",
    "§8.1 KMS dependency": r"hard dependency|KMS",
}
LIMITS_ADAPTER = {
    "§10.2 raw SQL": r"raw SQL",
    "§10.2 plaintext caches": r"cache",
    "§7 normalizer equality": r"normali[sz]",
}
# Positive claims only: "have not been independently reviewed" is the warning
# itself, so a bare phrase match would flag the text it exists to protect.
OVERCLAIM = [r"production[- ]ready", r"battle[- ]tested", r"military[- ]grade",
             r"bank[- ]grade",
             r"\b(has|have|is|are) been (independently |externally )?(reviewed|audited)\b",
             r"\b(is|are) (independently |externally )?audited\b"]
ADAPTERS = {"fieldseal-django", "fieldseal-sqlalchemy", "@fieldseal/prisma",
            "dev.fieldseal:fieldseal-hibernate"}
# The core each adapter must depend on, by registry name (#483).
CORE_OF = {"fieldseal-django": "fieldseal", "fieldseal-sqlalchemy": "fieldseal",
           "@fieldseal/prisma": "@fieldseal/core",
           "dev.fieldseal:fieldseal-hibernate": "dev.fieldseal:fieldseal-core"}
# What a release holds, by registry name. The Maven Central bundle's are by
# artifact id.
PYTHON_PACKAGES = {"fieldseal", "fieldseal-django", "fieldseal-sqlalchemy"}
NPM_PACKAGES = {"@fieldseal/core", "@fieldseal/prisma"}
JAVA_ARTIFACTS = {"fieldseal-core", "fieldseal-core-testing", "fieldseal-hibernate"}
POM_NS = {"m": "http://maven.apache.org/POM/4.0.0"}

failures: list[str] = []


def fail(pkg: str, msg: str) -> None:
    failures.append(f"{pkg}: {msg}")


def check_version(pkg: str, version: str) -> None:
    if not re.match(r"0\.", version):
        fail(pkg, f"version {version} is not below 1.0 (condition 1)")


def check_description(pkg: str, desc: str) -> None:
    if not desc.startswith(WARN):
        fail(pkg, f"registry description does not open with the warning (condition 3): {desc[:80]!r}")
    check_overclaim(pkg, "description", desc)


def check_readme(pkg: str, text: str) -> None:
    lines = text.splitlines()
    head = "\n".join(lines[:12])
    if README_WARN not in head:
        fail(pkg, "README does not open with the warning block (condition 3)")
    else:
        block = "\n".join(l for l in lines[:12] if l.startswith(">"))
        for word in README_MUST:
            if word not in block:
                fail(pkg, f"README warning block does not say {word!r} (condition 3)")
    limits = dict(LIMITS_ALL)
    if pkg in ADAPTERS:
        limits.update(LIMITS_ADAPTER)
    for name, pattern in limits.items():
        if not re.search(pattern, text, re.I):
            fail(pkg, f"README does not state the {name} limitation (condition 4)")
    if re.search(r"\]\((?!https?:|#|mailto:)", text):
        fail(pkg, "README has a relative link, which the registry cannot resolve")
    check_overclaim(pkg, "README", text)


def check_overclaim(pkg: str, where: str, text: str) -> None:
    for pattern in OVERCLAIM:
        m = re.search(pattern, text, re.I)
        if m:
            fail(pkg, f"{where} contains {m.group(0)!r} (condition 5)")


def wheel(path: Path) -> tuple[str, str]:
    with zipfile.ZipFile(path) as z:
        meta_name = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        meta = email.parser.Parser().parsestr(z.read(meta_name).decode())
        pkg = meta["Name"]
        check_version(pkg, meta["Version"])
        check_description(pkg, meta["Summary"] or "")
        status = [c for c in meta.get_all("Classifier", []) if c.startswith("Development Status")]
        if not status or not re.match(r"Development Status :: [123] ", status[0]):
            fail(pkg, f"Development Status classifier is {status or 'missing'}, needs 3 or lower (condition 1)")
        if not any(n.endswith("licenses/LICENSE") for n in z.namelist()):
            fail(pkg, "wheel carries no LICENSE")
        check_readme(pkg, meta.get_payload() or "")
        if pkg in ADAPTERS:
            # Exactly one requirement on the core, with no marker: a marker
            # (`; extra == "x"`) would leave a plain install without it, and
            # with none at all the wheel installs and fails on first import
            # (#483; smoke.py installs both wheels together, which hides it).
            core = canonicalize_name(CORE_OF[pkg])
            reqs = [Requirement(dep) for dep in meta.get_all("Requires-Dist", [])]
            on_core = [r for r in reqs if canonicalize_name(r.name) == core]
            if len(on_core) != 1:
                fail(pkg, f"has {len(on_core)} requirements on the core {core!r}, needs exactly one (#483)")
            for req in on_core:
                if req.marker is not None:
                    fail(pkg, f"{str(req)!r} has a marker, so a plain install would leave the core out")
                check_core_pin(pkg, meta["Version"], str(req), req.specifier)
        print(f"ok  {path.name}: {pkg} {meta['Version']}")
        return pkg, meta["Version"]


def check_core_pin(pkg: str, version: str, shown: str, allowed: SpecifierSet) -> None:
    """The adapter takes the core of its own 0.x minor and no other.

    The adapter and the core release together, and a 0.x minor may break.
    Within the minor the floor may rise to the adapter's own version, when the
    adapter needs something a later patch of the core added (0.2.1:
    `read_header`, which 0.2.0 does not export).

    Read as a version set, not as text: `<0.30` and a missing floor both
    contain the wanted bound as a substring. The minor has to be inside from
    the core released alongside (the adapter's own version) to a late patch,
    so a range that shuts out that core or later patches fails too; nothing
    on either side of the minor may be; and no bound may name a pre-release,
    which `contains` leaves out unless asked.
    """
    minor = int(version.split(".")[1])
    whole = (allowed.contains(version)
             and allowed.contains(f"0.{minor}.999"))
    outside = (
        (minor and allowed.contains(f"0.{minor - 1}.999"))
        or allowed.contains(f"0.{minor + 1}.0"))
    pre = any(
        s.operator != "===" and
        Version(s.version.removesuffix(".*")).is_prerelease
        for s in allowed)
    if not whole or outside or pre:
        fail(pkg, f"{shown!r} does not pin the core to the 0.{minor} "
                  f"minor, at {version} or later "
                  f"(>=0.{minor}.0,<0.{minor + 1} or a floor up to "
                  f">={version})")


_SEMVER = r"(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?"


def npm_range(spec: str) -> SpecifierSet | None:
    """An npm range as a version set, for the forms a release uses.

    `^X.Y.Z` (what build_dists.py writes), `~X.Y.Z`, and space-separated
    `>=`, `>`, `<=`, `<` and `=` comparators. Anything else -- `||`, a hyphen
    range, `x` wildcards, a tag, a URL -- is None, and the caller fails it
    rather than guess: a release has no reason to use one.
    """
    spec = spec.strip()
    m = re.fullmatch(r"([\^~])" + _SEMVER, spec)
    if m:
        op, pre = m.group(1), m.group(5) or ""
        major, minor, patch = int(m.group(2)), int(m.group(3)), int(m.group(4))
        low = f"{major}.{minor}.{patch}{pre}"
        if op == "~":
            high = f"{major}.{minor + 1}.0"
        elif major > 0:
            high = f"{major + 1}.0.0"
        elif minor > 0:
            high = f"0.{minor + 1}.0"
        else:
            high = f"0.0.{patch + 1}"
        return _set(f">={low},<{high}")
    parts = spec.split()
    if not parts:
        return None
    specs = []
    for part in parts:
        m = re.fullmatch(r"(>=|<=|>|<|=)?" + _SEMVER, part)
        if not m:
            return None
        op = m.group(1) or "=="
        specs.append(f"{'==' if op == '=' else op}{m.group(2)}.{m.group(3)}.{m.group(4)}{m.group(5) or ''}")
    return _set(",".join(specs))


def _set(text: str) -> SpecifierSet | None:
    try:
        return SpecifierSet(text)
    except (InvalidVersion, ValueError):
        return None


def tarball(path: Path) -> tuple[str, str]:
    with tarfile.open(path) as t:
        manifest = json.load(t.extractfile("package/package.json"))
        pkg = manifest["name"]
        check_version(pkg, manifest["version"])
        check_description(pkg, manifest.get("description", ""))
        if manifest.get("private"):
            fail(pkg, "package.json is private")
        if manifest.get("publishConfig", {}).get("access") != "public":
            fail(pkg, "publishConfig.access is not public (a scoped package publishes restricted)")
        names = t.getnames()
        if "package/LICENSE" not in names:
            fail(pkg, "tarball carries no LICENSE")
        for field in ("dependencies", "peerDependencies"):
            for dep, spec in manifest.get(field, {}).items():
                if spec.startswith(("file:", "link:", "workspace:")):
                    fail(pkg, f"{field}.{dep} is {spec!r}: a published package cannot point at a path")
        if pkg in ADAPTERS:
            # The same rule as a wheel's (#483): exactly one dependency on the
            # core, a plain one (a peer or optional dependency need not be
            # installed), pinned to the adapter's own minor. Until #483 the
            # core's version was not read at all.
            core = CORE_OF[pkg]
            fields = [f for f in ("dependencies", "peerDependencies", "optionalDependencies")
                      if core in manifest.get(f, {})]
            if fields != ["dependencies"]:
                fail(pkg, f"declares {core!r} in {fields or 'no field'}, needs it in dependencies "
                          f"and nowhere else (#483)")
            spec = manifest.get("dependencies", {}).get(core)
            if spec is not None:
                allowed = npm_range(spec)
                if allowed is None:
                    fail(pkg, f"dependencies.{core} is {spec!r}, not a range this check reads "
                              f"(^X.Y.Z, ~X.Y.Z or comparators)")
                else:
                    check_core_pin(pkg, manifest["version"], f"{core}@{spec}", allowed)
        check_readme(pkg, t.extractfile("package/README.md").read().decode())
        print(f"ok  {path.name}: {pkg} {manifest['version']}")
        return pkg, manifest["version"]


def bundle(path: Path) -> list[tuple[str, str]]:
    """The Maven Central bundle: every module complete, and each POM and jar checked.

    Central rejects a module without sources and javadoc jars or without
    checksums, after approval and with the PyPI and npm uploads already done,
    so both are checked here. Signatures are not: the publish job adds them.
    """
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        found = set()
        packages = []
        for pom_name in sorted(n for n in names if n.endswith(".pom")):
            pom = ET.fromstring(z.read(pom_name))
            text = lambda el, tag: (el.findtext(f"m:{tag}", "", POM_NS) or "").strip()
            group, artifact, version = text(pom, "groupId"), text(pom, "artifactId"), text(pom, "version")
            pkg = f"{group}:{artifact}"
            found.add(artifact)
            if group != "dev.fieldseal":
                fail(pkg, "group id is not dev.fieldseal, the namespace verified on Maven Central")
            check_version(pkg, version)
            check_description(pkg, text(pom, "description"))
            if pom.find("m:licenses/m:license", POM_NS) is None:
                fail(pkg, "POM names no license")
            base = pom_name.removesuffix(".pom")
            for f in (base + ".pom", base + ".jar", base + "-sources.jar", base + "-javadoc.jar"):
                if f not in names:
                    fail(pkg, f"bundle has no {f}")
                    continue
                data = z.read(f)
                for algo in ("md5", "sha1"):
                    want = hashlib.new(algo, data).hexdigest()
                    got = z.read(f"{f}.{algo}").decode().strip() if f"{f}.{algo}" in names else None
                    if got != want:
                        fail(pkg, f"{f}.{algo} is {'missing' if got is None else 'wrong'}")
            if base + ".jar" in names:
                with zipfile.ZipFile(io.BytesIO(z.read(base + ".jar"))) as jar:
                    inner = set(jar.namelist())
                    if "META-INF/LICENSE" not in inner:
                        fail(pkg, "jar carries no META-INF/LICENSE")
                    if "META-INF/README.md" in inner:
                        check_readme(pkg, jar.read("META-INF/README.md").decode())
                    else:
                        fail(pkg, "jar carries no META-INF/README.md (Central shows no README)")
            if pkg in ADAPTERS:
                # Maven has no caret range: a plain version is what Maven resolves
                # to when nothing else asks for the core, so the adapter names the
                # core of exactly its own version, as a plain compile dependency.
                core_group, core_artifact = CORE_OF[pkg].split(":")
                on_core = [d for d in pom.iterfind("m:dependencies/m:dependency", POM_NS)
                           if text(d, "groupId") == core_group and text(d, "artifactId") == core_artifact]
                if len(on_core) != 1:
                    fail(pkg, f"has {len(on_core)} dependencies on the core {CORE_OF[pkg]!r}, needs exactly one (#483)")
                for d in on_core:
                    if text(d, "scope") not in ("", "compile") or text(d, "optional") == "true":
                        fail(pkg, f"depends on the core with scope {text(d, 'scope')!r}, "
                                  f"optional {text(d, 'optional') or 'false'}: a plain install would leave it out")
                    if text(d, "version") != version:
                        fail(pkg, f"'{CORE_OF[pkg]}:{text(d, 'version')}' does not pin the core to "
                                  f"{version}, the adapter's own version")
            packages.append((pkg, version))
            print(f"ok  {path.name}: {pkg} {version}")
        if found != JAVA_ARTIFACTS:
            fail(path.name, f"holds {sorted(found)}, needs {sorted(JAVA_ARTIFACTS)}")
        return packages


def check_names(kind: str, found: list[str], wanted: set[str]) -> None:
    """`found` is exactly `wanted`, each once."""
    for name in sorted(wanted - set(found)):
        fail(name, f"there is no {kind} for it")
    for name in sorted(set(found) - wanted):
        fail(name, f"has a {kind}, and is not a package this project releases")
    for name in sorted({n for n in found if found.count(n) > 1}):
        fail(name, f"has {found.count(name)} {kind}s, needs exactly one")


def release(out: Path) -> None:
    """Every artifact in the directory, the set they make, and their versions."""
    wheels = [wheel(p) for p in sorted(out.glob("*.whl"))]
    npm = [tarball(p) for p in sorted(out.glob("*.tgz"))]
    bundles = sorted(out.glob("fieldseal-java-*-bundle.zip"))
    java = [found for p in bundles for found in bundle(p)]
    sdists = []
    for p in sorted(out.glob("*.tar.gz")):
        try:
            name, version = parse_sdist_filename(p.name)
            sdists.append((str(name), str(version)))
        except InvalidSdistFilename as e:
            fail(p.name, str(e))

    check_names("wheel", [name for name, _ in wheels], PYTHON_PACKAGES)
    check_names("sdist", [name for name, _ in sdists], PYTHON_PACKAGES)
    check_names("npm tarball", [name for name, _ in npm], NPM_PACKAGES)
    if len(bundles) != 1:
        fail(out.name, f"holds {len(bundles)} Maven Central bundles, needs exactly one")

    # One tag releases all of them, so one version. release.yml compares the
    # sources with the tag; this compares the artifacts with each other, on
    # every pull request. An adapter left at an older version would also be
    # skipped by the PyPI upload as already there, with nothing said.
    core = dict(wheels).get("fieldseal")
    for kind, packages in (("wheel", wheels), ("sdist", sdists), ("npm tarball", npm), ("POM", java)):
        for name, version in packages:
            if core is not None and version != core:
                fail(name, f"its {kind} is at {version}, and `fieldseal` is at {core}: "
                           f"every package is released at one version")


def main(argv: list[str]) -> int:
    out = Path(argv[1] if len(argv) > 1 else "dist-release")
    release(out)
    if failures:
        print("\nPRD §8 release conditions NOT met:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nPRD §8 release conditions: the mechanical checks pass. Condition 5's release notes and "
          "announcements still need a human read.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
