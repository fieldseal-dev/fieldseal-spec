"""Build the release artifacts exactly as they would be published.

    python tools/release/build_dists.py --out dist-release

Python: an sdist and a wheel for `fieldseal`, `fieldseal-django` and
`fieldseal-sqlalchemy`, built by `python -m build`.

npm: a tarball for `@fieldseal/core` and `@fieldseal/prisma`, packed by
`npm pack` from a **staging copy** of each package. The staging copy exists for
one reason: in this repository the Prisma adapter depends on the core as
`file:../../core/typescript`, so that CI and local development always test the
checkout. A published package cannot point at a path, so the staged
`package.json` names the core by version (`^<core version>`) instead. Nothing
in the working tree is modified.

Java: one Maven Central bundle, `fieldseal-java-<version>-bundle.zip`, with
`fieldseal-core`, `fieldseal-core-testing` and `fieldseal-hibernate` in the
repository layout Central's Portal takes: each jar, its sources and javadoc
jars, POM and Gradle module file, with their checksums. Gradle writes them
(`core/java/gradle/publishing.gradle.kts`); they are **unsigned**, because the
signing key exists only in the `release` environment, where the publish job
signs them after approval.

The release workflow and the CI release-readiness job both call this script,
so what CI checks is what would be uploaded. It prints each artifact's sha256
and writes them to `<out>/SHA256SUMS`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PYTHON = ["core/python", "adapters/django", "adapters/sqlalchemy"]
NPM = ["core/typescript", "adapters/prisma"]
NPM_CMD = "npm.cmd" if sys.platform == "win32" else "npm"
JAVA = ["core/java", "adapters/hibernate"]


def run(cmd: list[str], cwd: Path) -> None:
    print(f"  $ {' '.join(cmd)}  (in {cwd.relative_to(REPO) if cwd.is_relative_to(REPO) else cwd})",
          flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


def build_python(out: Path) -> None:
    for pkg in PYTHON:
        run([sys.executable, "-m", "build", "--outdir", str(out), "."], REPO / pkg)


def stage(pkg: Path, dest: Path, core_version: str) -> None:
    """Copy what `files` publishes, plus package.json with the core by version."""
    meta = json.loads((pkg / "package.json").read_text("utf-8"))
    for name in meta["files"]:
        src = pkg / name
        if not src.exists():
            raise SystemExit(f"{pkg.name}: `files` lists {name}, which does not exist -- build first")
        if src.is_dir():
            shutil.copytree(src, dest / name)
        else:
            shutil.copy2(src, dest / name)
    deps = meta.get("dependencies", {})
    if "@fieldseal/core" in deps:
        deps["@fieldseal/core"] = f"^{core_version}"
    for field in ("dependencies", "peerDependencies", "optionalDependencies"):
        for name, spec in meta.get(field, {}).items():
            if spec.startswith(("file:", "link:", "workspace:")):
                raise SystemExit(f"{pkg.name}: {field}.{name} is still {spec!r} after staging")
    (dest / "package.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", "utf-8")


def build_npm(out: Path) -> None:
    core_version = json.loads((REPO / "core/typescript/package.json").read_text("utf-8"))["version"]
    for rel in NPM:
        pkg = REPO / rel
        run([NPM_CMD, "run", "build"], pkg)
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "package"
            staged.mkdir()
            stage(pkg, staged, core_version)
            run([NPM_CMD, "pack", "--pack-destination", str(out)], staged)


def java_version() -> str:
    props = (REPO / "core/java/gradle.properties").read_text("utf-8").splitlines()
    return next(l.split("=", 1)[1].strip() for l in props if l.startswith("version="))


def build_java(out: Path) -> None:
    gradlew = "gradlew.bat" if sys.platform == "win32" else "./gradlew"
    bundle = out / f"fieldseal-java-{java_version()}-bundle.zip"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in JAVA:
            repo = REPO / rel / "build" / "central-bundle"
            shutil.rmtree(repo, ignore_errors=True)
            run([gradlew, "--no-daemon", "-q", "publishMavenPublicationToBundleRepository"], REPO / rel)
            for f in sorted(repo.rglob("*")):
                # maven-metadata.xml belongs to a repository, not to a release; Central builds its own.
                if f.is_file() and not f.name.startswith("maven-metadata.xml"):
                    info = zipfile.ZipInfo(f.relative_to(repo).as_posix(), (1980, 1, 1, 0, 0, 0))
                    z.writestr(info, f.read_bytes(), zipfile.ZIP_DEFLATED)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=REPO / "dist-release")
    ap.add_argument("--only", choices=["python", "npm", "java"])
    args = ap.parse_args(argv)
    out: Path = args.out.resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    if args.only in (None, "python"):
        build_python(out)
    if args.only in (None, "npm"):
        build_npm(out)
    if args.only in (None, "java"):
        build_java(out)
    sums = []
    for f in sorted(out.iterdir()):
        if f.name == "SHA256SUMS":
            continue
        digest = hashlib.sha256(f.read_bytes()).hexdigest()
        sums.append(f"{digest}  {f.name}")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", "utf-8")
    print("\n".join(sums))
    return 0


if __name__ == "__main__":
    sys.exit(main())
