# tools/release

Builds, checks and smoke-tests the eight packages the project may publish as
**experimental pre-1.0 releases** under PRD §8
([`docs/01-prd.md`](../../docs/01-prd.md) §8): `fieldseal`,
`fieldseal-django` and `fieldseal-sqlalchemy` on PyPI, `@fieldseal/core` and
`@fieldseal/prisma` on npm, and `dev.fieldseal:fieldseal-core`,
`fieldseal-core-testing` and `fieldseal-hibernate` on Maven Central.

Nothing here publishes anything. Publishing is `.github/workflows/release.yml`, described below.

| Script | What it does |
|---|---|
| `build_dists.py` | Builds all eight packages into `dist-release/`: sdist and wheel for each Python package, one tarball for each npm package, and one Maven Central bundle (`fieldseal-java-<version>-bundle.zip`) holding the three Java modules' jars, sources and javadoc jars, POMs and checksums, unsigned. Gradle writes the bundle (`core/java/gradle/publishing.gradle.kts`), so a JDK 21 is needed. The Prisma tarball is packed from a staging copy whose `package.json` names the core by version (`^<core version>`) rather than `file:../../core/typescript`, which only works inside this repository. The source tree is never modified. |
| `check_release_conditions.py` | Checks that every package is there, once, and at one version, then checks the built artifacts against PRD §8's five conditions: version below 1.0; Alpha-or-lower classifier; the warning at the start of every registry description and README; the limitations the spec requires each README to state; no overclaiming phrases. Also checks the LICENSE files, public access for scoped npm packages, and that no `file:` dependency survives. The docstring says which parts are keyword checks and which condition is left to `smoke.py`. |
| `smoke.py` | Installs the artifacts into fresh virtualenvs, a fresh Gradle project and a fresh npm project and uses them. Every registered suite must be provisional, and an unarmed client must refuse to write. Each core decrypts the other's envelope. The Django adapter renders a spec §3.6 value, the Prisma adapter loads with its peer, and the SQLAlchemy adapter runs its README's quickstart: `fieldseal-sqlalchemy lock`, then a write, a read and a lookup on SQLite. |

CI runs all three as the `release-readiness` job in `.github/workflows/conformance.yml`, which uploads what it built as `readiness-artifacts` (not `release-artifacts`, the name `release.yml`'s `build` uploads, since `release.yml` calls `conformance.yml` and the two share a run).

Locally:

```sh
python tools/release/build_dists.py --out dist-release   # needs `build`, npm, and npm ci in both npm packages
python tools/release/check_release_conditions.py dist-release
python tools/release/smoke.py dist-release                # needs network for cryptography, django, sqlalchemy, @prisma/client
```

**What these scripts do not cover.** Condition 5 also applies to release notes and announcements, which only a person can read.

## Publishing

Push a `v0.MINOR.PATCH` tag that matches every package version. A bump
changes the three Python packages' `pyproject.toml` and `__version__` (and,
when the minor changes, the two adapters' range on `fieldseal`), the two npm
packages' `package.json` and their lockfiles, and `core/java/gradle.properties`,
the one version the three Java modules share (the Hibernate adapter depends on
the core of exactly that version).
`.github/workflows/release.yml` then runs four jobs:

1. **`build`** refuses a tag that disagrees with any package version. It then
   runs the three scripts above and uploads the artifacts.
2. **`conformance`** runs the whole of `.github/workflows/conformance.yml` on
   the tagged commit, alongside `build` ([#474](https://github.com/fieldseal-dev/fieldseal-spec/issues/474)).
   It is the same workflow pull requests run, called rather than looked up, so
   it checks exactly the commit being released.
3. **`publish`** needs both. Only when `build` and `conformance` have passed
   does it wait for the maintainer's approval in the `release`
   environment, which accepts only `v0.*` tags. It re-verifies `SHA256SUMS`,
   then uploads to Maven Central first: it signs every file of the bundle
   with the release key and uploads it through the Portal's publisher API,
   waiting until Central reports it published, so a bundle Central refuses
   stops the release before anything is public. Then PyPI, then npm (the core
   before the adapter). A version already on a registry is skipped, so
   re-running after a partial failure is safe. On Maven Central the skip reads
   repo1.maven.org, which can lag behind "published"; a re-run in that window
   uploads again, and Central is expected to refuse a version it holds, which
   the first Java release has yet to show. Wait for the first upload, then
   re-run.
4. **`draft-release`** creates the GitHub release as a draft pre-release, with
   the artifacts and their hashes. Every 0.x release is a pre-release, so none
   is shown as "Latest". Condition 5 covers release notes, so a person
   writes the "what changed" section, reads the note, and publishes it.

**Stored credentials only for Maven Central.** PyPI and npm use trusted publishing (OIDC):

- PyPI trusts this repository, `release.yml` and the `release` environment for
  `fieldseal`, `fieldseal-django` and `fieldseal-sqlalchemy`. The last was added
  as a *pending* publisher on 2026-12-28, and PyPI created its project, with no
  files, during that day's 0.4.1 run. Its first upload was 0.5.0, on 2026-12-29.
- npm trusts the same three for `@fieldseal/core` and `@fieldseal/prisma`.
  npm configures trust per package, so each package needed an existing version
  first; that is what the two `0.0.0` placeholders are.
- npm provenance is generated at publish time. It requires npm ≥ 11.5.1, which
  the job installs, and a `repository.url` that matches this repository.
- **npm's "Allowed actions" must include `npm publish`.** A trusted publisher
  created after 3 September 2026 allows only `npm stage publish` by default,
  and the registry refuses a direct publish with `403 OIDC permission denied
  for this action`. That, not the job, is why v0.1.2's first attempt failed.
- The publish job must not give npm a token of its own: no `registry-url` on
  `setup-node`, which writes one into `.npmrc`. A guard refuses to publish if
  one is configured.

- **Maven Central** has no OIDC route. The `dev.fieldseal` namespace is
  verified on the Central Portal (by a DNS TXT record on `fieldseal.dev`), and
  four secrets of the `release` environment, which only the publish job can
  read, publish under it: `MAVEN_CENTRAL_USERNAME` and `MAVEN_CENTRAL_PASSWORD`
  (a Portal user token, not an account login), and `MAVEN_SIGNING_KEY` and
  `MAVEN_SIGNING_PASSWORD` (a release-only signing key, whose public half is
  on keyserver.ubuntu.com and keys.openpgp.org, where Central checks it). The
  key is imported into a throwaway `GNUPGHOME` for the signing step only.