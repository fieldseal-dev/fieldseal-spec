# Contributing

## What is most wanted right now

The specification is a working draft and has not been independently reviewed. The highest-value contributions, in order:

1. **Cryptographic review of [`docs/02-spec-v0.1.md`](docs/02-spec-v0.1.md)** — especially the open questions in §13 and the contested claims in §14. If a mandate is wrong, say so plainly; the spec is written to make its own reasoning attackable.
2. **Answers to the open questions.** §13.1 (profile the AWS structured-encryption format or define fresh?) and §13.2 (which FIPS-approvable AEAD?) were decided only provisionally so that implementation could start ([ADR-0001](docs/adr/0001-envelope-format-source.md), [ADR-0002](docs/adr/0002-suite-0x0001-aead.md)). Both stay open until independent review, and both must be settled before the format freezes.
3. **Corrections to the ORM analysis** in [`docs/04-orm-adapter-notes.md`](docs/04-orm-adapter-notes.md). Several claims were verified against ORM source; some were not, and those are marked. If you maintain one of these ORMs and something is wrong, a correction is worth more than a feature.
4. **Corrections to the compliance mapping.** §8 of that document lists what could not be verified. Closing any of those items is a real contribution.

## Specification changes

Open an issue before a PR. Every normative change needs:

- **A justification with a citation** — a NIST publication, an IETF RFC, peer-reviewed literature, or shipping-product documentation. "This seems better" is not enough.
- **A statement of what it breaks.** Envelope format and suite registry changes are compatibility-breaking by definition until v1.0 is tagged.
- **Test vectors.** A normative change without vectors cannot be verified across implementations. The exception is a rule about which query shapes an adapter refuses (spec §10.2): no vector can express one, so each adapter's own tests hold it, and the PR says so.

Changes that add a cipher suite are held to a higher bar than changes that clarify prose. The spec deliberately commits to "one option, maybe two"; proposals to add a third need to argue why the existing suites are inadequate, not merely why the new one is nice.

## Implementations

An implementation may claim a conformance level only if it passes every vector for that level in CI. **The cross-implementation vectors are the ones that matter** — ciphertext produced by implementation A decrypted by implementation B. That test is the entire point of the project; if it is failing, nothing else counts.

Adapters must:

- contain **zero cryptographic code** — no key derivation, encryption, decryption, index computation or envelope parsing of their own; spec §11.3 lists what they may call into the core instead
- publish a coverage matrix stating exactly which write, read, and query paths they intercept
- **throw** rather than degrade on any path that would silently write plaintext or silently return wrong results (spec §10.2)

## Documentation

Two standing rules, and they are not negotiable:

**Every claim gets a citation or a flag.** The "not verified" list in the compliance document is a feature. Reviewers trust documents that say what they don't know.

**Do not overclaim.** This project's positioning depends on being the document that says SOC 2 does not require this, that CIS says storage-layer encryption meets the minimum, and that the "60% of small businesses close after a breach" statistic is fabricated. A single unsupported claim costs more credibility than ten supported ones earn.

## Dependency updates

Dependabot is enabled for **security updates only**: there is no `dependabot.yml`, so there are no version-update PRs, and a dependency version otherwise moves only when a PR moves it.

A security-update PR arrives against the repository's **default branch**, `main`. This project merges it on the integration branch instead:

1. **Retarget it to `dev`** — `gh pr edit <n> --base dev`.
2. **Squash-merge** it once its checks are green — `gh pr merge <n> --squash`. GitHub deletes the branch on merge.
3. The change reaches `main` with the next `dev → main` promotion PR.

**Do not add `target-branch: dev` to a `dependabot.yml` to avoid step 1.** `target-branch` is a version-updates option; GitHub documents that with it defined, "options defined for this `package-ecosystem` no longer apply to security updates because security updates always use the default branch for the repository" ([Dependabot options reference](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#target-branch-)). It would leave security PRs on `main` anyway *and* stop the rest of that ecosystem's configuration from applying to them. Only changing the repository's default branch changes the branch Dependabot opens against.

## Licensing of contributions

By contributing, you agree your contribution is licensed under whichever license governs the path you are touching, per [`LICENSES.md`](LICENSES.md): CC BY 4.0 for the specification and documentation, CC0 1.0 for the test vectors, Apache 2.0 for code. There is no CLA.

If that mapping is wrong for something you want to contribute — a tool that embeds vector data, say — raise it in the issue before opening the PR rather than after.

## Code of conduct

Be straightforward and assume good faith. Technical disagreement is welcome and expected; a spec that nobody argues with has not been read.
