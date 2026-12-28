# Security Policy

## Current status

**This project is pre-alpha. Neither the specification nor any implementation has been independently reviewed. The published packages are experimental pre-1.0 releases, for evaluation and feedback only. Do not use them in production.**

An independent security review of the specification and at least one implementation is a **release gate for v1.0**, not a nice-to-have. The most relevant precedent: 37signals had a professional audit of their Rails encryption work and it found a deterministic-encryption flaw requiring emergency remediation days before launch, at a company with unusual engineering depth.

## Reporting

Do not open a public issue for a suspected vulnerability in the specification or in any implementation.

Report privately through **[GitHub's private vulnerability reporting](https://github.com/fieldseal-dev/fieldseal-spec/security/advisories/new)** — the "Report a vulnerability" button under this repository's Security tab. It requires a GitHub account and nothing else, the report is visible only to maintainers, and it gives us a private thread to work in.

**There is deliberately no email address here yet.** `security@fieldseal.dev` is the intended long-term contact and appears in the project's planning notes, but no mailbox or forwarding alias exists behind it. Publishing an address that silently drops vulnerability reports is worse than publishing none: a reporter who is met with silence reasonably concludes the project does not care, and discloses publicly instead. This section will name an address once mail to it is confirmed to arrive.

Include: the affected document section or implementation, the conditions required, and the impact. A proof of concept is welcome but not required — a clear description of a design flaw in the specification is at least as valuable as working exploit code.

Expect an acknowledgement within 72 hours and an assessment within 14 days.

## Scope

**In scope:**

- Flaws in the envelope format, key hierarchy, key derivation, or blind-index construction
- Attacks that recover plaintext, key material, or index keys within the threat model of spec §2.1
- Cross-implementation divergence that causes a ciphertext to decrypt differently, or to decrypt at all when it should not
- Adapter paths that silently write plaintext or silently return wrong results
- Anything that defeats the suite allow-list, the header authentication, or the key commitment

**Out of scope — these are documented limitations, not vulnerabilities** (spec §2.2):

- Compromise of the application process. The keys are in that process.
- Inference from query logs, slow-query logs, the DBMS buffer cache, or replication logs. These are documented as in-scope *sensitive artifacts* that the deployment must protect, not as something the design defends against.
- Frequency analysis against a blind index whose column was explicitly configured past the default-deny cardinality gate with a logged override.
- Availability loss caused by key-service outage. Documented as a hard dependency.
- Data loss caused by key destruction. Documented as unrecoverable.

If you believe something in the "out of scope" list should be in scope, that is itself a specification issue worth raising — publicly is fine.

## Disclosure

Coordinated disclosure. A fix, or a documented mitigation where no fix is possible, before public detail. Credit given unless you prefer otherwise.

Specification flaws will be disclosed publicly in full even where they cannot be fixed compatibly, because implementers need to know. Where a flaw requires a format change, the retirement mechanism is the suite allow-list plus a re-encryption sweep (spec §4.3, §5.9).
