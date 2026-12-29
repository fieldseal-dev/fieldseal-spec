---
title: "Fieldseal"
---

## Latest release: v0.4.1 (experimental)

> **Not independently reviewed, not for production data.** The format may change
> before 1.0, and data written now may have to be re-encrypted if review changes
> a construction. Writing refuses until provisional use is explicitly armed.

The three reference cores and three ORM adapters can now be installed, for
evaluation and feedback:

- Python: `pip install "fieldseal[argon2]"` · Django: `pip install fieldseal-django`
- TypeScript/Node: `npm install @fieldseal/core` · Prisma: `npm install @fieldseal/prisma`
- Java: `dev.fieldseal:fieldseal-core` · Hibernate: `dev.fieldseal:fieldseal-hibernate` (Maven Central)

**If you use the Django adapter, upgrade, and read *Upgrading from 0.4.0* in the
[release notes](https://github.com/fieldseal-dev/fieldseal-spec/releases/tag/v0.4.1)
first.** 0.4.1 fixes several cases where a filter on an encrypted column lost the
check that drops rows sharing an index value by chance. They returned wrong rows
or missed rows with no error, and some deletes and updates could reach another
tenant's row. Some queries now raise instead, and caches that hold pickled
querysets need clearing. Prisma and Hibernate get a clearer error for a lookup
that meets another tenant's row, and the cores change only their version. The
envelope format and the cipher suites are the same as in 0.4.0.

**If you delete or update through `.candidates()` in Django or `candidateScope`
in Prisma, upgrading is not enough.** They behave as before, and
without your own tenant filter they can reach another tenant's row. The
[security advisory](https://github.com/fieldseal-dev/fieldseal-spec/security/advisories/GHSA-8j3g-9cp4-m55p)
says who is affected and what to write instead.

Upgrade each adapter together with its core. If you are coming from 0.3.1, read
the [0.4.0 release notes](https://github.com/fieldseal-dev/fieldseal-spec/releases/tag/v0.4.0)
too: 0.4.0 fixes two silent wrong results in the Prisma adapter, and upgrading
does not repair data already written that way. From 0.2.1, read the
[0.3.0 release notes](https://github.com/fieldseal-dev/fieldseal-spec/releases/tag/v0.3.0)
as well: they list breaking changes in the Python and TypeScript packages.

The Java packages need JDK 21, and the Hibernate adapter is for Hibernate ORM
7.4. The `argon2` extra on the Python core is what Argon2id blind indexes need;
leave it out only if you use none.

All three cores pass the same 180 test vectors, and each decrypts what the
others encrypt: CI checks this on every run, and the release process checked it
again on the published packages. That shows the implementations agree with each
other and with the specification. It does not show that the design is sound.
That needs independent cryptographic review, which is the gate on 1.0.

[Release notes](https://github.com/fieldseal-dev/fieldseal-spec/releases/tag/v0.4.1) ·
[How to review the design](/docs/reviewer-brief/)

## The problem

A company holding regulated consumer data has three options today, and all three
are bad.

**Storage-layer encryption (TDE, encrypted volumes)** defends exactly one thing:
physical loss of a disk. It gives transparent decryption to anything that can
authenticate to the database. PCI DSS v4.0.1 Req. 3.5.1.2 says so explicitly,
and has been enforceable since 31 March 2025.

**Building application-layer encryption yourself** took 37signals roughly two
years of a senior engineer's time, for one framework in one language -- with an
abandoned first prototype, an RCE via `Marshal` serialization caught by luck, and
a deterministic-encryption flaw found by audit days before launch.

**Buying a data-privacy vault** starts around $12k--$23k/year plus per-tenant
fees, and requires either moving your PII into a vendor's vault or routing
traffic through a proxy that discards your ORM's semantics.

Underneath all three sits a problem nobody has addressed: **there is no portable
format.** Data encrypted by Rails cannot be read by a Python job. Every
implementation invents its own ciphertext layout, so application-layer encryption
becomes a one-way door into a single language ecosystem.

## What this is

1. **A specification** -- a self-describing ciphertext envelope for a single
   database cell, a frozen cipher-suite registry, a key hierarchy, a blind-index
   construction with a declared leakage budget, and a key-provider interface.
   With machine-readable test vectors.
2. **Reference implementations** -- a core library per language that all pass the
   same vectors (Python, TypeScript and Java today; .NET and Go are planned),
   plus thin per-ORM adapters. Core knows nothing about SQL; adapters know nothing about
   cryptography.
3. **An operational playbook** -- threat model, data-classification gate,
   zero-downtime migration, key-rotation runbook, KMS-outage degradation modes,
   and published benchmarks. Part of it exists today: the migration and
   key-rotation tooling in the three released adapters. The standalone threat
   model, the KMS-outage runbook and the benchmark results are still to come.

![Two implementations in different languages, each an application and ORM adapter over a Fieldseal core, share one database row. Core A seals the encrypted column and writes the blind index; core B opens the same envelope and queries the same index. Both cores unwrap tenant keys from the KMS in warm(), and both must pass the same pinned test vectors.](/figures/spec-overview.svg)

**How the pieces fit.** Two implementations in different languages share one
database row: what core A seals, core B opens with the same key, and a blind
index written by one is queried by the other. Adapters route values to the core
and hold no cryptography. Both cores unwrap tenant keys from the KMS in
`warm()`, never on the value path, and both must pass the same pinned test
vectors. Each part has its own diagram: the [write path](/docs/write-path/),
the [read path](/docs/read-path/), the [equality query](/docs/query-path/) and
the [key hierarchy](/docs/key-lifecycle/).

## What this is not

- **Not protection against a compromised application process.** The keys are in
  that process.
- **Not range queries, sorting, `LIKE`, or full-text search over ciphertext.**
  Order-preserving and order-revealing encryption are explicitly forbidden by the
  spec; the attack literature is unambiguous.
- **Not a replacement for storage-layer encryption.** Keep TDE underneath.
- **Not a hosted service, proxy, or vault.**
- **Not a GDPR Article 17 erasure guarantee.** No regulator has endorsed key
  destruction as standalone erasure.
