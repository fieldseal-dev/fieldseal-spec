"""The AD-1 grep: no cryptographic code in an adapter (spec §11.3).

Usage::

    python3 tools/conformance/ad1_grep.py --lang python|typescript|java \
        [--exclude FILENAME] DIR

Scans every file under DIR line by line, as ``grep -rn`` would, and prints
each line that matches one of the language's patterns. Exits 1 on a hit, 0 on
none, 2 on a usage error or a failed self-check.

**A tripwire, not a proof.** It catches the convenient shortcuts: an import
of a crypto module, a call to one, the core's test-only module, and the
usual ways of loading a module by name. It does not catch determined
obfuscation (a module name built from pieces, an import split over several
lines in a parenthesised list). Review still reads the adapter.

**Why a script and not an inline ``grep -E``** (#477). Until 2026-12-17 each
adapter job carried its own pattern in ``conformance.yml``, and the Python and
Prisma patterns matched only an import line naming the module first:
``import os, hashlib``, ``os.urandom(32)``, ``from fieldseal import kdf``,
``__import__("hmac")``, ``crypto.getRandomValues(...)`` and
``require(`crypto`)`` all passed. Nothing showed it, because nothing ran the
patterns on a line that should fail. Here the patterns live in one place, and
every run first checks them against ``EVASIONS`` (each line must be caught)
and ``NEAR_MISSES`` (each line must pass), so a pattern that is narrowed by
mistake fails the CI step instead of silently letting the shortcut through.

**The exclusion.** ``--exclude`` names one file by its base name, as
``grep --exclude`` does: an adapter's backfill configuration hash, which
``tools/backfill/PROCEDURE.md`` §4 says is a change detector over public
configuration and not cryptographic code in AD-1's sense. The workflow step
that passes it also pins that file's shape or contents, so the exclusion
cannot grow.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

# Every pattern is searched anywhere on a line (re.search), as grep -E does.
PATTERNS: dict[str, list[str]] = {
    "python": [
        # An import of one of these crypto modules, with the module anywhere on
        # the line: `import os, hashlib`, `from os import urandom as u`. The
        # list is fixed: a crypto package not named here passes this pattern.
        # `Cryptodome` is pycryptodomex; `\bCrypto\b` does not match inside it.
        r"^\s*(import|from)\s.*\b(cryptography|hashlib|hmac|secrets|argon2|nacl|Crypto|Cryptodome|bcrypt)\b",
        # A reference to the standard library's crypto anywhere, so a call
        # through an already-imported module (`os.urandom`) is caught too.
        r"\b(hashlib|hmac|secrets|urandom)\b",
        # The core's primitives and its test-only module, by dotted name.
        r"fieldseal\.(kdf|aead|testing)",
        # ... and as names imported from the core package.
        r"^\s*from\s+fieldseal\s+import\s.*\b(kdf|aead|testing)\b",
        # Loading a module by name. `__import__` has no use in an adapter;
        # `import_module` does (backfill/legacy.py loads the application's
        # own callable by its dotted path), so only a crypto module by name.
        r"__import__",
        r"import_module\(\s*['\"](hashlib|hmac|secrets|cryptography|nacl|argon2|Crypto|bcrypt)",
    ],
    "typescript": [
        # An import or require whose quoted name, in any of the three quote
        # styles, contains one of these words anywhere: `bcryptjs`,
        # `@node-rs/argon2`, `libsodium-wrappers`, `crypto-js`,
        # `@noble/hashes/sha256`, `node-forge`. The list is fixed: a crypto
        # package named otherwise passes this pattern.
        r"(from|import|require)\s*\(?\s*['\"`][^'\"`]*(crypto|argon2|bcrypt|sodium|nacl|@noble/|\bforge\b)",
        # The word `crypto` anywhere: `globalThis.crypto.subtle`,
        # `crypto.getRandomValues`, `require(`crypto`)`. Not `cryptographic`
        # or `webcrypto`; the word itself. No comment in src/ uses it.
        r"\bcrypto\b",
        # The core's test-only entry point.
        r"@fieldseal/core/testing",
        # Node's loader for a built-in by name, which needs no import line.
        r"getBuiltinModule",
    ],
    "java": [
        # Any mention, not only an import, so a fully qualified call is caught.
        # `randomUUID` is a SecureRandom draw under another name, matched as a
        # bare word: a call, a method reference, a static import, a split call.
        (
            r"(javax\.crypto|java\.security|org\.bouncycastle|com\.google\.crypto"
            r"|dev\.fieldseal\.core\.internal|dev\.fieldseal\.core\.testing|randomUUID)"
        ),
    ],
}

# Each line must be caught. One per shortcut #477 lists, and the forms the
# earlier patterns already caught, so widening cannot lose one.
EVASIONS: dict[str, list[str]] = {
    "python": [
        "import hashlib",
        "    import hmac",
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
        "from Crypto.Cipher import AES",
        "import nacl.secret",
        "from argon2 import PasswordHasher",
        "import os, hashlib",
        "import os, secrets as s",
        "from os import urandom",
        "key = os.urandom(32)",
        "digest = hashlib.sha256(data).hexdigest()",
        "tag = hmac.new(key, msg, 'sha256').digest()",
        "token = secrets.token_bytes(32)",
        "from fieldseal.kdf import record_key",
        "from fieldseal.aead import seal",
        "from fieldseal import kdf",
        "from fieldseal import Fieldseal, aead",
        "from fieldseal.testing import FixedSeed",
        "from fieldseal import testing",
        "import fieldseal.testing",
        "x = fieldseal.kdf.record_key(k, c)",
        'h = __import__("hmac")',
        "h = __import__('hash' + 'lib')",
        'mod = importlib.import_module("secrets")',
        "mod = import_module('cryptography.hazmat')",
        "mod = import_module( \"Crypto.Cipher\")",
        "import bcrypt",
        "from Cryptodome.Cipher import AES",
        "import Cryptodome.Random",
        "mod = import_module('bcrypt')",
    ],
    "typescript": [
        'import { randomBytes } from "node:crypto";',
        "import { createHash } from 'crypto';",
        'import * as nodeCrypto from "node:crypto";',
        'const c = require("crypto");',
        "const c = require(`crypto`);",
        "const c = require(`node:crypto`);",
        'const a = await import("argon2");',
        'import bcrypt from "bcrypt";',
        'import sodium from "libsodium-wrappers";',
        "import nacl from 'tweetnacl';",
        'const s = require("sodium-native");',
        "crypto.getRandomValues(buf);",
        "const k = await globalThis.crypto.subtle.importKey(...);",
        "const id = crypto.randomUUID();",
        'const c = process.getBuiltinModule("node:crypto");',
        'const m = process.getBuiltinModule("node:" + name);',
        'import { fixedSeed } from "@fieldseal/core/testing";',
        "const t = await import('@fieldseal/core/testing');",
        'import bcrypt from "bcryptjs";',
        'import { sha256 } from "@noble/hashes/sha256";',
        "import { gcm } from '@noble/ciphers/aes';",
        'import { hash } from "@node-rs/argon2";',
        'import forge from "node-forge";',
        'import CryptoJS from "crypto-js";',
        'const w = require("@peculiar/webcrypto");',
    ],
    "java": [
        "import javax.crypto.Cipher;",
        "import java.security.MessageDigest;",
        "var md = java.security.MessageDigest.getInstance(\"SHA-256\");",
        "import org.bouncycastle.crypto.digests.SHA256Digest;",
        "import com.google.crypto.tink.Aead;",
        "import dev.fieldseal.core.internal.Kdf;",
        "import dev.fieldseal.core.testing.FieldsealTesting;",
        "var t = dev.fieldseal.core.testing.FieldsealTesting.arm();",
        "String id = UUID.randomUUID().toString();",
        "import static java.util.UUID.randomUUID;",
        "Supplier<UUID> s = UUID::randomUUID;",
        "    .randomUUID()",
    ],
}

# Each line must pass: names an adapter legitimately uses, or words that only
# look like a crypto reference. A pattern that grows to catch one of these
# would fail on the real tree, so it is caught here first, with a reason.
NEAR_MISSES: dict[str, list[str]] = {
    "python": [
        "from fieldseal import Fieldseal, FieldsealError",
        "from fieldseal.errors import KeyUnavailable",
        "from fieldseal_django.backfill import confighash",
        "from .confighash import sha256_hex",
        "argon2_params = declaration.argon2",
        "    # An Argon2id index costs 10-100 ms per term.",
        "    '''Returns the cryptographic context of the column.'''",
        "func = import_module(module_path)",
        "from importlib import import_module",
        "hash_name = column.hash_function",
        "secret_key = settings.SECRET_KEY",
        "kdf_label = 'record'",
        # The backfill samples rows with it (backfill/sample.py, verify.py).
        "rng = random.SystemRandom()",
    ],
    "typescript": [
        'import { Fieldseal } from "@fieldseal/core";',
        'import type { ValidatedIndex } from "@fieldseal/core";',
        'import { sha256Hex } from "./confighash.ts";',
        " * The hash is a change detector, not cryptographic code.",
        "const webcryptoSupported = false;",
        "const argon2Params = decl.argon2;",
        'const testing = await import("./testing-helpers.ts");',
        'import { forgetCursor } from "./forgetful.ts";',
        'import { Sodium } from "./units.ts";',
    ],
    "java": [
        "import dev.fieldseal.core.Fieldseal;",
        "import dev.fieldseal.core.IndexDeclaration;",
        "import java.util.UUID;",
        "UUID id = UUID.fromString(text);",
        "// The cryptographic work is the core's.",
        "import dev.fieldseal.hibernate.testing.Fixtures;",
    ],
}


def compiled(lang: str) -> list[re.Pattern[str]]:
    return [re.compile(p) for p in PATTERNS[lang]]


def matches(patterns: list[re.Pattern[str]], line: str) -> bool:
    return any(p.search(line) for p in patterns)


def self_check(lang: str) -> list[str]:
    """Problems with the patterns, or an empty list."""
    patterns = compiled(lang)
    problems = [f"evasion not caught: {line!r}" for line in EVASIONS[lang] if not matches(patterns, line)]
    problems += [f"near miss caught: {line!r}" for line in NEAR_MISSES[lang] if matches(patterns, line)]
    return problems


def scan(lang: str, root: str, exclude: str | None) -> list[str]:
    patterns = compiled(lang)
    hits: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Bytecode is not source: the Django job runs its tests before this
        # step, and the excluded confighash.py's compiled copy names hashlib.
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if exclude is not None and name == exclude:
                continue
            if name.endswith((".pyc", ".pyo")):
                continue
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8", errors="replace") as f:
                for number, line in enumerate(f, 1):
                    line = line.rstrip("\n")
                    if matches(patterns, line):
                        hits.append(f"{path}:{number}:{line}")
    return hits


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lang", required=True, choices=sorted(PATTERNS))
    parser.add_argument("--exclude", help="one file to skip, by base name")
    parser.add_argument("--self-check-only", action="store_true", help="check the patterns and scan nothing")
    parser.add_argument("dir", nargs="?")
    args = parser.parse_args(argv)

    problems = self_check(args.lang)
    for problem in problems:
        print(f"::error::AD-1 grep self-check ({args.lang}): {problem}")
    if problems:
        return 2
    print(
        f"AD-1 grep self-check ({args.lang}): {len(EVASIONS[args.lang])} evasions caught, "
        f"{len(NEAR_MISSES[args.lang])} near misses passed."
    )
    if args.self_check_only:
        return 0
    if args.dir is None:
        parser.error("DIR is required unless --self-check-only is given")
    if not os.path.isdir(args.dir):
        print(f"::error::AD-1 grep: {args.dir} is not a directory")
        return 2

    hits = scan(args.lang, args.dir, args.exclude)
    for hit in hits:
        print(hit)
    if hits:
        print("AD-1 violation: an adapter must contain no cryptographic code (spec §11.3).")
        return 1
    excluded = f", {args.exclude} excluded by name" if args.exclude else ""
    print(f"AD-1 holds: no cryptographic references in {args.dir}{excluded}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
