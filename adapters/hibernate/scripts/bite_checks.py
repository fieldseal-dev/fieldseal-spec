"""Bite checks for the Hibernate adapter: each mutation must turn the tests it names red.

The Java core's script (core/java/scripts/bite_checks.py) with this adapter's list, and the same
three rules:

1. **A control first.** Every test task named below runs unmutated first and must pass.
2. **Only failing tests count.** A mutation bites only when Gradle reports failing tests; a
   compile error or a launch failure is BROKEN, never a bite.
3. **The wrapper by absolute path.**

Entries marked `expect="none"` are mutations no test can observe today, run to show that they
change no outcome; the reason is beside each. The run mutates src/main in place and restores
each file whatever happens: stage files by explicit path while it runs.

Usage, with JAVA_HOME set to a JDK 21 (runs on H2 unless FIELDSEAL_TEST_DB says otherwise):

    python adapters/hibernate/scripts/bite_checks.py            # every entry
    python adapters/hibernate/scripts/bite_checks.py walker     # entries whose name has a word

Exit status 0 when every verdict is as expected; 1 otherwise; 3 when the control fails.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent  # adapters/hibernate
M = ROOT / "src/main/java/dev/fieldseal/hibernate"
T = "test --tests "

# (name, file, old text, new text, test tasks, expectation). The old text must occur exactly once.
MUTATIONS = [
    # ---- the write path (docs/29 §2.1) ------------------------------------------------------
    ("listener: seals nothing, so a plain value reaches the binding", M / "SealingListener.java",
     "                state[s.columns[c]] = r.sealed();", "",
     [T + "*ValuePathTest", T + "*HibernateBehaviourTest"], "red"),
    ("listener: the index goes to the state array but not the entity",
     M / "SealingListener.java",
     "                persister.setValue(entity, ixSlots[i], index == null ? null : index.clone());",
     "", [T + "*ValuePathTest", T + "*HibernateBehaviourTest"], "red"),
    ("listener: the stored index is kept even when its source changed",
     M / "SealingListener.java",
     "                    || !Arrays.equals(rendered, col.codec.render(before))) {",
     "                    ) {", [T + "*ValuePathTest"], "red"),
    # Re-deriving an unchanged source gives the same bytes; only Argon2id's cost would show it.
    ("listener: an unchanged source is re-derived rather than restored",
     M / "SealingListener.java",
     "                    || !Arrays.equals(rendered, col.codec.render(before))) {",
     "                    || true) {", [T + "*ValuePathTest", T + "*HibernateBehaviourTest"], "none"),
    ("sealing: a Sealed value holds the entity's own byte[] (#465)",
     M / "Sealing.java",
     "                : value instanceof byte[] b ? b.clone() : value;",
     "                : value;", [T + "*InPlaceEditTest"], "red"),
    # ---- the backfill groundwork (docs/29 §11.5) --------------------------------------------
    ("sealing: an index is derived under the column's context, not the index's",
     M / "Sealing.java",
     "                    : Indexing.derive(client, ix, rendered, context.forIndex(ix.indexId));",
     "                    : Indexing.derive(client, ix, rendered, context);",
     [T + "*ValuePathTest", T + "*BackfillGroundworkTest"], "red"),
    ("sealing: only the column's first index is derived",
     M / "Sealing.java",
     "        List<IndexSpec> indexes = plan.indexesOn(column);",
     "        List<IndexSpec> indexes = plan.indexesOn(column).stream().limit(1).toList();",
     [T + "*BackfillGroundworkTest", T + "*BuildingIndexTest"], "red"),
    ("sealing: a tenant-bound column seals without the row's tenant", M / "ColumnSpec.java",
     "        return tenantBound ? ctx.withTenant(tenantBytes(tenant)) : ctx;",
     "        return ctx;",
     [T + "*ValuePathTest", T + "*BackfillGroundworkTest"], "red"),
    ("listener: the reuse rule reads every index's stored bytes from the first index's slot",
     M / "SealingListener.java",
     "            Object stored = old[ixSlots[indexes.indexOf(ix)]];",
     "            Object stored = old[ixSlots[0]];",
     [T + "*BuildingIndexTest"], "red"),
    ("listener: each column's indexes reach the entity as it is sealed, before a later one refuses",
     M / "SealingListener.java",
     "                    reuse(old, s.indexes.get(c), s.indexSlots[c], s.columns[c], col));",
     "                    reuse(old, s.indexes.get(c), s.indexSlots[c], s.columns[c], col));\n"
     "            for (int i = 0; i < s.indexSlots[c].length; i++) {\n"
     "                persister.setValue(entity, s.indexSlots[c][i], sealed[c].indexes().get(i));\n"
     "            }",
     [T + "*BackfillGroundworkTest"], "red"),
    ("read: the shared read skips the codec's parse", M / "ColumnSpec.java",
     "        return codec.parse(client.decrypt(stored, context));",
     "        return new String(client.decrypt(stored, context), "
     "java.nio.charset.StandardCharsets.UTF_8);",
     [T + "*ValuePathTest"], "red"),
    ("type: equals compares a sealed value by identity", M / "EncryptedType.java",
     "        return v instanceof Sealed s ? s.plaintext : v;", "        return v;",
     [T + "*HibernateBehaviourTest"], "red"),
    ("type: a plain value at the binding is bound as text", M / "EncryptedType.java",
     "        throw new FieldsealNotSupportedException(b.spec.label + \": a plain value reached the \"",
     "        if (true) { st.setBytes(position, String.valueOf(value).getBytes()); return; }\n"
     "        throw new FieldsealNotSupportedException(b.spec.label + \": a plain value reached the \"",
     [T + "*BindingGuardTest"], "red"),
    ("context: a tenant-bound column ignores the session's tenant", M / "ColumnSpec.java",
     "        if (!tenantBound) {", "        if (true) {",
     [T + "*ValuePathTest", T + "*FinderTest"], "red"),
    # ---- the codec (spec §3.6) --------------------------------------------------------------
    ("codec: float through Double.toString", M / "Codec.java",
     "        return ecmaScriptToString(x);", "        return Double.toString(x);",
     [T + "*CodecVectorsTest"], "red"),
    ("codec: a nanosecond instant is truncated, not refused", M / "Codec.java",
     "        if (i.getNano() % 1000 != 0) {", "        if (false) {",
     [T + "*CodecVectorsTest", T + "*ValuePathTest"], "red"),
    # ---- the walker (docs/29 §3.3) ----------------------------------------------------------
    ("walker: an encrypted attribute is allowed anywhere but order by", M / "RefusalWalker.java",
     "                case SELECT, NULLNESS, COUNT -> {",
     "                case SELECT, NULLNESS, COUNT, OTHER, INDEX_MATCH -> {",
     [T + "*QueryRefusalTest"], "red"),
    ("walker: an index predicate is allowed outside the finder", M / "RefusalWalker.java",
     "        return finderScope && negations == 0 && !negated;",
     "        return negations == 0 && !negated;",
     [T + "*QueryRefusalTest", T + "*FinderTest"], "red"),
    ("walker: not (...) is not counted as a negation", M / "RefusalWalker.java",
     "    public Object visitNegatedPredicate(SqmNegatedPredicate predicate) {\n        negations++;",
     "    public Object visitNegatedPredicate(SqmNegatedPredicate predicate) {\n        negations += 0;",
     [T + "*QueryRefusalTest"], "red"),
    ("walker: any comparison operator counts as an index match", M / "RefusalWalker.java",
     "                && predicate.getSqmOperator() == ComparisonOperator.EQUAL",
     "                && predicate.getSqmOperator() != null", [T + "*QueryRefusalTest"], "red"),
    ("walker: count(distinct x) passes as a plain count", M / "RefusalWalker.java",
     "\n                && function.getArguments().get(0) instanceof SqmBasicValuedSimplePath<?>;",
     ";", [T + "*QueryRefusalTest"], "red"),
    ("walker: a subquery's or a distinct selection counts as top-level",
     M / "RefusalWalker.java",
     "        return depth == 0 && !distinctSelect ? Position.SELECT : Position.OTHER;",
     "        return Position.SELECT;", [T + "*QueryRefusalTest"], "red"),
    ("walker: a union, intersect or except compares nothing (#473)", M / "RefusalWalker.java",
     "        comparingSetOperation = outer || queryGroup.getSetOperator() != SetOperator.UNION_ALL;",
     "        comparingSetOperation = outer;", [T + "*QueryRefusalTest"], "red"),
    ("walker: union all compares rows too (#473)", M / "RefusalWalker.java",
     "        comparingSetOperation = outer || queryGroup.getSetOperator() != SetOperator.UNION_ALL;",
     "        comparingSetOperation = true;", [T + "*QueryRefusalTest"], "red"),
    ("walker: a nested group forgets that its parent compares (#473)", M / "RefusalWalker.java",
     "        comparingSetOperation = outer || queryGroup.getSetOperator() != SetOperator.UNION_ALL;",
     "        comparingSetOperation = queryGroup.getSetOperator() != SetOperator.UNION_ALL;",
     [T + "*QueryRefusalTest"], "red"),
    # ---- the walker: a select item named by alias or position (#487) -------------------------
    ("walker: a referenced item is judged as a top-level selection", M / "RefusalWalker.java",
     "            } else if (!direct(item, position)) {",
     "            } else if (!direct(item, Position.SELECT)) {", [T + "*QueryRefusalTest"], "red"),
    ("walker: a group by reference is judged as an order by", M / "RefusalWalker.java",
     "                    reference(ref, Position.OTHER);",
     "                    reference(ref, Position.ORDER);", [T + "*QueryRefusalTest"], "red"),
    ("walker: a reference resolves against the outermost query", M / "RefusalWalker.java",
     "        SqmQueryPart<?> owner = parts.peek();",
     "        SqmQueryPart<?> owner = parts.peekLast();",
     [T + "*QueryRefusalTest"], "red"),
    ("walker: a union's attribute reference is not judged", M / "RefusalWalker.java",
     "                check(entity.getHibernateEntityName(), ref.getNavigablePath().getLocalName(),\n"
     "                        position);",
     "                entity.getHibernateEntityName();", [T + "*QueryRefusalTest"], "red"),
    ("walker: dynamic instantiation arguments are not flattened", M / "RefusalWalker.java",
     "            if (s instanceof SqmDynamicInstantiation<?> d) {",
     "            if (s instanceof SqmDynamicInstantiation<?> d && false) {",
     [T + "*QueryRefusalTest"], "red"),
    ("walker: a CTE body counts as the outer query", M / "RefusalWalker.java",
     "    public Object visitCteStatement(SqmCteStatement<?> cteStatement) {\n        depth++;",
     "    public Object visitCteStatement(SqmCteStatement<?> cteStatement) {\n        depth += 0;",
     [T + "*QueryRefusalTest"], "red"),
    # ---- the declared suite (spec §7.2, #213) -----------------------------------------------
    # The adapter has no write suite of its own; the nearest mutation is a declaration that names
    # 0xFF01, the client's write suite, whatever the annotation says. The 0xFF02 index must then
    # be derived under the wrong suite.
    ("index suite: the declaration takes the write suite, not the annotation's",
     M / "FieldsealIntegrator.java",
     "                .suiteId(a.suiteId())", "                .suiteId(0xFF01)",
     [T + "*DeclaredSuiteTest", T + "*CrossProduceTest"], "red"),
    # ---- the finder (docs/29 §3.1) ----------------------------------------------------------
    ("finder: candidates are returned unverified", M / "FieldsealQueries.java",
     "        if (!verify || terms.isEmpty()) {", "        if (true) {",
     [T + "*FinderTest"], "red"),
    # The #238 review, finding 2: the permission is the statement's, not the thread's.
    ("finder: its query does not carry its scope's token", M / "FieldsealQueries.java",
     "        query.setComment(scope.token());", "", [T + "*FinderTest"], "red"),
    ("scope: any statement on a thread with an open scope is permitted", M / "FinderScope.java",
     "        return comment != null\n"
     "                && OPEN.get().stream().anyMatch(scope -> scope.token.equals(comment));",
     "        return !OPEN.get().isEmpty();", [T + "*QueryRefusalTest"], "red"),
    # ---- the tenant filter in a failed lookup's error (docs/29 §3.1, #556) ------------------
    ("tenant lookup: the error does not name the filter", M / "FieldsealQueries.java",
     "                throw TenantLookup.named(e);", "                throw e;",
     [T + "*TenantLookupTest"], "red"),
    ("tenant lookup: an error of the flush gets the hint too", M / "FinderScope.java",
     "        return failedRead == e;", "        return true;",
     [T + "*TenantLookupTest"], "red"),
    # Criteria plans are not cached by default, so the finder's query is translated on every
    # run with or without the call; it is kept so that enabling that cache cannot leak the scope.
    ("finder: its query plan may be cached", M / "FieldsealQueries.java",
     "        query.setQueryPlanCacheable(false);", "",
     [T + "*FinderTest", T + "*QueryRefusalTest"], "none"),
    # ---- startup (docs/29 §5) ---------------------------------------------------------------
    ("startup: FS-H006, a cacheable entity, not checked", M / "FieldsealIntegrator.java",
     "        if (pc.isCached()) {", "        if (false) {", [T + "*StartupChecksTest"], "red"),
    ("startup: FS-H007, @DynamicUpdate, not checked", M / "FieldsealIntegrator.java",
     "        if (!d.indexes.isEmpty() && pc.useDynamicUpdate()) {", "        if (false) {",
     [T + "*StartupChecksTest"], "red"),
    # #482: DIRTY and ALL compare the snapshot's decrypted value with the stored envelope.
    ("startup: FS-H011, DIRTY or ALL optimistic locking, not checked",
     M / "FieldsealIntegrator.java",
     "        if (pc.getOptimisticLockStyle().isAllOrDirty()\n"
     "                && d.encrypted.stream().anyMatch(Property::isOptimisticLocked)) {",
     "        if (false) {", [T + "*StartupChecksTest"], "red"),
    # The review of PR 509: an encrypted attribute excluded from the lock is not compared.
    ("startup: FS-H011 refuses an encrypted attribute excluded from the lock",
     M / "FieldsealIntegrator.java",
     "                && d.encrypted.stream().anyMatch(Property::isOptimisticLocked)) {",
     "                && !d.encrypted.isEmpty()) {", [T + "*StartupChecksTest"], "red"),
    # The #238 review, finding 1: the query cache holds decrypted results.
    ("startup: FS-H010, the query cache, not checked", M / "FieldsealIntegrator.java",
     "        if (sessionFactory.getSessionFactoryOptions().isQueryCacheEnabled()) {",
     "        if (false) {", [T + "*StartupChecksTest"], "red"),
    ("startup: FS-H010 fires on a factory with no encrypted attribute",
     M / "FieldsealIntegrator.java",
     "        if (drafts.isEmpty()) {\n            return;\n        }",
     "        if (sessionFactory.getSessionFactoryOptions().isQueryCacheEnabled()) {\n"
     "            throw new FieldsealConfigurationException(\"FS-H010: unconditional\");\n"
     "        }\n        if (drafts.isEmpty()) {\n            return;\n        }",
     [T + "*StartupChecksTest"], "red"),
    ("startup: FS-H003, an index its source's statements do not write, not checked (#627)",
     M / "FieldsealIntegrator.java",
     "                if (p.isInsertable() != from.isInsertable()\n"
     "                        || p.isUpdatable() != from.isUpdatable()) {",
     "                if (false) {", [T + "*StartupChecksTest"], "red"),
    ("startup: FS-H013, two entities over one table, not checked",
     M / "FieldsealIntegrator.java",
     "        SharedTables.check(metadata, resolved.plans().values());\n"
     "        LockCheck", "        LockCheck", [T + "*SharedTableTest"], "red"),
    ("startup: FS-H013 misses an index the other entity does not write",
     M / "SharedTables.java", "            if (source != null && (", "            if (false && (",
     [T + "*SharedTableTest"], "red"),
    ("startup: an index two entities declare alike reaches the core twice",
     M / "FieldsealIntegrator.java",
     "        Set<IndexDeclaration> declarations = new LinkedHashSet<>();",
     "        List<IndexDeclaration> declarations = new ArrayList<>();",
     [T + "*SharedTableTest"], "red"),
    # ---- the lockfile (docs/29 §12, #606) -----------------------------------------------------
    ("lockfile: FS-H012 not run", M / "FieldsealIntegrator.java",
     "        LockCheck.run(metadata, resolved.plans().values(), sessionFactory);", "",
     [T + "*LockTest"], "red"),
    ("lockfile: a factory whose declarations are all gone is not compared",
     M / "FieldsealIntegrator.java",
     "            LockCheck.run(metadata, List.of(), sessionFactory);", "",
     [T + "*LockTest.takingTheLastDeclarationAwayIsNoWayOut"], "red"),
    ("lockfile: a renamed table is one removed and one added (#578)", M / "DeclarationLock.java",
     "            if (r > rank) {", "            if (false) {",
     [T + "*LockTest.aRenamedTableDoesNotHideAChangedIndex",
      T + "*LockTest.anIndexEditedWithItsTableRenamedWouldMissTheStoredRow"], "red"),
    ("lockfile: a renamed column is one removed and one added (#578)",
     M / "DeclarationLock.java", "            if (sameColumn(held, e.getValue())) {",
     "            if (false) {", [T + "*LockTest.renamedColumnsDoNotHideAChangedIndex"], "red"),
    ("lockfile: a removed index is forgotten (#579)", M / "DeclarationLock.java",
     "                    retired.put(column, x);", "",
     [T + "*LockTest.aRestoredIndexWouldMissTheRowWrittenWithoutIt",
      T + "*LockTest.aRemovedIndexDeclaredAgainIsRefused"], "red"),
    ("lockfile: a removal the lock does not record starts (#579)", M / "DeclarationLock.java",
     "                unrecorded.add(table + \".\" + column);", "",
     [T + "*LockTest.aRemovalTheLockDoesNotRecordIsRefusedAtStartup"], "red"),
    ("lockfile: a removed index is matched by its column only (#579)", M / "DeclarationLock.java",
     "                    || !(c.equals(column) || sameIndex(gone, n))) {",
     "                    || !c.equals(column)) {",
     [T + "*LockTest.aRemovedIndexDeclaredAgainIsRefused"], "red"),
    ("lockfile: a column the lock does not hold starts", M / "LockCheck.java",
     "        if (!found.unheld().isEmpty()) {", "        if (false) {",
     [T + "*LockTest.aColumnTheLockDoesNotHoldIsRefusedAtStartupAndAddedByTheCommand"], "red"),
    ("lockfile: a missing lock starts", M / "LockCheck.java",
     "        if (lock == null) {\n            throw missing(path.toString());\n        }",
     "        if (lock == null) {\n            return new DeclarationLock(\"\", "
     "new java.util.TreeMap<>());\n        }",
     [T + "*LockTest.aMissingLockIsRefusedAndNoneIsWritten"], "red"),
    ("lockfile: no warning without the setting", M / "LockCheck.java",
     "            if (!plans.isEmpty()) {", "            if (false) {",
     [T + "*LockTest.withoutTheSettingTheFactoryStartsAndWarnsOnce"], "red"),
    ("startup: FS-H004, the registry, not compared", M / "FieldsealIntegrator.java",
     "        if (!client.indexes().equals(want)) {", "        if (false) {",
     [T + "*StartupChecksTest"], "red"),
    # ---- serving and building indexes (docs/29 §2.3, #331) ----------------------------------
    ("building: a building index is not among those sealed with its column",
     M / "FieldsealRuntime.java",
     "            if (i.source == source) {", "            if (i.source == source && !i.building) {",
     [T + "*BuildingIndexTest", T + "*BackfillGroundworkTest"], "red"),
    ("building: the walker lets the finder's statement match a building index",
     M / "RefusalWalker.java",
     "                    if (i.building) {", "                    if (false) {",
     [T + "*BuildingIndexTest"], "red"),
    # The walker refuses the same statement with the same message, one layer down: the finder's
    # own check only spares the derivation. Kept so that the refusal does not rest on one layer.
    ("building: the finder queries a building index", M / "FieldsealQueries.java",
     "        if (ix.building) {", "        if (false) {", [T + "*BuildingIndexTest"], "none"),
    ("building: two serving indexes over one source are accepted",
     M / "FieldsealIntegrator.java",
     "                    if (!other.building && !a.building()) {", "                    if (false) {",
     [T + "*BuildingIndexTest"], "red"),
    ("building: one id twice over one source is left to the core (FS-H004, no attribute)",
     M / "FieldsealIntegrator.java",
     "                    if (other.indexId.equals(decl.indexId())) {",
     "                    if (false) {", [T + "*BuildingIndexTest"], "red"),
    # ---- the legacy column's type (docs/29 §11.6, BF-68, #454) ------------------------------
    ("legacy type: a mismatched legacy column is read, not refused", M / "BackfillRunner.java",
     "        if (source.mismatch() != null) {", "        if (false) {",
     [T + "*BackfillEncryptTest", T + "*BackfillVerifyTest", T + "*BackfillLegacyTypesTest"],
     "red"),
    ("legacy type: the catalog check finds no mismatch", M / "LegacyTypes.java",
     "        if (type != null && compatible(jdbc, javaType, type)) {", "        if (true) {",
     [T + "*BackfillEncryptTest", T + "*BackfillVerifyTest", T + "*BackfillLegacyTypesTest"],
     "red"),
    ("legacy type: the table allows every pair its key lists, whatever the column",
     M / "LegacyTypes.java",
     "        if (allowed == null || !allowed.contains(column.dataType())) {",
     "        if (allowed == null) {",
     [T + "*BackfillEncryptTest", T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: a pair reaches the table without Postgres's type-name refinement",
     M / "LegacyTypes.java",
     "            case SqlTypes.BIT -> typeName.equals(\"bool\");",
     "            case SqlTypes.BIT -> true;", [T + "*BackfillLegacyTypesTest"], "red"),
    ("text path: an integer is parsed leniently, as a driver would",
     M / "LegacyTypes.java",
     "            require(INTEGER, text, \"an integer\");\n            BigInteger v = new BigInteger(text);",
     "            BigInteger v = new BigDecimal(text.strip()).toBigInteger();",
     [T + "*BackfillLegacyTypesTest"], "red"),
    ("text path: an Integer beyond its range is truncated", M / "LegacyTypes.java",
     "                return inRange(v, Integer.MIN_VALUE, Integer.MAX_VALUE).intValue();",
     "                return v.intValue();", [T + "*BackfillLegacyTypesTest"], "red"),
    ("text path: a String legacy feeding an integer target is refused at start",
     M / "BackfillPlan.java",
     "            Class<?> fromText = have == String.class && want != String.class",
     "            Class<?> fromText = false && want != String.class",
     [T + "*BackfillEncryptTest", T + "*BackfillVerifyTest", T + "*BackfillLegacyTypesTest"],
     "red"),
    ("legacy type: a plain TIMESTAMP mapping is refused over a plain timestamp column",
     M / "LegacyTypes.java",
     "            Map.entry(SqlTypes.TIMESTAMP, Set.of(SqlTypes.TIMESTAMP)),",
     "            Map.entry(SqlTypes.TIMESTAMP, Set.of()),",
     [T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: a plain TIMESTAMP mapping is allowed over timestamptz too",
     M / "LegacyTypes.java",
     "jdbc == SqlTypes.TIMESTAMP ? !timestamptz : timestamptz;",
     "jdbc == SqlTypes.TIMESTAMP ? true : timestamptz;",
     [T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: the warning advises a String whatever the column and target",
     M / "LegacyTypes.java",
     "        if (text && javaType != String.class && FROM_TEXT.contains(target)) {",
     "        if (true) {",
     [T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: the String advice leaves out a CHAR(n) column's padding",
     M / "LegacyTypes.java",
     "(type.dataType() == SqlTypes.CHAR ? \"; a CHAR(n)", "(false ? \"; a CHAR(n)",
     [T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: the warning names no date-time mapping for a date-time column",
     M / "LegacyTypes.java",
     "        if ((target == Instant.class || target == OffsetDateTime.class) && type != null",
     "        if (false && type != null", [T + "*BackfillLegacyTypesTest"], "red"),
    ("legacy type: the date-time advice ignores whether the column holds an offset",
     M / "LegacyTypes.java", "            return zoned\n", "            return false\n",
     [T + "*BackfillLegacyTypesTest"], "red"),
]

RED, GREEN, BROKEN = 1, 0, 2


def gradle(task):
    """GREEN (0), RED (1: Gradle reports failing tests) or BROKEN (2: anything else)."""
    wrapper = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
    r = subprocess.run([str(wrapper), "-q", "--offline", *task.split()], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode == 0:
        return GREEN
    out = r.stdout + r.stderr
    if "There were failing tests" in out:
        return RED
    print("  BROKEN, not a test failure:", " | ".join(out[-600:].splitlines()), flush=True)
    return BROKEN


def main():
    if not os.environ.get("JAVA_HOME"):
        sys.exit("JAVA_HOME must point at a JDK 21")
    words = sys.argv[1:]
    chosen = [m for m in MUTATIONS if not words or any(w in m[0] for w in words)]

    for task in sorted({t for m in chosen for t in m[4]}):
        ok = gradle(task) == GREEN
        print(f"control {'GREEN' if ok else 'NOT GREEN'} :: {task}", flush=True)
        if not ok:
            sys.exit(3)

    as_expected = True
    tally = {"bite": 0, "not as expected": 0, "none, as stated": 0}
    for name, path, old, new, tasks, expect in chosen:
        src = path.read_text(encoding="utf-8")
        if src.count(old) != 1:
            print(f"ANCHOR x{src.count(old)}        {name}: the source moved; update this entry")
            as_expected = False
            continue
        try:
            path.write_text(src.replace(old, new), encoding="utf-8", newline="")
            verdicts = [gradle(t) for t in tasks]
        finally:
            path.write_text(src, encoding="utf-8", newline="")
        if expect == "red":
            for t, v in zip(tasks, verdicts):
                label = {RED: "RED (bites)", GREEN: "GREEN (DOES NOT BITE)", BROKEN: "BROKEN"}[v]
                print(f"{label:22} {name} :: {t}", flush=True)
            bit = all(v == RED for v in verdicts)
            tally["bite" if bit else "not as expected"] += 1
            as_expected &= bit
        else:
            ok = all(v == GREEN for v in verdicts)
            print(f"{'no bite, as stated' if ok else f'NOT AS STATED {verdicts}':22} {name}",
                  flush=True)
            tally["none, as stated" if ok else "not as expected"] += 1
            as_expected &= ok
    anchors = len(chosen) - sum(tally.values())
    print(f"{len(chosen)} mutations: {tally['bite']} bite, {tally['none, as stated']} change"
          f" nothing as stated, {tally['not as expected']} not as expected, {anchors} anchors"
          " moved. RED lines above are one per mutation and test task.")
    print("every file restored")
    sys.exit(0 if as_expected else 1)


if __name__ == "__main__":
    main()
