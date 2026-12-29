package dev.fieldseal.hibernate;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.ValidatedIndex;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;
import org.hibernate.boot.Metadata;
import org.hibernate.mapping.Column;
import org.hibernate.mapping.PersistentClass;
import org.hibernate.mapping.Property;
import org.hibernate.mapping.Selectable;
import org.hibernate.mapping.Table;

/**
 * The declaration lockfile: what the stored values were written under (docs/29 §12, FS-H012).
 *
 * <p>A changed {@link Encrypted} or {@link BlindIndex} produces no migration. A changed column or
 * table UUID leaves every stored value undecryptable (spec §6.1); a changed index declaration
 * makes lookups silently return nothing (spec §7.8, §10.2). So the attributes that must not
 * change are recorded in a small committed file, which {@link FieldsealLock} writes and the
 * session factory compares with when it starts.
 *
 * <p>The format and the comparison are the Prisma adapter's ({@code
 * adapters/prisma/src/generator/lock.ts}, docs/13 §1) and the SQLAlchemy adapter's ({@code
 * fieldseal_sqlalchemy/lock.py}, docs/31 §2.4), with {@code setup} where those have {@code
 * schema} and {@code metadata}.
 *
 * <p>Tables and columns are keyed by the physical names of the mapping model, so renaming an
 * entity or an attribute keeps its entry when the column's name does not move. An index records
 * its source's column UUID and {@code tenantBound}, the parts of the source's context its key is
 * derived under, and those are compared rather than the source's name. An entry whose table or
 * column is gone is looked for under another name by its UUIDs, so that a rename does not hide a
 * change made in the same edit (#578). An index that was removed while its source stayed
 * encrypted is kept under {@code retired}, because the rows written since have no value of it,
 * and declaring it again is refused (#579).
 *
 * <p>This class builds, compares and explains; {@link LockFile} reads and writes the file.
 *
 * @param setup the {@link BackfillSetup} class the lock belongs to
 */
record DeclarationLock(String setup, SortedMap<String, TableEntry> tables) {

    /** Always binary in v0 (docs/29 §2). */
    static final String STORAGE = "binary";

    /** What the lock records of a column. */
    sealed interface Entry permits EncryptedEntry, IndexEntry {}

    record EncryptedEntry(String columnUuid, String valueType, String storage,
            boolean tenantBound) implements Entry {}

    /**
     * An index column's entry.
     *
     * @param source the source column's physical name: for reading only, not compared
     * @param argon2 the cost derived under, the spec §7.3 minima where the declaration states
     *     none; null exactly when {@code idf} is not {@code argon2id}
     */
    record IndexEntry(String source, String sourceColumnUuid, boolean sourceTenantBound,
            String indexId, long suiteId, String idf, String normalize, long truncateBits,
            Argon2 argon2) implements Entry {}

    record Argon2(long timeCost, long memoryKib) {}

    /**
     * A table's entry.
     *
     * @param tableUuid null only in a lock edited by hand: the UUID is then not held
     * @param retired indexes removed while their source stayed encrypted, as last declared, by
     *     the column they were in (#579)
     */
    record TableEntry(String tableUuid, SortedMap<String, Entry> columns,
            SortedMap<String, IndexEntry> retired) {

        private Set<String> encryptedUuids() {
            Set<String> out = new HashSet<>();
            for (Entry e : columns.values()) {
                if (e instanceof EncryptedEntry c) {
                    out.add(c.columnUuid());
                }
            }
            return out;
        }
    }

    // ---- what the entities declare -------------------------------------------------------------

    /**
     * What a mapping declares now: the entries it implies, and every column it maps, encrypted or
     * not, with the {@code Entity.attribute} that maps it.
     */
    record Declared(SortedMap<String, TableEntry> tables,
            Map<String, Map<String, String>> labels) {

        private boolean has(String table, String column) {
            return labels.getOrDefault(table, Map.of()).containsKey(column);
        }

        private String label(String table, String column) {
            return labels.getOrDefault(table, Map.of()).getOrDefault(column, "");
        }
    }

    /** The physical name of {@code table}: its catalog and schema, where the mapping names them. */
    static String key(Table table) {
        String schema = table.getSchema();
        String catalog = table.getCatalog();
        return (catalog == null ? "" : catalog + ".")
                + (schema == null ? catalog == null ? "" : "." : schema + ".") + table.getName();
    }

    static Declared declared(Metadata metadata, Collection<FieldsealRuntime.EntityPlan> plans) {
        SortedMap<String, TableEntry> tables = new TreeMap<>();
        Map<String, Table> keyed = new LinkedHashMap<>();
        for (FieldsealRuntime.EntityPlan plan : plans) {
            PersistentClass pc = metadata.getEntityBinding(plan.entityName());
            for (ColumnSpec c : plan.columns()) {
                Property p = pc.getProperty(c.attribute);
                TableEntry t = entryOf(p.getValue().getTable(), c, tables, keyed);
                if (t != null) {
                    t.columns().put(column(p), new EncryptedEntry(uuid(c.columnUuid()),
                            c.codec.type.id, STORAGE, c.tenantBound));
                }
            }
            for (IndexSpec i : plan.indexes()) {
                Property p = pc.getProperty(i.attribute);
                Property source = pc.getProperty(i.source.attribute);
                TableEntry t = entryOf(p.getValue().getTable(), i.source, tables, keyed);
                if (t == null) {
                    continue;
                }
                if (!p.getValue().getTable().equals(source.getValue().getTable())) {
                    throw new FieldsealConfigurationException(i.label + " is in the table "
                            + key(p.getValue().getTable()) + " and its source " + i.source.label
                            + " in " + key(source.getValue().getTable()) + ". The lockfile records "
                            + "an index beside its source, so map the two in one table (docs/29 "
                            + "§12.4)");
                }
                ValidatedIndex v = Fieldseal.validateIndexDeclaration(i.declaration);
                t.columns().put(column(p), new IndexEntry(column(source),
                        uuid(i.source.columnUuid()), i.source.tenantBound, v.indexId(),
                        v.suiteId(), v.idf().id(), v.normalize().id(), v.truncateBits(),
                        v.argon2() == null ? null
                                : new Argon2(v.argon2().timeCost(), v.argon2().memoryKib())));
            }
        }
        return new Declared(tables, labels(metadata));
    }

    /**
     * {@code table}'s entry, made on first use; null for a {@code @Subselect}, which nothing is
     * stored in: the entity over the real table is the one the lock guards.
     */
    private static TableEntry entryOf(Table table, ColumnSpec c, SortedMap<String, TableEntry> into,
            Map<String, Table> keyed) {
        if (table.isSubselect()) {
            return null;
        }
        String key = key(table);
        Table held = keyed.putIfAbsent(key, table);
        if (held != null && !held.equals(table)) {
            throw new FieldsealConfigurationException("two tables of the mapping have the name "
                    + key + " and differ only in quoting. The lockfile keys a table by its name, "
                    + "so it cannot tell them apart (docs/29 §12.4)");
        }
        return into.computeIfAbsent(key, k -> new TableEntry(uuid(c.tableUuid()), new TreeMap<>(),
                new TreeMap<>()));
    }

    private static Map<String, Map<String, String>> labels(Metadata metadata) {
        Map<String, Map<String, String>> labels = new LinkedHashMap<>();
        for (Table t : metadata.collectTableMappings()) {
            Map<String, String> columns = labels.computeIfAbsent(key(t),
                    k -> new LinkedHashMap<>());
            for (Column c : t.getColumns()) {
                columns.put(c.getName(), "");
            }
        }
        for (PersistentClass pc : metadata.getEntityBindings()) {
            for (Property p : pc.getPropertyClosure()) {
                Table t = p.getValue().getTable();
                Map<String, String> columns = t == null ? null : labels.get(key(t));
                if (columns == null) {
                    continue;
                }
                for (Selectable s : p.getValue().getSelectables()) {
                    if (s instanceof Column c) {
                        columns.merge(name(t, c), SharedTables.simpleName(pc) + "." + p.getName(),
                                (a, b) -> a.isEmpty() ? b : a);
                    }
                }
            }
        }
        return labels;
    }

    private static String column(Property p) {
        return name(p.getValue().getTable(), p.getValue().getColumns().get(0));
    }

    /** The table's own spelling: two entities may write an unquoted name in two cases. */
    private static String name(Table table, Column c) {
        Column own = table.getColumn(c);
        return own == null ? c.getName() : own.getName();
    }

    private static String uuid(byte[] raw) {
        ByteBuffer b = ByteBuffer.wrap(raw);
        return new UUID(b.getLong(), b.getLong()).toString();
    }

    // ---- comparing ---------------------------------------------------------------------------

    private static final String LOOKUPS = "stored index values no longer match, so lookups would "
            + "silently return no rows, which spec §10.2 forbids an adapter to do";
    /** In the index key's derivation context (spec §7.2). */
    private static final String CONTEXT = "Spec §7.2 puts it in the index key's derivation "
            + "context: " + LOOKUPS;
    /** Named by spec §7.8, apart from the context. */
    private static final String DERIVATION = "Spec §7.8 says it MUST NOT change once an index is "
            + "written: " + LOOKUPS;

    /** How a changed index entry is to be read (docs/13 §1, #329, #342). */
    enum Source {
        /** Its source's identity did not change. */
        SAME,
        /**
         * The source changed identity under the index. Its stored values are stale and present,
         * and its source no longer decrypts, so the reindex route does not apply.
         */
        STALE,
        /** {@link #STALE}, as far as the lock can tell: a source it did not hold so. */
        MOVED,
        /** Moved to a source the lock already held under that identity: the route applies. */
        REPOINTED
    }

    /**
     * One refused change to a recorded declaration.
     *
     * @param table the name the lock holds the entry under
     * @param column null for the table's own UUID
     * @param label the {@code Entity.attribute} that maps it now, or empty
     * @param renamedTo where the entry is declared now, when the same edit renamed its table or
     *     column (#578); else null
     * @param restored an index declared again after it was removed (#579)
     */
    record Change(String table, String column, String label, String attribute, String before,
            String after, String why, boolean index, Source source, String renamedTo,
            boolean restored) {

        /** The physical name the entry is declared under now. */
        private String place() {
            return renamedTo != null ? renamedTo : table + "." + column;
        }

        /** Where to delete the entry to accept the change. */
        String path() {
            return DeclarationLock.path(table, column, restored ? "retired" : "columns");
        }

        String text(String lockfile) {
            String physical = (column == null ? "table " + table : table + "." + column)
                    + (renamedTo == null ? "" : ", now " + renamedTo);
            return (label.isEmpty() ? physical : label + " (" + physical + ")") + ": " + attribute
                    + " changed from " + before + " to " + after + ". " + why + ". To accept it, "
                    + "delete " + path() + " from " + lockfile + ".";
        }
    }

    /**
     * What a comparison found.
     *
     * @param changes refused by the session factory and by the command
     * @param unheld declared and not in the lock: refused by the session factory, added by the
     *     command
     * @param unrecorded indexes removed over a source that is still encrypted, which the lock
     *     does not record as removed yet: refused by the session factory, recorded by the command
     */
    record Comparison(List<Change> changes, List<String> unheld, List<String> unrecorded) {}

    /**
     * The name {@code table}'s entry is declared under now (#578): its own while the mapping still
     * has such a table, else that of a table the lock did not hold with the same UUID, or with an
     * encrypted column of the same UUID. One with both comes first, since the tables an entity is
     * spread over share a UUID.
     */
    private String tableNow(String table, TableEntry was, Declared now) {
        if (now.labels().containsKey(table)) {
            return table;
        }
        String best = table;
        int rank = 0;
        for (Map.Entry<String, TableEntry> e : now.tables().entrySet()) {
            if (tables.containsKey(e.getKey())) {
                continue;
            }
            Set<String> shared = e.getValue().encryptedUuids();
            shared.retainAll(was.encryptedUuids());
            int r = (was.tableUuid() != null && was.tableUuid().equals(e.getValue().tableUuid())
                    ? 2 : 0) + (shared.isEmpty() ? 0 : 1);
            if (r > rank) {
                rank = r;
                best = e.getKey();
            }
        }
        return best;
    }

    /**
     * The name {@code column}'s entry is declared under now, in {@code table}, the name its own
     * table has now: its own while the table still has such a column, else that of a column the
     * lock did not hold with the same UUID, or for an index over the same source with the same id
     * (#578).
     */
    private static String columnNow(String column, Entry held, TableEntry was, String table,
            TableEntry is, Declared now) {
        if (is == null || now.has(table, column)) {
            return column;
        }
        for (Map.Entry<String, Entry> e : is.columns().entrySet()) {
            if (was.columns().containsKey(e.getKey())) {
                continue;
            }
            if (sameColumn(held, e.getValue())) {
                return e.getKey();
            }
        }
        return column;
    }

    private static boolean sameColumn(Entry a, Entry b) {
        if (a instanceof EncryptedEntry x) {
            return b instanceof EncryptedEntry y && x.columnUuid().equals(y.columnUuid());
        }
        return a instanceof IndexEntry x && b instanceof IndexEntry y && sameIndex(x, y);
    }

    private static boolean sameIndex(IndexEntry a, IndexEntry b) {
        return a.sourceColumnUuid().equals(b.sourceColumnUuid()) && a.indexId().equals(b.indexId());
    }

    /** Compares this lock, the recorded one, with what the entities declare {@code now}. */
    Comparison compare(Declared now) {
        List<Change> changes = new ArrayList<>();
        List<String> unheld = new ArrayList<>();
        List<String> unrecorded = new ArrayList<>();
        for (Map.Entry<String, TableEntry> te : tables.entrySet()) {
            String table = te.getKey();
            TableEntry was = te.getValue();
            String tableIs = tableNow(table, was, now);
            TableEntry is = now.tables().get(tableIs);
            if (is != null && was.tableUuid() != null && !was.tableUuid().equals(is.tableUuid())) {
                changes.add(new Change(table, null, "", "the table UUID", was.tableUuid(),
                        is.tableUuid(), "Spec §6.1 binds key derivation and context to it, so "
                        + "every stored value in the table, and every blind index over it, no "
                        + "longer decrypts or matches", false, Source.SAME,
                        tableIs.equals(table) ? null : tableIs, false));
            }
            for (Map.Entry<String, Entry> ce : was.columns().entrySet()) {
                compareColumn(table, ce.getKey(), ce.getValue(), was, tableIs, is, now, changes,
                        unrecorded);
            }
            for (Map.Entry<String, IndexEntry> re : was.retired().entrySet()) {
                compareRetired(table, re.getKey(), re.getValue(), was, tableIs, is, now, changes);
            }
        }
        for (Map.Entry<String, TableEntry> te : now.tables().entrySet()) {
            TableEntry held = tables.get(te.getKey());
            if (held != null && held.tableUuid() == null) {
                unheld.add(te.getKey() + " (its table UUID)");
            }
            for (String column : te.getValue().columns().keySet()) {
                // One that is refused above under its old name is not reported twice.
                String place = te.getKey() + "." + column;
                if ((held == null || !held.columns().containsKey(column))
                        && changes.stream().noneMatch(c -> place.equals(c.place()))) {
                    unheld.add(now.label(te.getKey(), column) + " (" + place + ")");
                }
            }
        }
        return new Comparison(changes, unheld, unrecorded);
    }

    private void compareColumn(String table, String column, Entry held, TableEntry was,
            String tableIs, TableEntry is, Declared now, List<Change> changes,
            List<String> unrecorded) {
        String columnIs = columnNow(column, held, was, tableIs, is, now);
        String renamedTo = tableIs.equals(table) && columnIs.equals(column) ? null
                : tableIs + "." + columnIs;
        String label = now.label(tableIs, columnIs);
        Entry next = is == null ? null : is.columns().get(columnIs);
        if (next == null) {
            // A column or an index declaration that is gone passes. An encrypted column that is
            // still mapped, undeclared, does not.
            if (held instanceof EncryptedEntry && now.has(tableIs, columnIs)) {
                changes.add(new Change(table, column, label, "its declaration", "@Encrypted",
                        "a column without it", "The column still holds envelopes, and without its "
                        + "declaration reads return the envelope bytes as the value, or fail, and "
                        + "writes store plaintext beside them", false, Source.SAME, renamedTo,
                        false));
            }
            if (held instanceof IndexEntry x && is != null
                    && is.encryptedUuids().contains(x.sourceColumnUuid())) {
                unrecorded.add(table + "." + column);
            }
            return;
        }
        if (held instanceof EncryptedEntry h && next instanceof EncryptedEntry n) {
            Differences d = new Differences(table, column, label, false, Source.SAME, renamedTo,
                    changes);
            d.add("the column UUID", h.columnUuid(), n.columnUuid(), "Spec §6.1 binds each "
                    + "value's key derivation and context to it, so every stored value, written "
                    + "under the old one, no longer decrypts");
            d.add("the logical type", h.valueType(), n.valueType(), "Spec §3.6 fixes each type's "
                    + "rendering, and the stored envelopes hold the old type's, so a read fails or "
                    + "misreads them");
            d.add("the storage", h.storage(), n.storage(), "Spec §3.3 gives the envelope a binary "
                    + "or a base64 text form, and nothing converts the stored values into the new "
                    + "one");
            d.add("tenantBound", h.tenantBound(), n.tenantBound(), "The tenant is part of the key "
                    + "and context a value is encrypted under (spec §6), so values written under "
                    + "one setting do not decrypt under the other");
        } else if (held instanceof IndexEntry h && next instanceof IndexEntry n) {
            // A source renamed in the edit is still the same source.
            Entry source = was.columns().get(h.source());
            String sourceIs = source == null ? h.source()
                    : columnNow(h.source(), source, was, tableIs, is, now);
            Differences s = new Differences(table, column, label, true, source(sourceIs, n, was),
                    renamedTo, changes);
            if (!h.sourceColumnUuid().equals(n.sourceColumnUuid())) {
                s.add("its source's column UUID", h.sourceColumnUuid() + " (" + h.source() + ")",
                        n.sourceColumnUuid() + " (" + n.source() + ")", CONTEXT);
            }
            s.add("its source's tenantBound", h.sourceTenantBound(), n.sourceTenantBound(),
                    CONTEXT);
            Differences d = new Differences(table, column, label, true, Source.SAME, renamedTo,
                    changes);
            d.add("id", h.indexId(), n.indexId(), CONTEXT);
            d.add("suiteId", suite(h.suiteId()), suite(n.suiteId()), CONTEXT);
            d.add("idf", h.idf(), n.idf(), DERIVATION);
            d.add("normalize", h.normalize(), n.normalize(), DERIVATION);
            d.add("truncateBits", h.truncateBits(), n.truncateBits(), DERIVATION);
            if (h.argon2() != null && n.argon2() != null) {
                d.add("argon2TimeCost", h.argon2().timeCost(), n.argon2().timeCost(), DERIVATION);
                d.add("argon2MemoryKib", h.argon2().memoryKib(), n.argon2().memoryKib(),
                        DERIVATION);
            }
        } else {
            changes.add(new Change(table, column, label, "its kind", kind(held), kind(next),
                    "The column's stored values were written as the old kind, so they are not "
                    + "valid as the new one", true, Source.SAME, renamedTo, false));
        }
    }

    private record Differences(String table, String column, String label, boolean index,
            Source source, String renamedTo, List<Change> into) {
        void add(String attribute, Object before, Object after, String why) {
            if (!before.equals(after)) {
                into.add(new Change(table, column, label, attribute, before.toString(),
                        after.toString(), why, index, source, renamedTo, false));
            }
        }
    }

    private static void compareRetired(String table, String column, IndexEntry gone,
            TableEntry was, String tableIs, TableEntry is, Declared now, List<Change> changes) {
        if (is == null) {
            return;
        }
        for (Map.Entry<String, Entry> e : is.columns().entrySet()) {
            String c = e.getKey();
            if (was.columns().containsKey(c) || !(e.getValue() instanceof IndexEntry n)
                    || !(c.equals(column) || sameIndex(gone, n))) {
                continue;
            }
            changes.add(new Change(table, column, now.label(tableIs, c), "the index",
                    gone.indexId() + ", removed earlier,", "declared again", "No write derived the "
                    + "index while it was gone, so a row written then has no index value or the "
                    + "one of its old value, and lookups would silently miss it, which spec §10.2 "
                    + "forbids an adapter to do", true, Source.SAME,
                    tableIs.equals(table) && c.equals(column) ? null : tableIs + "." + c, true));
            return;
        }
    }

    /**
     * How to read a changed source identity (#342): a repoint only when the lock already held the
     * new source under the identity the index now records, so that its values were written under
     * it. Anything else is an index stale with its source, a source renamed in the same edit as
     * its UUID included, since the lock cannot tell it from a new column.
     */
    private static Source source(String sourceIs, IndexEntry next, TableEntry was) {
        if (sourceIs.equals(next.source())) {
            return Source.STALE;
        }
        return was.columns().get(next.source()) instanceof EncryptedEntry e
                && e.columnUuid().equals(next.sourceColumnUuid())
                && e.tenantBound() == next.sourceTenantBound() ? Source.REPOINTED : Source.MOVED;
    }

    private static String suite(long id) {
        return String.format("0x%04X", id);
    }

    private static String kind(Entry e) {
        return e instanceof EncryptedEntry ? "an @Encrypted column" : "a @BlindIndex column";
    }

    // ---- the next lock -----------------------------------------------------------------------

    /**
     * The entries {@code now} implies, with the indexes each table has lost and not got back
     * (#579): those this lock had retired, and those this edit removes. Kept only while the
     * source is still encrypted under the same UUID: with it gone, there is nothing left for the
     * index to be wrong about.
     */
    DeclarationLock next(Declared now) {
        SortedMap<String, TableEntry> out = new TreeMap<>(now.tables());
        tables.forEach((table, was) -> {
            String tableIs = tableNow(table, was, now);
            TableEntry is = now.tables().get(tableIs);
            if (is == null) {
                return;
            }
            SortedMap<String, IndexEntry> retired = new TreeMap<>(was.retired());
            was.columns().forEach((column, held) -> {
                if (held instanceof IndexEntry x && !is.columns().containsKey(
                        columnNow(column, held, was, tableIs, is, now))) {
                    retired.put(column, x);
                }
            });
            retired.values().removeIf(x -> !is.encryptedUuids().contains(x.sourceColumnUuid()));
            out.put(tableIs, new TableEntry(is.tableUuid(), is.columns(), retired));
        });
        return new DeclarationLock(setup, out);
    }

    /** The entries a rewrite adds, drops and rewrites, by path, for the command's output. */
    static List<String> differences(DeclarationLock old, DeclarationLock next) {
        Map<String, Object> a = entries(old);
        Map<String, Object> b = entries(next);
        List<String> out = new ArrayList<>();
        b.forEach((path, e) -> {
            if (!a.containsKey(path)) {
                out.add("added: " + path);
            }
        });
        a.forEach((path, e) -> {
            if (!b.containsKey(path)) {
                out.add("dropped: " + path);
            }
        });
        b.forEach((path, e) -> {
            if (a.containsKey(path) && !e.equals(a.get(path))) {
                out.add("rewritten: " + path);
            }
        });
        return out;
    }

    private static Map<String, Object> entries(DeclarationLock lock) {
        Map<String, Object> out = new LinkedHashMap<>();
        lock.tables.forEach((table, t) -> {
            out.put(path(table, null, null), t.tableUuid() == null ? "" : t.tableUuid());
            t.columns().forEach((c, e) -> out.put(path(table, c, "columns"), e));
            t.retired().forEach((c, e) -> out.put(path(table, c, "retired"), e));
        });
        return out;
    }

    static String path(String table, String column, String held) {
        String at = "tables[" + LockFile.quote(table) + "]";
        return column == null ? at : at + "." + held + "[" + LockFile.quote(column) + "]";
    }

    // ---- what to say -------------------------------------------------------------------------

    /** Refused changes and what to do about them, the routes once for all of them (docs/13 §1). */
    static String refusal(List<Change> changes, String lockfile) {
        StringBuilder b = new StringBuilder();
        b.append(changes.size()).append(changes.size() == 1 ? " declaration change"
                : " declaration changes").append(" refused. The lockfile ").append(lockfile)
                .append(" records what the stored values were written under.");
        changes.forEach(c -> b.append("\n\n").append(c.text(lockfile)));
        return b.append("\n\n").append(String.join(" ", routes(changes, lockfile))).toString();
    }

    private static List<String> routes(List<Change> changes, String lockfile) {
        Set<String> stale = new HashSet<>();
        Set<String> repointed = new HashSet<>();
        for (Change c : changes) {
            if (c.source() == Source.STALE || c.source() == Source.MOVED) {
                stale.add(c.path());
            } else if (c.source() == Source.REPOINTED) {
                repointed.add(c.path());
            }
        }
        repointed.removeAll(stale);
        // An index stale with its source takes the note below and not the route, even when its
        // own declaration changed too: the route would read the source under the new identity.
        boolean routed = false;
        boolean sibling = false;
        for (Change c : changes) {
            if (c.index() && !c.restored() && !stale.contains(c.path())) {
                routed = true;
                sibling |= !repointed.contains(c.path());
            }
        }
        List<String> out = new ArrayList<>();
        if (changes.stream().anyMatch(c -> !c.index())) {
            out.add("For a changed identity of an encrypted column or its table, the stored values "
                    + "must be re-encrypted by other means, or the data moved to a new column; a "
                    + "blind index over the column must be rebuilt as well.");
        }
        // The two tables share a column UUID and not the table's: a rename with its UUID edited,
        // or two tables whose column comes from one @MappedSuperclass.
        for (Change c : changes) {
            if (c.column() == null && c.renamedTo() != null) {
                out.add(c.renamedTo() + " is read as " + c.table() + " renamed, because both hold "
                        + "an encrypted column with the same UUID. If " + c.table() + " was "
                        + "removed and " + c.renamedTo() + " is a new table, as when both take the "
                        + "column from one @MappedSuperclass, no stored value changed and nothing "
                        + "needs re-encrypting: delete " + c.path() + " and run "
                        + FieldsealLock.class.getSimpleName() + " again.");
            }
        }
        if (routed) {
            out.add("An index's declaration changed under the same id is never the route: the id "
                    + "names one declaration (spec §7.8) and is part of the index key's derivation "
                    + "context (§7.2). The route is a new index column"
                    + (sibling ? " beside the old one" : "") + ", under a new id and declared "
                    + "building = true, which every write of the source derives"
                    + (sibling ? " while the old one keeps serving lookups" : "") + " (docs/29 "
                    + "§2.3). Fill it for the rows written before with `" + REINDEX + "`. Only "
                    + "once all four conditions of tools/backfill/PROCEDURE.md §13.4 hold, switch: "
                    + "remove building = true from the new index" + (sibling
                    ? ", and delete the old one or mark it building = true." : "."));
        }
        if (!repointed.isEmpty()) {
            out.add("For an index repointed at another source, the new index is declared over that "
                    + "source, and the old index is not its sibling: it belongs to the old source, "
                    + "which keeps it for as long as it needs equality.");
        }
        if (!stale.isEmpty()) {
            out.add("An index whose source column's identity changed is derived under the source's "
                    + "column UUID and tenant (spec §7.2), so its stored values go stale with the "
                    + "source's, and a reindex run does not repair them: it fills an index value "
                    + "that is missing and never rewrites one that is present (PROCEDURE.md "
                    + "§13.2), and it reads each source value under the new identity (§13.3), "
                    + "which fails until the values are re-encrypted. Rebuild the index values by "
                    + "the same means that re-encrypt the column, or move the data to a new "
                    + "column, whose indexes are derived as each value is written.");
        }
        if (changes.stream().anyMatch(c -> c.source() == Source.MOVED)) {
            out.add("An index moved to a source the lock did not record under that identity reads "
                    + "the same way, since the lock is keyed by physical name and cannot tell a "
                    + "column renamed or added in this edit from one whose identity changed. If "
                    + "that column's identity did not change, its values are not stale and nothing "
                    + "needs re-encrypting: leave the recorded index as it was, and declare a new "
                    + "index over the column, under a new id and building = true, as docs/29 §2.3 "
                    + "describes. There is then no entry to delete.");
        }
        if (changes.stream().anyMatch(Change::restored)) {
            out.add("An index that was removed comes back as a new one, over an empty column. Drop "
                    + "its column with the declaration, or set it to NULL in every row, because a "
                    + "reindex run fills an index value that is missing and never rewrites one "
                    + "that is present (PROCEDURE.md §13.2). Then delete the `retired` entry, "
                    + "declare the index building = true, fill it with `" + REINDEX + "`, and "
                    + "remove building = true once the four conditions of §13.4 hold. An index "
                    + "under a new id in a new column takes the same steps and leaves the old "
                    + "column alone.");
        }
        out.add("Deleting an entry from " + lockfile + " and running " + FieldsealLock.class
                .getSimpleName() + " again is your reviewable statement that the stored values were "
                + "rebuilt or re-encrypted by other means; the new declaration is then recorded.");
        return out;
    }

    private static final String REINDEX = "java dev.fieldseal.hibernate.FieldsealBackfill reindex "
            + "ENTITY --setup CLASS --target ATTRIBUTE=INDEX_ID";
}
