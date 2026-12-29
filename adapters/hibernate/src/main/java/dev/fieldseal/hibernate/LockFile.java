package dev.fieldseal.hibernate;

import dev.fieldseal.hibernate.DeclarationLock.Argon2;
import dev.fieldseal.hibernate.DeclarationLock.EncryptedEntry;
import dev.fieldseal.hibernate.DeclarationLock.Entry;
import dev.fieldseal.hibernate.DeclarationLock.IndexEntry;
import dev.fieldseal.hibernate.DeclarationLock.TableEntry;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The lockfile's text: rendering, parsing, and one file read and written ({@link
 * DeclarationLock}, docs/29 §12). Only {@link FieldsealLock} writes.
 *
 * <p>Parsing fails closed. A lock that cannot be read is never "missing", and a key given twice
 * in one object is refused, since a merge that left both would otherwise drop a baseline.
 */
final class LockFile {
    private LockFile() {}

    static final long VERSION = 1;

    // ---- rendering ---------------------------------------------------------------------------

    /**
     * The file's text. Stable: entries have a fixed key order, tables and columns are sorted, and
     * it ends with a newline, so unchanged declarations give the same bytes.
     */
    static String render(DeclarationLock lock) {
        Map<String, Object> tables = new LinkedHashMap<>();
        lock.tables().forEach((name, t) -> {
            Map<String, Object> table = new LinkedHashMap<>();
            table.put("tableUuid", t.tableUuid());
            table.put("columns", entries(t.columns()));
            if (!t.retired().isEmpty()) {
                table.put("retired", entries(t.retired()));
            }
            tables.put(name, table);
        });
        Map<String, Object> top = new LinkedHashMap<>();
        top.put("version", VERSION);
        top.put("setup", lock.setup());
        top.put("tables", tables);
        StringBuilder b = new StringBuilder();
        write(top, "\n", b);
        return b.append('\n').toString();
    }

    private static Map<String, Object> entries(SortedMap<String, ? extends Entry> columns) {
        Map<String, Object> out = new LinkedHashMap<>();
        columns.forEach((name, e) -> {
            Map<String, Object> m = new LinkedHashMap<>();
            if (e instanceof EncryptedEntry c) {
                m.put("kind", "encrypted");
                m.put("columnUuid", c.columnUuid());
                m.put("valueType", c.valueType());
                m.put("storage", c.storage());
                m.put("tenantBound", c.tenantBound());
            } else if (e instanceof IndexEntry i) {
                m.put("kind", "index");
                m.put("source", i.source());
                m.put("sourceColumnUuid", i.sourceColumnUuid());
                m.put("sourceTenantBound", i.sourceTenantBound());
                m.put("indexId", i.indexId());
                m.put("suiteId", i.suiteId());
                m.put("idf", i.idf());
                m.put("normalize", i.normalize());
                m.put("truncateBits", i.truncateBits());
                if (i.argon2() != null) {
                    Map<String, Object> cost = new LinkedHashMap<>();
                    cost.put("timeCost", i.argon2().timeCost());
                    cost.put("memoryKib", i.argon2().memoryKib());
                    m.put("argon2", cost);
                }
            }
            out.put(name, m);
        });
        return out;
    }

    private static void write(Object v, String newline, StringBuilder b) {
        if (v instanceof Map<?, ?> m && !m.isEmpty()) {
            String inner = newline + "  ";
            String before = "{" + inner;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                b.append(before).append(quote((String) e.getKey())).append(": ");
                write(e.getValue(), inner, b);
                before = "," + inner;
            }
            b.append(newline).append('}');
        } else if (v instanceof Map<?, ?>) {
            b.append("{}");
        } else {
            b.append(v instanceof String s ? quote(s) : String.valueOf(v));
        }
    }

    /** {@code s} as a JSON string, with only what JSON requires escaped. */
    static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean paired = Character.isHighSurrogate(c) && i + 1 < s.length()
                    && Character.isLowSurrogate(s.charAt(i + 1));
            if (paired) {
                b.append(c).append(s.charAt(++i));
            } else if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20 || Character.isSurrogate(c)) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }

    // ---- parsing -----------------------------------------------------------------------------

    /** The lock in {@code bytes}; {@code where} names it in a message. */
    static DeclarationLock parse(byte[] bytes, String where) {
        Object raw;
        try {
            raw = BackfillJson.parse(StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString());
        } catch (CharacterCodingException e) {
            throw malformed(where, "not UTF-8 text");
        } catch (IllegalArgumentException e) {
            throw malformed(where, "not valid JSON (" + e.getMessage() + ")");
        } catch (StackOverflowError e) {
            throw malformed(where, "not valid JSON (nested too deeply)");
        }
        return new Parser(where).lock(raw);
    }

    private static FieldsealConfigurationException malformed(String where, String why) {
        return new FieldsealConfigurationException("the lockfile " + where + " is malformed: " + why
                + ". It is the baseline that guards declarations against a silent change, so it is "
                + "never treated as missing. Restore it from version control; if it is genuinely "
                + "lost, delete it and run FieldsealLock to start a new baseline, which forgoes the "
                + "guard for what was in it, so review the diff");
    }

    private record Parser(String where) {

        DeclarationLock lock(Object raw) {
            Map<String, Object> top = object(raw, "the top level");
            if (!Long.valueOf(VERSION).equals(top.get("version"))) {
                throw bad("version is " + top.get("version") + ", and this package reads version "
                        + VERSION + " only");
            }
            keys(top, "the top level", List.of("version", "setup", "tables"));
            String setup = typed(top, "setup", "the top level", String.class, "a string");
            SortedMap<String, TableEntry> tables = new TreeMap<>();
            object(top.get("tables"), "\"tables\"").forEach((name, v) -> {
                String at = "tables[" + quote(name) + "]";
                Map<String, Object> t = object(v, at);
                keys(t, at, List.of("tableUuid", "columns", "retired"));
                if (!t.containsKey("tableUuid")) {
                    throw bad(at + ".tableUuid is missing");
                }
                SortedMap<String, Entry> columns = new TreeMap<>();
                object(t.get("columns"), at + ".columns").forEach((c, e) ->
                        columns.put(c, entry(e, at + ".columns[" + quote(c) + "]")));
                SortedMap<String, IndexEntry> retired = new TreeMap<>();
                if (t.containsKey("retired")) {
                    object(t.get("retired"), at + ".retired").forEach((c, e) -> {
                        String in = at + ".retired[" + quote(c) + "]";
                        if (!(entry(e, in) instanceof IndexEntry x)) {
                            throw bad(in + ".kind is not \"index\"");
                        }
                        retired.put(c, x);
                    });
                }
                tables.put(name, new TableEntry(t.get("tableUuid") == null ? null
                        : uuid(t, "tableUuid", at), columns, retired));
            });
            return new DeclarationLock(setup, tables);
        }

        private Entry entry(Object v, String at) {
            Map<String, Object> e = object(v, at);
            if ("encrypted".equals(e.get("kind"))) {
                keys(e, at, List.of("kind", "columnUuid", "valueType", "storage", "tenantBound"));
                return new EncryptedEntry(uuid(e, "columnUuid", at), string(e, "valueType", at),
                        string(e, "storage", at), bool(e, "tenantBound", at));
            }
            if (!"index".equals(e.get("kind"))) {
                throw bad(at + ".kind is not \"encrypted\" or \"index\"");
            }
            keys(e, at, List.of("kind", "source", "sourceColumnUuid", "sourceTenantBound",
                    "indexId", "suiteId", "idf", "normalize", "truncateBits", "argon2"));
            String idf = string(e, "idf", at);
            Argon2 argon2 = null;
            if (idf.equals("argon2id")) {
                Map<String, Object> cost = object(e.get("argon2"), at + ".argon2");
                keys(cost, at + ".argon2", List.of("timeCost", "memoryKib"));
                argon2 = new Argon2(integer(cost, "timeCost", at + ".argon2"),
                        integer(cost, "memoryKib", at + ".argon2"));
            } else if (e.containsKey("argon2")) {
                throw bad(at + ".argon2 is present, and idf is not argon2id");
            }
            return new IndexEntry(string(e, "source", at), uuid(e, "sourceColumnUuid", at),
                    bool(e, "sourceTenantBound", at), string(e, "indexId", at),
                    integer(e, "suiteId", at), idf, string(e, "normalize", at),
                    integer(e, "truncateBits", at), argon2);
        }

        @SuppressWarnings("unchecked")
        private Map<String, Object> object(Object v, String at) {
            if (!(v instanceof Map<?, ?>)) {
                throw bad(at + " is not an object");
            }
            return (Map<String, Object>) v;
        }

        private void keys(Map<String, Object> v, String at, List<String> allowed) {
            for (String k : v.keySet()) {
                if (!allowed.contains(k)) {
                    throw bad(at + " has the unknown key " + quote(k));
                }
            }
        }

        private <T> T typed(Map<String, Object> v, String k, String at, Class<T> type,
                String name) {
            if (!type.isInstance(v.get(k))) {
                throw bad(at + "." + k + " is not " + name);
            }
            return type.cast(v.get(k));
        }

        private String string(Map<String, Object> v, String k, String at) {
            return typed(v, k, at, String.class, "a string");
        }

        private long integer(Map<String, Object> v, String k, String at) {
            return typed(v, k, at, Long.class, "an integer");
        }

        private boolean bool(Map<String, Object> v, String k, String at) {
            return typed(v, k, at, Boolean.class, "true or false");
        }

        /** Lower case, so that a UUID spelled in upper case is equal to its lower-case form. */
        private String uuid(Map<String, Object> v, String k, String at) {
            String text = string(v, k, at);
            try {
                String canonical = UUID.fromString(text).toString();
                if (canonical.equalsIgnoreCase(text)) {
                    return canonical;
                }
            } catch (IllegalArgumentException e) {
                // Refused below, as a short form that fromString takes is.
            }
            throw bad(at + "." + k + " is not a UUID");
        }

        private FieldsealConfigurationException bad(String why) {
            return malformed(where, why);
        }
    }

    // ---- the file ----------------------------------------------------------------------------

    /** The lock at {@code path}, or null when there is no such file. */
    static DeclarationLock read(Path path) {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (NoSuchFileException e) {
            return null;
        } catch (IOException e) {
            throw unreadable(path.toString(), e);
        }
        return parse(bytes, path.toString());
    }

    static FieldsealConfigurationException unreadable(String where, IOException e) {
        return new FieldsealConfigurationException("the lockfile " + where + " cannot be read ("
                + e.getClass().getSimpleName() + "). It is never treated as missing");
    }

    /**
     * Replaces the lockfile in one step, so that a write that fails halfway leaves the old one,
     * which the next run compares with. A read-only lock is refused, and a symbolic link stays
     * one.
     */
    static void write(Path path, DeclarationLock lock) throws IOException {
        Path target = path.toAbsolutePath();
        for (int i = 0; i < 40 && Files.isSymbolicLink(target); i++) {
            target = target.resolveSibling(Files.readSymbolicLink(target));
        }
        boolean held = Files.exists(target);
        if (held) {
            Files.newOutputStream(target, StandardOpenOption.APPEND).close();
        }
        Path fresh = target.resolveSibling(target.getFileName() + "." + ProcessHandle.current().pid()
                + "-" + System.nanoTime() + ".tmp");
        try {
            try (FileChannel out = FileChannel.open(fresh, StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE)) {
                ByteBuffer text = ByteBuffer.wrap(render(lock).getBytes(StandardCharsets.UTF_8));
                while (text.hasRemaining()) {
                    out.write(text);
                }
                out.force(true);
            }
            if (held && Files.getFileAttributeView(target, PosixFileAttributeView.class) != null) {
                Files.setPosixFilePermissions(fresh, Files.getPosixFilePermissions(target));
            }
            Files.move(fresh, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(fresh);
        }
    }
}
