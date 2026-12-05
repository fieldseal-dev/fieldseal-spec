package dev.fieldseal.hibernate;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The little JSON the backfill frontend needs, without a JSON library on the adapter's class
 * path: a reader for the documents the state tables hold ({@code config}, {@code cursor_value}),
 * PROCEDURE.md §4's serialization of {@code config}, and Python's {@code json.dumps}, which
 * Django's frontend writes {@code cursor_value}, {@code row_key} and the final report with, so
 * that the frontends' state rows are byte-identical and a run is resumable across them.
 *
 * <p>Values: {@link Map} (insertion-ordered), {@link List}, {@link String}, {@link Long} for an
 * integer, {@link Double} for any other number, {@link Boolean}, and null.
 */
final class BackfillJson {
    private BackfillJson() {}

    // --- reading ---------------------------------------------------------------------------

    /** Parses {@code text}; throws {@link IllegalArgumentException} on anything that is not JSON. */
    static Object parse(String text) {
        Reader r = new Reader(text);
        r.space();
        Object v = r.value();
        r.space();
        if (r.at < text.length()) {
            throw new IllegalArgumentException("trailing text at " + r.at);
        }
        return v;
    }

    private static final class Reader {
        final String s;
        int at;

        Reader(String s) {
            this.s = s;
        }

        void space() {
            while (at < s.length() && " \t\r\n".indexOf(s.charAt(at)) >= 0) {
                at++;
            }
        }

        char peek() {
            if (at >= s.length()) {
                throw new IllegalArgumentException("unexpected end");
            }
            return s.charAt(at);
        }

        void expect(char c) {
            if (peek() != c) {
                throw new IllegalArgumentException("expected " + c + " at " + at);
            }
            at++;
        }

        Object value() {
            char c = peek();
            switch (c) {
                case '{': {
                    at++;
                    Map<String, Object> out = new LinkedHashMap<>();
                    space();
                    if (peek() == '}') {
                        at++;
                        return out;
                    }
                    while (true) {
                        space();
                        String k = string();
                        space();
                        expect(':');
                        space();
                        if (out.containsKey(k)) {
                            throw new IllegalArgumentException("duplicate member " + k);
                        }
                        out.put(k, value());
                        space();
                        if (peek() == ',') {
                            at++;
                            continue;
                        }
                        expect('}');
                        return out;
                    }
                }
                case '[': {
                    at++;
                    List<Object> out = new ArrayList<>();
                    space();
                    if (peek() == ']') {
                        at++;
                        return out;
                    }
                    while (true) {
                        space();
                        out.add(value());
                        space();
                        if (peek() == ',') {
                            at++;
                            continue;
                        }
                        expect(']');
                        return out;
                    }
                }
                case '"':
                    return string();
                case 't':
                    word("true");
                    return Boolean.TRUE;
                case 'f':
                    word("false");
                    return Boolean.FALSE;
                case 'n':
                    word("null");
                    return null;
                default:
                    return number();
            }
        }

        void word(String w) {
            if (!s.startsWith(w, at)) {
                throw new IllegalArgumentException("bad literal at " + at);
            }
            at += w.length();
        }

        Object number() {
            int start = at;
            while (at < s.length() && "+-0123456789.eE".indexOf(s.charAt(at)) >= 0) {
                at++;
            }
            String t = s.substring(start, at);
            if (t.isEmpty()) {
                throw new IllegalArgumentException("unexpected character at " + start);
            }
            if (t.matches("-?(0|[1-9][0-9]*)")) {
                try {
                    return Long.parseLong(t);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("integer out of range", e);
                }
            }
            if (!t.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")) {
                throw new IllegalArgumentException("bad number at " + start);
            }
            return Double.parseDouble(t);
        }

        String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = peek();
                at++;
                if (c == '"') {
                    return b.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("control character in a string");
                }
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                char e = peek();
                at++;
                switch (e) {
                    case '"' -> b.append('"');
                    case '\\' -> b.append('\\');
                    case '/' -> b.append('/');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> {
                        if (at + 4 > s.length()) {
                            throw new IllegalArgumentException("short escape");
                        }
                        b.append((char) Integer.parseInt(s.substring(at, at + 4), 16));
                        at += 4;
                    }
                    default -> throw new IllegalArgumentException("bad escape");
                }
            }
        }
    }

    // --- PROCEDURE.md §4 ---------------------------------------------------------------------

    /**
     * PROCEDURE.md §4's serialization: keys sorted, no whitespace, integers in decimal, strings
     * of ASCII 0x20-0x7E without a double quote or a backslash, so that there is no escape to
     * spell two ways. Refuses anything else (a boolean, a fraction, a negative number, a name it
     * cannot write unescaped).
     */
    static String config(Object value) {
        StringBuilder b = new StringBuilder();
        writeConfig(value, b);
        return b.toString();
    }

    private static void writeConfig(Object v, StringBuilder b) {
        if (v == null) {
            b.append("null");
        } else if (v instanceof Boolean) {
            throw new BackfillError("a configuration member is a boolean");
        } else if (v instanceof Long || v instanceof Integer) {
            long n = ((Number) v).longValue();
            if (n < 0) {
                throw new BackfillError("a configuration integer is negative");
            }
            b.append(n);
        } else if (v instanceof String s) {
            b.append('"').append(checked(s)).append('"');
        } else if (v instanceof List<?> list) {
            b.append('[');
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) {
                    b.append(',');
                }
                writeConfig(list.get(i), b);
            }
            b.append(']');
        } else if (v instanceof Map<?, ?> map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sortedEntries(map).entrySet()) {
                if (!first) {
                    b.append(',');
                }
                first = false;
                b.append('"').append(checked(e.getKey())).append("\":");
                writeConfig(e.getValue(), b);
            }
            b.append('}');
        } else {
            throw new BackfillError("a configuration member is a " + v.getClass().getSimpleName());
        }
    }

    private static String checked(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') {
                throw new BackfillError("the name " + python(text) + " cannot be recorded: "
                        + "PROCEDURE §4 takes ASCII 0x20-0x7E without a double quote or a backslash, "
                        + "so that the configuration is hashed with no escape in it.");
            }
        }
        return text;
    }

    // --- Python's json.dumps --------------------------------------------------------------

    /**
     * {@code json.dumps(value, sort_keys=True)}: Python's default separators ({@code ", "} and
     * {@code ": "}) and {@code ensure_ascii}, keys sorted at every level by code unit.
     */
    static String python(Object value) {
        StringBuilder b = new StringBuilder();
        writePython(value, b);
        return b.toString();
    }

    private static void writePython(Object v, StringBuilder b) {
        if (v == null) {
            b.append("null");
        } else if (v instanceof Boolean bool) {
            b.append(bool ? "true" : "false");
        } else if (v instanceof Long || v instanceof Integer) {
            b.append(((Number) v).longValue());
        } else if (v instanceof Double d) {
            b.append(pythonFloat(d));
        } else if (v instanceof String s) {
            pythonString(s, b);
        } else if (v instanceof List<?> list) {
            b.append('[');
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) {
                    b.append(", ");
                }
                writePython(list.get(i), b);
            }
            b.append(']');
        } else if (v instanceof Map<?, ?> map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sortedEntries(map).entrySet()) {
                if (!first) {
                    b.append(", ");
                }
                first = false;
                pythonString(e.getKey(), b);
                b.append(": ");
                writePython(e.getValue(), b);
            }
            b.append('}');
        } else {
            throw new IllegalArgumentException("not a JSON value: " + v.getClass().getName());
        }
    }

    /** Python's {@code repr} of a float, for the values the report prints: plain where Python is plain. */
    static String pythonFloat(double d) {
        if (Double.isNaN(d) || Double.isInfinite(d)) {
            throw new IllegalArgumentException("not a finite number");
        }
        double a = Math.abs(d);
        if (a != 0 && (a < 1e-4 || a >= 1e16)) {
            String t = Double.toString(d).replace("E", "e");
            int e = t.indexOf('e');
            String mantissa = t.substring(0, e);
            if (mantissa.endsWith(".0")) {
                mantissa = mantissa.substring(0, mantissa.length() - 2);
            }
            int exp = Integer.parseInt(t.substring(e + 1));
            return mantissa + "e" + (exp < 0 ? "-" : "+") + (Math.abs(exp) < 10 ? "0" : "")
                    + Math.abs(exp);
        }
        String t = new BigDecimal(Double.toString(d)).toPlainString();
        return t.contains(".") ? t : t + ".0";
    }

    private static void pythonString(String s, StringBuilder b) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        b.append('"');
    }

    @SuppressWarnings("unchecked")
    private static TreeMap<String, Object> sortedEntries(Map<?, ?> map) {
        TreeMap<String, Object> sorted = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getKey() instanceof String)) {
                throw new IllegalArgumentException("a JSON key is not a string");
            }
            sorted.put((String) e.getKey(), e.getValue());
        }
        return sorted;
    }
}
