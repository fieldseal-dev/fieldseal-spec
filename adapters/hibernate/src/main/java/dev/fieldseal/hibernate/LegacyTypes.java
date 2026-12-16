package dev.fieldseal.hibernate;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.hibernate.metamodel.mapping.JdbcMapping;
import org.hibernate.type.SqlTypes;

/**
 * The legacy read's two guards (PROCEDURE §6.3 step 1, BF-68; docs/29 §11.6, #454).
 *
 * <p><b>The column's type.</b> A legacy attribute is read through its own mapping, whose JDBC
 * extractor converts what the driver returns. A driver converts leniently between some types
 * (pgjdbc reads the text {@code "21.9"} as the {@code int} 21 and {@code "1e1"} as 10, with no
 * error), so a legacy attribute whose type is not its column's own could be read as another value
 * with no error, and sealed so. Every combination of attribute type, column type and driver
 * conversion is out of reach, so the frontend compares each legacy column's type in the database
 * catalog ({@code DatabaseMetaData.getColumns}) with its attribute's JDBC type, through the table
 * below, once per run before any batch, and every value of a pair the table does not list is
 * refused ({@code RENDERING_REFUSED}), never read (maintainer, 2026-12-16). Each pair it lists was
 * measured on H2 2.5 and Postgres 17 (pgjdbc 42.7) by {@code BackfillLegacyTypesTest}: every value
 * measured reads as itself, dates from 1900 and instants from 1970 to 9999. A pair one of them
 * reads leniently is not listed. Not ruled out: a date or instant before the Gregorian calendar
 * (1582-10-15) can read as another day on an allowed pair, on H2 for a {@code DATE} and a plain
 * {@code TIMESTAMP}, and on Postgres for a {@code timestamptz} (the reviews of #460; docs/29 §11.6
 * notes it; such dates are not refused).
 *
 * <p><b>The supported path.</b> A legacy attribute mapped as a {@code String} over a text column
 * (the column's own type) may feed an encrypted attribute of an integer, decimal, date or
 * date-time type: {@link #fromText} converts the text, strictly, as the target's value. It takes
 * one spelling of each value and refuses every other, so it never guesses: {@code "21"} is 21,
 * and {@code "21.9"}, {@code "1e1"}, {@code ""} and {@code " 21 "} are refused.
 */
final class LegacyTypes {

    private LegacyTypes() {}

    /** A column as the catalog reports it: {@code DATA_TYPE}, {@code TYPE_NAME}, scale. */
    record ColumnType(int dataType, String typeName, Integer scale) {
        String describe() {
            return typeName + " (" + name(dataType) + ")";
        }
    }

    /**
     * The table, by the legacy attribute's JDBC type (its mapping's {@code JdbcType} default SQL
     * type code): the catalog {@code DATA_TYPE}s whose every value it reads as itself. Two of
     * Postgres's reports are refined by {@code TYPE_NAME} in {@link #compatible}: pgjdbc reports
     * {@code bool} as {@code BIT} and {@code timestamptz} as {@code TIMESTAMP}. Only measured
     * pairs are listed (docs/29 §11.6 gives the measurements); every other pair, a JDBC type the
     * table does not key included, is a mismatch.
     */
    static final Map<Integer, Set<Integer>> TABLE = Map.ofEntries(
            Map.entry(SqlTypes.SMALLINT, Set.of(SqlTypes.SMALLINT)),
            Map.entry(SqlTypes.INTEGER, Set.of(SqlTypes.INTEGER, SqlTypes.SMALLINT)),
            Map.entry(SqlTypes.BIGINT, Set.of(SqlTypes.BIGINT, SqlTypes.INTEGER,
                    SqlTypes.SMALLINT)),
            Map.entry(SqlTypes.NUMERIC, Set.of(SqlTypes.NUMERIC, SqlTypes.DECIMAL)),
            Map.entry(SqlTypes.DOUBLE, Set.of(SqlTypes.DOUBLE)),
            Map.entry(SqlTypes.BOOLEAN, Set.of(SqlTypes.BOOLEAN, SqlTypes.BIT)),
            Map.entry(SqlTypes.DATE, Set.of(SqlTypes.DATE)),
            Map.entry(SqlTypes.TIMESTAMP_UTC, Set.of(SqlTypes.TIMESTAMP_WITH_TIMEZONE,
                    SqlTypes.TIMESTAMP)),
            Map.entry(SqlTypes.TIMESTAMP_WITH_TIMEZONE, Set.of(SqlTypes.TIMESTAMP_WITH_TIMEZONE,
                    SqlTypes.TIMESTAMP)),
            // An Instant or OffsetDateTime whose effective type is a plain TIMESTAMP is read through
            // hibernate.jdbc.time_zone, which BackfillPlan requires for it (docs/29 §11.3).
            Map.entry(SqlTypes.TIMESTAMP, Set.of(SqlTypes.TIMESTAMP)),
            Map.entry(SqlTypes.VARCHAR, Set.of(SqlTypes.VARCHAR, SqlTypes.CHAR)),
            Map.entry(SqlTypes.VARBINARY, Set.of(SqlTypes.VARBINARY, SqlTypes.BINARY)));

    /** The legacy attribute's JDBC type: its extractor's, what the table is keyed by. */
    static int jdbcType(JdbcMapping m) {
        return m.getJdbcType().getDefaultSqlTypeCode();
    }

    /**
     * Whether {@code column} is in the table for a legacy attribute of JDBC type {@code jdbc} and
     * Java type {@code javaType}.
     */
    static boolean compatible(int jdbc, Class<?> javaType, ColumnType column) {
        Set<Integer> allowed = TABLE.get(jdbc);
        if (allowed == null || !allowed.contains(column.dataType())) {
            return false;
        }
        String typeName = column.typeName() == null ? ""
                : column.typeName().toLowerCase(Locale.ROOT);
        boolean timestamptz = typeName.equals("timestamptz");
        return switch (column.dataType()) {
            // pgjdbc reports bool as BIT, and a bit(n) column too: only bool is a boolean.
            case SqlTypes.BIT -> typeName.equals("bool");
            // pgjdbc reports timestamptz as TIMESTAMP too. An attribute whose type holds an offset
            // reads timestamptz only; one mapped as a plain TIMESTAMP reads a plain timestamp only,
            // through hibernate.jdbc.time_zone (docs/29 §11.3).
            case SqlTypes.TIMESTAMP -> jdbc == SqlTypes.TIMESTAMP ? !timestamptz : timestamptz;
            // A NUMERIC with a fraction read as an integer type would drop the fraction.
            case SqlTypes.NUMERIC, SqlTypes.DECIMAL -> javaType != BigInteger.class
                    || (column.scale() != null && column.scale() == 0);
            default -> true;
        };
    }

    /**
     * The refusal text for a legacy column whose type is not in the table, or null when it is.
     * Names the attribute, the column and both types, and what would let the column be read;
     * never a value. {@code target} is the encrypted attribute's Java type.
     */
    static String mismatch(String entity, String attribute, String column, JdbcMapping m,
            ColumnType type, Class<?> target) {
        Class<?> javaType = BackfillPlan.javaType(m);
        int jdbc = jdbcType(m);
        if (type != null && compatible(jdbc, javaType, type)) {
            return null;
        }
        return "warning: " + entity + "." + attribute + " is " + article(javaType.getSimpleName())
                + " attribute (JDBC " + name(jdbc) + ") mapped over the column " + column
                + ", whose type in the database catalog is "
                + (type == null ? "not reported" : type.describe()) + ". A driver may read a "
                + "value across these types as another value with no error, so every non-NULL "
                + "value of this legacy column is refused as RENDERING_REFUSED and left as it was "
                + "(PROCEDURE §6.3 step 1, BF-68). " + remedy(javaType, type, target)
                + " (docs/29 §11.6).";
    }

    /**
     * What would let the column be read. A {@code String} over a text column feeds a target of
     * {@link #FROM_TEXT}; an {@code Instant} or {@code OffsetDateTime} target over a date-time
     * column is read by the mapping that matches the column, a plain {@code TIMESTAMP} through
     * {@code hibernate.jdbc.time_zone} or the default one over {@code timestamptz}; otherwise the
     * legacy attribute must have the target's own type, so the column's type, or the encrypted
     * attribute's, has to change to a pair the table lists.
     */
    static String remedy(Class<?> javaType, ColumnType type, Class<?> target) {
        boolean text = type != null
                && (type.dataType() == SqlTypes.VARCHAR || type.dataType() == SqlTypes.CHAR);
        if (text && javaType != String.class && FROM_TEXT.contains(target)) {
            return "Map the legacy attribute as a String, its column's own type, and the "
                    + "encrypted attribute's conversion reads the text strictly"
                    + (type.dataType() == SqlTypes.CHAR ? "; a CHAR(n) column pads a shorter "
                            + "value with spaces, which that conversion refuses, so trim the "
                            + "values into a VARCHAR column first" : "");
        }
        // An Instant or OffsetDateTime target over a date-time column: the mapping that reads it
        // depends on whether the column holds an offset (the review of #460).
        if ((target == Instant.class || target == OffsetDateTime.class) && type != null
                && (type.dataType() == SqlTypes.TIMESTAMP
                        || type.dataType() == SqlTypes.TIMESTAMP_WITH_TIMEZONE)) {
            boolean zoned = type.dataType() == SqlTypes.TIMESTAMP_WITH_TIMEZONE
                    || "timestamptz".equalsIgnoreCase(type.typeName());
            String as = "Map the legacy attribute as " + article(target.getSimpleName());
            return zoned
                    ? as + " in a mapping that holds an offset, which the compatibility table "
                            + "lists over this column: Hibernate's default mapping for it, or "
                            + "@JdbcTypeCode(SqlTypes.TIMESTAMP_UTC) where a global setting ("
                            + "hibernate.type.preferred_instant_jdbc_type or "
                            + "hibernate.timezone.default_storage) maps it as a plain TIMESTAMP"
                    : as + " with @JdbcTypeCode(SqlTypes.TIMESTAMP), and set "
                            + "hibernate.jdbc.time_zone to the zone the column's values were "
                            + "written in, which reads this column as it stands (docs/29 §11.3)";
        }
        if (javaType != target && type != null && defaultJdbcTypes(target).stream()
                .anyMatch(jdbc -> compatible(jdbc, target, type))) {
            return "Map the legacy attribute as " + article(target.getSimpleName())
                    + ", the encrypted attribute's type, which the compatibility table lists over "
                    + "this column";
        }
        return "No mapping of the legacy attribute reads this column as " + article(
                target.getSimpleName()) + ": change the column's type, or the encrypted "
                + "attribute's, to a pair the compatibility table lists, or copy the values "
                + "into a column that is";
    }

    /** The JDBC types Hibernate maps {@code type} to by default, on H2 and on Postgres. */
    private static List<Integer> defaultJdbcTypes(Class<?> type) {
        if (type == Integer.class) {
            return List.of(SqlTypes.INTEGER);
        } else if (type == Long.class) {
            return List.of(SqlTypes.BIGINT);
        } else if (type == Short.class) {
            return List.of(SqlTypes.SMALLINT);
        } else if (type == BigInteger.class || type == BigDecimal.class) {
            return List.of(SqlTypes.NUMERIC);
        } else if (type == Double.class) {
            return List.of(SqlTypes.DOUBLE);
        } else if (type == Boolean.class) {
            return List.of(SqlTypes.BOOLEAN);
        } else if (type == LocalDate.class) {
            return List.of(SqlTypes.DATE);
        } else if (type == Instant.class || type == OffsetDateTime.class) {
            return List.of(SqlTypes.TIMESTAMP_UTC, SqlTypes.TIMESTAMP_WITH_TIMEZONE);
        } else if (type == String.class) {
            return List.of(SqlTypes.VARCHAR);
        } else if (type == byte[].class) {
            return List.of(SqlTypes.VARBINARY);
        }
        return List.of();
    }

    private static String article(String word) {
        return ("AEIOU".indexOf(word.charAt(0)) >= 0 ? "an " : "a ") + word;
    }

    /** A {@link java.sql.Types} or {@link SqlTypes} code's name, for a message. */
    static String name(int code) {
        for (java.lang.reflect.Field f : SqlTypes.class.getFields()) {
            try {
                if (f.getType() == int.class && f.getInt(null) == code) {
                    return f.getName();
                }
            } catch (IllegalAccessException e) {
                break;
            }
        }
        return String.valueOf(code);
    }

    // --- the supported path: a String legacy attribute, converted as the target's value --------

    /** The target Java types {@link #fromText} converts to. */
    static final List<Class<?>> FROM_TEXT = List.of(Integer.class, Long.class, Short.class,
            BigInteger.class, BigDecimal.class, LocalDate.class, Instant.class,
            OffsetDateTime.class);

    private static final Pattern INTEGER = Pattern.compile("-?[0-9]+");
    private static final Pattern DECIMAL = Pattern.compile("-?[0-9]+(\\.[0-9]+)?");
    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    private static final Pattern DATETIME = Pattern.compile(
            "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?"
                    + "(Z|[+-][0-9]{2}:[0-9]{2})");
    private static final DateTimeFormatter ISO_DATE = DateTimeFormatter.ofPattern("uuuu-MM-dd")
            .withResolverStyle(ResolverStyle.STRICT);

    /**
     * {@code text} as a value of {@code target}, one of {@link #FROM_TEXT}. One spelling per value,
     * ASCII only, no whitespace, nothing guessed:
     *
     * <ul>
     *   <li>an integer type: an optional {@code -} and decimal digits ({@code "007"} is 7), within
     *       the type's range;
     *   <li>{@code BigDecimal}: the same, with an optional {@code .} and at least one digit after
     *       it, no exponent;
     *   <li>{@code LocalDate}: {@code YYYY-MM-DD}, a real day;
     *   <li>{@code Instant}, {@code OffsetDateTime}: {@code YYYY-MM-DDTHH:MM:SS}, an optional
     *       fraction of up to nine digits, and {@code Z} or an offset {@code ±HH:MM}; text with no
     *       offset is a naive date-time, which spec §3.6 refuses.
     * </ul>
     *
     * Anything else is an {@link IllegalArgumentException} or a {@link DateTimeException} whose
     * message holds no part of the value: a conversion failure, {@code RENDERING_REFUSED}.
     */
    static Object fromText(String text, Class<?> target) {
        if (target == Integer.class || target == Long.class || target == Short.class
                || target == BigInteger.class) {
            require(INTEGER, text, "an integer");
            BigInteger v = new BigInteger(text);
            if (target == Integer.class) {
                return inRange(v, Integer.MIN_VALUE, Integer.MAX_VALUE).intValue();
            }
            if (target == Long.class) {
                return inRange(v, Long.MIN_VALUE, Long.MAX_VALUE).longValue();
            }
            if (target == Short.class) {
                return inRange(v, Short.MIN_VALUE, Short.MAX_VALUE).shortValue();
            }
            return v;
        }
        if (target == BigDecimal.class) {
            require(DECIMAL, text, "a decimal");
            return new BigDecimal(text);
        }
        if (target == LocalDate.class) {
            require(DATE, text, "a date");
            try {
                return LocalDate.parse(text, ISO_DATE);
            } catch (DateTimeException e) {
                // The parser's message quotes the text: never a value in a message (BF-16).
                throw new DateTimeException("the legacy text is not a real date (docs/29 §11.6)");
            }
        }
        if (target == Instant.class || target == OffsetDateTime.class) {
            require(DATETIME, text, "a date-time with an offset");
            OffsetDateTime odt;
            try {
                odt = OffsetDateTime.parse(text, DateTimeFormatter.ISO_OFFSET_DATE_TIME);
            } catch (DateTimeException e) {
                throw new DateTimeException("the legacy text is not a real date-time (docs/29 "
                        + "§11.6)");
            }
            return target == Instant.class ? odt.toInstant() : odt;
        }
        throw new IllegalStateException("no text conversion to " + target.getName());
    }

    private static void require(Pattern p, String text, String what) {
        if (!p.matcher(text).matches()) {
            throw new IllegalArgumentException("the legacy text is not " + what + " in the form "
                    + "this frontend converts (docs/29 §11.6)");
        }
    }

    private static BigInteger inRange(BigInteger v, long min, long max) {
        if (v.compareTo(BigInteger.valueOf(min)) < 0 || v.compareTo(BigInteger.valueOf(max)) > 0) {
            throw new IllegalArgumentException("the legacy integer is beyond the encrypted "
                    + "attribute's range (docs/29 §11.6)");
        }
        return v;
    }
}
