package dev.fieldseal.hibernate;

import dev.fieldseal.core.Fieldseal;
import dev.fieldseal.core.ReadMode;
import dev.fieldseal.core.ValidatedIndex;
import dev.fieldseal.hibernate.BackfillConfig.TenantMember;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.Types;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.hibernate.metamodel.mapping.AttributeMapping;
import org.hibernate.metamodel.mapping.BasicValuedModelPart;
import org.hibernate.metamodel.mapping.EntityVersionMapping;
import org.hibernate.metamodel.mapping.JdbcMapping;
import org.hibernate.metamodel.mapping.SelectableMapping;
import org.hibernate.persister.entity.EntityPersister;
import org.hibernate.type.SqlTypes;

/**
 * A table, its key, its target columns and the {@code config} they make (PROCEDURE.md §4, §5.1,
 * §5.5), read from the mapping model (docs/29 §11.1) and checked against the database's catalog.
 * Writes nothing.
 */
final class BackfillPlan {

    /** §5.1's key types. */
    enum KeyKind {
        INT("int"), UUID("uuid"), TEXT("text");

        final String id;

        KeyKind(String id) {
            this.id = id;
        }
    }

    /** §5.5's tenant types. */
    enum TenantKind {
        TEXT("text"), BINARY("binary"), INT("int"), UUID("uuid");

        final String id;

        TenantKind(String id) {
            this.id = id;
        }
    }

    /** One key column: the attribute (for messages), its name as the catalog stores it, its type. */
    record KeyColumn(String attribute, String column, KeyKind kind) {}

    /**
     * The legacy attribute of a two-column target: read through its own mapping (§11.4 item 1).
     * {@code mismatch} is the start-time warning when the column's catalog type is not in the
     * compatibility table (every non-NULL value is then refused unread, BF-68, #454), else null;
     * {@code fromText} is the encrypted attribute's Java type when a {@code String} legacy
     * attribute feeds a non-{@code String} target and its text is converted strictly
     * ({@link LegacyTypes#fromText}), else null (docs/29 §11.6).
     */
    record Source(String attribute, String column, JdbcMapping mapping, String mismatch,
            Class<?> fromText) {}

    /** The run's tenant column (§5.5). */
    record TenantColumn(String attribute, String column, TenantKind kind) {}

    /** The entity's {@code @Version}, which the write advances (docs/29 §11.4 item 3). */
    record Version(String column, EntityVersionMapping mapping) {}

    /** One column of the run. */
    record Target(ColumnSpec spec, String columnUuid, String column, Source source,
            List<IndexSpec> indexes, List<String> indexColumns, TenantMember tenant) {}

    /**
     * A {@code clear} run's scope as the operator gave it (PROCEDURE §14.2): a tenant as text
     * ({@code --scope}) or as hex for a binary tenant column ({@code --scope-hex}), or every row
     * ({@code --all-rows}). Null members are not given.
     */
    record ScopeArg(String text, String hex, boolean allRows) {
        static final ScopeArg NONE = new ScopeArg(null, null, false);

        boolean named() {
            return text != null || hex != null;
        }
    }

    /**
     * What {@link #build} takes. For {@code reindex}, {@code targets} maps each column's attribute
     * to its target index id, in the operator's order (PROCEDURE §13.1), and {@code check} says the
     * plan is §13.5's sample check's, which writes nothing; for {@code clear}, {@code check} says
     * it is §14.5's check, and {@code scope} is the run's scope.
     */
    record Input(String entity, List<String> columns, Map<String, String> sources,
            List<String> inPlace, String tenant, Map<String, TenantMember> members, String job,
            List<String[]> targets, boolean check, ScopeArg scope) {
        Input(String entity, List<String> columns, Map<String, String> sources,
                List<String> inPlace, String tenant, Map<String, TenantMember> members, String job,
                List<String[]> targets, boolean check) {
            this(entity, columns, sources, inPlace, tenant, members, job, targets, check,
                    ScopeArg.NONE);
        }

        Input(String entity, List<String> columns, Map<String, String> sources,
                List<String> inPlace, String tenant, Map<String, TenantMember> members) {
            this(entity, columns, sources, inPlace, tenant, members, "encrypt", List.of(), false);
        }
    }

    /** A {@code clear} run's tenant (PROCEDURE §14.2): its §5.5 rendering, and the prefilter's parameter. */
    record ScopeValue(byte[] bytes, Object param) {}

    /** What a plan is built from: the factory the frontend built, and its settings. */
    record Context(SessionFactoryImplementor factory, FieldsealRuntime runtime, BackfillDb db,
            Map<String, Object> settings) {}

    final String job;
    final String entityName;
    final FieldsealRuntime.EntityPlan runtimePlan;
    final Fieldseal client;
    /** The table's SQL name, as the mapping gives it. */
    final String table;
    final String tableUuid;
    final List<KeyColumn> key;
    final List<Target> targets;
    final TenantColumn tenant;
    final Version version;
    final Map<String, Object> config;
    final String configText;
    final String configHash;
    /** The {@code @TenantId} attribute, for the start text (docs/29 §11.6), or null. */
    final String tenantIdAttribute;
    /** A {@code reindex} plan for §13.5's sample check, or a {@code clear} plan for §14.5's; neither writes. */
    final boolean check;
    /**
     * A {@code clear} run by tenant: the tenant's §5.5 rendering, which a row's tenant column must
     * equal byte for byte to be in the scope (§14.2). Null for every row, and for every other job.
     */
    final byte[] scope;
    /**
     * The parameter of the select's prefilter, an equality on the tenant column, or null for
     * none. A speed-up only: membership is {@link #inScope}.
     */
    final Object prefilter;
    /** The prefilter's condition, with one parameter, {@link #prefilter}; null with it. */
    final String prefilterWhere;

    private BackfillPlan(boolean check, String job, String entityName, FieldsealRuntime.EntityPlan runtimePlan,
            Fieldseal client, String table, String tableUuid, List<KeyColumn> key,
            List<Target> targets, TenantColumn tenant, Version version, Map<String, Object> config,
            String tenantIdAttribute, byte[] scope, Object prefilter, String prefilterWhere) {
        this.job = job;
        this.entityName = entityName;
        this.runtimePlan = runtimePlan;
        this.client = client;
        this.table = table;
        this.tableUuid = tableUuid;
        this.key = List.copyOf(key);
        this.targets = List.copyOf(targets);
        this.tenant = tenant;
        this.version = version;
        this.config = config;
        this.configText = BackfillConfig.serialize(config);
        this.configHash = BackfillConfig.digest(configText);
        this.tenantIdAttribute = tenantIdAttribute;
        this.check = check;
        this.scope = scope == null ? null : scope.clone();
        this.prefilter = prefilter;
        this.prefilterWhere = prefilter == null ? null
                : prefilterWhere != null ? prefilterWhere : tenant.column() + " = ?";
    }

    /**
     * This plan with another prefilter condition, of one parameter bound as the tenant column's
     * kind: for the tests of a prefilter that lets another tenant through or misses a row of the
     * scope (BF-50, BF-51), which no fixture's column type produces. Never used by a run.
     */
    BackfillPlan withPrefilter(String where, Object param) {
        return new BackfillPlan(check, job, entityName, runtimePlan, client, table, tableUuid, key,
                targets, tenant, version, config, tenantIdAttribute, scope, param, where);
    }

    boolean reindex() {
        return job.equals("reindex");
    }

    boolean rotate() {
        return job.equals("rotate");
    }

    boolean clear() {
        return job.equals("clear");
    }

    /**
     * §14.2: whether a row is in a {@code clear} run's scope. Its tenant column, rendered as §5.5
     * says, equals the scope's rendering byte for byte; every row is in a scope of every row. A
     * row with no tenant is in no tenant's scope.
     */
    boolean inScope(Object storedTenant) {
        if (scope == null) {
            return true;
        }
        byte[] own = tenantBytes(tenant == null ? null
                : BackfillRunner.tenantArg(tenant.kind(), storedTenant));
        return own != null && java.util.Arrays.equals(own, scope);
    }

    /** The {@code tenant_id} bytes of a {@link BackfillRunner#tenantArg}, as {@link ColumnSpec#context} takes them. */
    static byte[] tenantBytes(Object arg) {
        if (arg instanceof byte[] b) {
            return b;
        }
        return arg instanceof String s ? s.getBytes(java.nio.charset.StandardCharsets.UTF_8) : null;
    }

    /**
     * One start-time warning per legacy column whose catalog type is not its attribute's
     * (PROCEDURE §6.3 step 1, BF-68, #454): names the attribute, the column, both types and the
     * supported path, never a value. Empty when every legacy column is in the table.
     */
    List<String> legacyWarnings() {
        return targets.stream().map(Target::source)
                .filter(src -> src != null && src.mismatch() != null)
                .map(Source::mismatch).toList();
    }

    /** §14.2's start line on the prefilter, for a {@code clear} run; null for every other job. */
    String prefilterLine() {
        if (!clear()) {
            return null;
        }
        if (prefilter == null) {
            return "prefilter: none (every row is in the scope)";
        }
        return "prefilter: an equality on " + tenant.column() + " in the select; each selected "
                + "row is then compared with the scope byte for byte, and a row outside it is "
                + "skipped (PROCEDURE §14.2)";
    }

    static final HexFormat HEX = HexFormat.of();

    /** An unquoted SQL identifier, optionally schema-qualified: what the frontend's SQL can name as it is. */
    private static final Pattern PLAIN = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");

    private static String simpleName(EntityPersister p) {
        return p.getJpaEntityName();
    }

    /** The entity named {@code name}: its entity name or its JPA name. */
    static EntityPersister persister(SessionFactoryImplementor f, FieldsealRuntime runtime,
            String name) {
        EntityPersister found = f.getMappingMetamodel().findEntityDescriptor(name);
        List<String> declared = new ArrayList<>();
        List<EntityPersister> byJpa = new ArrayList<>();
        f.getMappingMetamodel().forEachEntityDescriptor(p -> {
            FieldsealRuntime.EntityPlan plan = runtime.plan(p.getEntityName());
            if (plan != null && !plan.columns().isEmpty()) {
                declared.add(simpleName(p));
            }
            if (name.equals(p.getJpaEntityName())) {
                byJpa.add(p);
            }
        });
        if (found == null && byJpa.size() == 1) {
            found = byJpa.get(0);
        }
        if (found == null) {
            declared.sort(null);
            throw new BackfillError(name + " is not an entity of this session factory. Entities "
                    + "with encrypted attributes: " + (declared.isEmpty() ? "none"
                    : String.join(", ", declared)) + ".");
        }
        return found;
    }

    static BasicValuedModelPart basic(EntityPersister p, String attribute) {
        AttributeMapping a = p.findAttributeMapping(attribute);
        return a instanceof BasicValuedModelPart b ? b : null;
    }

    static Class<?> box(Class<?> c) {
        if (!c.isPrimitive()) {
            return c;
        }
        return switch (c.getName()) {
            case "int" -> Integer.class;
            case "long" -> Long.class;
            case "short" -> Short.class;
            case "double" -> Double.class;
            case "boolean" -> Boolean.class;
            case "byte" -> Byte.class;
            case "char" -> Character.class;
            case "float" -> Float.class;
            default -> c;
        };
    }

    static Class<?> javaType(JdbcMapping m) {
        return box(m.getJavaTypeDescriptor().getJavaTypeClass());
    }

    /** Refuses a column the frontend's native SQL could not write as Hibernate does (§11.6). */
    private static String checkedColumn(String entity, String table, String attribute,
            SelectableMapping s) {
        if (s.isFormula()) {
            throw new BackfillError(entity + "." + attribute + " is a formula, not a column.");
        }
        // The containing table is the mapping's own expression, schema-qualified when the entity's
        // table names a schema, so it is compared with the qualified name.
        if (!sameName(s.getContainingTableExpression(), table)) {
            throw new BackfillError(entity + "." + attribute + " is in the table "
                    + s.getContainingTableExpression() + ", not the entity's table " + table
                    + " (a @SecondaryTable). The backfill reads and writes one table (docs/29 §11.6).");
        }
        String write = s.getCustomWriteExpression();
        String read = s.getCustomReadExpression();
        // Hibernate's own read expression for a plain column is the template "{@}.<column>".
        if ((read != null && !sameName(read, s.getSelectionExpression())
                && !sameName(read, "{@}." + s.getSelectionExpression()))
                || (write != null && !write.equals("?"))) {
            throw new BackfillError(entity + "." + attribute + " has a custom read or write "
                    + "expression (@ColumnTransformer), which the backfill's SQL would bypass "
                    + "(docs/29 §11.6).");
        }
        String name = s.getSelectionExpression();
        if (!PLAIN.matcher(name).matches()) {
            throw new BackfillError(entity + "." + attribute + " maps to the column " + name
                    + ", which is not a plain unquoted identifier. This frontend names columns "
                    + "unquoted, as ASCII letters, digits and underscores (PROCEDURE §4).");
        }
        return name;
    }

    private static boolean sameName(String a, String b) {
        return a.equalsIgnoreCase(b);
    }

    private static TenantKind tenantKindOf(String entity, String attribute, JdbcMapping m) {
        Class<?> t = javaType(m);
        int code = m.getJdbcType().getDefaultSqlTypeCode();
        if (t == String.class) {
            return code == SqlTypes.UUID ? TenantKind.UUID : TenantKind.TEXT;
        }
        if (t == UUID.class && code == SqlTypes.UUID) {
            return TenantKind.UUID;
        }
        if (t == Long.class || t == Integer.class || t == Short.class) {
            return TenantKind.INT;
        }
        if (t == byte[].class) {
            return TenantKind.BINARY;
        }
        throw new BackfillError(entity + "." + attribute + " is a " + t.getSimpleName()
                + ". PROCEDURE §5.5 takes a tenant column of type text, binary, int or uuid.");
    }

    /** Builds a plan for a new run (PROCEDURE.md §4, §5.1, §5.5, §6.1). */
    static BackfillPlan build(Context ctx, Input input) {
        SessionFactoryImplementor f = ctx.factory();
        EntityPersister p = persister(f, ctx.runtime(), input.entity());
        String name = simpleName(p);
        FieldsealRuntime.EntityPlan rp = ctx.runtime().plan(p.getEntityName());
        if (rp == null || rp.columns().isEmpty()) {
            throw new BackfillError(name + " declares no encrypted attribute.");
        }
        Fieldseal client = ctx.runtime().client;
        String job = input.job();
        boolean check = input.check();

        // §13.1: a reindex run covers the columns it names a target for, one target each.
        Map<String, String> reindex = null;
        boolean verify = job.equals("verify");
        // `verify` reads the legacy column it is told of (PROCEDURE §8); every other job but
        // `encrypt` reads the encrypted column alone.
        boolean fromColumn = !job.equals("encrypt") && !verify;
        String what = verify ? "this verify" : "this run";
        if (fromColumn && (!input.sources().isEmpty() || !input.inPlace().isEmpty())) {
            throw new BackfillError("a " + job + " run reads each value from its encrypted column; it "
                    + "has no --source (PROCEDURE §4).");
        }
        if (job.equals("reindex")) {
            reindex = new LinkedHashMap<>();
            List<String> twice = new ArrayList<>();
            for (String[] t : input.targets()) {
                String seen = reindex.get(t[0]);
                if (seen != null) {
                    twice.add(t[0] + " ('" + seen + "' and '" + t[1] + "')");
                } else {
                    reindex.put(t[0], t[1]);
                }
            }
            if (!twice.isEmpty()) {
                throw new BackfillError(String.join(", ", twice) + ": two targets on one column. A "
                        + "reindex run fills one index per column (PROCEDURE §13.1); run them one after "
                        + "the other.");
            }
            if (reindex.isEmpty()) {
                throw new BackfillError("a reindex run needs a target: --target FIELD=INDEX_ID "
                        + "(PROCEDURE §13.1).");
            }
        }

        List<String> sourceNames = new ArrayList<>(input.sources().keySet());
        List<String> both = input.inPlace().stream().filter(sourceNames::contains).toList();
        if (!both.isEmpty()) {
            throw new BackfillError(String.join(", ", both) + ": named both with --source and "
                    + "with --in-place. A column is in one shape or the other (PROCEDURE §6.1).");
        }
        List<String> names;
        if (reindex != null) {
            names = new ArrayList<>(reindex.keySet());
        } else if (input.columns() != null) {
            names = new ArrayList<>(input.columns());
        } else if (!verify && (!sourceNames.isEmpty() || !input.inPlace().isEmpty())) {
            // `verify` covers every encrypted attribute unless --columns says otherwise: --source
            // and --in-place state shapes, they do not choose columns (PROCEDURE §8).
            names = new ArrayList<>(new LinkedHashSet<>(concat(sourceNames, input.inPlace())));
        } else {
            names = rp.columns().stream().map(c -> c.attribute).toList();
        }
        if (names.isEmpty()) {
            throw new BackfillError(name + " declares no encrypted attribute.");
        }
        Set<String> unknown = new TreeSet<>();
        for (String n : names) {
            if (rp.column(n) == null) {
                unknown.add(n);
            }
        }
        if (!unknown.isEmpty()) {
            throw new BackfillError(String.join(", ", unknown) + ": not an encrypted attribute of "
                    + name + ".");
        }
        Set<String> repeated = new TreeSet<>();
        for (int i = 0; i < names.size(); i++) {
            if (names.indexOf(names.get(i)) != i) {
                repeated.add(names.get(i));
            }
        }
        if (!repeated.isEmpty()) {
            throw new BackfillError(verify ? String.join(", ", repeated) + ": named more than "
                    + "once in --columns." : String.join(", ", repeated) + ": named more than once "
                    + "in the columns of this run. A column is converted once per run (PROCEDURE §3 "
                    + "keys its counts by column).");
        }
        Set<String> stray = new TreeSet<>(concat(sourceNames, input.inPlace()));
        stray.removeAll(names);
        if (!stray.isEmpty()) {
            throw new BackfillError("--source or --in-place names " + String.join(", ", stray)
                    + ", which " + what + " does not cover.");
        }

        // §13.1: each column's one target index, read from the declarations.
        Map<String, IndexSpec> targetOf = new LinkedHashMap<>();
        if (reindex != null) {
            for (Map.Entry<String, String> e : reindex.entrySet()) {
                String field = e.getKey();
                String indexId = e.getValue();
                List<IndexSpec> declared = rp.indexesOn(rp.column(field));
                IndexSpec ix = declared.stream().filter(i -> i.indexId.equals(indexId)).findFirst()
                        .orElse(null);
                if (ix == null) {
                    throw new BackfillError("--target " + field + "=" + indexId + ": " + name + "."
                            + field + " declares no index '" + indexId + "' (it declares "
                            + (declared.isEmpty() ? "none" : String.join(", ", declared.stream()
                                    .map(i -> "'" + i.indexId + "'").toList()))
                            + "). The target is a building index declared beside the serving one: "
                            + "a @BlindIndex attribute whose source is this attribute and which has "
                            + "building = true (PROCEDURE §13.1, docs/29 §2.3).");
                }
                if (!check && !ix.building) {
                    throw new BackfillError("--target " + field + "=" + indexId + ": '" + indexId
                            + "' serves " + name + "." + field + "'s lookups (its @BlindIndex has no "
                            + "building = true). A reindex target must not serve lookups: until every "
                            + "row has it, a lookup through it misses every row the run has not "
                            + "reached, with nothing raised (PROCEDURE §13.1). Declare the new index "
                            + "with building = true and switch to it after the run (PROCEDURE §13.4).");
                }
                targetOf.put(field, ix);
            }
        }

        // §2 item 4: the read mode fits the job.
        ReadMode mode = client.readMode();
        if (verify && mode != ReadMode.READONLY) {
            throw new BackfillError("the client is `" + mode.name().toLowerCase(Locale.ROOT) + "`, "
                    + "and verify runs under a `readonly` client, which cannot write (PROCEDURE §2 "
                    + "item 4). Configure the client with ReadMode.READONLY in the setup's Bootstrap "
                    + "for the VERIFY job.");
        }
        if (mode == ReadMode.READONLY && !check && !verify) {
            throw new BackfillError("the client is `readonly`, and `" + job + "` writes (PROCEDURE "
                    + "§2 item 4). Configure the client with ReadMode.STRICT or ReadMode.PERMISSIVE in "
                    + "the setup's Bootstrap for the " + job.toUpperCase(Locale.ROOT) + " job.");
        }
        List<String> inPlace = fromColumn || verify ? List.<String>of()
                : names.stream().filter(n -> !input.sources().containsKey(n)).toList();
        if (!inPlace.isEmpty() && mode != ReadMode.PERMISSIVE) {
            throw new BackfillError(String.join(", ", inPlace) + ": encrypting in place reads "
                    + "the legacy value through the adapter, and in `strict` that read raises "
                    + "NOT_CIPHERTEXT. Configure the client with ReadMode.PERMISSIVE for the "
                    + "ENCRYPT job, or name a legacy attribute with --source (PROCEDURE §2 item 4).");
        }
        for (String n : inPlace) {
            Codec.LogicalType lt = rp.column(n).codec.type;
            if (lt != Codec.LogicalType.STRING && lt != Codec.LogicalType.BYTES) {
                throw new BackfillError(name + "." + n + " is a " + lt.id + " column. In place, "
                        + "this adapter takes string and bytes columns only: the column is "
                        + "VARBINARY (bytea on Postgres) whatever the Java type, and the stored "
                        + "legacy bytes must be the value's rendering (docs/29 §11.6). Migrate it "
                        + "in the two-column shape: --source " + n + "=LEGACY_ATTRIBUTE.");
            }
        }

        String table = p.getMappedTableDetails().getTableName();
        for (String part : table.split("\\.", -1)) {
            if (!PLAIN.matcher(part).matches()) {
                throw new BackfillError(name + " maps to the table " + table + ", which is not a "
                        + "plain unquoted identifier. This frontend names tables unquoted, as "
                        + "ASCII letters, digits and underscores (PROCEDURE §4).");
            }
        }

        // The database's own view of the table (PROCEDURE §4, §5.1): every name the run
        // records or writes is the catalog's, and the key's order is the catalog's.
        Catalog cat = readCatalog(ctx.db(), name, table);

        // The attributes the adapter owns: never a legacy source or a tenant.
        Set<String> reserved = new LinkedHashSet<>();
        rp.columns().forEach(c -> reserved.add(c.attribute));
        rp.indexes().forEach(i -> reserved.add(i.attribute));

        Map<String, Source> sourceOf = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : input.sources().entrySet()) {
            String legacy = e.getValue();
            BasicValuedModelPart b = basic(p, legacy);
            if (b == null || reserved.contains(legacy)) {
                throw new BackfillError("--source " + e.getKey() + "=" + legacy + ": " + legacy
                        + " is not a plaintext attribute of " + name + ".");
            }
            String column = cat.name(checkedColumn(name, table, legacy, b));
            Class<?> want = rp.column(e.getKey()).codec.javaType;
            Class<?> have = javaType(b.getJdbcMapping());
            // The supported path (docs/29 §11.6, #454): a String legacy attribute over its text
            // column feeds an integer, decimal, date or date-time target through a strict text
            // conversion.
            Class<?> fromText = have == String.class && want != String.class
                    && LegacyTypes.FROM_TEXT.contains(want) ? want : null;
            if (want != have && fromText == null) {
                throw new BackfillError("--source " + e.getKey() + "=" + legacy + ": " + name + "."
                        + legacy + " is a " + have.getSimpleName() + " and " + name + "."
                        + e.getKey() + " is a " + want.getSimpleName() + ". The legacy attribute "
                        + "must have the encrypted attribute's Java type, so that the value is the "
                        + "one the application would hold, or be a String over a text column "
                        + "when the encrypted attribute is an integer, decimal, date or date-time "
                        + "(docs/29 §11.6).");
            }
            int code = b.getJdbcMapping().getJdbcType().getDefaultSqlTypeCode();
            if ((have == Instant.class || have == OffsetDateTime.class) && code == Types.TIMESTAMP
                    && !ctx.settings().containsKey("hibernate.jdbc.time_zone")) {
                throw new BackfillError("--source " + e.getKey() + "=" + legacy + ": " + name + "."
                        + legacy + " is a " + have.getSimpleName() + " stored as a plain TIMESTAMP, "
                        + "which is read through a time zone, and the settings do not name "
                        + "hibernate.jdbc.time_zone, so the value read would depend on this JVM's "
                        + "default zone (" + java.time.ZoneId.systemDefault() + "). Set "
                        + "hibernate.jdbc.time_zone in the setup to the application's own (docs/29 "
                        + "§11.3).");
            }
            // The column's type as the catalog reports it, against the attribute's (PROCEDURE
            // §6.3 step 1, BF-68, #454): a pair outside the table is refused value by value.
            String mismatch = LegacyTypes.mismatch(name, legacy, column, b.getJdbcMapping(),
                    cat.types().get(column), want);
            sourceOf.put(e.getKey(), new Source(legacy, column, b.getJdbcMapping(), mismatch,
                    fromText));
        }

        // The key (§5.1): its columns from the mapping, its order from the catalog (below).
        List<KeyColumn> mappedKey = new ArrayList<>();
        List<String> keyProblems = new ArrayList<>();
        p.getIdentifierMapping().forEachSelectable((i, s) -> {
            String attr = s.getSelectableName();
            Class<?> t = javaType(s.getJdbcMapping());
            int code = s.getJdbcMapping().getJdbcType().getDefaultSqlTypeCode();
            KeyKind kind = null;
            // The type code first, as tenantKindOf: a String mapped to the database's uuid is a
            // uuid key, bound and recorded as one (PROCEDURE §5.1).
            if ((t == UUID.class || t == String.class) && code == SqlTypes.UUID) {
                kind = KeyKind.UUID;
            } else if (t == Long.class || t == Integer.class || t == Short.class) {
                kind = KeyKind.INT;
            } else if (t == String.class) {
                kind = KeyKind.TEXT;
            }
            if (kind == null) {
                keyProblems.add(attr + " is a " + t.getSimpleName()
                        + (t == UUID.class ? " not mapped to the database's own uuid type" : ""));
                return;
            }
            mappedKey.add(new KeyColumn(attr, cat.name(checkedColumn(name, table, attr, s)),
                    kind));
        });
        if (!keyProblems.isEmpty() || mappedKey.isEmpty()) {
            throw new BackfillError(name + "'s primary key: " + String.join(", ", keyProblems)
                    + ". PROCEDURE §5.1 supports int (Long, Integer, Short), uuid (a UUID mapped to "
                    + "the database's uuid type) and text (String) key columns.");
        }

        // §5.5: the tenant column.
        TenantColumn tenantColumn = null;
        if (input.tenant() != null) {
            String t = input.tenant();
            BasicValuedModelPart b = basic(p, t);
            if (b == null) {
                throw new BackfillError("--tenant " + t + ": " + t + " is not an attribute of "
                        + name + ".");
            }
            if (reserved.contains(t)) {
                throw new BackfillError("--tenant " + t + ": " + name + "." + t + " is an "
                        + "attribute the adapter encrypts, so it stores an envelope or an index "
                        + "value and not a tenant (PROCEDURE §5.5).");
            }
            tenantColumn = new TenantColumn(t, cat.name(checkedColumn(name, table, t, b)),
                    tenantKindOf(name, t, b.getJdbcMapping()));
        }
        List<String> bound = names.stream().filter(n -> rp.column(n).tenantBound).toList();
        Map<String, TenantMember> members;
        if (input.members() == null) {
            if (!bound.isEmpty() && tenantColumn == null) {
                throw new BackfillError(verify ? String.join(", ", bound) + " of " + name + " is "
                        + "tenant-bound, and this verify names no tenant column for it. The sample "
                        + "decrypts each value under its row's own tenant, which the procedure takes "
                        + "from a column of the row: name it with --tenant ATTRIBUTE (PROCEDURE §5.5, "
                        + "§8)." : String.join(", ", bound) + " of " + name + " is "
                        + "tenant-bound, and this run names no tenant column for it. A tenant-bound "
                        + "column is written under each row's own tenant, which the procedure takes "
                        + "from a column of the row: name it with --tenant ATTRIBUTE (PROCEDURE §5.5).");
            }
            if (tenantColumn != null && bound.isEmpty()) {
                throw new BackfillError("--tenant " + input.tenant() + ": no column "
                        + (verify ? "this verify covers" : "of this run") + " is "
                        + "tenant-bound, and a column that is not tenant-bound has no tenant column "
                        + "(PROCEDURE §5.5).");
            }
            TenantMember recorded = tenantColumn == null ? null
                    : new TenantMember(tenantColumn.column(), tenantColumn.kind().id);
            members = new LinkedHashMap<>();
            for (String n : names) {
                members.put(hex(rp.column(n).columnUuid()), rp.column(n).tenantBound ? recorded : null);
            }
        } else {
            // A resume's members name the live mapping's column: recorded as the catalog has it.
            members = new LinkedHashMap<>();
            for (Map.Entry<String, TenantMember> e : input.members().entrySet()) {
                TenantMember m = e.getValue();
                members.put(e.getKey(), m == null ? null
                        : new TenantMember(cat.name(m.column()), m.type()));
            }
        }
        boolean anyTenant = members.values().stream().anyMatch(m -> m != null);

        // §14.2: one clear run, one kind of scope.
        byte[] scope = null;
        Object prefilter = null;
        if (job.equals("clear")) {
            boolean scoped = clearScope(name, names, rp, input.scope());
            if (scoped && tenantColumn != null && anyTenant) {
                ScopeValue v = scopeValue(tenantColumn.kind(), input.scope().text(),
                        input.scope().hex(), !check);
                scope = v.bytes();
                prefilter = v.param();
            }
            // Scoped with no tenant column is a resume whose run recorded none: its comparison
            // names the member.
        } else if (input.scope().named() || input.scope().allRows()) {
            throw new BackfillError("--scope and --all-rows are for a `clear` run (PROCEDURE "
                    + "§14.2); a `" + job + "` run has no scope.");
        }

        String tableUuid = hex(rp.columns().get(0).tableUuid());
        List<Target> targets = new ArrayList<>();
        List<BackfillConfig.Target> configTargets = new ArrayList<>();
        for (String n : names) {
            ColumnSpec spec = rp.column(n);
            String uuid = hex(spec.columnUuid());
            BasicValuedModelPart b = basic(p, n);
            String column = cat.name(checkedColumn(name, table, n, b));
            // `reindex` reads and writes its one target (PROCEDURE §4, §13.1), `rotate` none: it
            // writes the envelope column alone (§7.3), `verify` none: it reads the envelope column
            // and the legacy column (§8); `encrypt` and `clear` every declared index (§14.1).
            List<IndexSpec> indexes = reindex != null ? List.of(targetOf.get(n))
                    : job.equals("rotate") || verify ? List.of() : rp.indexesOn(spec);
            List<String> indexColumns = new ArrayList<>();
            List<ValidatedIndex> validated = new ArrayList<>();
            for (IndexSpec i : indexes) {
                indexColumns.add(cat.name(checkedColumn(name, table, i.attribute,
                        basic(p, i.attribute))));
                ValidatedIndex v = client.indexes()
                        .get(Fieldseal.validateIndexDeclaration(i.declaration).registryKey());
                if (v == null) {
                    throw new BackfillError(name + "." + n + ": index " + i.label + " is declared "
                            + "but not in the client's validated registry.");
                }
                validated.add(v);
            }
            Source source = sourceOf.get(n);
            TenantMember member = members.get(uuid);
            targets.add(new Target(spec, uuid, column, source, indexes, indexColumns, member));
            configTargets.add(new BackfillConfig.Target(uuid, spec.codec.type.id, "binary",
                    source == null ? null : source.column(), member, validated));
        }

        Version version = null;
        EntityVersionMapping vm = p.getVersionMapping();
        if (vm != null) {
            version = new Version(cat.name(checkedColumn(name, table, vm.getVersionAttribute()
                    .getAttributeName(), vm)), vm);
        }

        // Every column the run reads or writes is in the table.
        List<String[]> needed = new ArrayList<>();
        for (Target t : targets) {
            needed.add(new String[] {t.spec().attribute, t.column()});
            if (t.source() != null) {
                needed.add(new String[] {t.source().attribute(), t.source().column()});
            }
            for (int i = 0; i < t.indexes().size(); i++) {
                needed.add(new String[] {t.indexes().get(i).attribute, t.indexColumns().get(i)});
            }
        }
        if (tenantColumn != null) {
            needed.add(new String[] {tenantColumn.attribute(), tenantColumn.column()});
        }
        if (version != null) {
            needed.add(new String[] {vm.getVersionAttribute().getAttributeName(), version.column()});
        }
        List<KeyColumn> key = keyInCatalogOrder(cat, name, table, mappedKey);
        String missing = cat.missing(name, table, needed);
        if (missing != null) {
            throw new BackfillError(missing);
        }

        List<BackfillConfig.CursorColumn> cursor = key.stream()
                .map(k -> new BackfillConfig.CursorColumn(k.column(), k.kind().id)).toList();
        // `reindex` and `clear` write no envelope (PROCEDURE §4); a clear run by tenant records
        // the SHA-256 of the tenant's rendering, never the tenant (§4, §14.2).
        boolean envelopes = job.equals("encrypt") || job.equals("rotate");
        Map<String, Object> config = BackfillConfig.build(job, tableUuid,
                envelopes ? client.writeSuite() : null,
                scope == null ? null : BackfillConfigHash.sha256Hex(scope), cursor, configTargets);
        TenantColumn runTenant = anyTenant ? tenantColumn : null;
        String tenantId = null;
        for (AttributeMapping a : attributes(p)) {
            java.lang.reflect.Member m = a.getPropertyAccess().getGetter().getMember();
            if (m instanceof java.lang.reflect.AnnotatedElement el
                    && el.isAnnotationPresent(org.hibernate.annotations.TenantId.class)) {
                tenantId = a.getAttributeName();
            }
        }
        return new BackfillPlan(check, job, name, rp, client, table, tableUuid, key, targets,
                runTenant, version, config, tenantId, scope, prefilter, null);
    }

    static String hex(byte[] b) {
        return HEX.formatHex(b);
    }

    /**
     * PROCEDURE §14.2: one clear run, one kind of scope. Returns true for one tenant's rows (the
     * caller parses the tenant), false for every row; refuses the rest, in Django's words.
     */
    private static boolean clearScope(String name, List<String> names,
            FieldsealRuntime.EntityPlan rp, ScopeArg arg) {
        List<String> bound = names.stream().filter(n -> rp.column(n).tenantBound).toList();
        List<String> unbound = names.stream().filter(n -> !rp.column(n).tenantBound).toList();
        if (!bound.isEmpty() && !unbound.isEmpty()) {
            throw new BackfillError("refused: " + String.join(", ", bound) + " of " + name + " is "
                    + "tenant-bound and " + String.join(", ", unbound) + " is not. A clear run "
                    + "clears one kind of scope, one tenant's rows or every row, so its columns are "
                    + "all tenant-bound under one tenant column or none is: name them with --columns "
                    + "and run one clear for each (PROCEDURE §14.2). Nothing was written.");
        }
        if (bound.isEmpty()) {
            if (arg.named()) {
                throw new BackfillError("refused: no column of this run is tenant-bound, so its "
                        + "scope is every row (spec §5.2: the whole column is one DEK scope), and a "
                        + "tenant names nothing. Drop --scope and give --all-rows (PROCEDURE §14.2). "
                        + "Nothing was written.");
            }
            if (!arg.allRows()) {
                throw new BackfillError("refused: no column of this run is tenant-bound, so a clear "
                        + "run clears every row of the table. Say so with --all-rows (PROCEDURE "
                        + "§14.2). Nothing was written.");
            }
            return false;
        }
        if (arg.allRows()) {
            throw new BackfillError("refused: " + String.join(", ", bound) + " of " + name + " is "
                    + "tenant-bound, and --all-rows would clear every tenant's index values. Name "
                    + "the tenant with --scope (or --scope-hex for a binary tenant column) "
                    + "(PROCEDURE §14.2). Nothing was written.");
        }
        if (!arg.named()) {
            throw new BackfillError("refused: " + String.join(", ", bound) + " of " + name + " is "
                    + "tenant-bound, and this run names no tenant to clear. Name it with --scope (or "
                    + "--scope-hex for a binary tenant column) (PROCEDURE §14.2). Nothing was "
                    + "written.");
        }
        return true;
    }

    private static final Pattern INT_TEXT = Pattern.compile("-?(?:0|[1-9][0-9]*)");
    private static final Pattern UUID_TEXT = Pattern.compile("[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-"
            + "[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    /** Python's {@code bytes.fromhex}: pairs of hex digits, whitespace allowed between pairs. */
    private static final Pattern HEX_TEXT = Pattern.compile("\\s*(?:[0-9a-fA-F]{2}\\s*)*");

    /**
     * A {@code clear} run's tenant, as the operator gave it, for the tenant column's §5.5 type
     * (PROCEDURE §14.2), with Django's refusals in Django's words: its {@code tenant_id} bytes, as
     * a row's are rendered, and the value the prefilter binds. {@code binary} takes hex, every
     * other type text. An {@code int} must be in §5.1's rendering, and a {@code uuid} in one of
     * §5.5's two forms, so that what the operator typed is the tenant the rows' tenant column
     * renders to, and not a near one. An {@code int} outside 64 bits names no row: a run refuses
     * it ({@code refuseOutside64}), and the check, which has no prefilter, takes it and finds no
     * row in the scope (BF-56); it binds no prefilter.
     */
    static ScopeValue scopeValue(TenantKind kind, String text, String hexText,
            boolean refuseOutside64) {
        byte[] bytes;
        Object param;
        if (kind == TenantKind.BINARY) {
            if (hexText == null || text != null) {
                throw new BackfillError("the tenant column is binary: give the tenant as hex with "
                        + "--scope-hex, not --scope (PROCEDURE §5.5, §14.2).");
            }
            if (!HEX_TEXT.matcher(hexText).matches()) {
                throw new BackfillError("--scope-hex is not hexadecimal.");
            }
            bytes = HexFormat.of().parseHex(hexText.replaceAll("\\s", ""));
            param = bytes.clone();
        } else {
            if (text == null || hexText != null) {
                throw new BackfillError("the tenant column is " + kind.id + ": give the tenant with "
                        + "--scope, not --scope-hex (PROCEDURE §5.5, §14.2).");
            }
            switch (kind) {
                case INT -> {
                    if (!INT_TEXT.matcher(text).matches() || text.equals("-0")) {
                        throw new BackfillError("--scope: the tenant column is int, and the tenant "
                                + "must be written in decimal, with a leading - for a negative value "
                                + "and no leading zeros or spaces (PROCEDURE §5.1, §5.5).");
                    }
                    java.math.BigInteger n = new java.math.BigInteger(text);
                    boolean outside = n.bitLength() > 63;
                    if (outside && refuseOutside64) {
                        throw new BackfillError("--scope: the tenant column is int, and the tenant "
                                + "is outside the 64-bit range, so no row can hold it (PROCEDURE "
                                + "§14.2). Nothing was written.");
                    }
                    param = outside ? null : n.longValue();
                    bytes = text.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                }
                case UUID -> {
                    if (!UUID_TEXT.matcher(text).matches()) {
                        throw new BackfillError("--scope: the tenant column is uuid, and the tenant "
                                + "must be 32 hex digits or the hyphenated form (PROCEDURE §5.5).");
                    }
                    String canonical = BackfillRunner.canonicalUuid(text);
                    param = java.util.UUID.fromString(canonical);
                    bytes = canonical.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                }
                default -> {
                    param = text;
                    bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                }
            }
        }
        if (bytes.length == 0) {
            throw new BackfillError("the tenant is empty. A row whose tenant column is empty has no "
                    + "tenant (PROCEDURE §5.5), so no scope is that tenant.");
        }
        return new ScopeValue(bytes, param);
    }

    private static List<String> concat(List<String> a, List<String> b) {
        List<String> out = new ArrayList<>(a);
        out.addAll(b);
        return out;
    }

    /**
     * The table as the database's catalog ({@link DatabaseMetaData}) reports it: its columns'
     * names and its primary key in {@code KEY_SEQ} order. Names are matched exactly, not as
     * {@code LIKE} patterns, so an {@code _} in a name matches only itself.
     */
    record Catalog(Set<String> columns, Map<String, LegacyTypes.ColumnType> types,
            List<String> primaryKey, boolean upper, boolean lower) {
        /** An unquoted name as the catalog stores it: upper case on H2, lower on Postgres. */
        String name(String unquoted) {
            if (upper) {
                return unquoted.toUpperCase(Locale.ROOT);
            }
            if (lower) {
                return unquoted.toLowerCase(Locale.ROOT);
            }
            return unquoted;
        }

        /** A refusal naming each {@code {attribute, column}} the table lacks, or null. */
        String missing(String entity, String table, List<String[]> needed) {
            List<String> absent = new ArrayList<>();
            for (String[] n : needed) {
                if (!columns.contains(n[1])) {
                    absent.add(n[0] + " (column " + n[1] + ")");
                }
            }
            if (absent.isEmpty()) {
                return null;
            }
            return entity + ": the mapping names " + String.join(", ", absent) + ", which the "
                    + "database's table " + table + " does not have (" + CATALOG + "). Migrate the "
                    + "database so that the two agree.";
        }
    }

    private static final String CATALOG = "the database catalog (DatabaseMetaData)";

    private static Catalog readCatalog(BackfillDb db, String entity, String table) {
        Catalog cat = db.inTransaction((c, s) -> {
            DatabaseMetaData md = c.getMetaData();
            String schema = table.contains(".")
                    ? BackfillState.folded(md, table.substring(0, table.lastIndexOf('.')))
                    : BackfillState.schema(c);
            String bare = BackfillState.folded(md, table.contains(".")
                    ? table.substring(table.lastIndexOf('.') + 1) : table);
            Set<String> columns = new TreeSet<>();
            Map<String, LegacyTypes.ColumnType> types = new TreeMap<>();
            try (ResultSet rs = md.getColumns(c.getCatalog(), BackfillState.pattern(md, schema),
                    BackfillState.pattern(md, bare), null)) {
                while (rs.next()) {
                    if (bare.equals(rs.getString("TABLE_NAME"))
                            && (schema == null || schema.equals(rs.getString("TABLE_SCHEM")))) {
                        String column = rs.getString("COLUMN_NAME");
                        columns.add(column);
                        int dataType = rs.getInt("DATA_TYPE");
                        String typeName = rs.getString("TYPE_NAME");
                        int digits = rs.getInt("DECIMAL_DIGITS");
                        Integer scale = rs.wasNull() ? null : digits;
                        types.put(column, new LegacyTypes.ColumnType(dataType, typeName, scale));
                    }
                }
            }
            Map<Integer, String> pk = new TreeMap<>();
            try (ResultSet rs = md.getPrimaryKeys(c.getCatalog(), schema, bare)) {
                while (rs.next()) {
                    if (bare.equals(rs.getString("TABLE_NAME"))) {
                        pk.put(rs.getInt("KEY_SEQ"), rs.getString("COLUMN_NAME"));
                    }
                }
            }
            return new Catalog(columns, types, new ArrayList<>(pk.values()),
                    md.storesUpperCaseIdentifiers(), md.storesLowerCaseIdentifiers());
        });
        if (cat.columns().isEmpty()) {
            throw new BackfillError(entity + ": the mapping names the table " + table + ", and "
                    + CATALOG + " has no such table. Migrate the database so that the two agree.");
        }
        return cat;
    }

    /**
     * The key in the catalog's {@code KEY_SEQ} order, each column named as the catalog has it
     * (PROCEDURE §5.1: the declared order is the database's, not an ORM's attribute order, which
     * for a composite key Hibernate always sorts by name). Refused only when the catalog's key
     * holds other columns than the mapping's.
     */
    private static List<KeyColumn> keyInCatalogOrder(Catalog cat, String entity, String table,
            List<KeyColumn> mapped) {
        List<String> mappedNames = mapped.stream().map(KeyColumn::column).toList();
        if (cat.primaryKey().isEmpty()) {
            return refuseKey(entity + ": the mapping says the primary key is ("
                    + String.join(", ", mappedNames) + "), and the database's table " + table
                    + " has no primary key (" + CATALOG + "). The cursor is the primary key "
                    + "(PROCEDURE §5.1), and a table without one is refused.");
        }
        Map<String, KeyColumn> byName = new LinkedHashMap<>();
        mapped.forEach(k -> byName.put(k.column(), k));
        if (!new TreeSet<>(cat.primaryKey()).equals(new TreeSet<>(byName.keySet()))
                || cat.primaryKey().size() != mapped.size()) {
            return refuseKey(entity + ": the mapping's primary key holds the columns ("
                    + String.join(", ", new TreeSet<>(mappedNames)) + "), but the database's "
                    + "table " + table + "'s holds (" + String.join(", ",
                    new TreeSet<>(cat.primaryKey())) + ") (" + CATALOG + "). The cursor is the "
                    + "table's primary key (PROCEDURE §5.1): migrate the database or change the "
                    + "mapping so that the two hold the same columns.");
        }
        return cat.primaryKey().stream().map(byName::get).toList();
    }

    private static List<KeyColumn> refuseKey(String message) {
        throw new BackfillError(message);
    }

    // --- resume ------------------------------------------------------------------------------

    static String resumeRefusal(String runId, List<String> members) {
        return "run " + runId + " cannot be resumed: the configuration it was started with differs "
                + "from the live one, so the rest of the table would be written differently from "
                + "the part already done (PROCEDURE §4). Differs: " + String.join(", ", members)
                + "." + BackfillConfig.unrecordedNote(members);
    }

    /**
     * The plan a stored run resumes under, rebuilt from the live mapping. The column set, each
     * column's legacy source and its tenant column are the run's own, read from its stored
     * {@code config}; everything else is rebuilt and compared (PROCEDURE.md §4, On resume).
     */
    static BackfillPlan forRun(Context ctx, BackfillState.Run run) {
        return forRun(ctx, run, null, null);
    }

    /**
     * As {@link #forRun(Context, BackfillState.Run)}, for a run whose operator named a tenant
     * again: a {@code clear} run by tenant records only the digest of its tenant, so its resume
     * names the tenant ({@code scope}, or {@code scopeHex} for a binary tenant column), and the
     * comparison refuses one whose digest differs (PROCEDURE §14.2).
     */
    @SuppressWarnings("unchecked")
    static BackfillPlan forRun(Context ctx, BackfillState.Run run, String scope,
            String scopeHex) {
        if (run.procedureVersion() != BackfillConfig.PROCEDURE_VERSION) {
            throw new BackfillError("run " + run.runId() + " was written under procedure version "
                    + run.procedureVersion() + ". This frontend implements version "
                    + BackfillConfig.PROCEDURE_VERSION + " and will not resume it.");
        }
        String job = run.job();
        if (!List.of("encrypt", "rotate", "reindex", "clear").contains(job)) {
            throw new BackfillError("run " + run.runId() + " is a `" + job + "` job, which "
                    + "this frontend does not implement.");
        }
        Map<String, Object> stored;
        try {
            stored = (Map<String, Object>) BackfillJson.parse(run.config());
        } catch (RuntimeException e) {
            throw new BackfillError("run " + run.runId() + "'s recorded configuration cannot be "
                    + "read, so it cannot be compared with the live one (PROCEDURE §4).");
        }
        boolean named = scope != null || scopeHex != null;
        boolean allRows = false;
        if (job.equals("clear")) {
            allRows = stored.get("scope") == null;
            if (allRows && named) {
                throw new BackfillError("run " + run.runId() + " clears every row of its table; it "
                        + "has no tenant, so --scope names nothing. Resume it without one "
                        + "(PROCEDURE §14.2). Nothing was written.");
            }
            if (!allRows && !named) {
                throw new BackfillError("run " + run.runId() + " clears one tenant's rows, and "
                        + "records only a digest of that tenant. Name the tenant again with --scope "
                        + "(or --scope-hex for a binary tenant column); a tenant other than the "
                        + "run's is refused (PROCEDURE §14.2). Nothing was written.");
            }
        } else if (named) {
            throw new BackfillError("run " + run.runId() + " is a `" + job + "` job, which has no "
                    + "scope; --scope is for a `clear` run (PROCEDURE §14.2).");
        }
        FieldsealRuntime.EntityPlan rp = null;
        for (FieldsealRuntime.EntityPlan candidate : ctx.runtime().plans()) {
            if (!candidate.columns().isEmpty()
                    && hex(candidate.columns().get(0).tableUuid()).equals(run.tableUuid())) {
                rp = candidate;
            }
        }
        if (rp == null) {
            throw new BackfillError(resumeRefusal(run.runId(), List.of("table_uuid")));
        }
        EntityPersister p = ctx.factory().getMappingMetamodel()
                .getEntityDescriptor(rp.entityName());
        Map<String, ColumnSpec> byUuid = new LinkedHashMap<>();
        rp.columns().forEach(c -> byUuid.put(hex(c.columnUuid()), c));
        Map<String, String> attributeOfColumn = new LinkedHashMap<>();
        for (AttributeMapping a : attributes(p)) {
            if (a instanceof BasicValuedModelPart b && !b.isFormula()) {
                attributeOfColumn.put(b.getSelectionExpression().toLowerCase(Locale.ROOT),
                        a.getAttributeName());
            }
        }
        List<String> columns = new ArrayList<>();
        Map<String, String> sources = new LinkedHashMap<>();
        List<String> gone = new ArrayList<>();
        List<Object[]> entries = new ArrayList<>(); // {ColumnSpec, TenantMember own}
        String tenantName = null;
        List<String[]> reindex = new ArrayList<>();
        for (Object o : (List<Object>) stored.getOrDefault("columns", List.of())) {
            Map<String, Object> entry = (Map<String, Object>) o;
            String uuid = String.valueOf(entry.get("column_uuid"));
            ColumnSpec spec = byUuid.get(uuid);
            if (spec == null) {
                gone.add("columns[" + uuid + "]");
                continue;
            }
            if (job.equals("reindex")) {
                // The targets are the run's own, from its stored `config` (PROCEDURE §13.1),
                // checked against the live declarations.
                List<String> ids = new ArrayList<>();
                for (Object i : (List<Object>) entry.getOrDefault("indexes", List.of())) {
                    ids.add(String.valueOf(((Map<String, Object>) i).get("index_id")));
                }
                if (ids.size() != 1) {
                    gone.add("columns[" + uuid + "].indexes");
                    continue;
                }
                String indexId = ids.get(0);
                IndexSpec ix = rp.indexesOn(spec).stream().filter(i -> i.indexId.equals(indexId))
                        .findFirst().orElse(null);
                if (ix == null) {
                    gone.add("columns[" + uuid + "].indexes[" + indexId + "]"
                            + BackfillConfig.REMOVED);
                    continue;
                }
                if (!ix.building) {
                    throw new BackfillError("run " + run.runId() + " cannot be resumed: its target "
                            + "index '" + indexId + "' on " + spec.label + " serves lookups now "
                            + "(its @BlindIndex has no building = true). A lookup through it misses "
                            + "every row the run has not reached, with nothing raised; the switch "
                            + "comes after a complete run (PROCEDURE §13.1, §13.4). Declare it "
                            + "building = true again and resume, or abandon the run. Nothing was "
                            + "written.");
                }
                reindex.add(new String[] {spec.attribute, indexId});
            }
            columns.add(spec.attribute);
            Object src = entry.get("source");
            if (src != null) {
                String attr = attributeOfColumn.get(String.valueOf(src).toLowerCase(Locale.ROOT));
                if (attr == null) {
                    gone.add("columns[" + uuid + "].source");
                    continue;
                }
                sources.put(spec.attribute, attr);
            }
            Object recorded = entry.get("tenant");
            if (!(recorded instanceof Map<?, ?> rec)) {
                entries.add(new Object[] {spec, null});
                continue;
            }
            // The tenant column is the run's own, as source is: never the operator's (§5.5).
            String attr = attributeOfColumn.get(String.valueOf(rec.get("column"))
                    .toLowerCase(Locale.ROOT));
            if (attr == null || basic(p, attr) == null) {
                gone.add("columns[" + uuid + "].tenant");
                continue;
            }
            if (tenantName == null) {
                tenantName = attr;
            }
            entries.add(new Object[] {spec, new TenantMember(String.valueOf(rec.get("column")),
                    String.valueOf(rec.get("type")))});
        }
        if (!gone.isEmpty()) {
            throw new BackfillError(resumeRefusal(run.runId(), gone));
        }
        TenantMember shared = null;
        for (Object[] e : entries) {
            if (e[1] != null) {
                shared = (TenantMember) e[1];
                break;
            }
        }
        List<String> split = new ArrayList<>();
        for (Object[] e : entries) {
            TenantMember own = (TenantMember) e[1];
            if (own != null && !own.column().equalsIgnoreCase(shared.column())) {
                split.add("columns[" + hex(((ColumnSpec) e[0]).columnUuid()) + "].tenant");
            }
        }
        if (!split.isEmpty()) {
            split.sort(null);
            throw new BackfillError("run " + run.runId() + " cannot be resumed: its columns record "
                    + "more than one tenant column, and this frontend binds one tenant column per "
                    + "run (PROCEDURE §5.5). Differs: " + String.join(", ", split) + ".");
        }
        String liveType = null;
        String liveColumn = null;
        if (tenantName != null) {
            BasicValuedModelPart b = basic(p, tenantName);
            liveType = tenantKindOf(simpleName(p), tenantName, b.getJdbcMapping()).id;
            liveColumn = b.getSelectionExpression();
        }
        Map<String, TenantMember> members = new LinkedHashMap<>();
        List<String> unplaced = new ArrayList<>();
        for (Object[] e : entries) {
            ColumnSpec spec = (ColumnSpec) e[0];
            TenantMember own = (TenantMember) e[1];
            String uuid = hex(spec.columnUuid());
            if (!spec.tenantBound) {
                members.put(uuid, null);
            } else if (own != null || shared != null) {
                members.put(uuid, new TenantMember(liveColumn, liveType));
            } else {
                members.put(uuid, null);
                unplaced.add("columns[" + uuid + "].tenant");
            }
        }
        BackfillPlan live = build(ctx, new Input(rp.entityName(), columns, sources, List.of(),
                tenantName, members, job, reindex, false, new ScopeArg(scope, scopeHex, allRows)));
        List<String> differing = BackfillConfig.union(
                BackfillConfig.differences(stored, live.config, ""), unplaced);
        if (!differing.isEmpty() || !live.configHash.equals(run.configHash())) {
            throw new BackfillError(resumeRefusal(run.runId(),
                    differing.isEmpty() ? List.of("config") : differing));
        }
        return live;
    }

    /**
     * The attribute of {@code entity} mapped to {@code column}, a column name as a run's {@code
     * config} records it (the catalog's), or {@code column} itself where no attribute maps it now:
     * {@code verify}'s report names attributes (PROCEDURE §8).
     */
    static String attributeOf(Context ctx, String entity, String column) {
        EntityPersister p = persister(ctx.factory(), ctx.runtime(), entity);
        for (AttributeMapping a : attributes(p)) {
            if (a instanceof BasicValuedModelPart b && !b.isFormula()
                    && sameName(b.getSelectionExpression(), column)) {
                return a.getAttributeName();
            }
        }
        return column;
    }

    static List<AttributeMapping> attributes(EntityPersister p) {
        List<AttributeMapping> out = new ArrayList<>();
        p.getAttributeMappings().forEach(out::add);
        return out;
    }
}
