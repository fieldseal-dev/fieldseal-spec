package dev.fieldseal.hibernate;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import org.hibernate.JDBCException;
import org.hibernate.SessionFactory;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistry;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.hibernate.boot.spi.SessionFactoryOptions;
import org.hibernate.dialect.Dialect;
import org.hibernate.dialect.H2Dialect;
import org.hibernate.dialect.PostgreSQLDialect;
import org.hibernate.engine.spi.SessionFactoryImplementor;

/**
 * The Hibernate backfill frontend of {@code tools/backfill/PROCEDURE.md} version 5 (docs/29 §11):
 * {@code init}, {@code encrypt}, {@code rotate}, {@code reindex} with its sample check, {@code
 * clear} with its check, {@code verify}, {@code resume} and {@code abandon}.
 *
 * <p>{@code java -cp "<the application's class path>" dev.fieldseal.hibernate.FieldsealBackfill
 * encrypt --setup com.acme.AcmeBackfill Patient --source email=emailLegacy}, or {@link
 * #run(String[], BackfillSetup)} from the application's own {@code main}. The frontend builds the
 * session factory from the setup's settings and entities, after checking that no schema action
 * would write DDL and no tenant is chosen outside the row (docs/29 §11.3).
 */
public final class FieldsealBackfill {
    private FieldsealBackfill() {}

    static final String PROGRAM = "fieldseal-hibernate-backfill";

    static final String USAGE = """
            usage: java dev.fieldseal.hibernate.FieldsealBackfill SUBCOMMAND --setup CLASS ...

              init                         create the state tables that are missing (PROCEDURE §3)
              encrypt ENTITY               start a new encrypt run over one entity
                  [--columns ATTRIBUTE[,ATTRIBUTE...]] [--source ATTRIBUTE=LEGACY_ATTRIBUTE]...
                  [--in-place ATTRIBUTE[,ATTRIBUTE...]]... [--tenant ATTRIBUTE]
                  [--acknowledge-preexisting-backups] [--acknowledge-in-place-conversion]
              rotate ENTITY                start a new rotate run: re-encrypt every envelope not under
                                           the write key (PROCEDURE §7)
                  [--columns ATTRIBUTE[,ATTRIBUTE...]] [--tenant ATTRIBUTE]
              reindex ENTITY               start a new reindex run: fill a building index over
                                           envelopes (PROCEDURE §13)
                  --target ATTRIBUTE=INDEX_ID... [--tenant ATTRIBUTE]
                  [--check [--sample N]]   instead, the sample check (§13.5): writes nothing, not
                                           even a run row
              clear ENTITY                 start a new clear run: set one scope's blind-index values
                                           to NULL (PROCEDURE §14)
                  [--columns ATTRIBUTE[,ATTRIBUTE...]]
                  (--tenant ATTRIBUTE (--scope VALUE | --scope-hex HEX) | --all-rows)
                  --acknowledge-lookups-end
                  [--check]                instead, the check (§14.5): counts what the scope's rows
                                           still hold; writes nothing, not even a run row, and exits
                                           non-zero unless the scope is at the gate
              verify ENTITY                count every value by class and by key, and decrypt a
                                           sample (PROCEDURE §8); reads only, under a readonly
                                           client, and writes nothing, not even a run row
                  [--columns ATTRIBUTE[,ATTRIBUTE...]] [--source ATTRIBUTE=LEGACY_ATTRIBUTE]...
                  [--in-place ATTRIBUTE[,ATTRIBUTE...]]... [--tenant ATTRIBUTE] [--sample N]
                  [--gate strict]
              resume RUN_ID                continue a run from its stored cursor
                  [--scope VALUE | --scope-hex HEX]  a clear run's tenant, again; it must be the
                                           run's own (§14.2)
              abandon RUN_ID               mark a running run abandoned, releasing its table

              limits (encrypt, rotate, reindex, clear, resume): [--batch-size N] [--batch-seconds S]
                  [--rows-per-second R] [--max-failures N]
              limits (verify): [--batch-size N] [--rows-per-second R]

              --setup CLASS                a class implementing dev.fieldseal.hibernate.BackfillSetup,
                                           with a public no-argument constructor (docs/29 §11.3)""";

    /** What a test replaces. */
    record Env(Consumer<String> out, Consumer<String> err, BackfillLimits.Clock clock,
            BackfillLimits.Sleep sleep, BackfillLimits.Hooks hooks) {

        static Env system() {
            PrintStream o = new PrintStream(System.out, true, StandardCharsets.UTF_8);
            PrintStream e = new PrintStream(System.err, true, StandardCharsets.UTF_8);
            return new Env(o::println, e::println, BackfillLimits.Clock.MONOTONIC,
                    BackfillLimits.Sleep.REAL, BackfillLimits.Hooks.NONE);
        }
    }

    /** The command line: exits 0, 1 for a refusal or a stop, 2 for a usage error. */
    public static void main(String[] args) {
        System.exit(run(args, null, Env.system()));
    }

    /**
     * The library entry: runs {@code args} (the arguments after the program name) with {@code
     * setup}, or, when it is null, with the class {@code --setup} names. Returns the exit status:
     * 0, 1 for a refusal or a stop, 2 for a usage error.
     */
    public static int run(String[] args, BackfillSetup setup) {
        return run(args, setup, Env.system());
    }

    static int run(String[] args, BackfillSetup setup, Env env) {
        Parsed parsed;
        try {
            parsed = Parsed.of(args);
        } catch (UsageError e) {
            env.err().accept(PROGRAM + ": " + e.getMessage());
            env.err().accept(USAGE);
            return 2;
        }
        if (parsed == null) {
            env.out().accept(USAGE);
            return 0;
        }
        if (setup != null && parsed.setup != null) {
            env.err().accept(PROGRAM + ": --setup is not taken when the caller gives the setup");
            return 2;
        }
        if (setup == null && parsed.setup == null) {
            env.err().accept(PROGRAM + ": --setup CLASS is required");
            env.err().accept(USAGE);
            return 2;
        }
        try {
            return dispatch(parsed, setup != null ? setup : loadSetup(parsed.setup), env);
        } catch (BackfillError e) {
            env.err().accept("error: " + e.getMessage());
            return 1;
        } catch (BackfillDbError e) {
            env.err().accept("error: " + e.getMessage() + ". Nothing was left half done: the "
                    + "transaction rolled back.");
            return 1;
        } catch (JDBCException e) {
            // Its message can quote a value (PROCEDURE §9 item 5): the SQLState only.
            env.err().accept("error: database error, SQLState " + e.getSQLState()
                    + ". Nothing was left half done: the transaction rolled back.");
            return 1;
        }
    }

    // --- the command line --------------------------------------------------------------------

    private static final class UsageError extends Exception {
        private static final long serialVersionUID = 1L;

        UsageError(String message) {
            super(message, null, false, false);
        }
    }

    private static final List<String> BUILT = List.of("init", "encrypt", "rotate", "reindex",
            "clear", "verify", "resume", "abandon");
    /** The subcommands that take an ENTITY. */
    private static final List<String> ON_ENTITY = List.of("encrypt", "rotate", "reindex", "clear",
            "verify");
    private static final List<String> LIMITS = List.of("--batch-size", "--batch-seconds",
            "--rows-per-second", "--max-failures");
    private static final List<String> FLAGS = List.of("--acknowledge-preexisting-backups",
            "--acknowledge-in-place-conversion");
    private static final List<String> CLEAR_FLAGS = List.of("--acknowledge-lookups-end",
            "--check", "--all-rows");

    private static List<String> optionsOf(String command) {
        return switch (command) {
            case "encrypt" -> {
                List<String> o = new ArrayList<>(List.of("--columns", "--source", "--in-place",
                        "--tenant"));
                o.addAll(LIMITS);
                yield o;
            }
            case "reindex" -> {
                List<String> o = new ArrayList<>(List.of("--target", "--tenant", "--sample"));
                o.addAll(LIMITS);
                yield o;
            }
            case "rotate" -> {
                List<String> o = new ArrayList<>(List.of("--columns", "--tenant"));
                o.addAll(LIMITS);
                yield o;
            }
            case "clear" -> {
                List<String> o = new ArrayList<>(List.of("--columns", "--tenant", "--scope",
                        "--scope-hex"));
                o.addAll(LIMITS);
                yield o;
            }
            case "verify" -> List.of("--columns", "--source", "--in-place", "--tenant", "--sample",
                    "--gate", "--batch-size", "--rows-per-second");
            case "resume" -> {
                List<String> o = new ArrayList<>(LIMITS);
                o.addAll(List.of("--scope", "--scope-hex"));
                yield o;
            }
            default -> List.of();
        };
    }

    static final class Parsed {
        String command;
        String setup;
        final List<String> positionals = new ArrayList<>();
        final Map<String, List<String>> values = new LinkedHashMap<>();
        final List<String> flags = new ArrayList<>();

        /** Null for {@code --help}. */
        static Parsed of(String[] argv) throws UsageError {
            Parsed p = new Parsed();
            List<String> args = new ArrayList<>(List.of(argv));
            for (int i = 0; i < args.size();) {
                String a = args.get(i);
                if (a.equals("--setup")) {
                    if (i + 1 >= args.size()) {
                        throw new UsageError("--setup takes a class name");
                    }
                    p.setup = args.get(i + 1);
                    args.subList(i, i + 2).clear();
                } else if (a.startsWith("--setup=")) {
                    p.setup = a.substring("--setup=".length());
                    args.remove(i);
                } else {
                    i++;
                }
            }
            if (args.isEmpty() || args.get(0).equals("--help") || args.get(0).equals("-h")) {
                return null;
            }
            p.command = args.get(0);
            if (!BUILT.contains(p.command)) {
                throw new UsageError("unknown subcommand \"" + p.command + "\"");
            }
            List<String> options = optionsOf(p.command);
            for (int i = 1; i < args.size(); i++) {
                String a = args.get(i);
                if (a.equals("--help") || a.equals("-h")) {
                    return null;
                }
                if (!a.startsWith("--")) {
                    p.positionals.add(a);
                    continue;
                }
                String name = a.contains("=") ? a.substring(0, a.indexOf('=')) : a;
                if ((p.command.equals("encrypt") && FLAGS.contains(name))
                        || (p.command.equals("reindex") && name.equals("--check"))
                        || (p.command.equals("clear") && CLEAR_FLAGS.contains(name))) {
                    if (a.contains("=")) {
                        throw new UsageError(name + " takes no value");
                    }
                    p.flags.add(name);
                    continue;
                }
                if (!options.contains(name)) {
                    throw new UsageError("unknown option " + name + " for " + p.command);
                }
                String value;
                if (a.contains("=")) {
                    value = a.substring(a.indexOf('=') + 1);
                } else if (i + 1 < args.size()) {
                    value = args.get(++i);
                } else {
                    throw new UsageError(name + " takes a value");
                }
                p.values.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
            int wanted = p.command.equals("init") ? 0 : 1;
            if (p.positionals.size() != wanted) {
                String what = ON_ENTITY.contains(p.command) ? "an ENTITY" : "a RUN_ID";
                throw new UsageError(wanted == 0 ? p.command + " takes no argument"
                        : p.command + " takes " + what);
            }
            for (String single : List.of("--columns", "--tenant", "--sample", "--gate", "--scope",
                    "--scope-hex", "--batch-size", "--batch-seconds", "--rows-per-second",
                    "--max-failures")) {
                if (p.values.getOrDefault(single, List.of()).size() > 1) {
                    throw new UsageError(single + " is given more than once");
                }
            }
            return p;
        }

        String one(String name) {
            List<String> v = values.get(name);
            return v == null ? null : v.get(0);
        }

        List<String> all(String name) {
            return values.getOrDefault(name, List.of());
        }

        List<String> commaList(String name) {
            List<String> out = new ArrayList<>();
            for (String v : all(name)) {
                for (String part : v.split(",", -1)) {
                    if (!part.isEmpty()) {
                        out.add(part);
                    }
                }
            }
            return out;
        }
    }

    private static long wholeNumber(String name, String v) {
        try {
            return Long.parseLong(v.trim());
        } catch (NumberFormatException e) {
            throw new BackfillError(name + " takes a whole number, not '" + v + "'");
        }
    }

    private static double number(String name, String v) {
        try {
            return Double.parseDouble(v.trim());
        } catch (NumberFormatException e) {
            throw new BackfillError(name + " takes a number, not '" + v + "'");
        }
    }

    static BackfillLimits limitsOf(Parsed p) {
        BackfillLimits d = BackfillLimits.DEFAULT;
        String bs = p.one("--batch-size");
        String sec = p.one("--batch-seconds");
        String rps = p.one("--rows-per-second");
        String mf = p.one("--max-failures");
        return new BackfillLimits(bs == null ? d.batchSize() : wholeNumber("--batch-size", bs),
                rps == null ? d.rowsPerSecond() : number("--rows-per-second", rps),
                mf == null ? d.maxFailures() : wholeNumber("--max-failures", mf),
                sec == null ? d.batchSeconds() : number("--batch-seconds", sec));
    }

    private static Map<String, String> sourcesOf(List<String> items) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String item : items) {
            int at = item.indexOf('=');
            String target = at < 0 ? "" : item.substring(0, at);
            String legacy = at < 0 ? "" : item.substring(at + 1);
            if (target.isEmpty() || legacy.isEmpty()) {
                throw new BackfillError("--source takes ATTRIBUTE=LEGACY_ATTRIBUTE, not \"" + item
                        + "\".");
            }
            if (out.containsKey(target)) {
                throw new BackfillError("--source names " + target + " twice; name each "
                        + "attribute's legacy attribute once.");
            }
            out.put(target, legacy);
        }
        return out;
    }

    private static List<String[]> targetsOf(List<String> items) {
        List<String[]> out = new ArrayList<>();
        for (String item : items) {
            int at = item.indexOf('=');
            String field = at < 0 ? "" : item.substring(0, at);
            String indexId = at < 0 ? "" : item.substring(at + 1);
            if (field.isEmpty() || indexId.isEmpty()) {
                throw new BackfillError("--target takes ATTRIBUTE=INDEX_ID, not \"" + item + "\".");
            }
            out.add(new String[] {field, indexId});
        }
        return out;
    }

    // --- the setup and the session factory (docs/29 §11.3) -----------------------------------

    static BackfillSetup loadSetup(String name) {
        Class<?> c;
        try {
            ClassLoader loader = Thread.currentThread().getContextClassLoader();
            c = Class.forName(name, true, loader != null ? loader
                    : FieldsealBackfill.class.getClassLoader());
        } catch (ClassNotFoundException | LinkageError e) {
            throw new BackfillError("--setup " + name + ": no such class on the class path.");
        }
        if (!BackfillSetup.class.isAssignableFrom(c)) {
            throw new BackfillError("--setup " + name + " does not implement "
                    + BackfillSetup.class.getName() + " (docs/29 §11.3).");
        }
        try {
            return (BackfillSetup) c.getConstructor().newInstance();
        } catch (NoSuchMethodException | IllegalAccessException | InstantiationException e) {
            throw new BackfillError("--setup " + name + " needs a public no-argument constructor "
                    + "(docs/29 §11.3).");
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException r) {
                throw r;
            }
            throw new IllegalStateException(cause);
        }
    }

    static final String HBM2DDL = "hibernate.hbm2ddl.auto";
    static final String DATABASE_ACTION = "jakarta.persistence.schema-generation.database.action";
    static final String DATABASE_ACTION_SUFFIX = "schema-generation.database.action";
    static final List<String> MULTI_TENANT_KEYS = List.of("hibernate.multi_tenant_connection_provider",
            "hibernate.multi_tenant.schema_mapper", "hibernate.multi_tenant.credentials_mapper");
    static final List<String> PRINTED = List.of("hibernate.jdbc.time_zone",
            "hibernate.type.preferred_instant_jdbc_type", "hibernate.timezone.default_storage");

    /** The built factory, its settings as used, and the lines §9 item 3 adds at start. */
    record Built(SessionFactoryImplementor factory, Map<String, Object> settings,
            List<String> lines, BackfillDb db, FieldsealRuntime runtime) implements AutoCloseable {
        @Override
        public void close() {
            factory.close();
        }
    }

    /**
     * Checks the settings, sets the schema actions to {@code none}, builds the factory, and
     * checks it (docs/29 §11.3). Nothing is built while a setting is refused.
     */
    static Built build(BackfillSetup setup, BackfillSetup.Job job) {
        BackfillSetup.Bootstrap b = setup.configure(job);
        if (b == null) {
            throw new BackfillError("the setup returned no Bootstrap for " + job + ".");
        }
        Map<String, Object> settings = new LinkedHashMap<>(b.settings());
        List<String> lines = new ArrayList<>();
        List<String> keys = new ArrayList<>(settings.keySet());
        for (String key : keys) {
            if (!key.equals(HBM2DDL) && !key.endsWith(DATABASE_ACTION_SUFFIX)) {
                continue;
            }
            Object v = settings.get(key);
            String action = v == null ? "none" : String.valueOf(v).trim().toLowerCase(Locale.ROOT);
            if (action.isEmpty() || action.equals("none")) {
                continue;
            }
            if (action.equals("validate")) {
                settings.put(key, "none");
                lines.add("override: " + key + " was validate, set to none for this run: the "
                        + "frontend runs no schema action, and checks the columns it needs itself "
                        + "(docs/29 §11.3)");
                continue;
            }
            throw new BackfillError("the settings set " + key + " to " + action + ", a schema "
                    + "action that writes DDL when the session factory is built. The backfill "
                    + "leaves all DDL on the application's tables to the deployment (PROCEDURE §1): "
                    + "set it to none in the setup (docs/29 §11.3). Nothing was built.");
        }
        settings.put(HBM2DDL, "none");
        settings.put(DATABASE_ACTION, "none");
        for (String key : MULTI_TENANT_KEYS) {
            if (settings.get(key) != null) {
                throw new BackfillError("the settings name " + key + ", which chooses the tenant "
                        + "by connection, schema or credentials, not by a column of the row. "
                        + "PROCEDURE §5.5 takes a tenant from a column of the row only (docs/29 "
                        + "§11.8). Nothing was built.");
            }
        }
        for (String key : PRINTED) {
            Object v = settings.get(key);
            lines.add("setting: " + key + " = " + (v == null ? "(not set)" : String.valueOf(v)));
        }
        lines.add("setting: JVM default time zone = " + ZoneId.systemDefault());

        SessionFactoryImplementor factory;
        StandardServiceRegistry ssr = new StandardServiceRegistryBuilder().applySettings(settings)
                .build();
        try {
            MetadataSources sources = new MetadataSources(ssr);
            for (Class<?> c : b.entities()) {
                sources.addAnnotatedClass(c);
            }
            SessionFactory f = sources.buildMetadata().buildSessionFactory();
            factory = (SessionFactoryImplementor) f;
        } catch (FieldsealHibernateException e) {
            StandardServiceRegistryBuilder.destroy(ssr);
            throw new BackfillError(e.getMessage());
        } catch (RuntimeException e) {
            StandardServiceRegistryBuilder.destroy(ssr);
            FieldsealHibernateException f = causeOf(e, FieldsealHibernateException.class);
            if (f != null) {
                throw new BackfillError(f.getMessage());
            }
            throw e;
        }
        try {
            SessionFactoryOptions o = factory.getSessionFactoryOptions();
            if (o.isMultiTenancyEnabled() || o.getTenantSchemaMapper() != null
                    || o.getTenantCredentialsMapper() != null) {
                throw new BackfillError("the session factory chooses the tenant by connection, "
                        + "schema or credentials (a multi-tenant connection provider, schema mapper "
                        + "or credentials mapper, from the settings or the bean container), not by "
                        + "a column of the row. PROCEDURE §5.5 takes a tenant from a column of the "
                        + "row only (docs/29 §11.3).");
            }
            Dialect dialect = factory.getJdbcServices().getDialect();
            boolean postgres = dialect instanceof PostgreSQLDialect;
            if (!postgres && !(dialect instanceof H2Dialect)) {
                throw new BackfillError("the dialect is " + dialect.getClass().getSimpleName()
                        + ". This frontend runs on H2 and Postgres only (docs/29 §11.6).");
            }
            FieldsealRuntime runtime;
            try {
                runtime = FieldsealHibernate.runtime(factory);
            } catch (FieldsealConfigurationException e) {
                throw new BackfillError(e.getMessage());
            }
            BackfillDb db = new BackfillDb(factory, b.sessionTenant(), postgres);
            return new Built(factory, settings, lines, db, runtime);
        } catch (RuntimeException e) {
            factory.close();
            throw e;
        }
    }

    private static <X extends Throwable> X causeOf(Throwable t, Class<X> type) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (type.isInstance(c)) {
                return type.cast(c);
            }
        }
        return null;
    }

    // --- the subcommands ---------------------------------------------------------------------

    private static int dispatch(Parsed p, BackfillSetup setup, Env env) {
        BackfillSetup.Job job = switch (p.command) {
            case "rotate" -> BackfillSetup.Job.ROTATE;
            case "reindex" -> BackfillSetup.Job.REINDEX;
            case "clear" -> BackfillSetup.Job.CLEAR;
            case "verify" -> BackfillSetup.Job.VERIFY;
            default -> BackfillSetup.Job.ENCRYPT;
        };
        try (Built built = build(setup, job)) {
            return switch (p.command) {
                case "init" -> init(built, env);
                case "abandon" -> abandon(built, p.positionals.get(0), env);
                case "encrypt" -> encrypt(built, p, env);
                case "rotate" -> rotate(built, p, env);
                case "reindex" -> reindex(built, p, env);
                case "clear" -> clear(built, p, env);
                case "verify" -> verify(built, p, env);
                case "resume" -> resume(built, setup, p, env);
                default -> throw new IllegalStateException(p.command);
            };
        }
    }

    private static int init(Built b, Env env) {
        List<String> created = BackfillState.init(b.db());
        BackfillState.requireTables(b.db());
        env.out().accept(created.isEmpty() ? "All three state tables already exist."
                : "Created " + String.join(", ", created) + ".");
        return 0;
    }

    private static int abandon(Built b, String runId, Env env) {
        BackfillState.requireTables(b.db());
        if (!b.db().inTransaction((c, s) -> BackfillState.abandon(c, runId))) {
            throw new BackfillError("no running run " + runId + " in this database.");
        }
        env.out().accept("run " + runId + " is abandoned. The rows it converted stay converted, "
                + "and the index values it wrote stay written; a new run skips them and does not "
                + "re-derive them, so a new run is refused if its index declarations or tenant "
                + "column differ from this run's (PROCEDURE §4).");
        return 0;
    }

    private static BackfillPlan.Context context(Built b) {
        return new BackfillPlan.Context(b.factory(), b.runtime(), b.db(), b.settings());
    }

    private static boolean hasRows(BackfillDb db, String table) {
        return db.inTransaction((c, s) -> {
            try (PreparedStatement ps = c.prepareStatement("SELECT 1 FROM " + table
                    + " FETCH FIRST 1 ROWS ONLY"); ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        });
    }

    private static int encrypt(Built b, Parsed p, Env env) {
        List<String> columns = p.values.containsKey("--columns") ? p.commaList("--columns") : null;
        Map<String, String> sources = sourcesOf(p.all("--source"));
        List<String> inPlace = p.commaList("--in-place");
        BackfillLimits limits = limitsOf(p);
        BackfillPlan plan = BackfillPlan.build(context(b), new BackfillPlan.Input(
                p.positionals.get(0), columns, sources, inPlace, p.one("--tenant"), null));
        BackfillState.requireTables(b.db());
        if (hasRows(b.db(), plan.table)) {
            List<String> missing = new ArrayList<>();
            if (!p.flags.contains("--acknowledge-preexisting-backups")) {
                env.out().accept(BackfillReport.PREEXISTING_BACKUPS);
                missing.add("--acknowledge-preexisting-backups");
            }
            List<String> concerned = inPlaceConversionColumns(b.db(), plan);
            if (!concerned.isEmpty() && !p.flags.contains("--acknowledge-in-place-conversion")) {
                env.out().accept(BackfillReport.IN_PLACE_CONVERSION);
                for (String name : concerned) {
                    env.out().accept("  " + plan.entityName + "." + name);
                }
                missing.add("--acknowledge-in-place-conversion");
            }
            if (!missing.isEmpty()) {
                throw new BackfillError("refused: the table holds rows and " + String.join(" and ",
                        missing) + " " + (missing.size() == 1 ? "was" : "were") + " not given. "
                        + "Nothing was written.");
            }
        }
        BackfillState.Run run = BackfillStart.newRun(b.db(), plan, env.out(), env.hooks());
        return drive(b, plan, run, limits, false, env);
    }

    private static int reindex(Built b, Parsed p, Env env) {
        boolean check = p.flags.contains("--check");
        String given = p.one("--sample");
        if (given != null && !check) {
            // Without --check this is a writing run: refuse rather than ignore the option and write.
            throw new BackfillError("--sample is an option of the sample check: add --check to run "
                    + "it, or drop --sample to run reindex. Nothing was written.");
        }
        BackfillLimits limits = limitsOf(p);
        BackfillPlan plan = BackfillPlan.build(context(b), new BackfillPlan.Input(
                p.positionals.get(0), null, Map.of(), List.of(), p.one("--tenant"), null,
                "reindex", targetsOf(p.all("--target")), check));
        if (check) {
            // Decimal digits only: parseInt alone would take "+7".
            if (given != null && !given.matches("[0-9]+")) {
                throw new BackfillError("--sample must be a whole number of rows, at least 1 "
                        + "(PROCEDURE §13.5); got '" + given + "'.");
            }
            int n;
            try {
                n = given == null ? BackfillSample.DEFAULT_N : Integer.parseInt(given);
            } catch (NumberFormatException e) {
                throw new BackfillError("--sample must be a whole number of rows, at most "
                        + Integer.MAX_VALUE + " (PROCEDURE §13.5); got '" + given + "'.");
            }
            BackfillSample.Result result = BackfillSample.run(b.db(), plan, n, limits,
                    env.clock(), env.sleep(), BackfillSample.defaultRandom());
            BackfillSample.lines(result).forEach(env.out());
            // A non-zero exit, so a script gating the switch on this check stops (PROCEDURE
            // §13.4's SHOULD, §13.5).
            String verdict = BackfillSample.verdict(result);
            if (verdict != null) {
                throw new BackfillError(verdict);
            }
            return 0;
        }
        BackfillState.requireTables(b.db());
        BackfillState.Run run = BackfillStart.newRun(b.db(), plan, env.out(), env.hooks());
        return drive(b, plan, run, limits, false, env);
    }

    private static int rotate(Built b, Parsed p, Env env) {
        List<String> columns = p.values.containsKey("--columns") ? p.commaList("--columns") : null;
        BackfillLimits limits = limitsOf(p);
        BackfillPlan plan = BackfillPlan.build(context(b), new BackfillPlan.Input(
                p.positionals.get(0), columns, Map.of(), List.of(), p.one("--tenant"), null,
                "rotate", List.of(), false));
        BackfillState.requireTables(b.db());
        BackfillState.Run run = BackfillStart.newRun(b.db(), plan, env.out(), env.hooks());
        return drive(b, plan, run, limits, false, env);
    }

    private static int clear(Built b, Parsed p, Env env) {
        boolean check = p.flags.contains("--check");
        String scope = p.one("--scope");
        String scopeHex = p.one("--scope-hex");
        if (scope != null && scopeHex != null) {
            throw new BackfillError("--scope and --scope-hex name the same tenant two ways: give "
                    + "one.");
        }
        List<String> columns = p.values.containsKey("--columns") ? p.commaList("--columns") : null;
        BackfillLimits limits = limitsOf(p);
        BackfillPlan plan = BackfillPlan.build(context(b), new BackfillPlan.Input(
                p.positionals.get(0), columns, Map.of(), List.of(), p.one("--tenant"), null,
                "clear", List.of(), check, new BackfillPlan.ScopeArg(scope, scopeHex,
                        p.flags.contains("--all-rows"))));
        if (check) {
            BackfillClearCheck.Result result = BackfillClearCheck.run(b.db(), plan, limits,
                    env.clock(), env.sleep());
            BackfillClearCheck.lines(result).forEach(env.out());
            // A non-zero exit, so a script gating the shred on this check stops (PROCEDURE §14.5).
            if (!result.atGate()) {
                throw new BackfillError("the clear check found the scope not at the gate.");
            }
            return 0;
        }
        // §9 text 8: before every new clear run, the table empty or not.
        if (!p.flags.contains("--acknowledge-lookups-end")) {
            env.out().accept(BackfillReport.CLEAR_START);
            throw new BackfillError("refused: --acknowledge-lookups-end was not given. Nothing was "
                    + "written.");
        }
        BackfillState.requireTables(b.db());
        plan = env.hooks().planned(plan);
        BackfillState.Run run = BackfillStart.newRun(b.db(), plan, env.out(), env.hooks());
        return drive(b, plan, run, limits, false, env);
    }

    private static int verify(Built b, Parsed p, Env env) {
        String gate = p.one("--gate");
        if (gate != null && !gate.equals("strict")) {
            throw new BackfillError("--gate takes `strict`, not '" + gate + "' (PROCEDURE §8). "
                    + "Nothing was read.");
        }
        // Decimal digits only: parseInt alone would take "+7". An explicit 0 is refused, never
        // replaced with the default (§8).
        String given = p.one("--sample");
        if (given != null && !given.matches("[0-9]+")) {
            throw new BackfillError("--sample must be a whole number of rows, at least 1 "
                    + "(PROCEDURE §8); got '" + given + "'.");
        }
        int n;
        try {
            n = given == null ? BackfillVerify.DEFAULT_N : Integer.parseInt(given);
        } catch (NumberFormatException e) {
            throw new BackfillError("--sample must be a whole number of rows, at most "
                    + Integer.MAX_VALUE + " (PROCEDURE §8); got '" + given + "'.");
        }
        if (n < 1) {
            throw new BackfillError("--sample must be at least 1 (PROCEDURE §8).");
        }
        BackfillLimits limits = limitsOf(p);
        List<String> columns = p.values.containsKey("--columns") ? p.commaList("--columns") : null;
        List<String> inPlace = p.commaList("--in-place");
        BackfillPlan.Context ctx = context(b);
        BackfillPlan plan = BackfillPlan.build(ctx, new BackfillPlan.Input(p.positionals.get(0),
                columns, sourcesOf(p.all("--source")), inPlace, p.one("--tenant"), null, "verify",
                List.of(), false));
        b.lines().forEach(env.out());
        plan.legacyWarnings().forEach(env.out());
        BackfillVerify.Result result = BackfillVerify.run(b.db(), plan, inPlace, n, limits,
                env.clock(), env.sleep(), BackfillSample.defaultRandom(),
                column -> BackfillPlan.attributeOf(ctx, plan.entityName, column),
                env.hooks()::afterVerifyPass);
        BackfillVerify.lines(result).forEach(env.out());
        String verdict = BackfillVerify.verdict(result, gate != null);
        if (verdict != null) {
            throw new BackfillError(verdict);
        }
        return 0;
    }

    /**
     * PROCEDURE §6.1, §9 item 6: the in-place columns whose type conversion can rewrite a value
     * without an error. On Postgres, every in-place column: {@code USING col::bytea} decodes
     * backslash escapes (#252). On H2, none (docs/29 §11.6).
     */
    static List<String> inPlaceConversionColumns(BackfillDb db, BackfillPlan plan) {
        if (!db.postgres) {
            return List.of();
        }
        return plan.targets.stream().filter(t -> t.source() == null)
                .map(t -> t.spec().attribute).toList();
    }

    private static int resume(Built b, BackfillSetup setup, Parsed p, Env env) {
        BackfillLimits limits = limitsOf(p);
        BackfillState.requireTables(b.db());
        String runId = p.positionals.get(0);
        BackfillState.Run run = b.db().inTransaction((c, s) -> BackfillState.loadRun(c, runId));
        if (run == null) {
            throw new BackfillError("no run " + runId + " in this database.");
        }
        if (!run.status().equals("running")) {
            throw new BackfillError("run " + run.runId() + " is `" + run.status() + "`, not "
                    + "`running`. Start a new run instead.");
        }
        String scope = p.one("--scope");
        String scopeHex = p.one("--scope-hex");
        if (scope != null && scopeHex != null) {
            throw new BackfillError("--scope and --scope-hex name the same tenant two ways: give "
                    + "one.");
        }
        BackfillSetup.Job own = switch (run.job()) {
            case "rotate" -> BackfillSetup.Job.ROTATE;
            case "reindex" -> BackfillSetup.Job.REINDEX;
            case "clear" -> BackfillSetup.Job.CLEAR;
            default -> null;
        };
        if (own != null) {
            // The run's own job's client and factory (docs/29 §11.3): the setup may configure
            // each job apart from ENCRYPT.
            try (Built built = build(setup, own)) {
                BackfillPlan plan = BackfillPlan.forRun(context(built), run, scope, scopeHex);
                return drive(built, plan, run, limits, true, env);
            }
        }
        BackfillPlan plan = BackfillPlan.forRun(context(b), run, scope, scopeHex);
        return drive(b, plan, run, limits, true, env);
    }

    private static int drive(Built b, BackfillPlan plan, BackfillState.Run run,
            BackfillLimits limits, boolean resumed, Env env) {
        List<String> extra = new ArrayList<>(b.lines());
        if (plan.tenantIdAttribute != null) {
            extra.add("@TenantId: " + plan.entityName + "." + plan.tenantIdAttribute + ", which "
                    + "Hibernate fills from the session's tenant identifier. This run takes each "
                    + "row's tenant from " + (plan.tenant == null ? "no column (no column of the "
                    + "run is tenant-bound)" : "the column " + plan.tenant.column()) + " (PROCEDURE "
                    + "§5.5).");
        }
        if (plan.prefilterLine() != null) {
            extra.add(plan.prefilterLine());
        }
        extra.addAll(plan.legacyWarnings());
        BackfillRunner runner = new BackfillRunner(b.db(), plan, run, limits, resumed,
                env.clock(), env.sleep(), env.hooks());
        BackfillReport.startLines(run, resumed, limits, extra).forEach(env.out());
        BackfillRunner.Outcome outcome = runner.run();
        BackfillReport.finalLines(outcome).forEach(env.out());
        if (outcome.stoppedByMaxFailures()) {
            throw new BackfillError("run " + run.runId() + " stopped at --max-failures and is "
                    + "still `running`.");
        }
        return 0;
    }
}
