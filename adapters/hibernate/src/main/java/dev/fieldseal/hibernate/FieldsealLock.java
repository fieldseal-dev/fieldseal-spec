package dev.fieldseal.hibernate;

import jakarta.persistence.PersistenceException;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import org.hibernate.boot.Metadata;
import org.hibernate.boot.MetadataSources;
import org.hibernate.boot.registry.StandardServiceRegistry;
import org.hibernate.boot.registry.StandardServiceRegistryBuilder;
import org.hibernate.cfg.JdbcSettings;

/**
 * Writes the declaration lockfile: what the stored values are written under (docs/29 §12).
 *
 * <p>{@code java -cp "<the application's class path>" dev.fieldseal.hibernate.FieldsealLock
 * --setup com.acme.AcmeBackfill --lockfile src/main/resources/fieldseal.lock.json}, or {@link
 * #run(String[], BackfillSetup)} from the application's own {@code main}. The setup is the
 * backfill's ({@link BackfillSetup}), asked for {@link BackfillSetup.Job#ENCRYPT}; for this
 * command it lists <em>every</em> entity with an encrypted attribute.
 *
 * <p>The command compares the entities' declarations with the lock exactly as the session factory
 * does when it starts, and rewrites the lock only when nothing is refused: entries added, entries
 * whose column or table is gone dropped, and an index removed over a source that is still
 * encrypted recorded as removed (#579). {@code --check} compares and writes nothing, for CI.
 *
 * <p>It builds the mapping only: no session factory, no client, no key, and no schema action. It
 * connects to the database only where Hibernate has no other way to learn its dialect.
 *
 * <p>Exit status: 0 when the lock holds the declarations; 1 when they are refused, or {@code
 * --check} finds the lock out of date; 2 when the command line or the setup cannot be used.
 */
public final class FieldsealLock {
    private FieldsealLock() {}

    static final String USAGE = """
            usage: java dev.fieldseal.hibernate.FieldsealLock --setup CLASS --lockfile PATH [--check]

              --setup CLASS      a class implementing dev.fieldseal.hibernate.BackfillSetup, with a
                                 public no-argument constructor, that lists every entity with an
                                 encrypted attribute
              --lockfile PATH    the lockfile, committed with the application's sources
              --check            write nothing; exit 1 if the lock is out of date""";

    /** The command line or the setup cannot be used: exit status 2. */
    private static final class Unusable extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Unusable(String message) {
            super(message, null, false, false);
        }
    }

    private record Args(String setup, Path lockfile, boolean check) {

        /** Null for {@code --help}. */
        static Args of(String[] argv) {
            Map<String, String> values = new LinkedHashMap<>();
            boolean check = false;
            for (int i = 0; i < argv.length; i++) {
                String a = argv[i];
                int eq = a.indexOf('=');
                String name = eq < 0 ? a : a.substring(0, eq);
                if (a.equals("--help") || a.equals("-h")) {
                    return null;
                } else if (a.equals("--check")) {
                    check = true;
                } else if (name.equals("--setup") || name.equals("--lockfile")) {
                    if (eq < 0 && i + 1 == argv.length) {
                        throw new Unusable(name + " takes a value\n" + USAGE);
                    }
                    if (values.put(name, eq < 0 ? argv[++i] : a.substring(eq + 1)) != null) {
                        throw new Unusable(name + " is given more than once");
                    }
                } else {
                    throw new Unusable("unknown argument " + a + "\n" + USAGE);
                }
            }
            String lockfile = values.getOrDefault("--lockfile", "");
            if (lockfile.isEmpty()) {
                throw new Unusable("--lockfile PATH is required\n" + USAGE);
            }
            if (lockfile.startsWith("classpath:")) {
                throw new Unusable("--lockfile takes the path of the file in your sources, not "
                        + "the resource the session factory reads: src/main/resources/"
                        + "fieldseal.lock.json for classpath:fieldseal.lock.json");
            }
            try {
                return new Args(values.get("--setup"), Path.of(lockfile), check);
            } catch (InvalidPathException e) {
                throw new Unusable("--lockfile " + lockfile + " is not a path");
            }
        }
    }

    /** The command line. */
    public static void main(String[] args) {
        System.exit(run(args, null));
    }

    /**
     * The library entry: runs {@code args} (the arguments after the program name) with {@code
     * setup}, or, when it is null, with the class {@code --setup} names. Returns the exit status.
     */
    public static int run(String[] args, BackfillSetup setup) {
        return run(args, setup, new PrintStream(System.err, true, StandardCharsets.UTF_8)::println);
    }

    static int run(String[] argv, BackfillSetup setup, Consumer<String> say) {
        try {
            Args args = Args.of(argv);
            if (args == null) {
                say.accept(USAGE);
                return 0;
            }
            if ((setup == null) == (args.setup() == null)) {
                throw new Unusable(setup == null ? "--setup CLASS is required\n" + USAGE
                        : "--setup is not taken when the caller gives the setup");
            }
            return run(args, setup == null ? FieldsealBackfill.loadSetup(args.setup()) : setup, say);
        } catch (Unusable | BackfillError e) {
            say.accept("error: " + e.getMessage());
            return 2;
        } catch (FieldsealConfigurationException e) {
            say.accept("error: " + e.getMessage());
            return 1;
        }
    }

    private static int run(Args args, BackfillSetup setup, Consumer<String> say) {
        Path path = args.lockfile();
        Class<?> named = setup.getClass();
        if (named.isHidden() || named.isSynthetic() || named.isAnonymousClass()) {
            // A lambda's or an anonymous class's name is the compiler's and can change by itself.
            throw new Unusable("the lockfile records the class of its setup, and "
                    + named.getName() + " is not a named class. Give the setup a class of its own");
        }
        String owner = named.getName();
        DeclarationLock.Declared now = declared(setup);

        DeclarationLock held = LockFile.read(path);
        if (held != null) {
            if (!held.setup().equals(owner)) {
                throw new FieldsealConfigurationException("the lockfile " + path + " belongs to "
                        + held.setup() + ", and this command is for " + owner + ". Two setups "
                        + "sharing one lockfile would each erase the other's baseline. Give this "
                        + "one its own lockfile; if the class was renamed, change \"setup\" in the "
                        + "lockfile to " + LockFile.quote(owner));
            }
            List<DeclarationLock.Change> changes = held.compare(now).changes();
            if (!changes.isEmpty()) {
                throw new FieldsealConfigurationException(DeclarationLock.refusal(changes,
                        path.toString()) + "\n\nThe lockfile was not written.");
            }
            if (!held.tables().isEmpty() && now.tables().isEmpty()) {
                throw new FieldsealConfigurationException("the entities of " + owner + " have no "
                        + "encrypted attribute, and the lockfile " + path + " holds some. Most "
                        + "often the setup does not list the entity, and rewriting the lock would "
                        + "erase the baseline. List every entity; if they are really gone, delete "
                        + "the lockfile and run this again");
            }
        }
        DeclarationLock next = held == null ? new DeclarationLock(owner, new TreeMap<>(now.tables()))
                : held.next(now);
        if (next.equals(held)) {
            say.accept(path + " is up to date");
            return 0;
        }
        List<String> lines = new ArrayList<>();
        if (held != null) {
            DeclarationLock.differences(held, next).forEach(d -> lines.add("\n  " + d));
        }
        if (args.check()) {
            say.accept(path + (held == null ? " does not exist" : " is out of date") + ". Run `java "
                    + FieldsealLock.class.getName() + " --setup " + owner + " --lockfile " + path
                    + "` and commit it" + String.join("", lines));
            return 1;
        }
        try {
            LockFile.write(path, next);
        } catch (IOException e) {
            throw new FieldsealConfigurationException("the lockfile " + path + " cannot be written "
                    + "(" + e.getClass().getSimpleName() + ")", e);
        }
        int columns = next.tables().values().stream().mapToInt(t -> t.columns().size()).sum();
        say.accept((held == null ? "created " : "updated ") + path + ": " + columns
                + (columns == 1 ? " column in " : " columns in ") + next.tables().size()
                + (next.tables().size() == 1 ? " table" : " tables") + ". Commit it: a column is "
                + "guarded only once its entry is committed" + String.join("", lines));
        return 0;
    }

    // ---- the mapping -------------------------------------------------------------------------

    private static DeclarationLock.Declared declared(BackfillSetup setup) {
        BackfillSetup.Bootstrap b = setup.configure(BackfillSetup.Job.ENCRYPT);
        if (b == null) {
            throw new Unusable("the setup returned no Bootstrap for "
                    + BackfillSetup.Job.ENCRYPT);
        }
        StandardServiceRegistry registry = new StandardServiceRegistryBuilder()
                .applySettings(offline(b.settings())).build();
        try {
            MetadataSources sources = new MetadataSources(registry);
            b.entities().forEach(sources::addAnnotatedClass);
            Metadata metadata = sources.buildMetadata();
            return DeclarationLock.declared(metadata, FieldsealIntegrator.plans(metadata));
        } catch (PersistenceException e) {
            throw new Unusable("the entities of " + setup.getClass().getName() + " cannot be "
                    + "mapped: " + e.getMessage());
        } finally {
            StandardServiceRegistryBuilder.destroy(registry);
        }
    }

    /**
     * The settings with Hibernate's look at the database turned off where it knows the dialect
     * without one, so that CI can run {@code --check} with no database. The lock holds names and
     * declarations, which no dialect changes. A setup that gives only a data source is asked.
     */
    private static Map<String, Object> offline(Map<String, Object> settings) {
        Map<String, Object> out = new LinkedHashMap<>(settings);
        if (blank(out.get(JdbcSettings.DIALECT))
                && blank(out.get(JdbcSettings.JAKARTA_HBM2DDL_DB_NAME))) {
            String product = null;
            for (String key : List.of(JdbcSettings.JAKARTA_JDBC_URL,
                    "hibernate.connection.url")) {
                String url = String.valueOf(out.get(key));
                product = url.startsWith("jdbc:postgresql:") ? "PostgreSQL"
                        : url.startsWith("jdbc:h2:") ? "H2" : product;
            }
            if (product == null) {
                return out;
            }
            out.put(JdbcSettings.JAKARTA_HBM2DDL_DB_NAME, product);
        }
        out.put(JdbcSettings.ALLOW_METADATA_ON_BOOT, false);
        return out;
    }

    private static boolean blank(Object v) {
        return v == null || v.toString().isBlank();
    }
}
