package dev.fieldseal.hibernate;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import org.hibernate.boot.Metadata;
import org.hibernate.boot.registry.classloading.spi.ClassLoaderService;
import org.hibernate.engine.config.spi.ConfigurationService;
import org.hibernate.engine.spi.SessionFactoryImplementor;

/**
 * FS-H012 (docs/29 §5, §12): the session factory's half of the lockfile. It compares the entities'
 * declarations with the committed lock, and writes nothing.
 */
final class LockCheck {
    private LockCheck() {}

    private static final String CLASS_PATH = "classpath:";

    static void run(Metadata metadata, Collection<FieldsealRuntime.EntityPlan> plans,
            SessionFactoryImplementor sessionFactory) {
        Object setting = sessionFactory.getServiceRegistry()
                .requireService(ConfigurationService.class).getSettings()
                .get(FieldsealSettings.LOCKFILE);
        if (setting == null) {
            if (!plans.isEmpty()) {
                System.getLogger("dev.fieldseal.hibernate").log(System.Logger.Level.WARNING,
                        NO_LOCKFILE);
            }
            return;
        }
        try {
            compare(locate(setting, sessionFactory), setting.toString(),
                    DeclarationLock.declared(metadata, plans));
        } catch (FieldsealConfigurationException e) {
            throw new FieldsealConfigurationException("FS-H012: " + e.getMessage());
        }
    }

    static final String NO_LOCKFILE = "FS-H012: " + FieldsealSettings.LOCKFILE + " is not set, so "
            + "nothing notices a changed @Encrypted or @BlindIndex declaration: after such an edit "
            + "stored values may not decrypt, and lookups may miss rows with nothing raised. Write "
            + "the lockfile with `" + command("fieldseal.lock.json") + "`, commit it, and set "
            + FieldsealSettings.LOCKFILE + " (docs/29 §12). A later release will require it";

    static String command(String lockfile) {
        return "java " + FieldsealLock.class.getName() + " --setup CLASS --lockfile " + lockfile;
    }

    private static void compare(DeclarationLock held, String where,
            DeclarationLock.Declared now) {
        DeclarationLock.Comparison found = held.compare(now);
        StringBuilder b = new StringBuilder();
        if (!found.changes().isEmpty()) {
            b.append(DeclarationLock.refusal(found.changes(), where));
        }
        String rerun = "Run `" + command("PATH") + "` on the file in your sources and commit the "
                + "result";
        if (!found.unheld().isEmpty()) {
            b.append(b.isEmpty() ? "" : "\n\n").append("The lockfile ").append(where)
                    .append(" does not hold ").append(String.join(", ", found.unheld()))
                    .append(". A column that is not in the committed lock is not guarded against a "
                    + "change. ").append(rerun).append(". The lock was written for ")
                    .append(held.setup()).append(".");
        }
        if (!found.unrecorded().isEmpty()) {
            b.append(b.isEmpty() ? "" : "\n\n").append("The lockfile ").append(where)
                    .append(" still holds the index ")
                    .append(String.join(", ", found.unrecorded()))
                    .append(", which no entity declares any more. No write derives it from now on, "
                    + "so its values go stale, and the lock has to say so, or declaring it again "
                    + "later would pass and lookups would miss rows (#579). ").append(rerun)
                    .append(".");
        }
        if (!b.isEmpty()) {
            throw new FieldsealConfigurationException(b.toString());
        }
    }

    // ---- finding the file --------------------------------------------------------------------

    private static DeclarationLock locate(Object setting, SessionFactoryImplementor sf) {
        if (!(setting instanceof String) && !(setting instanceof Path)) {
            throw new FieldsealConfigurationException(FieldsealSettings.LOCKFILE + " must be a "
                    + "String or a Path, and is a " + setting.getClass().getName());
        }
        if (setting instanceof String s && s.startsWith(CLASS_PATH)) {
            return resource(s, sf.getServiceRegistry().requireService(ClassLoaderService.class));
        }
        Path path;
        try {
            path = setting instanceof Path p ? p : Path.of((String) setting);
        } catch (InvalidPathException e) {
            throw new FieldsealConfigurationException(FieldsealSettings.LOCKFILE + " = '" + setting
                    + "' is not a path");
        }
        if (!path.isAbsolute()) {
            throw new FieldsealConfigurationException(FieldsealSettings.LOCKFILE + " = '" + setting
                    + "' is not an absolute path. It would be looked for in whatever directory the "
                    + "process was started in. Ship the lockfile with the application and name it "
                    + "as a resource, " + CLASS_PATH + "fieldseal.lock.json, or give an absolute "
                    + "path");
        }
        DeclarationLock lock = LockFile.read(path);
        if (lock == null) {
            throw missing(path.toString());
        }
        return lock;
    }

    private static DeclarationLock resource(String setting, ClassLoaderService loader) {
        String name = setting.substring(CLASS_PATH.length()).replaceFirst("^/", "");
        List<URL> found = name.isEmpty() ? List.of() : loader.locateResources(name);
        byte[] bytes = null;
        URL first = null;
        for (URL url : found) {
            byte[] next = bytes(url, setting);
            if (bytes != null && !Arrays.equals(bytes, next)) {
                // Whichever came first would win, and hide the other.
                throw new FieldsealConfigurationException("the class path has two different "
                        + "resources named " + name + ", at " + first + " and " + url + ". Give "
                        + "each application's lockfile a name of its own");
            }
            bytes = next;
            first = first == null ? url : first;
        }
        if (bytes == null) {
            throw missing(setting);
        }
        return LockFile.parse(bytes, setting);
    }

    private static byte[] bytes(URL url, String where) {
        try {
            URLConnection c = url.openConnection();
            c.setUseCaches(false);
            try (InputStream in = c.getInputStream()) {
                return in.readAllBytes();
            }
        } catch (IOException e) {
            throw LockFile.unreadable(where, e);
        }
    }

    private static FieldsealConfigurationException missing(String where) {
        return new FieldsealConfigurationException("the lockfile " + where + " does not exist. It "
                + "records what the stored values were written under, and starting without it would "
                + "compare nothing. Write it with `" + command("PATH") + "`, commit it, and ship it "
                + "with the application (docs/29 §12)");
    }
}
