package dev.fieldseal.hibernate;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What a deployment gives the backfill frontend (docs/29 §11.3): the settings and entities of
 * its session factory, per job. The frontend builds the session factory itself, after checking
 * the settings, so that no schema action runs and no tenant-per-schema or per-connection mode is
 * in force (tools/backfill/PROCEDURE.md §1, §5.5).
 *
 * <p>An implementation has a public no-argument constructor when it is named with {@code
 * --setup} on the command line; {@link FieldsealBackfill#run(String[], BackfillSetup)} takes an
 * instance.
 */
@FunctionalInterface
public interface BackfillSetup {

    /**
     * The frontend's jobs (PROCEDURE.md §1). {@code encrypt}, {@code init}, {@code resume} and
     * {@code abandon} build as {@link #ENCRYPT}, and {@code reindex} and its check as {@link
     * #REINDEX}. A resume of a {@code reindex} run builds {@link #REINDEX} for the run as well,
     * while the {@link #ENCRYPT} build stays open, so a setup that resumes a {@code reindex} run
     * must also be able to build {@link #ENCRYPT} (docs/29 §11.6).
     */
    enum Job {
        ENCRYPT, ROTATE, REINDEX, CLEAR, VERIFY
    }

    /**
     * The session factory's settings and entities, for {@code job}.
     *
     * @param settings the application's own settings, unchanged but for the Fieldseal client
     *     ({@link FieldsealSettings#apply}) and the schema actions, which must be {@code none} or
     *     {@code validate}
     * @param entities the entity classes to map; at least the one the run covers
     * @param sessionTenant the tenant identifier the frontend opens its sessions with, of the
     *     {@code @TenantId} attribute's Java type; required where an entity maps {@code @TenantId}
     *     or the settings name a tenant identifier resolver, and otherwise null. Nothing the
     *     frontend does reads it: its SQL is native and it loads no entity (docs/29 §11.6)
     */
    record Bootstrap(Map<String, Object> settings, List<Class<?>> entities, Object sessionTenant) {
        public Bootstrap {
            Objects.requireNonNull(settings, "settings");
            Objects.requireNonNull(entities, "entities");
            settings = Collections.unmodifiableMap(new LinkedHashMap<>(settings));
            entities = List.copyOf(entities);
        }

        /** No session tenant. */
        public Bootstrap(Map<String, Object> settings, List<Class<?>> entities) {
            this(settings, entities, null);
        }
    }

    /** The settings and entities to build the session factory from, for {@code job}. */
    Bootstrap configure(Job job);
}
