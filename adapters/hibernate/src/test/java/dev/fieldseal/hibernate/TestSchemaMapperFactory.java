package dev.fieldseal.hibernate;

import java.util.Map;
import org.hibernate.boot.SessionFactoryBuilder;
import org.hibernate.boot.spi.MetadataImplementor;
import org.hibernate.boot.spi.SessionFactoryBuilderFactory;
import org.hibernate.boot.spi.SessionFactoryBuilderImplementor;
import org.hibernate.engine.config.spi.ConfigurationService;

/**
 * A schema mapper that reaches the session factory without its settings key, as one from a
 * bean container or an integration would (docs/29 §11.3, §11.7). Only a factory whose settings
 * hold {@link #KEY} gets it; every other factory is built as before.
 */
public final class TestSchemaMapperFactory implements SessionFactoryBuilderFactory {
    static final String KEY = "fieldseal.test.schema_mapper_by_builder";

    @Override
    public SessionFactoryBuilder getSessionFactoryBuilder(MetadataImplementor metadata,
            SessionFactoryBuilderImplementor defaultBuilder) {
        Map<String, Object> settings = metadata.getMetadataBuildingOptions().getServiceRegistry()
                .requireService(ConfigurationService.class).getSettings();
        if ("true".equals(String.valueOf(settings.get(KEY)))) {
            defaultBuilder.applyTenantSchemaMapper(tenant -> "tenant_" + tenant);
        }
        return defaultBuilder;
    }
}
