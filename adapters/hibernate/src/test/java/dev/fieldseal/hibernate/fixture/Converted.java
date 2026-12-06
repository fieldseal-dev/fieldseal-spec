package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * A legacy attribute read through an {@code AttributeConverter}, which refuses some values and
 * fails for a reason that is not the value on others (PROCEDURE §7.4), and a tenant column.
 */
@Entity
@Table(name = "bf_converted")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000078")
public class Converted {
    @Id
    public Long id;

    public String tenant;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000079", tenantBound = true)
    public String code;

    @Convert(converter = Fussy.class)
    public String codeLegacy;

    public Converted() {}

    /**
     * {@code bad…} is a value it refuses; {@code boom…} fails as a misconfigured converter
     * would; {@code nil…} converts to null; anything else is itself.
     */
    public static class Fussy implements AttributeConverter<String, String> {
        @Override
        public String convertToDatabaseColumn(String value) {
            return value;
        }

        @Override
        public String convertToEntityAttribute(String stored) {
            if (stored == null) {
                return null;
            }
            if (stored.startsWith("bad")) {
                throw new IllegalArgumentException("not a code");
            }
            if (stored.startsWith("boom")) {
                throw new IllegalStateException("the converter's lookup table is not loaded");
            }
            if (stored.startsWith("nil")) {
                return null;
            }
            return stored;
        }
    }
}
