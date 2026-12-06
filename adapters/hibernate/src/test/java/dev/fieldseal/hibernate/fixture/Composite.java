package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.util.Objects;

/**
 * A composite key declared {@code (zone, aId)}, which Hibernate maps in attribute-name order,
 * {@code (a_id, zone)}: the backfill takes the key's order from the database's catalog instead
 * (PROCEDURE §5.1, docs/29 §11.3).
 */
@Entity
@Table(name = "bf_composite")
@IdClass(Composite.Key.class)
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000070")
public class Composite {
    @Id
    public String zone;

    @Id
    @Column(name = "a_id")
    public Long aId;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000071")
    public String secret;

    public String secretLegacy;

    public Composite() {}

    /** The {@code @IdClass}. */
    public static class Key implements Serializable {
        private static final long serialVersionUID = 1L;

        public String zone;
        public Long aId;

        public Key() {}

        public Key(String zone, Long aId) {
            this.zone = zone;
            this.aId = aId;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Key k && Objects.equals(zone, k.zone) && Objects.equals(aId, k.aId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(zone, aId);
        }
    }
}
