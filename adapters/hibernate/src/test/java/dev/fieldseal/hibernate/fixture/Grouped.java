package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

/**
 * BF-67's table: a composite key declared {@code (zone, aId)}, which Hibernate maps as {@code
 * (a_id, zone)}, and a tenant-bound column whose legacy and tenant columns have unquoted camelCase
 * names, which the database folds (PROCEDURE §4, §5.1).
 */
@Entity
@Table(name = "bf_grouped")
@IdClass(Composite.Key.class)
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-00000000007a")
public class Grouped {
    @Id
    public String zone;

    @Id
    @Column(name = "a_id")
    public Long aId;

    public String tenantId;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-00000000007b", tenantBound = true)
    public String secret;

    public String secretLegacy;

    public Grouped() {}
}
